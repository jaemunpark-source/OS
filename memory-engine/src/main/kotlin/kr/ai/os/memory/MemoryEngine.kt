package kr.ai.os.memory

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.PgConfig
import kr.ai.os.core.TaintEnvelope
import java.nio.charset.StandardCharsets
import java.sql.Connection
import java.sql.Date
import java.sql.PreparedStatement
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.util.UUID

/**
 * Band-2 persistent vendor Model System context engine (rebuildable `brain.*` projections only)
 * implementing the frozen 3-contract ContextPort (`assembleContext`, `recordEvent`, `checkWriteGate`)
 * plus lossless `rebuildFromCore()`.
 */
class MemoryEngine(
    private val writerPool: HikariDataSource,
    val band1: Band1MemoryStore = Band1MemoryStore(writerPool),
    private val embeddingProvider: EmbeddingProvider = DeterministicHashEmbeddingProvider(),
    private val harnessProfile: HarnessProfile = HarnessProfile(),
    private val pgConfig: PgConfig? = null,
    val purgePort: MemoryPurgePort = PgMemoryPurgeAdapter(),
) : ContextPort {

    private val confidentialCompartmentRe = Regex(
        """(?:SECRET|CONFIDENTIAL|PRIVILEGED|PRIVACY|HR_|_HR$|^HR$|MA_|M&A|EXEC_COMP)""",
        RegexOption.IGNORE_CASE,
    )

    override fun assembleContext(request: AssembleContextRequest): AssembledContext {
        ModelProvenanceGuard.assertAllowedHarness(harnessProfile)
        StaffAiSessionGuard.assertSessionScope(
            session = request.session,
            targetEntityId = request.targetEntityId,
            requestedWorkUnitIds = request.requestedWorkUnitIds,
        )
        if (request.featureFlags.crossEntityGroupViewEnabled) {
            throw Layer0Error(
                "ERR_CROSS_ENTITY_COUNSEL_GATE_LOCKED",
                "Cross-entity group memory view (M2 / PIPA §17) is locked OFF pending counsel sign-off",
            )
        }
        val entityId = request.session.entityId
        val allowedFenceTags = FenceZoneEvaluator.allowedFenceTagsForZone(request.session.computeZone).toList()
        val effectiveThreadWalls = resolveEffectiveThreadWalls(request.session)

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.isReadOnly = true
            conn.transactionIsolation = Connection.TRANSACTION_REPEATABLE_READ
            try {
                val entityZone = band1.resolveEntityZone(conn, entityId.value)
                val todayKst = request.nowUtc.atZone(entityZone).toLocalDate()

                val seatSnapshot = resolveLiveSeatInTx(
                    conn = conn,
                    session = request.session,
                    effectiveThreadWalls = effectiveThreadWalls,
                    nowUtc = request.nowUtc,
                    dynamicAuthzFilterEnabled = request.featureFlags.dynamicAuthzFilterEnabled,
                )

                if (request.session.mode == SessionMode.WRITE_OR_DRAFT) {
                    val pinnedUnit = request.session.workUnitId!!.trim()
                    if (pinnedUnit !in seatSnapshot.rawSeatCompartments) {
                        throw Layer0Error(
                            "ERR_STAFF_AI_WORK_UNIT_SCOPE_VIOLATION",
                            "Seat lacks compartment '$pinnedUnit' required by WRITE_OR_DRAFT session (FB-1.3)",
                        )
                    }
                }

                // When dynamicAuthzFilterEnabled=true (flag-ON), fail closed before Stage-1;
                // when false (flag-OFF), Stage-2 atomic MVCC JOIN still enforces cardinality(eff_walls) > 0 and fails closed.
                if (request.featureFlags.dynamicAuthzFilterEnabled && seatSnapshot.effectiveWalls.isEmpty()) {
                    throw Layer0Error(
                        "ERR_AUTHZ_EMPTY_FILTER",
                        "Authorized compartment wall filter is empty (flag-ON pre-filter)",
                    )
                }

                val effectiveWalls = seatSnapshot.effectiveWalls
                val effectiveWallSet = effectiveWalls.toSet()

                val glossaryTerms = if (effectiveWallSet.isNotEmpty()) {
                    band1.listActiveGlossaryInTx(conn, entityId.value, effectiveWallSet)
                } else {
                    emptyList()
                }
                val expandedQuery = ExactCodeTokenizer.expandQueryWithGlossary(request.queryText, glossaryTerms)
                val queryCodes = ExactCodeTokenizer.extractExactCodes(expandedQuery)
                val queryVec = embeddingProvider.embed(expandedQuery)

                val lexRanks = stage1LexicalShortlist(
                    conn = conn,
                    entityId = entityId.value,
                    expandedQuery = expandedQuery,
                    queryCodes = queryCodes,
                    allowedWalls = if (request.featureFlags.dynamicAuthzFilterEnabled) effectiveWalls else null,
                    allowedFenceTags = allowedFenceTags,
                    todayKst = todayKst,
                    limit = 30,
                )
                val vecRanks = stage1SemanticShortlist(
                    conn = conn,
                    entityId = entityId.value,
                    queryVec = queryVec,
                    allowedWalls = if (request.featureFlags.dynamicAuthzFilterEnabled) effectiveWalls else null,
                    allowedFenceTags = allowedFenceTags,
                    todayKst = todayKst,
                    limit = 30,
                )
                val contractCandidateId = findActiveContractCandidate(
                    conn = conn,
                    entityId = entityId.value,
                    contractId = request.contractId,
                    partyId = request.partyId,
                    allowedWalls = if (request.featureFlags.dynamicAuthzFilterEnabled) effectiveWalls else null,
                    allowedFenceTags = allowedFenceTags,
                    todayKst = todayKst,
                )

                val allCandidateIds = linkedSetOf<UUID>().apply {
                    addAll(lexRanks.keys)
                    addAll(vecRanks.keys)
                    if (contractCandidateId != null) add(contractCandidateId)
                }

                val stage2 = stage2AtomicMvccRecheck(
                    conn = conn,
                    session = request.session,
                    effectiveThreadWalls = effectiveThreadWalls,
                    candidateDocIds = allCandidateIds.toList(),
                    allowedFenceTags = allowedFenceTags,
                    nowUtc = request.nowUtc,
                    dynamicAuthzFilterEnabled = request.featureFlags.dynamicAuthzFilterEnabled,
                )
                val verifiedWallSet = stage2.effectiveWalls.toSet()

                val unionFenceTags = stage2.docs.flatMap { it.securityFenceTags }.distinct().sorted()
                FenceZoneEvaluator.assertTagsPermittedInZone(request.session.computeZone, unionFenceTags)

                val activeRetiredTerms = band1.collectActiveRetiredTerms(conn, entityId.value, todayKst)
                val retiredWarnings = mutableListOf<String>()

                val allOpenCards = band1.listOpenCardsInTx(conn, entityId.value)
                val activeCards = allOpenCards.filter { card ->
                    card.lifecycleState == PlaybookLifecycleState.ACTIVE_RATIFIED &&
                        !todayKst.isBefore(card.validFromKst) &&
                        (card.contractBound == ContractBound.MSA_ACTIVE || card.validToKst == null || !todayKst.isAfter(card.validToKst))
                }

                // TIER_A statutory floor: 0% holdout ever permitted (M1 hard guardrail).
                val tierACards = activeCards.filter { card ->
                    card.tier == PlaybookTier.TIER_A_STATUTORY_SAFETY &&
                        (
                            card.compartmentIds.any { it in verifiedWallSet } ||
                                card.workflowTypes.isEmpty() ||
                                request.workflowType in card.workflowTypes
                            )
                }

                val reqWorkflowUpper = CanonicalJson.normalizeNfc(request.workflowType).trim().uppercase()
                val tierBCandidates = activeCards.filter { card ->
                    val oneTapWorkflowOk = if (card.ratificationChannel == RatificationChannel.APPROVAL_CARD_ONETAP) {
                        B07PrecedentValidator.isAllowedNonStatutoryWorkflow(reqWorkflowUpper) &&
                            card.workflowTypes.any { it.trim().uppercase() == reqWorkflowUpper }
                    } else {
                        true
                    }
                    card.tier == PlaybookTier.TIER_B_RATIFIED_PRECEDENT &&
                        card.compartmentIds.any { it in verifiedWallSet } &&
                        matchesCardScope(card, request.scopeContext) &&
                        oneTapWorkflowOk &&
                        !isTierBHeldOut(request.featureFlags.liveTierBHoldoutEnabled, request.session.sessionId, card.cardId)
                }.filter { card ->
                    val ownRetires = card.retiresTerms.map { it.lowercase() }.toSet()
                    val otherRetired = activeRetiredTerms.filter { it.lowercase() !in ownRetires }
                    val hits = ExactCodeTokenizer.findRetiredTermHits("${card.ruleCode} ${card.titleKo} ${card.proseRuleKo}", otherRetired)
                    if (hits.isNotEmpty()) {
                        retiredWarnings.add("CARD_RETIRED_TERM:${card.cardId}:${hits.joinToString(",")}")
                        false
                    } else {
                        true
                    }
                }

                val cardPgVectorSimByDocId = scoreCandidateDocCosineInPg(
                    conn = conn,
                    entityId = entityId.value,
                    docIds = tierBCandidates.map { deterministicCardDocId(entityId.value, it.cardId) },
                    queryVec = queryVec,
                )

                val rankedTierB = tierBCandidates
                    .sortedByDescending { card ->
                        val corpus = "${card.ruleCode} ${card.titleKo} ${card.proseRuleKo}"
                        val docCodes = ExactCodeTokenizer.extractExactCodes(corpus).toSet()
                        val (wLex, _) = ExactCodeTokenizer.proportionalLexWeight(queryCodes, docCodes)
                        val sim = cardPgVectorSimByDocId[deterministicCardDocId(entityId.value, card.cardId)] ?: 0.0
                        val wfBoost = if (request.workflowType in card.workflowTypes) 0.5 else 0.0
                        wLex * 0.4 + sim + wfBoost
                    }
                    .take(request.topKTierBCards)

                val requestConflictTags = request.conflictDomainTags.map { CanonicalJson.normalizeNfc(it).uppercase() }.toSet()
                val conflictStubs = activeCards
                    .filter { card ->
                        card.tier == PlaybookTier.TIER_B_RATIFIED_PRECEDENT &&
                            card.ratificationChannel != RatificationChannel.APPROVAL_CARD_ONETAP &&
                            card.compartmentIds.none { it in verifiedWallSet } &&
                            card.compartmentIds.none { confidentialCompartmentRe.containsMatchIn(it) } &&
                            matchesCardScope(card, request.scopeContext) &&
                            run {
                                val ownRetires = card.retiresTerms.map { it.lowercase() }.toSet()
                                val otherRetired = activeRetiredTerms.filter { it.lowercase() !in ownRetires }
                                ExactCodeTokenizer.findRetiredTermHits("${card.titleKo} ${card.proseRuleKo}", otherRetired).isEmpty()
                            } &&
                            (
                                (requestConflictTags.isNotEmpty() && card.conflictDomainTags.any { it.uppercase() in requestConflictTags }) ||
                                    (card.conflictDomainTags.isNotEmpty() && request.workflowType in card.workflowTypes)
                                )
                    }
                    .map { card ->
                        CrossDeptConflictStub(
                            cardId = card.cardId,
                            owningDepartment = card.compartmentIds.firstOrNull() ?: "RIVAL_DEPT",
                            writeGateLane = card.writeGateLane,
                            ruleCode = card.ruleCode,
                            workflowTypes = card.workflowTypes,
                            conflictDomainTags = card.conflictDomainTags,
                            proseRuleKo = card.proseRuleKo,
                        )
                    }

                val cleanDocs = mutableListOf<Stage2DocRow>()
                for (d in stage2.docs) {
                    val liveRetiredHits = if (d.sourceKind == MemorySourceKind.REVERSAL_NOTICE) {
                        emptyList()
                    } else {
                        ExactCodeTokenizer.findRetiredTermHits(d.searchText, activeRetiredTerms)
                    }
                    val retiredFlag = d.metadata["retired_term_flagged"] == true || liveRetiredHits.isNotEmpty()
                    if (retiredFlag && d.sourceKind == MemorySourceKind.PLAYBOOK_CARD) {
                        retiredWarnings.add("DOC_RETIRED_TERM:${d.docId}")
                        continue
                    }
                    if (retiredFlag) {
                        retiredWarnings.add("DOC_RETIRED_TERM:${d.sourceRecordId ?: d.docId}")
                    }
                    cleanDocs.add(d)
                }

                val scoredAll = cleanDocs.map { d ->
                    val lexRank = lexRanks[d.docId] ?: 1000
                    val vecRank = vecRanks[d.docId] ?: 1000
                    val (wLex, nMatched) = ExactCodeTokenizer.proportionalLexWeight(queryCodes, d.exactCodes)
                    val rrf = (wLex / (60.0 + lexRank)) + (1.0 / (60.0 + vecRank))
                    val mAuthRec = ExactCodeTokenizer.authorityRecencyMultiplier(
                        docStatus = d.docStatus,
                        authorityRank = d.authorityRank,
                        occurredAtUtc = d.occurredAtUtc,
                        nowUtc = request.nowUtc,
                    )
                    val fullCoverageTieBreak = if (
                        queryCodes.isNotEmpty() &&
                        nMatched == queryCodes.size &&
                        d.docStatus in setOf(MemoryDocStatus.ACTIVE, MemoryDocStatus.CANDIDATE_HEAD)
                    ) {
                        0.02 * mAuthRec
                    } else {
                        0.0
                    }
                    val finalScore = (rrf * mAuthRec) + fullCoverageTieBreak
                    RetrievedMemoryDoc(
                        docId = d.docId,
                        sourceRecordId = d.sourceRecordId,
                        sourceKind = d.sourceKind,
                        sourceEventId = d.sourceEventId,
                        contractId = d.contractId,
                        partyId = d.partyId,
                        compartmentId = d.compartmentId,
                        derivedWallSet = d.derivedWallSet,
                        securityFenceTags = d.securityFenceTags,
                        originTaint = d.originTaint,
                        docStatus = d.docStatus,
                        authorityRank = d.authorityRank,
                        searchText = d.searchText,
                        rrfScore = finalScore,
                        matchedCodes = nMatched,
                        totalQueryCodes = queryCodes.size,
                        metadata = d.metadata,
                    )
                }

                val pinnedContractDoc = contractCandidateId?.let { cid -> scoredAll.firstOrNull { it.docId == cid } }
                val topKRetrieved = scoredAll
                    .filter { it.sourceKind != MemorySourceKind.PLAYBOOK_CARD }
                    .filter { pinnedContractDoc == null || it.docId != pinnedContractDoc.docId }
                    .sortedWith(
                        compareByDescending<RetrievedMemoryDoc> { it.rrfScore }
                            .thenByDescending { it.authorityRank }
                            .thenBy { it.docId.toString() },
                    )
                    .take(request.topKDocs)

                val allSurfacedDocs = buildList {
                    if (pinnedContractDoc != null) add(pinnedContractDoc)
                    addAll(topKRetrieved)
                }
                val effectiveOriginTaint = when {
                    allSurfacedDocs.any { it.originTaint == OriginTaint.EXTERNAL_UNTRUSTED } -> OriginTaint.EXTERNAL_UNTRUSTED
                    allSurfacedDocs.any { it.originTaint == OriginTaint.EXTERNAL_ORACLE_VERIFIED } -> OriginTaint.EXTERNAL_ORACLE_VERIFIED
                    else -> OriginTaint.INTERNAL_TRUSTED
                }
                val carriedTaint = TaintEnvelope(
                    origin = effectiveOriginTaint,
                    verified = effectiveOriginTaint != OriginTaint.EXTERNAL_UNTRUSTED,
                    fenceTags = unionFenceTags,
                )

                val wmMap = loadWatermarksFromDb(conn, entityId.value, request.requiredWatermarkDomains)
                val (wmStatuses, _) = C13WatermarkEvaluator.evaluate(request.requiredWatermarkDomains, wmMap, request.nowUtc)

                conn.commit()
                return AssembledContext(
                    entityId = entityId,
                    policyEpoch = stage2.policyEpoch,
                    effectiveWalls = stage2.effectiveWalls,
                    expandedQueryText = expandedQuery,
                    tierAPinnedCards = tierACards,
                    tierBShortlistCards = rankedTierB,
                    pinnedContractDoc = pinnedContractDoc,
                    retrievedDocs = topKRetrieved,
                    crossDeptConflictStubs = conflictStubs,
                    conflictDetected = conflictStubs.isNotEmpty(),
                    routedToHumanReview = conflictStubs.isNotEmpty(),
                    retiredTermWarnings = retiredWarnings.distinct(),
                    carriedTaint = carriedTaint,
                    watermarks = wmStatuses,
                )
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            } finally {
                runCatching {
                    conn.isReadOnly = false
                    conn.transactionIsolation = Connection.TRANSACTION_READ_COMMITTED
                }
            }
        }
    }

    override fun recordEvent(request: RecordMemoryEventRequest): RecordMemoryEventResult = when (request) {
        is RecordMemoryEventRequest.SourceRecord -> {
            writerPool.connection.use { conn ->
                conn.autoCommit = false
                try {
                    val recId = band1.appendSourceRecordInTx(conn, request.command)
                    if (brainSchemaExists(conn)) {
                        val pipaEx = band1.collectPipaExcludedTokensInTx(conn, request.command.entityId.value)
                        val excluded = band1.isExcludedByPipa(
                            piiVaultRefs = request.command.piiVaultRefs,
                            fieldKeyRefs = request.command.fieldKeyRefs,
                            blobKeyRefs = request.command.blobKeyRefs,
                            sourceEventId = request.command.sourceEventId,
                            citedEventIds = request.command.citedEventIds,
                            ex = pipaEx,
                        )
                        val brainDocId = deterministicSourceDocId(request.command.entityId.value, recId)
                        if (request.command.docStatus == MemoryDocStatus.REVOKED || excluded) {
                            revokeDocIdsInBrainInTx(conn, request.command.entityId.value, listOf(brainDocId))
                        } else {
                            val todayKst = request.command.occurredAtUtc.atZone(band1.resolveEntityZone(conn, request.command.entityId.value)).toLocalDate()
                            val activeRetired = band1.collectActiveRetiredTerms(conn, request.command.entityId.value, todayKst)
                            projectSourceRecordToBrainInTx(conn, request.command, activeRetired)
                        }
                    }
                    conn.commit()
                    RecordMemoryEventResult(kind = "SOURCE_RECORD", primaryId = recId.toString())
                } catch (e: Throwable) {
                    runCatching { conn.rollback() }
                    throw e
                }
            }
        }
        is RecordMemoryEventRequest.StagedPlaybook -> {
            val card = band1.stageUntrustedPlaybookCandidate(request.command)
            RecordMemoryEventResult(kind = "STAGED_PLAYBOOK", primaryId = card.cardId)
        }
        is RecordMemoryEventRequest.RatifiedPlaybook -> {
            writerPool.connection.use { conn ->
                conn.autoCommit = false
                try {
                    val card = band1.appendPlaybookCardInTx(conn, request.command)
                    if (brainSchemaExists(conn) && card.lifecycleState == PlaybookLifecycleState.ACTIVE_RATIFIED) {
                        val activeRetired = band1.collectActiveRetiredTerms(conn, card.entityId, card.validFromKst, excludeCardId = card.cardId)
                        projectPlaybookCardToBrainInTx(conn, card, activeRetired)
                        if (card.retiresTerms.isNotEmpty()) {
                            flagExistingBrainDocsForRetiredTermsInTx(conn, card.entityId, card.cardId, card.retiresTerms)
                        }
                    }
                    conn.commit()
                    RecordMemoryEventResult(kind = "RATIFIED_PLAYBOOK", primaryId = card.cardId)
                } catch (e: Throwable) {
                    runCatching { conn.rollback() }
                    throw e
                }
            }
        }
        is RecordMemoryEventRequest.OneTapPrecedent -> {
            writerPool.connection.use { conn ->
                conn.autoCommit = false
                try {
                    val card = band1.commitOneTapPrecedentInTx(conn, request.request)
                    if (brainSchemaExists(conn)) {
                        val activeRetired = band1.collectActiveRetiredTerms(conn, card.entityId, card.validFromKst, excludeCardId = card.cardId)
                        projectPlaybookCardToBrainInTx(conn, card, activeRetired)
                    }
                    conn.commit()
                    RecordMemoryEventResult(kind = "ONETAP_PRECEDENT", primaryId = card.cardId)
                } catch (e: Throwable) {
                    runCatching { conn.rollback() }
                    throw e
                }
            }
        }
        is RecordMemoryEventRequest.Card5tDispute -> {
            val rec = band1.evaluateAndLogCard5t(request.request)
            RecordMemoryEventResult(
                kind = "CARD_5T_DISPUTE",
                primaryId = rec.disputeId.toString(),
                card5tRecord = rec,
            )
        }
        is RecordMemoryEventRequest.R2dUnwind -> executeR2dRecursiveUnwind(request)
        is RecordMemoryEventRequest.PipaErasureSync -> purgeErasedVaultRef(request.entityId, request.erasedTokenId)
    }

    override fun checkWriteGate(request: MemoryWriteGateRequest): MemoryWriteGateDecision {
        try {
            ProviderStateGuard.assertNoProviderManagedState(request.payloadForInspection, "writeGate.payload")
            CanonicalJson.assertNoFloats(request.payloadForInspection, "writeGate.payload")
            CanonicalJson.assertNoSurveillanceKeys(request.payloadForInspection, "writeGate.payload")
            ModelProvenanceGuard.assertAllowedModel(request.modelOrigin, request.modelSnapshotId)
            StaffAiSessionGuard.assertSessionScope(
                session = request.session,
                targetEntityId = request.targetEntityId,
                requestedWorkUnitIds = request.requestedWorkUnitIds,
            )
        } catch (ex: Layer0Error) {
            return MemoryWriteGateDecision(
                allowed = false,
                effectiveLane = WriteGateLane.BLOCK,
                errorCode = ex.code,
                reason = ex.message,
                isPermanentBlock = true,
            )
        }

        if (request.paymentInitiationRequested) {
            return MemoryWriteGateDecision(
                allowed = false,
                effectiveLane = WriteGateLane.BLOCK,
                errorCode = "ERR_PAYMENT_INITIATION_FORBIDDEN",
                reason = "Agents and workflows never initiate payments directly",
                isPermanentBlock = true,
            )
        }
        if (request.certCustodyRequested) {
            return MemoryWriteGateDecision(
                allowed = false,
                effectiveLane = WriteGateLane.BLOCK,
                errorCode = "ERR_CERT_CUSTODY_FORBIDDEN",
                reason = "Zero custody of signing certificates, OTPs, or corporate seals",
                isPermanentBlock = true,
            )
        }

        val isAutoCommitLane = request.proposedLane in setOf(WriteGateLane.COMMIT_5A, WriteGateLane.COMMIT_5B)
        if (request.session.actor.actorKind == ActorKind.AGENT && (request.isBindingWrite || isAutoCommitLane)) {
            return MemoryWriteGateDecision(
                allowed = false,
                effectiveLane = WriteGateLane.BLOCK,
                errorCode = "ERR_AGENT_NO_JEONGYEOL",
                reason = "Deterministic HARD_BLOCK: agents never hold binding approval (전결) authority",
                isPermanentBlock = true,
            )
        }
        if (request.session.mode == SessionMode.READ_ONLY_QUERY && (request.isBindingWrite || isAutoCommitLane)) {
            return MemoryWriteGateDecision(
                allowed = false,
                effectiveLane = WriteGateLane.BLOCK,
                errorCode = "ERR_READ_ONLY_SESSION_WRITE_FORBIDDEN",
                reason = "READ_ONLY_QUERY session cannot execute binding writes or commit lanes (FB-1.3)",
                isPermanentBlock = true,
            )
        }
        if (request.proposedAmount != null && request.isBindingWrite && request.modelSnapshotId.lowercase().contains("flash")) {
            return MemoryWriteGateDecision(
                allowed = false,
                effectiveLane = WriteGateLane.BLOCK,
                errorCode = "ERR_FLASH_MODEL_WON_DRAFT_FORBIDDEN",
                reason = "Low-tier Flash models are banned on won-bearing drafts (Spec 4B §4.2)",
                isPermanentBlock = true,
            )
        }
        if (request.ledgerMode == "BESIDE_ERP_OVERLAY" && request.moduleCompatibility == "FULL_GL_ONLY" && request.isBindingWrite) {
            return MemoryWriteGateDecision(
                allowed = false,
                effectiveLane = WriteGateLane.BLOCK,
                errorCode = "ERR_SUBLEDGER_MODE_INCOMPATIBLE",
                reason = "FULL_GL_ONLY binding write forbidden while entity is in BESIDE_ERP_OVERLAY",
                isPermanentBlock = true,
            )
        }
        if (request.permanentHardBlockCodes.isNotEmpty() || request.proposedLane == WriteGateLane.BLOCK) {
            val code = request.permanentHardBlockCodes.firstOrNull() ?: "ERR_PERMANENT_HARD_BLOCK"
            return MemoryWriteGateDecision(
                allowed = false,
                effectiveLane = WriteGateLane.BLOCK,
                errorCode = code,
                reason = "Permanent HARD_BLOCK preempts transient mirror staleness",
                isPermanentBlock = true,
            )
        }

        // Verify live seat/credential/chain_head status and work_unit compartment ownership for binding writes.
        if (request.isBindingWrite) {
            try {
                writerPool.connection.use { conn ->
                    conn.autoCommit = true
                    val seatSnap = resolveLiveSeatInTx(
                        conn = conn,
                        session = request.session,
                        effectiveThreadWalls = resolveEffectiveThreadWalls(request.session),
                        nowUtc = request.nowUtc,
                        dynamicAuthzFilterEnabled = true,
                    )
                    val pinnedUnit = request.session.workUnitId?.trim()
                    if (pinnedUnit != null && pinnedUnit !in seatSnap.rawSeatCompartments) {
                        throw Layer0Error(
                            "ERR_STAFF_AI_WORK_UNIT_SCOPE_VIOLATION",
                            "Seat lacks work_unit compartment '$pinnedUnit' for binding write",
                        )
                    }
                    if (seatSnap.effectiveWalls.isEmpty()) {
                        throw Layer0Error("ERR_AUTHZ_EMPTY_FILTER", "Empty authorized wall filter on binding write")
                    }
                }
            } catch (ex: Layer0Error) {
                return MemoryWriteGateDecision(
                    allowed = false,
                    effectiveLane = WriteGateLane.BLOCK,
                    errorCode = ex.code,
                    reason = ex.message,
                    isPermanentBlock = true,
                )
            }
        }

        // Permanent FB-1.3 rolling 24h-30d splitting cap block MUST run BEFORE transient C-13 staleness.
        if (request.counterpartyId != null && request.proposedAmount != null) {
            val splitCheck = evaluateTransactionSplittingCaps(
                entityId = request.session.entityId.value,
                counterpartyId = request.counterpartyId,
                contractId = request.contractId,
                proposedAmount = request.proposedAmount,
                nowUtc = request.nowUtc,
            )
            if (splitCheck != null) return splitCheck
        }

        // Transient C-13 UTC multi-watermark guard (DB-authoritative: inline inputs can tighten, never forge freshness).
        if (request.ledgerMode == "BESIDE_ERP_OVERLAY" && request.isBindingWrite && request.requiredWatermarkDomains.isNotEmpty()) {
            val wmMap = linkedMapOf<String, Pair<Instant, Int>>()
            writerPool.connection.use { conn ->
                conn.autoCommit = true
                wmMap.putAll(loadWatermarksFromDb(conn, request.session.entityId.value, request.requiredWatermarkDomains))
            }
            for (inline in request.inlineWatermarks) {
                val parsedTs = try {
                    C13WatermarkEvaluator.parseStrictUtc(inline.syncedThroughIso)
                } catch (e: Layer0Error) {
                    return MemoryWriteGateDecision(
                        allowed = false,
                        effectiveLane = WriteGateLane.BLOCK,
                        errorCode = e.code,
                        reason = e.message ?: "Invalid watermark timestamp",
                        isPermanentBlock = true,
                    )
                }
                val existing = wmMap[inline.subledgerDomain]
                wmMap[inline.subledgerDomain] = if (existing == null) {
                    parsedTs to inline.maxStalenessSeconds
                } else {
                    val conservativeTs = if (parsedTs.isBefore(existing.first)) parsedTs else existing.first
                    val conservativeWindow = minOf(inline.maxStalenessSeconds, existing.second)
                    conservativeTs to conservativeWindow
                }
            }
            val (_, staleDomains) = C13WatermarkEvaluator.evaluate(
                requiredDomains = request.requiredWatermarkDomains,
                watermarksByDomain = wmMap,
                nowUtc = request.nowUtc,
            )
            if (staleDomains.isNotEmpty()) {
                return MemoryWriteGateDecision(
                    allowed = false,
                    effectiveLane = WriteGateLane.BLOCK,
                    errorCode = "ERR_MIRROR_STALE_LIVE_REREAD_REQUIRED",
                    reason = "Mirror watermarks stale or missing for domains: $staleDomains",
                    isPermanentBlock = false,
                    liveRereadRequired = true,
                    staleDomains = staleDomains,
                )
            }
        }

        var effLane = request.proposedLane
        if (request.crossDeptConflictDetected && effLane in setOf(WriteGateLane.COMMIT_5A, WriteGateLane.COMMIT_5B)) {
            effLane = WriteGateLane.STAGE_5C_DEPT
        }
        if (request.unverifiedVerbalClaimDetected && effLane in setOf(WriteGateLane.COMMIT_5A, WriteGateLane.COMMIT_5B)) {
            effLane = WriteGateLane.STAGE_5C_DEPT
        }

        return MemoryWriteGateDecision(
            allowed = true,
            effectiveLane = effLane,
        )
    }

    /**
     * Drops rebuildable `brain` projection schema via CASCADE and rebuilds 100% from Band-1 durable stores.
     */
    fun dropBrainAndRebuildFromCore(entityId: EntityId): RebuildReport {
        val cfg = pgConfig ?: throw Layer0Error("ERR_PG_CONFIG_REQUIRED", "PgConfig required for DROP SCHEMA brain CASCADE")
        MemoryDatabaseBootstrap.dropBrainSchemaCascade(cfg)
        return rebuildFromCore(entityId)
    }

    /**
     * Rebuilds `brain.memory_docs` and `brain.memory_embeddings` 100% deterministically from Band-1 truth,
     * excluding ALL `FIELD_KEY`, `PERSON_PII`, `BLOB_KEY`, `SEPARATED_STORAGE`, and child-descendant refs (CS-016).
     */
    fun rebuildFromCore(entityId: EntityId, asOfUtc: Instant = Instant.now()): RebuildReport {
        val brainPresent = writerPool.connection.use { conn ->
            conn.autoCommit = true
            brainSchemaExists(conn)
        }
        if (!brainPresent) {
            val cfg = pgConfig ?: throw Layer0Error("ERR_BRAIN_SCHEMA_MISSING", "brain schema dropped and no PgConfig supplied to recreate DDL")
            MemoryDatabaseBootstrap.bootstrapMemorySchema(cfg, resetMemorySchemas = false)
        }

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                conn.prepareStatement("DELETE FROM brain.memory_docs WHERE entity_id = ?").use { ps ->
                    ps.setString(1, entityId.value)
                    ps.executeUpdate()
                }

                val entityZone = band1.resolveEntityZone(conn, entityId.value)
                val todayKst = asOfUtc.atZone(entityZone).toLocalDate()
                val pipaEx = band1.collectPipaExcludedTokensInTx(conn, entityId.value)
                val wallSplitMap = loadWallSplitLineageInTx(conn, entityId.value)
                val activeRetiredTerms = band1.collectActiveRetiredTerms(conn, entityId.value, todayKst)

                var rebuiltDocs = 0
                var rebuiltEmbeddings = 0
                var excludedPipa = 0
                var excludedFkey = 0
                var excludedPerson = 0
                var excludedBlob = 0
                var excludedSep = 0
                var excludedRevoked = 0
                val retiredFlaggedIds = mutableListOf<UUID>()
                val insertedRecordIds = linkedSetOf<UUID>()
                val revokedRecordIds = linkedSetOf<UUID>()
                val pipaExcludedRecordIds = linkedSetOf<UUID>()

                val srcSql = """
                    SELECT record_id, source_kind, source_event_id, cited_event_ids, parent_record_id,
                           origin_taint, contract_id, party_id, thread_id, compartment_id, derived_wall_set,
                           ai_discoverable, security_fence_tags, doc_status, authority_rank, occurred_at_utc,
                           valid_to_kst, pii_vault_refs, field_key_refs, blob_key_refs, body_text, metadata_json::text
                    FROM core_memory.memory_source_record
                    WHERE entity_id = ? AND valid_to_seq IS NULL
                    ORDER BY (parent_record_id IS NOT NULL) ASC, valid_from_seq ASC
                """.trimIndent()
                val sourceRows = mutableListOf<MemorySourceRecordCommand>()
                conn.prepareStatement(srcSql).use { ps ->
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
                            sourceRows.add(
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

                val orderedRows = topologicalOrderByParent(sourceRows)
                for (row in orderedRows) {
                    val allRefs = row.piiVaultRefs + row.fieldKeyRefs + row.blobKeyRefs
                    val linkedEvents = buildList {
                        row.sourceEventId?.let { add(it) }
                        addAll(row.citedEventIds)
                    }
                    val hitFieldKey = allRefs.any { it in pipaEx.fieldKeyTokens } || linkedEvents.any { it in pipaEx.fieldKeyEventIds }
                    val hitPerson = allRefs.any { it in pipaEx.personPiiTokens } || linkedEvents.any { it in pipaEx.personPiiEventIds }
                    val hitBlob = allRefs.any { it in pipaEx.blobKeyTokens } || linkedEvents.any { it in pipaEx.blobKeyEventIds }
                    val hitSep = allRefs.any { it in pipaEx.separatedStorageTokens } || linkedEvents.any { it in pipaEx.separatedEventIds }
                    val hitParentPipa = row.parentRecordId != null && row.parentRecordId in pipaExcludedRecordIds
                    val hitParentRevoked = row.parentRecordId != null && row.parentRecordId in revokedRecordIds

                    if (hitFieldKey || hitPerson || hitBlob || hitSep || hitParentPipa) {
                        excludedPipa++
                        if (hitFieldKey) excludedFkey++
                        if (hitPerson) excludedPerson++
                        if (hitBlob) excludedBlob++
                        if (hitSep) excludedSep++
                        pipaExcludedRecordIds.add(row.recordId)
                        continue
                    }
                    if (row.docStatus == MemoryDocStatus.REVOKED || hitParentRevoked) {
                        excludedRevoked++
                        revokedRecordIds.add(row.recordId)
                        continue
                    }

                    val mappedComp = applyWallSplit(row.compartmentId, wallSplitMap)
                    val mappedDerived = row.derivedWallSet.map { applyWallSplit(it, wallSplitMap) }.distinct()
                    val safeParent = row.parentRecordId?.takeIf { it in insertedRecordIds }
                    val mappedCmd = row.copy(
                        compartmentId = mappedComp,
                        derivedWallSet = mappedDerived,
                        parentRecordId = safeParent,
                    )
                    val flagged = projectSourceRecordToBrainInTx(conn, mappedCmd, activeRetiredTerms)
                    if (flagged) {
                        retiredFlaggedIds.add(row.recordId)
                    }
                    insertedRecordIds.add(row.recordId)
                    rebuiltDocs++
                    rebuiltEmbeddings++
                }

                val openCards = band1.listOpenCardsInTx(conn, entityId.value)
                for (card in openCards) {
                    if (card.lifecycleState != PlaybookLifecycleState.ACTIVE_RATIFIED) {
                        if (card.lifecycleState == PlaybookLifecycleState.REVOKED) excludedRevoked++
                        continue
                    }
                    if (card.sourceEventId != null && card.sourceEventId in pipaEx.redactedEventIds) {
                        excludedPipa++
                        if (card.sourceEventId in pipaEx.fieldKeyEventIds) excludedFkey++
                        if (card.sourceEventId in pipaEx.personPiiEventIds) excludedPerson++
                        if (card.sourceEventId in pipaEx.blobKeyEventIds) excludedBlob++
                        if (card.sourceEventId in pipaEx.separatedEventIds) excludedSep++
                        continue
                    }
                    val ownRetires = card.retiresTerms.map { it.lowercase() }.toSet()
                    val otherRetired = activeRetiredTerms.filter { it.lowercase() !in ownRetires }
                    val mappedCard = card.copy(
                        compartmentIds = card.compartmentIds.map { applyWallSplit(it, wallSplitMap) }.distinct(),
                    )
                    val (cardDocId, wasFlagged) = projectPlaybookCardToBrainInTx(conn, mappedCard, otherRetired)
                    if (wasFlagged) retiredFlaggedIds.add(cardDocId)
                    rebuiltDocs++
                    rebuiltEmbeddings++
                }

                conn.commit()
                return RebuildReport(
                    entityId = entityId.value,
                    rebuiltDocsCount = rebuiltDocs,
                    rebuiltEmbeddingsCount = rebuiltEmbeddings,
                    excludedByPipaCount = excludedPipa,
                    excludedFieldKeyCount = excludedFkey,
                    excludedPersonPiiCount = excludedPerson,
                    excludedBlobKeyCount = excludedBlob,
                    excludedSeparatedStorageCount = excludedSep,
                    excludedRevokedCount = excludedRevoked,
                    replayedWallSplitsCount = wallSplitMap.size,
                    retiredTermFlaggedDocIds = retiredFlaggedIds.distinct(),
                    embeddingModelId = embeddingProvider.modelId,
                )
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    /**
     * D9-04 zero-downtime embedding model re-embed using `(doc_id, model_id)` composite PK.
     */
    fun dualWriteEmbeddingsForModel(entityId: EntityId, newProvider: EmbeddingProvider): Int {
        ModelProvenanceGuard.assertAllowedModel("REEMBED", newProvider.modelId)
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val docs = mutableListOf<Pair<UUID, String>>()
                conn.prepareStatement(
                    "SELECT doc_id, search_text FROM brain.memory_docs WHERE entity_id = ? AND doc_status <> 'REVOKED'",
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.executeQuery().use { rs ->
                        while (rs.next()) docs.add((rs.getObject("doc_id") as UUID) to rs.getString("search_text"))
                    }
                }
                for ((docId, text) in docs) {
                    upsertEmbeddingInTx(conn, entityId.value, docId, text, newProvider)
                }
                conn.commit()
                return docs.size
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    private fun executeR2dRecursiveUnwind(req: RecordMemoryEventRequest.R2dUnwind): RecordMemoryEventResult {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val revokedDocIds = linkedSetOf<UUID>()
                val revokedSourceRecordIds = linkedSetOf<UUID>()
                if (brainSchemaExists(conn)) {
                    val recSql = """
                        WITH RECURSIVE lineage(doc_id, source_record_id, path) AS (
                            SELECT d.doc_id, d.source_record_id, ARRAY[d.doc_id]
                            FROM brain.memory_docs d
                            WHERE d.entity_id = ?
                              AND (d.source_event_id = ? OR d.cited_event_ids @> ARRAY[?]::UUID[])
                              AND d.source_kind <> 'REVERSAL_NOTICE'
                            UNION ALL
                            SELECT child.doc_id, child.source_record_id, l.path || child.doc_id
                            FROM brain.memory_docs child
                            JOIN lineage l ON child.parent_doc_id = l.doc_id
                            WHERE child.entity_id = ?
                              AND NOT (child.doc_id = ANY(l.path))
                        )
                        SELECT DISTINCT doc_id, source_record_id FROM lineage
                    """.trimIndent()
                    conn.prepareStatement(recSql).use { ps ->
                        ps.setString(1, req.entityId.value)
                        ps.setObject(2, req.reversedEventId)
                        ps.setObject(3, req.reversedEventId)
                        ps.setString(4, req.entityId.value)
                        ps.executeQuery().use { rs ->
                            while (rs.next()) {
                                revokedDocIds.add(rs.getObject("doc_id") as UUID)
                                (rs.getObject("source_record_id") as? UUID)?.let { revokedSourceRecordIds.add(it) }
                            }
                        }
                    }
                }

                val b1RecSql = """
                    WITH RECURSIVE b1_lineage(record_id, path) AS (
                        SELECT s.record_id, ARRAY[s.record_id]
                        FROM core_memory.memory_source_record s
                        WHERE s.entity_id = ? AND s.valid_to_seq IS NULL
                          AND (s.source_event_id = ? OR s.cited_event_ids @> ARRAY[?]::UUID[])
                          AND s.source_kind <> 'REVERSAL_NOTICE'
                        UNION ALL
                        SELECT c.record_id, l.path || c.record_id
                        FROM core_memory.memory_source_record c
                        JOIN b1_lineage l ON c.parent_record_id = l.record_id
                        WHERE c.entity_id = ? AND c.valid_to_seq IS NULL
                          AND NOT (c.record_id = ANY(l.path))
                    )
                    SELECT DISTINCT record_id FROM b1_lineage
                """.trimIndent()
                conn.prepareStatement(b1RecSql).use { ps ->
                    ps.setString(1, req.entityId.value)
                    ps.setObject(2, req.reversedEventId)
                    ps.setObject(3, req.reversedEventId)
                    ps.setString(4, req.entityId.value)
                    ps.executeQuery().use { rs ->
                        while (rs.next()) {
                            val rid = rs.getObject(1) as UUID
                            revokedSourceRecordIds.add(rid)
                            revokedDocIds.add(deterministicSourceDocId(req.entityId.value, rid))
                        }
                    }
                }

                val linkedCards = band1.listOpenCardsInTx(conn, req.entityId.value).filter {
                    it.sourceEventId == req.reversedEventId && it.lifecycleState != PlaybookLifecycleState.REVOKED
                }
                val revokedCardIds = mutableListOf<String>()
                for (card in linkedCards) {
                    band1.appendPlaybookCardInTx(
                        conn,
                        PlaybookCardCommand(
                            cardId = card.cardId,
                            entityId = req.entityId,
                            ruleCode = card.ruleCode,
                            titleKo = card.titleKo,
                            tier = card.tier,
                            lifecycleState = PlaybookLifecycleState.REVOKED,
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
                            revokedByActId = req.revokedByActId,
                        ),
                        enforceRetiredTermWriteGuard = false,
                    )
                    revokedCardIds.add(card.cardId)
                    revokedDocIds.add(deterministicCardDocId(req.entityId.value, card.cardId))
                }

                band1.revokeSourceRecordsInTx(conn, req.entityId.value, revokedSourceRecordIds)
                val deletedEmb = if (brainSchemaExists(conn)) {
                    revokeDocIdsInBrainInTx(conn, req.entityId.value, revokedDocIds.toList())
                } else {
                    0
                }

                val safeNoticeBody = ExactCodeTokenizer.buildSafeReversalNotice(
                    reversalEventId = req.reversalEventId,
                    reversedEventId = req.reversedEventId,
                    reversalReasonCode = req.reversalReasonCode,
                    revokedDocIds = revokedSourceRecordIds.toList(),
                    customNoticeText = req.customNoticeText,
                )
                val noticeRecordId = UUID.randomUUID()
                val noticeCmd = MemorySourceRecordCommand(
                    recordId = noticeRecordId,
                    entityId = req.entityId,
                    sourceKind = MemorySourceKind.REVERSAL_NOTICE,
                    sourceEventId = req.reversalEventId,
                    citedEventIds = listOf(req.reversedEventId),
                    originTaint = OriginTaint.INTERNAL_TRUSTED,
                    compartmentId = req.compartmentId,
                    docStatus = MemoryDocStatus.ACTIVE,
                    authorityRank = 3,
                    occurredAtUtc = req.nowUtc,
                    bodyText = safeNoticeBody,
                    metadata = mapOf(
                        "reversal_event_id" to req.reversalEventId.toString(),
                        "reversed_event_id" to req.reversedEventId.toString(),
                        "reversal_reason_code" to req.reversalReasonCode,
                        "revoked_count" to revokedSourceRecordIds.size,
                    ),
                )
                band1.appendSourceRecordInTx(conn, noticeCmd)
                if (brainSchemaExists(conn)) {
                    projectSourceRecordToBrainInTx(conn, noticeCmd, emptySet())
                }

                conn.commit()
                return RecordMemoryEventResult(
                    kind = "R2D_UNWIND",
                    primaryId = req.reversalEventId.toString(),
                    revokedDocIds = revokedSourceRecordIds.toList(),
                    revokedCardIds = revokedCardIds,
                    deletedEmbeddingsCount = deletedEmb,
                    reversalNoticeDocId = deterministicSourceDocId(req.entityId.value, noticeRecordId),
                )
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    /**
     * Atomic PIPA §21 recursive physical deletion from brain.memory_docs + exact embedding deletion count.
     */
    fun purgeErasedVaultRef(entityId: EntityId, erasedTokenId: String): RecordMemoryEventResult {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                if (!brainSchemaExists(conn)) {
                    conn.commit()
                    return RecordMemoryEventResult(kind = "PIPA_ERASURE_SYNC", primaryId = erasedTokenId)
                }
                val pipaEx = band1.collectPipaExcludedTokensInTx(conn, entityId.value)
                val redactedEvArr = conn.createArrayOf("uuid", pipaEx.redactedEventIds.toTypedArray())
                val targetDocIds = mutableListOf<UUID>()
                val recSql = """
                    WITH RECURSIVE purge_tree(doc_id, path) AS (
                        SELECT d.doc_id, ARRAY[d.doc_id]
                        FROM brain.memory_docs d
                        WHERE d.entity_id = ?
                          AND (
                            d.pii_vault_refs @> ARRAY[?]::TEXT[]
                            OR d.field_key_refs @> ARRAY[?]::TEXT[]
                            OR d.blob_key_refs @> ARRAY[?]::TEXT[]
                            OR (cardinality(?::UUID[]) > 0 AND (d.source_event_id = ANY(?::UUID[]) OR d.cited_event_ids && ?::UUID[]))
                          )
                        UNION ALL
                        SELECT c.doc_id, pt.path || c.doc_id
                        FROM brain.memory_docs c
                        JOIN purge_tree pt ON c.parent_doc_id = pt.doc_id
                        WHERE c.entity_id = ? AND NOT (c.doc_id = ANY(pt.path))
                    )
                    SELECT DISTINCT doc_id FROM purge_tree
                """.trimIndent()
                conn.prepareStatement(recSql).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, erasedTokenId)
                    ps.setString(3, erasedTokenId)
                    ps.setString(4, erasedTokenId)
                    ps.setArray(5, redactedEvArr)
                    ps.setArray(6, redactedEvArr)
                    ps.setArray(7, redactedEvArr)
                    ps.setString(8, entityId.value)
                    ps.executeQuery().use { rs -> while (rs.next()) targetDocIds.add(rs.getObject(1) as UUID) }
                }

                var deletedEmb = 0
                if (targetDocIds.isNotEmpty()) {
                    val docArr = conn.createArrayOf("uuid", targetDocIds.toTypedArray())
                    deletedEmb = conn.prepareStatement("DELETE FROM brain.memory_embeddings WHERE entity_id = ? AND doc_id = ANY(?::UUID[])").use { ps ->
                        ps.setString(1, entityId.value)
                        ps.setArray(2, docArr)
                        ps.executeUpdate()
                    }
                    conn.prepareStatement("DELETE FROM brain.memory_docs WHERE entity_id = ? AND doc_id = ANY(?::UUID[])").use { ps ->
                        ps.setString(1, entityId.value)
                        ps.setArray(2, docArr)
                        ps.executeUpdate()
                    }
                }
                conn.commit()
                return RecordMemoryEventResult(
                    kind = "PIPA_ERASURE_SYNC",
                    primaryId = erasedTokenId,
                    revokedDocIds = targetDocIds,
                    deletedEmbeddingsCount = deletedEmb,
                )
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    private fun evaluateTransactionSplittingCaps(
        entityId: String,
        counterpartyId: String,
        contractId: String?,
        proposedAmount: MinorAmount,
        nowUtc: Instant,
    ): MemoryWriteGateDecision? {
        if (proposedAmount.amountMinor < 0L) {
            return MemoryWriteGateDecision(
                allowed = false,
                effectiveLane = WriteGateLane.BLOCK,
                errorCode = "ERR_NEGATIVE_AMOUNT_SPLITTING_FORBIDDEN",
                reason = "Negative proposed amount forbidden in transaction-splitting evaluation",
                isPermanentBlock = true,
            )
        }
        val normCp = CanonicalJson.normalizeNfc(counterpartyId)
        val scopeKeys = buildList {
            if (!contractId.isNullOrBlank()) {
                add("cp:$normCp|ct:${CanonicalJson.normalizeNfc(contractId)}")
            }
            add("cp:$normCp|ct:*")
        }

        writerPool.connection.use { conn ->
            conn.autoCommit = true
            val polSql = """
                SELECT scope_key, window_kind, limit_minor, unit_code, unit_scale
                FROM public.quota_policy
                WHERE entity_id = ? AND counter_namespace = 'TX_SPLITTING_GUARD'
                  AND scope_key = ANY(?::TEXT[]) AND valid_to_seq IS NULL
                  AND window_kind IN ('SLIDING_24H', 'SLIDING_7D', 'SLIDING_30D')
                  AND (valid_to_utc IS NULL OR valid_to_utc > ?)
            """.trimIndent()
            val policies = mutableListOf<SplittingPolicy>()
            conn.prepareStatement(polSql).use { ps ->
                ps.setString(1, entityId)
                ps.setArray(2, conn.createArrayOf("text", scopeKeys.toTypedArray()))
                ps.setTimestamp(3, Timestamp.from(nowUtc))
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        policies.add(
                            SplittingPolicy(
                                scopeKey = rs.getString("scope_key"),
                                windowKind = rs.getString("window_kind"),
                                limitMinor = rs.getLong("limit_minor"),
                                unitCode = rs.getString("unit_code"),
                                unitScale = rs.getShort("unit_scale"),
                            ),
                        )
                    }
                }
            }
            for (pol in policies) {
                if (pol.unitCode != proposedAmount.unitCode || pol.unitScale != proposedAmount.unitScale) {
                    return MemoryWriteGateDecision(
                        allowed = false,
                        effectiveLane = WriteGateLane.BLOCK,
                        errorCode = "ERR_SETTLEMENT_UNIT_MISMATCH",
                        reason = "Splitting policy unit ${pol.unitCode}/${pol.unitScale} != ${proposedAmount.unitCode}/${proposedAmount.unitScale}",
                        isPermanentBlock = true,
                    )
                }
                val windowSec = when (pol.windowKind) {
                    "SLIDING_24H" -> 86_400L
                    "SLIDING_7D" -> 7L * 86_400L
                    "SLIDING_30D" -> 30L * 86_400L
                    else -> continue
                }
                val windowStart = nowUtc.minusSeconds(windowSec)
                val sumSql = """
                    SELECT COALESCE(SUM(delta_minor), 0)
                    FROM public.quota_ledger_entry
                    WHERE entity_id = ? AND counter_namespace = 'TX_SPLITTING_GUARD'
                      AND scope_key = ? AND unit_code = ? AND unit_scale = ?
                      AND entry_kind IN ('CONSUME', 'RESERVE')
                      AND recorded_at >= ? AND recorded_at <= ?
                """.trimIndent()
                val existingSum = conn.prepareStatement(sumSql).use { ps ->
                    ps.setString(1, entityId)
                    ps.setString(2, pol.scopeKey)
                    ps.setString(3, pol.unitCode)
                    ps.setShort(4, pol.unitScale)
                    ps.setTimestamp(5, Timestamp.from(windowStart))
                    ps.setTimestamp(6, Timestamp.from(nowUtc))
                    ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
                }
                val projected = try {
                    Math.addExact(existingSum, proposedAmount.amountMinor)
                } catch (_: ArithmeticException) {
                    return MemoryWriteGateDecision(
                        allowed = false,
                        effectiveLane = WriteGateLane.BLOCK,
                        errorCode = "ERR_TX_SPLITTING_CAP_EXCEEDED",
                        reason = "Cumulative ${pol.windowKind} overflow exceeds cap ${pol.limitMinor} for ${pol.scopeKey}",
                        isPermanentBlock = true,
                        cumulativeWindowMinor = Long.MAX_VALUE,
                    )
                }
                if (projected > pol.limitMinor) {
                    return MemoryWriteGateDecision(
                        allowed = false,
                        effectiveLane = WriteGateLane.BLOCK,
                        errorCode = "ERR_TX_SPLITTING_CAP_EXCEEDED",
                        reason = "Cumulative ${pol.windowKind} total $projected > cap ${pol.limitMinor} for ${pol.scopeKey} (쪼개기 결재 차단)",
                        isPermanentBlock = true,
                        cumulativeWindowMinor = projected,
                    )
                }
            }
        }
        return null
    }

    private data class SplittingPolicy(
        val scopeKey: String,
        val windowKind: String,
        val limitMinor: Long,
        val unitCode: String,
        val unitScale: Short,
    )

    private data class LiveSeatSnapshot(
        val rawSeatCompartments: Set<String>,
        val effectiveWalls: List<String>,
        val policyEpoch: Long,
    )

    private data class Stage2DocRow(
        val docId: UUID,
        val sourceRecordId: UUID?,
        val sourceKind: MemorySourceKind,
        val sourceEventId: UUID?,
        val contractId: String?,
        val partyId: String?,
        val compartmentId: String,
        val derivedWallSet: List<String>,
        val securityFenceTags: List<String>,
        val originTaint: OriginTaint,
        val docStatus: MemoryDocStatus,
        val authorityRank: Short,
        val occurredAtUtc: Instant,
        val exactCodes: Set<String>,
        val searchText: String,
        val metadata: Map<String, Any?>,
    )

    private data class Stage2Result(
        val effectiveWalls: List<String>,
        val policyEpoch: Long,
        val docs: List<Stage2DocRow>,
    )

    private fun resolveEffectiveThreadWalls(session: StaffAiSession): List<String>? {
        val threadWalls = session.activeThreadWalls?.map { it.trim() }?.filter { it.isNotEmpty() }?.distinct()
        return when (session.mode) {
            SessionMode.WRITE_OR_DRAFT -> {
                val unit = session.workUnitId!!.trim()
                if (threadWalls == null) {
                    listOf(unit)
                } else {
                    threadWalls.filter { it == unit || it == "FIRM_PUBLIC" }
                }
            }
            SessionMode.READ_ONLY_QUERY -> threadWalls
        }
    }

    private fun resolveLiveSeatInTx(
        conn: Connection,
        session: StaffAiSession,
        effectiveThreadWalls: List<String>?,
        nowUtc: Instant,
        dynamicAuthzFilterEnabled: Boolean,
    ): LiveSeatSnapshot {
        val threadArr = effectiveThreadWalls?.toTypedArray()
        return when (session.actor.actorKind) {
            ActorKind.HUMAN -> {
                val seatId = session.actor.seatId
                    ?: throw Layer0Error("ERR_AUTHZ_EMPTY_FILTER", "Human session missing seat_id")
                val personTok = session.actor.personTokenId
                    ?: throw Layer0Error("ERR_AUTHZ_EMPTY_FILTER", "Human session missing person_token_id")
                val sql = """
                    SELECT s.compartment_ids AS raw_walls,
                           CASE
                             WHEN ?::TEXT[] IS NULL THEN s.compartment_ids
                             ELSE ARRAY(
                                 SELECT unnest(s.compartment_ids)
                                 INTERSECT
                                 SELECT unnest(?::TEXT[] || ARRAY['FIRM_PUBLIC'])
                             )
                           END AS eff_walls,
                           ch.policy_epoch
                    FROM public.t1_org_seat s
                    JOIN public.t1_seat_holding h
                      ON h.entity_id = s.entity_id AND h.seat_id = s.seat_id
                     AND h.person_token_id = ? AND h.valid_to_seq IS NULL
                     AND h.effective_from_utc <= ? AND (h.valid_to_utc IS NULL OR h.valid_to_utc > ?)
                    JOIN public.t1_person_credential pc
                      ON pc.entity_id = h.entity_id AND pc.person_token_id = h.person_token_id
                     AND pc.principal_key_id = h.principal_key_id AND pc.status = 'ACTIVE' AND pc.valid_to_seq IS NULL
                    JOIN t3.entity_chain_head ch
                      ON ch.entity_id = s.entity_id AND ch.chain_id = 'default' AND ch.fork_halted = FALSE
                    WHERE s.entity_id = ? AND s.seat_id = ? AND s.status = 'ACTIVE' AND s.valid_to_seq IS NULL
                    ORDER BY s.valid_from_seq DESC, h.valid_from_seq DESC, pc.valid_from_seq DESC
                    LIMIT 1
                """.trimIndent()
                conn.prepareStatement(sql).use { ps ->
                    if (threadArr != null) {
                        val sqlArr = conn.createArrayOf("text", threadArr)
                        ps.setArray(1, sqlArr)
                        ps.setArray(2, sqlArr)
                    } else {
                        ps.setNull(1, java.sql.Types.ARRAY)
                        ps.setNull(2, java.sql.Types.ARRAY)
                    }
                    ps.setString(3, personTok)
                    ps.setTimestamp(4, Timestamp.from(nowUtc))
                    ps.setTimestamp(5, Timestamp.from(nowUtc))
                    ps.setString(6, session.entityId.value)
                    ps.setString(7, seatId)
                    ps.executeQuery().use { rs ->
                        if (!rs.next()) {
                            throw Layer0Error("ERR_AUTHZ_EMPTY_FILTER", "Seat '$seatId' inactive, abolished, or unseated (flag=$dynamicAuthzFilterEnabled)")
                        }
                        @Suppress("UNCHECKED_CAST")
                        val rawWalls = (rs.getArray("raw_walls")?.array as? Array<String>)?.toSet() ?: emptySet()
                        @Suppress("UNCHECKED_CAST")
                        val walls = (rs.getArray("eff_walls")?.array as? Array<String>)?.toList() ?: emptyList()
                        LiveSeatSnapshot(rawWalls, walls, rs.getLong("policy_epoch"))
                    }
                }
            }
            ActorKind.AGENT -> {
                val agentId = session.actor.agentId
                    ?: throw Layer0Error("ERR_AUTHZ_EMPTY_FILTER", "Agent session missing agent_id")
                val sql = """
                    SELECT s.compartment_ids AS raw_walls,
                           CASE
                             WHEN ?::TEXT[] IS NULL THEN s.compartment_ids
                             ELSE ARRAY(
                                 SELECT unnest(s.compartment_ids)
                                 INTERSECT
                                 SELECT unnest(?::TEXT[] || ARRAY['FIRM_PUBLIC'])
                             )
                           END AS eff_walls,
                           ch.policy_epoch
                    FROM public.t1_agent_identity a
                    JOIN public.t1_org_seat s
                      ON s.entity_id = a.entity_id AND s.seat_id = a.sponsor_seat_id
                     AND s.status = 'ACTIVE' AND s.valid_to_seq IS NULL
                    JOIN public.t1_seat_holding sh
                      ON sh.entity_id = s.entity_id AND sh.seat_id = s.seat_id
                     AND sh.valid_to_seq IS NULL
                     AND sh.effective_from_utc <= ? AND (sh.valid_to_utc IS NULL OR sh.valid_to_utc > ?)
                    JOIN public.t1_person_credential spc
                      ON spc.entity_id = sh.entity_id AND spc.person_token_id = sh.person_token_id
                     AND spc.principal_key_id = sh.principal_key_id AND spc.status = 'ACTIVE' AND spc.valid_to_seq IS NULL
                    JOIN t3.entity_chain_head ch
                      ON ch.entity_id = s.entity_id AND ch.chain_id = 'default' AND ch.fork_halted = FALSE
                    WHERE a.entity_id = ? AND a.agent_id = ? AND a.status = 'ACTIVE' AND a.valid_to_seq IS NULL
                    ORDER BY a.valid_from_seq DESC, s.valid_from_seq DESC, sh.valid_from_seq DESC
                    LIMIT 1
                """.trimIndent()
                conn.prepareStatement(sql).use { ps ->
                    if (threadArr != null) {
                        val sqlArr = conn.createArrayOf("text", threadArr)
                        ps.setArray(1, sqlArr)
                        ps.setArray(2, sqlArr)
                    } else {
                        ps.setNull(1, java.sql.Types.ARRAY)
                        ps.setNull(2, java.sql.Types.ARRAY)
                    }
                    ps.setTimestamp(3, Timestamp.from(nowUtc))
                    ps.setTimestamp(4, Timestamp.from(nowUtc))
                    ps.setString(5, session.entityId.value)
                    ps.setString(6, agentId)
                    ps.executeQuery().use { rs ->
                        if (!rs.next()) {
                            throw Layer0Error("ERR_AUTHZ_EMPTY_FILTER", "Agent '$agentId' inactive or sponsor seat unseated/abolished")
                        }
                        @Suppress("UNCHECKED_CAST")
                        val rawWalls = (rs.getArray("raw_walls")?.array as? Array<String>)?.toSet() ?: emptySet()
                        @Suppress("UNCHECKED_CAST")
                        val walls = (rs.getArray("eff_walls")?.array as? Array<String>)?.toList() ?: emptyList()
                        LiveSeatSnapshot(rawWalls, walls, rs.getLong("policy_epoch"))
                    }
                }
            }
            else -> throw Layer0Error("ERR_AUTHZ_EMPTY_FILTER", "Unsupported session actor kind ${session.actor.actorKind}")
        }
    }

    private data class Stage1SqlQuery(
        val sql: String,
        val bind: (PreparedStatement) -> Unit,
    )

    private fun buildStage1LexicalQuery(
        conn: Connection,
        entityId: String,
        expandedQuery: String,
        queryCodes: List<String>,
        allowedWalls: List<String>?,
        allowedFenceTags: List<String>,
        todayKst: LocalDate,
        limit: Int,
    ): Stage1SqlQuery? {
        val normExpanded = CanonicalJson.normalizeNfc(expandedQuery).trim()
        val tokens = normExpanded
            .split(Regex("""[\s,./()\[\]{}:;'"!?]+"""))
            .map { ExactCodeTokenizer.stripTrailingParticle(it) }
            .filter { it.length >= 2 }
            .distinct()
            .take(12)

        val lexicalDisjuncts = mutableListOf<String>()
        if (queryCodes.isNotEmpty()) {
            lexicalDisjuncts.add("d.exact_codes && ?::TEXT[]")
        }
        for (i in tokens.indices) {
            lexicalDisjuncts.add("d.search_text LIKE public.likequery(?)")
        }
        if (normExpanded.isNotBlank()) {
            lexicalDisjuncts.add("d.search_text OPERATOR(public.=%) ?")
        }
        if (lexicalDisjuncts.isEmpty()) return null

        // Push pg_bigm GIN-indexable direct `LIKE public.likequery(?)` + `=%` and exact-code predicates directly
        // without correlated unnest/ILIKE or cardinality() selectivity distortion so PG18 plans idx_brain_docs_bigm.
        val wallClause = if (allowedWalls != null) {
            "AND d.compartment_id = ANY(?::TEXT[]) AND (d.derived_wall_set = '{}'::TEXT[] OR d.derived_wall_set <@ ?::TEXT[])"
        } else {
            ""
        }
        val sql = """
            SELECT d.doc_id
            FROM brain.memory_docs d
            WHERE d.entity_id = ?
              AND d.ai_discoverable = TRUE
              AND d.doc_status <> 'REVOKED'
              $wallClause
              AND (d.security_fence_tags = '{}'::TEXT[] OR d.security_fence_tags <@ ?::TEXT[])
              AND (d.valid_to_kst IS NULL OR d.valid_to_kst >= ?)
              AND (
                ${lexicalDisjuncts.joinToString("\n                OR ")}
              )
            ORDER BY
              (SELECT COUNT(*) FROM unnest(d.exact_codes) ec WHERE ec = ANY(?::TEXT[])) DESC,
              public.bigm_similarity(d.search_text, ?) DESC,
              public.bigm_similarity(lower(d.search_text), lower(?)) DESC,
              d.occurred_at_kst DESC
            LIMIT ?
        """.trimIndent()
        return Stage1SqlQuery(sql = sql) { ps ->
            var idx = 1
            val fencesArr = conn.createArrayOf("text", allowedFenceTags.toTypedArray())
            val codesArr = conn.createArrayOf("text", queryCodes.toTypedArray())
            ps.setString(idx++, entityId)
            if (allowedWalls != null) {
                val wallsArr = conn.createArrayOf("text", allowedWalls.toTypedArray())
                ps.setArray(idx++, wallsArr)
                ps.setArray(idx++, wallsArr)
            }
            ps.setArray(idx++, fencesArr)
            ps.setDate(idx++, Date.valueOf(todayKst))
            if (queryCodes.isNotEmpty()) {
                ps.setArray(idx++, codesArr)
            }
            for (tok in tokens) {
                ps.setString(idx++, tok)
            }
            if (normExpanded.isNotBlank()) {
                ps.setString(idx++, normExpanded)
            }
            ps.setArray(idx++, codesArr)
            ps.setString(idx++, normExpanded)
            ps.setString(idx++, normExpanded)
            ps.setInt(idx, limit)
        }
    }

    internal fun explainStage1LexicalShortlist(
        conn: Connection,
        entityId: String,
        expandedQuery: String,
        queryCodes: List<String>,
        allowedWalls: List<String>?,
        allowedFenceTags: List<String>,
        todayKst: LocalDate,
        limit: Int,
    ): String {
        val built = buildStage1LexicalQuery(
            conn = conn,
            entityId = entityId,
            expandedQuery = expandedQuery,
            queryCodes = queryCodes,
            allowedWalls = allowedWalls,
            allowedFenceTags = allowedFenceTags,
            todayKst = todayKst,
            limit = limit,
        ) ?: return ""
        val lines = mutableListOf<String>()
        conn.prepareStatement("EXPLAIN ${built.sql}").use { ps ->
            built.bind(ps)
            ps.executeQuery().use { rs ->
                while (rs.next()) lines.add(rs.getString(1))
            }
        }
        return lines.joinToString("\n")
    }

    private fun stage1LexicalShortlist(
        conn: Connection,
        entityId: String,
        expandedQuery: String,
        queryCodes: List<String>,
        allowedWalls: List<String>?,
        allowedFenceTags: List<String>,
        todayKst: LocalDate,
        limit: Int,
    ): LinkedHashMap<UUID, Int> {
        val built = buildStage1LexicalQuery(
            conn = conn,
            entityId = entityId,
            expandedQuery = expandedQuery,
            queryCodes = queryCodes,
            allowedWalls = allowedWalls,
            allowedFenceTags = allowedFenceTags,
            todayKst = todayKst,
            limit = limit,
        ) ?: return linkedMapOf()
        val ranks = linkedMapOf<UUID, Int>()
        conn.prepareStatement(built.sql).use { ps ->
            built.bind(ps)
            ps.executeQuery().use { rs ->
                var rank = 1
                while (rs.next()) {
                    ranks[rs.getObject("doc_id") as UUID] = rank++
                }
            }
        }
        return ranks
    }

    private fun buildStage1SemanticQuery(
        conn: Connection,
        entityId: String,
        queryVec: DoubleArray,
        allowedWalls: List<String>?,
        allowedFenceTags: List<String>,
        todayKst: LocalDate,
        limit: Int,
    ): Pair<Boolean, Stage1SqlQuery> {
        val dim = queryVec.size
        val queryVecLiteral = PgVectorCodec.toVectorLiteral(queryVec)
        val usePartialHnsw = dim in PgVectorCodec.HNSW_INDEXED_DIMENSIONS
        val wallClause = if (allowedWalls != null) {
            "AND d.compartment_id = ANY(?::TEXT[]) AND (d.derived_wall_set = '{}'::TEXT[] OR d.derived_wall_set <@ ?::TEXT[])"
        } else {
            ""
        }
        val dimFilter = if (usePartialHnsw) {
            "AND e.embedding_dim = $dim"
        } else {
            "AND e.embedding_dim = ?"
        }
        val distanceExpr = if (usePartialHnsw) {
            "(e.embedding::public.vector($dim)) OPERATOR(public.<=>) (?::public.vector($dim))"
        } else {
            "e.embedding OPERATOR(public.<=>) (?::public.vector)"
        }
        // Keep ORDER BY strictly on the HNSW cosine expression (no trailing e.doc_id tie-breaker) so PG18 executes
        // a direct top-K Index Scan on idx_brain_emb_hnsw_*; deterministic doc_id tie-breaking happens in RRF merge.
        val sql = """
            SELECT e.doc_id
            FROM brain.memory_embeddings e
            JOIN brain.memory_docs d ON d.doc_id = e.doc_id AND d.entity_id = e.entity_id
            WHERE e.entity_id = ?
              AND e.model_id = ?
              $dimFilter
              AND d.ai_discoverable = TRUE
              AND d.doc_status <> 'REVOKED'
              $wallClause
              AND (d.security_fence_tags = '{}'::TEXT[] OR d.security_fence_tags <@ ?::TEXT[])
              AND (d.valid_to_kst IS NULL OR d.valid_to_kst >= ?)
            ORDER BY $distanceExpr ASC
            LIMIT ?
        """.trimIndent()
        return usePartialHnsw to Stage1SqlQuery(sql = sql) { ps ->
            var idx = 1
            ps.setString(idx++, entityId)
            ps.setString(idx++, embeddingProvider.modelId)
            if (!usePartialHnsw) {
                ps.setInt(idx++, dim)
            }
            if (allowedWalls != null) {
                val wallsArr = conn.createArrayOf("text", allowedWalls.toTypedArray())
                ps.setArray(idx++, wallsArr)
                ps.setArray(idx++, wallsArr)
            }
            ps.setArray(idx++, conn.createArrayOf("text", allowedFenceTags.toTypedArray()))
            ps.setDate(idx++, Date.valueOf(todayKst))
            ps.setString(idx++, queryVecLiteral)
            ps.setInt(idx, limit)
        }
    }

    internal fun explainStage1SemanticShortlist(
        conn: Connection,
        entityId: String,
        queryVec: DoubleArray,
        allowedWalls: List<String>?,
        allowedFenceTags: List<String>,
        todayKst: LocalDate,
        limit: Int,
    ): String {
        val (usePartialHnsw, built) = buildStage1SemanticQuery(
            conn = conn,
            entityId = entityId,
            queryVec = queryVec,
            allowedWalls = allowedWalls,
            allowedFenceTags = allowedFenceTags,
            todayKst = todayKst,
            limit = limit,
        )
        if (usePartialHnsw) {
            conn.createStatement().use { st ->
                st.execute("SET LOCAL hnsw.iterative_scan = relaxed_order")
            }
        }
        val lines = mutableListOf<String>()
        conn.prepareStatement("EXPLAIN ${built.sql}").use { ps ->
            built.bind(ps)
            ps.executeQuery().use { rs ->
                while (rs.next()) lines.add(rs.getString(1))
            }
        }
        return lines.joinToString("\n")
    }

    private fun stage1SemanticShortlist(
        conn: Connection,
        entityId: String,
        queryVec: DoubleArray,
        allowedWalls: List<String>?,
        allowedFenceTags: List<String>,
        todayKst: LocalDate,
        limit: Int,
    ): LinkedHashMap<UUID, Int> {
        val (usePartialHnsw, built) = buildStage1SemanticQuery(
            conn = conn,
            entityId = entityId,
            queryVec = queryVec,
            allowedWalls = allowedWalls,
            allowedFenceTags = allowedFenceTags,
            todayKst = todayKst,
            limit = limit,
        )
        if (usePartialHnsw) {
            // Enable pgvector 0.8+ iterative HNSW scan so tenant/compartment post-filters never truncate top-K recall.
            conn.createStatement().use { st ->
                st.execute("SET LOCAL hnsw.iterative_scan = relaxed_order")
            }
        }
        val ranks = linkedMapOf<UUID, Int>()
        conn.prepareStatement(built.sql).use { ps ->
            built.bind(ps)
            ps.executeQuery().use { rs ->
                var rank = 1
                while (rs.next()) {
                    ranks[rs.getObject("doc_id") as UUID] = rank++
                }
            }
        }
        return ranks
    }

    private fun scoreCandidateDocCosineInPg(
        conn: Connection,
        entityId: String,
        docIds: List<UUID>,
        queryVec: DoubleArray,
    ): Map<UUID, Double> {
        if (docIds.isEmpty()) return emptyMap()
        val queryVecLiteral = PgVectorCodec.toVectorLiteral(queryVec)
        val dim = queryVec.size
        val distanceExpr = if (dim in PgVectorCodec.HNSW_INDEXED_DIMENSIONS) {
            "(e.embedding::public.vector($dim)) OPERATOR(public.<=>) (?::public.vector($dim))"
        } else {
            "e.embedding OPERATOR(public.<=>) (?::public.vector)"
        }
        val sql = """
            SELECT e.doc_id, (1.0 - ($distanceExpr)) AS cosine_sim
            FROM brain.memory_embeddings e
            WHERE e.entity_id = ?
              AND e.model_id = ?
              AND e.embedding_dim = ?
              AND e.doc_id = ANY(?::UUID[])
        """.trimIndent()
        val out = linkedMapOf<UUID, Double>()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, queryVecLiteral)
            ps.setString(2, entityId)
            ps.setString(3, embeddingProvider.modelId)
            ps.setInt(4, dim)
            ps.setArray(5, conn.createArrayOf("uuid", docIds.distinct().toTypedArray()))
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    out[rs.getObject("doc_id") as UUID] = rs.getDouble("cosine_sim")
                }
            }
        }
        return out
    }

    private fun findActiveContractCandidate(
        conn: Connection,
        entityId: String,
        contractId: String?,
        partyId: String?,
        allowedWalls: List<String>?,
        allowedFenceTags: List<String>,
        todayKst: LocalDate,
    ): UUID? {
        if (contractId == null && partyId == null) return null
        val wallClause = if (allowedWalls != null) {
            "AND d.compartment_id = ANY(?::TEXT[]) AND (cardinality(d.derived_wall_set) = 0 OR d.derived_wall_set <@ ?::TEXT[])"
        } else {
            ""
        }
        val keyCol = if (contractId != null) "d.contract_id" else "d.party_id"
        val sql = """
            SELECT d.doc_id FROM brain.memory_docs d
            WHERE d.entity_id = ? AND d.source_kind = 'CONTRACT_CLAUSE' AND d.doc_status = 'ACTIVE'
              AND $keyCol = ? AND d.ai_discoverable = TRUE
              AND (d.valid_to_kst IS NULL OR d.valid_to_kst >= ?)
              $wallClause
              AND (cardinality(d.security_fence_tags) = 0 OR d.security_fence_tags <@ ?::TEXT[])
            ORDER BY d.occurred_at_kst DESC LIMIT 1
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            var idx = 1
            ps.setString(idx++, entityId)
            ps.setString(idx++, contractId ?: partyId!!)
            ps.setDate(idx++, Date.valueOf(todayKst))
            if (allowedWalls != null) {
                val wallsArr = conn.createArrayOf("text", allowedWalls.toTypedArray())
                ps.setArray(idx++, wallsArr)
                ps.setArray(idx++, wallsArr)
            }
            ps.setArray(idx, conn.createArrayOf("text", allowedFenceTags.toTypedArray()))
            ps.executeQuery().use { rs ->
                return if (rs.next()) rs.getObject(1) as UUID else null
            }
        }
    }

    private fun stage2AtomicMvccRecheck(
        conn: Connection,
        session: StaffAiSession,
        effectiveThreadWalls: List<String>?,
        candidateDocIds: List<UUID>,
        allowedFenceTags: List<String>,
        nowUtc: Instant,
        dynamicAuthzFilterEnabled: Boolean,
    ): Stage2Result {
        val threadArr = effectiveThreadWalls?.toTypedArray()
        val liveSeatCte = when (session.actor.actorKind) {
            ActorKind.HUMAN -> """
                WITH live_seat AS (
                    SELECT CASE
                             WHEN ?::TEXT[] IS NULL THEN s.compartment_ids
                             ELSE ARRAY(
                                 SELECT unnest(s.compartment_ids)
                                 INTERSECT
                                 SELECT unnest(?::TEXT[] || ARRAY['FIRM_PUBLIC'])
                             )
                           END AS eff_walls,
                           ch.policy_epoch
                    FROM public.t1_org_seat s
                    JOIN public.t1_seat_holding h
                      ON h.entity_id = s.entity_id AND h.seat_id = s.seat_id
                     AND h.person_token_id = ? AND h.valid_to_seq IS NULL
                     AND h.effective_from_utc <= ? AND (h.valid_to_utc IS NULL OR h.valid_to_utc > ?)
                    JOIN public.t1_person_credential pc
                      ON pc.entity_id = h.entity_id AND pc.person_token_id = h.person_token_id
                     AND pc.principal_key_id = h.principal_key_id AND pc.status = 'ACTIVE' AND pc.valid_to_seq IS NULL
                    JOIN t3.entity_chain_head ch
                      ON ch.entity_id = s.entity_id AND ch.chain_id = 'default' AND ch.fork_halted = FALSE
                    WHERE s.entity_id = ? AND s.seat_id = ? AND s.status = 'ACTIVE' AND s.valid_to_seq IS NULL
                    ORDER BY s.valid_from_seq DESC, h.valid_from_seq DESC, pc.valid_from_seq DESC
                    LIMIT 1
                )
            """.trimIndent()
            ActorKind.AGENT -> """
                WITH live_seat AS (
                    SELECT CASE
                             WHEN ?::TEXT[] IS NULL THEN s.compartment_ids
                             ELSE ARRAY(
                                 SELECT unnest(s.compartment_ids)
                                 INTERSECT
                                 SELECT unnest(?::TEXT[] || ARRAY['FIRM_PUBLIC'])
                             )
                           END AS eff_walls,
                           ch.policy_epoch
                    FROM public.t1_agent_identity a
                    JOIN public.t1_org_seat s
                      ON s.entity_id = a.entity_id AND s.seat_id = a.sponsor_seat_id
                     AND s.status = 'ACTIVE' AND s.valid_to_seq IS NULL
                    JOIN public.t1_seat_holding sh
                      ON sh.entity_id = s.entity_id AND sh.seat_id = s.seat_id
                     AND sh.valid_to_seq IS NULL
                     AND sh.effective_from_utc <= ? AND (sh.valid_to_utc IS NULL OR sh.valid_to_utc > ?)
                    JOIN public.t1_person_credential spc
                      ON spc.entity_id = sh.entity_id AND spc.person_token_id = sh.person_token_id
                     AND spc.principal_key_id = sh.principal_key_id AND spc.status = 'ACTIVE' AND spc.valid_to_seq IS NULL
                    JOIN t3.entity_chain_head ch
                      ON ch.entity_id = s.entity_id AND ch.chain_id = 'default' AND ch.fork_halted = FALSE
                    WHERE a.entity_id = ? AND a.agent_id = ? AND a.status = 'ACTIVE' AND a.valid_to_seq IS NULL
                    ORDER BY a.valid_from_seq DESC, s.valid_from_seq DESC, sh.valid_from_seq DESC
                    LIMIT 1
                )
            """.trimIndent()
            else -> throw Layer0Error("ERR_AUTHZ_EMPTY_FILTER", "Unsupported actor kind ${session.actor.actorKind}")
        }

        val fullSql = """
            $liveSeatCte
            SELECT ls.eff_walls, ls.policy_epoch,
                   d.doc_id, d.source_record_id, d.source_kind, d.source_event_id, d.contract_id, d.party_id,
                   d.compartment_id, d.derived_wall_set, d.security_fence_tags,
                   d.origin_taint, d.doc_status, d.authority_rank, d.occurred_at_kst,
                   d.exact_codes, d.search_text, d.metadata_json::text
            FROM live_seat ls
            LEFT JOIN brain.memory_docs d
              ON d.entity_id = ?
             AND d.doc_id = ANY(?::UUID[])
             AND d.ai_discoverable = TRUE
             AND d.doc_status <> 'REVOKED'
             AND cardinality(ls.eff_walls) > 0
             AND d.compartment_id = ANY(ls.eff_walls)
             AND (cardinality(d.derived_wall_set) = 0 OR d.derived_wall_set <@ ls.eff_walls)
             AND (cardinality(d.security_fence_tags) = 0 OR d.security_fence_tags <@ ?::TEXT[])
        """.trimIndent()

        var seenSeat = false
        var effWalls: List<String> = emptyList()
        var policyEpoch = 0L
        val docs = mutableListOf<Stage2DocRow>()

        conn.prepareStatement(fullSql).use { ps ->
            var idx = 1
            if (threadArr != null) {
                val sqlArr = conn.createArrayOf("text", threadArr)
                ps.setArray(idx++, sqlArr)
                ps.setArray(idx++, sqlArr)
            } else {
                ps.setNull(idx++, java.sql.Types.ARRAY)
                ps.setNull(idx++, java.sql.Types.ARRAY)
            }
            when (session.actor.actorKind) {
                ActorKind.HUMAN -> {
                    ps.setString(idx++, session.actor.personTokenId!!)
                    ps.setTimestamp(idx++, Timestamp.from(nowUtc))
                    ps.setTimestamp(idx++, Timestamp.from(nowUtc))
                    ps.setString(idx++, session.entityId.value)
                    ps.setString(idx++, session.actor.seatId!!)
                }
                ActorKind.AGENT -> {
                    ps.setTimestamp(idx++, Timestamp.from(nowUtc))
                    ps.setTimestamp(idx++, Timestamp.from(nowUtc))
                    ps.setString(idx++, session.entityId.value)
                    ps.setString(idx++, session.actor.agentId!!)
                }
                else -> Unit
            }
            ps.setString(idx++, session.entityId.value)
            ps.setArray(idx++, conn.createArrayOf("uuid", candidateDocIds.toTypedArray()))
            ps.setArray(idx, conn.createArrayOf("text", allowedFenceTags.toTypedArray()))

            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    if (!seenSeat) {
                        seenSeat = true
                        @Suppress("UNCHECKED_CAST")
                        effWalls = (rs.getArray("eff_walls")?.array as? Array<String>)?.toList() ?: emptyList()
                        policyEpoch = rs.getLong("policy_epoch")
                    }
                    val docId = rs.getObject("doc_id") as? UUID ?: continue
                    @Suppress("UNCHECKED_CAST")
                    val derived = (rs.getArray("derived_wall_set")?.array as? Array<String>)?.toList() ?: emptyList()
                    @Suppress("UNCHECKED_CAST")
                    val fences = (rs.getArray("security_fence_tags")?.array as? Array<String>)?.toList() ?: emptyList()
                    @Suppress("UNCHECKED_CAST")
                    val codes = (rs.getArray("exact_codes")?.array as? Array<String>)?.toSet() ?: emptySet()
                    @Suppress("UNCHECKED_CAST")
                    val meta = CanonicalJson.mapper.readValue(rs.getString("metadata_json"), Map::class.java) as Map<String, Any?>
                    docs.add(
                        Stage2DocRow(
                            docId = docId,
                            sourceRecordId = rs.getObject("source_record_id") as? UUID,
                            sourceKind = MemorySourceKind.valueOf(rs.getString("source_kind")),
                            sourceEventId = rs.getObject("source_event_id") as? UUID,
                            contractId = rs.getString("contract_id"),
                            partyId = rs.getString("party_id"),
                            compartmentId = rs.getString("compartment_id"),
                            derivedWallSet = derived,
                            securityFenceTags = fences,
                            originTaint = OriginTaint.valueOf(rs.getString("origin_taint")),
                            docStatus = MemoryDocStatus.valueOf(rs.getString("doc_status")),
                            authorityRank = rs.getShort("authority_rank"),
                            occurredAtUtc = rs.getTimestamp("occurred_at_kst").toInstant(),
                            exactCodes = codes,
                            searchText = rs.getString("search_text"),
                            metadata = meta,
                        ),
                    )
                }
            }
        }

        if (!seenSeat || effWalls.isEmpty()) {
            throw Layer0Error(
                "ERR_AUTHZ_EMPTY_FILTER",
                "Atomic MVCC Stage-2 denied access (seat inactive or empty wall set; dynamicAuthzFilterEnabled=$dynamicAuthzFilterEnabled)",
            )
        }
        return Stage2Result(effWalls, policyEpoch, docs)
    }

    private fun projectSourceRecordToBrainInTx(
        conn: Connection,
        cmd: MemorySourceRecordCommand,
        activeRetiredTerms: Set<String>,
    ): Boolean {
        val docId = deterministicSourceDocId(cmd.entityId.value, cmd.recordId)
        val parentDocId = cmd.parentRecordId?.let { deterministicSourceDocId(cmd.entityId.value, it) }
        val normText = CanonicalJson.normalizeNfc(cmd.bodyText)
        val exactCodes = ExactCodeTokenizer.extractExactCodes(normText)
        val retiredHits = if (cmd.sourceKind == MemorySourceKind.REVERSAL_NOTICE) {
            emptyList()
        } else {
            ExactCodeTokenizer.findRetiredTermHits(normText, activeRetiredTerms)
        }
        val finalMeta = if (retiredHits.isNotEmpty()) {
            cmd.metadata + mapOf("retired_term_flagged" to true, "retired_terms_matched" to retiredHits)
        } else {
            cmd.metadata
        }

        val sql = """
            INSERT INTO brain.memory_docs (
                doc_id, entity_id, source_kind, source_record_id, source_card_id, source_event_id,
                cited_event_ids, parent_doc_id, origin_taint, contract_id, party_id, thread_id,
                compartment_id, derived_wall_set, ai_discoverable, security_fence_tags,
                doc_status, authority_rank, occurred_at_kst, valid_to_kst,
                pii_vault_refs, field_key_refs, blob_key_refs, exact_codes, search_text, metadata_json
            ) VALUES (
                ?,?,?,?,?,?,
                ?,?,?,?,?,?,
                ?,?,?,?,
                ?,?,?,?,
                ?,?,?,?,?,?::jsonb
            )
            ON CONFLICT (doc_id) DO UPDATE SET
                source_kind = EXCLUDED.source_kind,
                source_record_id = EXCLUDED.source_record_id,
                source_event_id = EXCLUDED.source_event_id,
                cited_event_ids = EXCLUDED.cited_event_ids,
                parent_doc_id = EXCLUDED.parent_doc_id,
                origin_taint = EXCLUDED.origin_taint,
                contract_id = EXCLUDED.contract_id,
                party_id = EXCLUDED.party_id,
                thread_id = EXCLUDED.thread_id,
                compartment_id = EXCLUDED.compartment_id,
                derived_wall_set = EXCLUDED.derived_wall_set,
                ai_discoverable = EXCLUDED.ai_discoverable,
                security_fence_tags = EXCLUDED.security_fence_tags,
                doc_status = EXCLUDED.doc_status,
                authority_rank = EXCLUDED.authority_rank,
                occurred_at_kst = EXCLUDED.occurred_at_kst,
                valid_to_kst = EXCLUDED.valid_to_kst,
                pii_vault_refs = EXCLUDED.pii_vault_refs,
                field_key_refs = EXCLUDED.field_key_refs,
                blob_key_refs = EXCLUDED.blob_key_refs,
                exact_codes = EXCLUDED.exact_codes,
                search_text = EXCLUDED.search_text,
                metadata_json = EXCLUDED.metadata_json
            WHERE brain.memory_docs.entity_id = EXCLUDED.entity_id
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setObject(1, docId)
            ps.setString(2, cmd.entityId.value)
            ps.setString(3, cmd.sourceKind.name)
            ps.setObject(4, cmd.recordId)
            ps.setNull(5, java.sql.Types.VARCHAR)
            if (cmd.sourceEventId != null) ps.setObject(6, cmd.sourceEventId) else ps.setNull(6, java.sql.Types.OTHER)
            ps.setArray(7, conn.createArrayOf("uuid", cmd.citedEventIds.toTypedArray()))
            if (parentDocId != null) ps.setObject(8, parentDocId) else ps.setNull(8, java.sql.Types.OTHER)
            ps.setString(9, cmd.originTaint.name)
            ps.setString(10, cmd.contractId)
            ps.setString(11, cmd.partyId)
            ps.setString(12, cmd.threadId)
            ps.setString(13, cmd.compartmentId)
            ps.setArray(14, conn.createArrayOf("text", cmd.derivedWallSet.toTypedArray()))
            ps.setBoolean(15, cmd.aiDiscoverable)
            ps.setArray(16, conn.createArrayOf("text", cmd.securityFenceTags.toTypedArray()))
            ps.setString(17, cmd.docStatus.name)
            ps.setShort(18, cmd.authorityRank)
            ps.setTimestamp(19, Timestamp.from(cmd.occurredAtUtc))
            if (cmd.validToKst != null) ps.setDate(20, Date.valueOf(cmd.validToKst)) else ps.setNull(20, java.sql.Types.DATE)
            ps.setArray(21, conn.createArrayOf("text", cmd.piiVaultRefs.toTypedArray()))
            ps.setArray(22, conn.createArrayOf("text", cmd.fieldKeyRefs.toTypedArray()))
            ps.setArray(23, conn.createArrayOf("text", cmd.blobKeyRefs.toTypedArray()))
            ps.setArray(24, conn.createArrayOf("text", exactCodes.toTypedArray()))
            ps.setString(25, normText)
            ps.setString(26, CanonicalJson.serialize(finalMeta))
            ps.executeUpdate()
        }
        upsertEmbeddingInTx(conn, cmd.entityId.value, docId, normText, embeddingProvider)
        return retiredHits.isNotEmpty()
    }

    private fun projectPlaybookCardToBrainInTx(
        conn: Connection,
        card: PlaybookCardRecord,
        otherRetiredTerms: Collection<String>,
    ): Pair<UUID, Boolean> {
        val docId = deterministicCardDocId(card.entityId, card.cardId)
        val searchText = CanonicalJson.normalizeNfc("${card.ruleCode} ${card.titleKo} ${card.proseRuleKo}")
        val exactCodes = ExactCodeTokenizer.extractExactCodes(searchText)
        val retiredHits = ExactCodeTokenizer.findRetiredTermHits(searchText, otherRetiredTerms)
        val meta = linkedMapOf<String, Any?>(
            "card_id" to card.cardId,
            "rule_code" to card.ruleCode,
            "tier" to card.tier.name,
            "regime_tag" to card.regimeTag,
            "retired_term_flagged" to retiredHits.isNotEmpty(),
            "retired_terms_matched" to retiredHits,
        )
        val primaryComp = card.compartmentIds.firstOrNull() ?: "FIRM_PUBLIC"
        val derivedWalls = if (card.compartmentIds.size > 1) card.compartmentIds.toTypedArray() else emptyArray()
        val entityZone = band1.resolveEntityZone(conn, card.entityId)
        val sql = """
            INSERT INTO brain.memory_docs (
                doc_id, entity_id, source_kind, source_record_id, source_card_id, source_event_id,
                cited_event_ids, parent_doc_id, origin_taint, contract_id, party_id, thread_id,
                compartment_id, derived_wall_set, ai_discoverable, security_fence_tags,
                doc_status, authority_rank, occurred_at_kst, valid_to_kst,
                pii_vault_refs, field_key_refs, blob_key_refs, exact_codes, search_text, metadata_json
            ) VALUES (
                ?,?, 'PLAYBOOK_CARD', NULL, ?, ?,
                '{}'::UUID[], NULL, 'INTERNAL_TRUSTED', NULL, NULL, NULL,
                ?, ?, TRUE, '{}'::TEXT[],
                'ACTIVE', ?, ?, ?,
                '{}'::TEXT[], '{}'::TEXT[], '{}'::TEXT[], ?, ?, ?::jsonb
            )
            ON CONFLICT (doc_id) DO UPDATE SET
                source_event_id = EXCLUDED.source_event_id,
                doc_status = EXCLUDED.doc_status,
                compartment_id = EXCLUDED.compartment_id,
                derived_wall_set = EXCLUDED.derived_wall_set,
                valid_to_kst = EXCLUDED.valid_to_kst,
                exact_codes = EXCLUDED.exact_codes,
                search_text = EXCLUDED.search_text,
                metadata_json = EXCLUDED.metadata_json
            WHERE brain.memory_docs.entity_id = EXCLUDED.entity_id
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setObject(1, docId)
            ps.setString(2, card.entityId)
            ps.setString(3, card.cardId)
            if (card.sourceEventId != null) ps.setObject(4, card.sourceEventId) else ps.setNull(4, java.sql.Types.OTHER)
            ps.setString(5, primaryComp)
            ps.setArray(6, conn.createArrayOf("text", derivedWalls))
            ps.setShort(7, if (card.tier == PlaybookTier.TIER_A_STATUTORY_SAFETY) 3 else 2)
            ps.setTimestamp(8, Timestamp.from(card.validFromKst.atStartOfDay(entityZone).toInstant()))
            if (card.validToKst != null) ps.setDate(9, Date.valueOf(card.validToKst)) else ps.setNull(9, java.sql.Types.DATE)
            ps.setArray(10, conn.createArrayOf("text", exactCodes.toTypedArray()))
            ps.setString(11, searchText)
            ps.setString(12, CanonicalJson.serialize(meta))
            ps.executeUpdate()
        }
        upsertEmbeddingInTx(conn, card.entityId, docId, searchText, embeddingProvider)
        return docId to retiredHits.isNotEmpty()
    }

    private fun flagExistingBrainDocsForRetiredTermsInTx(
        conn: Connection,
        entityId: String,
        retiringCardId: String,
        retiredTerms: List<String>,
    ) {
        val docs = mutableListOf<Triple<UUID, String, Map<String, Any?>>>()
        conn.prepareStatement(
            """
            SELECT doc_id, search_text, metadata_json::text
            FROM brain.memory_docs
            WHERE entity_id = ? AND doc_status <> 'REVOKED'
              AND source_kind <> 'REVERSAL_NOTICE'
              AND COALESCE(source_card_id, '') <> ?
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId)
            ps.setString(2, retiringCardId)
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    @Suppress("UNCHECKED_CAST")
                    val meta = CanonicalJson.mapper.readValue(rs.getString("metadata_json"), Map::class.java) as Map<String, Any?>
                    docs.add(Triple(rs.getObject("doc_id") as UUID, rs.getString("search_text"), meta))
                }
            }
        }
        for ((docId, text, meta) in docs) {
            val hits = ExactCodeTokenizer.findRetiredTermHits(text, retiredTerms)
            if (hits.isNotEmpty()) {
                val existingHits = (meta["retired_terms_matched"] as? Iterable<*>)?.mapNotNull { it?.toString() } ?: emptyList()
                val updatedMeta = meta + mapOf(
                    "retired_term_flagged" to true,
                    "retired_terms_matched" to (existingHits + hits).distinct(),
                )
                conn.prepareStatement("UPDATE brain.memory_docs SET metadata_json = ?::jsonb WHERE entity_id = ? AND doc_id = ?").use { ps ->
                    ps.setString(1, CanonicalJson.serialize(updatedMeta))
                    ps.setString(2, entityId)
                    ps.setObject(3, docId)
                    ps.executeUpdate()
                }
            }
        }
    }

    private fun upsertEmbeddingInTx(
        conn: Connection,
        entityId: String,
        docId: UUID,
        text: String,
        provider: EmbeddingProvider,
    ) {
        val vec = provider.embed(text)
        val vecLiteral = PgVectorCodec.toVectorLiteral(vec)
        val sql = """
            INSERT INTO brain.memory_embeddings (doc_id, model_id, entity_id, embedding_dim, embedding)
            VALUES (?,?,?,?,?::public.vector)
            ON CONFLICT (doc_id, model_id) DO UPDATE SET
                embedding_dim = EXCLUDED.embedding_dim,
                embedding = EXCLUDED.embedding,
                created_at_utc = now()
            WHERE brain.memory_embeddings.entity_id = EXCLUDED.entity_id
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setObject(1, docId)
            ps.setString(2, provider.modelId)
            ps.setString(3, entityId)
            ps.setInt(4, provider.dimension)
            ps.setString(5, vecLiteral)
            ps.executeUpdate()
        }
    }

    private fun revokeDocIdsInBrainInTx(conn: Connection, entityId: String, docIds: List<UUID>): Int {
        if (docIds.isEmpty()) return 0
        val uuidArr = conn.createArrayOf("uuid", docIds.toTypedArray())
        conn.prepareStatement(
            "UPDATE brain.memory_docs SET doc_status = 'REVOKED' WHERE entity_id = ? AND doc_id = ANY(?::UUID[])",
        ).use { ps ->
            ps.setString(1, entityId)
            ps.setArray(2, uuidArr)
            ps.executeUpdate()
        }
        return conn.prepareStatement("DELETE FROM brain.memory_embeddings WHERE entity_id = ? AND doc_id = ANY(?::UUID[])").use { ps ->
            ps.setString(1, entityId)
            ps.setArray(2, uuidArr)
            ps.executeUpdate()
        }
    }

    private fun loadWatermarksFromDb(
        conn: Connection,
        entityId: String,
        domains: Collection<String>,
    ): Map<String, Pair<Instant, Int>> {
        if (domains.isEmpty()) return emptyMap()
        val out = linkedMapOf<String, Pair<Instant, Int>>()
        conn.prepareStatement(
            """
            SELECT subledger_domain, synced_through_ts, max_staleness_seconds
            FROM public.mirror_sync_watermark
            WHERE entity_id = ? AND subledger_domain = ANY(?::TEXT[])
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId)
            ps.setArray(2, conn.createArrayOf("text", domains.distinct().toTypedArray()))
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    out[rs.getString("subledger_domain")] =
                        rs.getTimestamp("synced_through_ts").toInstant() to rs.getInt("max_staleness_seconds")
                }
            }
        }
        return out
    }

    private fun loadWallSplitLineageInTx(conn: Connection, entityId: String): Map<String, String> {
        val map = linkedMapOf<String, String>()
        conn.prepareStatement(
            """
            SELECT payload_json::text
            FROM public.event
            WHERE entity_id = ? AND record_type = 'sys.wall_split'
            ORDER BY recorded_seq ASC
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId)
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    val tree = CanonicalJson.mapper.readTree(rs.getString(1))
                    val from = tree.get("from_compartment")?.asText()
                    val to = tree.get("to_compartment")?.asText()
                    if (!from.isNullOrBlank() && !to.isNullOrBlank()) {
                        map[from] = to
                    }
                }
            }
        }
        return map
    }

    private fun applyWallSplit(comp: String, splits: Map<String, String>): String {
        var cur = comp
        val visited = hashSetOf<String>()
        while (cur in splits && cur !in visited) {
            visited.add(cur)
            cur = splits.getValue(cur)
        }
        return cur
    }

    private fun matchesCardScope(card: PlaybookCardRecord, scopeContext: Map<String, String>): Boolean {
        if (card.ratificationChannel == RatificationChannel.APPROVAL_CARD_ONETAP && card.scopeFilter.isEmpty()) {
            return false
        }
        if (card.scopeFilter.isEmpty()) return true
        return card.scopeFilter.all { (k, v) ->
            val expected = v?.toString()?.trim() ?: return@all false
            val actual = scopeContext[k]?.trim()
            actual != null && actual == expected
        }
    }

    private fun isTierBHeldOut(holdoutEnabled: Boolean, sessionId: String, cardId: String): Boolean {
        if (!holdoutEnabled) return false
        val digest = CanonicalJson.sha256Bytes("M1_HOLDOUT:$sessionId:$cardId".toByteArray(StandardCharsets.UTF_8))
        val bucket = (digest[0].toInt() and 0xff) % 10
        return bucket == 0
    }

    private fun topologicalOrderByParent(rows: List<MemorySourceRecordCommand>): List<MemorySourceRecordCommand> {
        val byId = rows.associateBy { it.recordId }
        val visited = hashSetOf<UUID>()
        val result = ArrayList<MemorySourceRecordCommand>(rows.size)
        fun visit(row: MemorySourceRecordCommand) {
            if (!visited.add(row.recordId)) return
            val parent = row.parentRecordId?.let { byId[it] }
            if (parent != null) visit(parent)
            result.add(row)
        }
        for (r in rows) visit(r)
        return result
    }

    private fun brainSchemaExists(conn: Connection): Boolean =
        conn.prepareStatement("SELECT to_regclass('brain.memory_docs') IS NOT NULL").use { ps ->
            ps.executeQuery().use { rs -> rs.next(); rs.getBoolean(1) }
        }

    companion object {
        fun deterministicSourceDocId(entityId: String, recordId: UUID): UUID =
            UUID.nameUUIDFromBytes("mem_src:$entityId:$recordId".toByteArray(StandardCharsets.UTF_8))

        fun deterministicCardDocId(entityId: String, cardId: String): UUID =
            UUID.nameUUIDFromBytes("b3b_card:$entityId:$cardId".toByteArray(StandardCharsets.UTF_8))
    }
}
