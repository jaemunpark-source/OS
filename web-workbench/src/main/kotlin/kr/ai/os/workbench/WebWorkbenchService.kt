package kr.ai.os.workbench

import com.fasterxml.jackson.databind.JsonNode
import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.PeriodId
import kr.ai.os.core.TaintEnvelope
import kr.ai.os.core.VerifiedSeatInfo
import kr.ai.os.core.WriteGate
import kr.ai.os.cpa.CpaAuditSchemaBootstrap
import kr.ai.os.cpa.CpaAuditorPgConfig
import kr.ai.os.cpa.Sw01BundleExporter
import kr.ai.os.cpa.Sw01OfflineVerifier
import kr.ai.os.cpa.Sw01VerificationReport
import kr.ai.os.onboarding.Bt05ShadowScopeGate
import kr.ai.os.onboarding.DisabledBranchId
import kr.ai.os.onboarding.Firm1ShadowScopeConfig
import kr.ai.os.onboarding.NormalizedJournalLine
import kr.ai.os.onboarding.OnboardingDatabaseBootstrap
import kr.ai.os.onboarding.OnboardingError
import kr.ai.os.onboarding.Sw00ErpNormalizer
import kr.ai.os.onboarding.Sw00InputFormat
import kr.ai.os.onboarding.Sw00IntakeDescriptor
import kr.ai.os.onboarding.Sw00LocalPiiScrubber
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.util.Locale
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger

enum class WorkbenchStage {
    SOURCE_DOC,
    DRAFT_READY,
    DIFF_READY,
    REVIEWER_SIGNED,
    SW01_VERIFIED,
}

enum class ReviewerDecisionKind {
    ACCEPT_OS_DRAFT,
    ACCEPT_INCUMBENT_OVERRIDE,
    FLAG_EXCEPTION,
}

data class DraftVoucherLegDto(
    val voucherNo: String,
    val postingDate: String,
    val accountCode: String,
    val accountName: String,
    val counterpartyCode: String,
    val signedAmountKrw: Long,
    val debitKrw: Long,
    val creditKrw: Long,
    val memo: String,
)

data class IncumbentDiffRowDto(
    val voucherNo: String,
    val postingDate: String,
    val accountCode: String,
    val counterpartyCode: String,
    val osNetKrw: Long,
    val incumbentNetKrw: Long,
    val deltaKrw: Long,
    val status: String,
)

data class SignedCommitRefDto(
    val eventId: UUID,
    val actId: UUID,
    val occurredOn: String,
)

data class ShadowWorkflowCaseView(
    val caseId: UUID,
    val entityId: String,
    val workflowCode: String,
    val sourceFormat: Sw00InputFormat,
    val sourceFileName: String,
    val sourceSha256: String,
    val stage: WorkbenchStage,
    val lane5aMode: String,
    val staffAiEnabled: Boolean,
    val dailyDoubleApprovalEnabled: Boolean,
    val totalDebitKrw: Long,
    val totalCreditKrw: Long,
    val voucherCount: Int,
    val normalizedLines: List<DraftVoucherLegDto>,
    val draftLegs: List<DraftVoucherLegDto>,
    val incumbentDiffRows: List<IncumbentDiffRowDto>,
    val diffExceptionCount: Int,
    val diffSha256: String?,
    val diffRevision: Int,
    val makerPersonTokenId: String?,
    val makerPrincipalKeyId: String?,
    val makerSeatId: String?,
    val reviewerSeatId: String?,
    val reviewerPersonTokenId: String?,
    val reviewerPrincipalKeyId: String?,
    val reviewerDecision: ReviewerDecisionKind?,
    val reviewerNote: String?,
    val signedT3Ref: UUID?,
    val signedB1Ref: UUID?,
    val signedCommitRefs: List<SignedCommitRefDto>,
    val sw01Verdict: String?,
    val sw01ManifestSha256: String?,
    val sw01ChecksPassed: Int?,
    val sw01ChecksTotal: Int?,
    val sw01BundleDir: String?,
    val sw01VerifiedAtUtc: Instant?,
    val createdAtUtc: Instant,
    val updatedAtUtc: Instant,
)

/**
 * Clickable Week-1 `:web-workbench` backend orchestrating Firm #1's narrowed flat P2P shadow workflow (`BT-05`):
 * `Source Doc -> Draft -> Incumbent ERP Diff -> Reviewer Decision (BT-03) -> Signed Sample + SW01 Receipt`.
 * Enforces `BT-01` (Lane 5A simulated only), `BT-02` (OCR disabled), `BT-03` (zero daily double approval),
 * `M4` Staff AI OFF pre-cutover, strict `maker != checker`, `diff_sha256`/`diff_revision` CAS,
 * zero-PII filename & rationale scrubbing, and entity-scoped auditor SW01 verification with atomic staging cleanup.
 */
class WebWorkbenchService(
    private val writerPool: HikariDataSource,
    private val writeGate: WriteGate,
    private val cpaCfg: CpaAuditorPgConfig,
    val scopeConfig: Firm1ShadowScopeConfig,
    private val localScrubberSalt: String,
    private val sw01ArtifactRoot: Path,
    private val modelCallCounter: AtomicInteger = AtomicInteger(0),
) {
    private val periodFmt: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM")
    private val registeredIsolatedScreens = linkedMapOf<String, IsolatedCustomerScreenSpec>()

    private data class ExportedLegTuple(
        val account: String,
        val party: String,
        val functionalAmount: Long,
        val occurredOn: String,
    )

    private data class DiffKey(
        val postingDate: String,
        val voucherNo: String,
        val accountCode: String,
        val counterpartyCode: String,
    ) : Comparable<DiffKey> {
        override fun compareTo(other: DiffKey): Int = compareValuesBy(
            this,
            other,
            DiffKey::postingDate,
            DiffKey::voucherNo,
            DiffKey::accountCode,
            DiffKey::counterpartyCode,
        )
    }

    private data class LockedCaseForReview(
        val caseId: UUID,
        val entityId: String,
        val workflowCode: String,
        val sourceSha256: String,
        val stage: WorkbenchStage,
        val lane5aMode: String,
        val totalDebitKrw: Long,
        val totalCreditKrw: Long,
        val draftLegs: List<DraftVoucherLegDto>,
        val diffExceptionCount: Int,
        val diffSha256: String?,
        val diffRevision: Int,
        val makerPersonTokenId: String?,
        val makerPrincipalKeyId: String?,
        val makerSeatId: String?,
        val signedB1Ref: UUID?,
        val signedT3Ref: UUID?,
    )

    fun observedModelCallCount(): Int = modelCallCounter.get()

    fun registerIsolatedCustomerScreen(spec: IsolatedCustomerScreenSpec) {
        if (spec.entityId != scopeConfig.allowedEntityId) {
            throw WebWorkbenchError(
                "ERR_BT05_SCOPE_ENTITY_MISMATCH",
                "Isolated customer screen entity '${spec.entityId.value}' outside Firm #1 shadow scope",
                httpStatus = 403,
            )
        }
        registeredIsolatedScreens[spec.namespace] = spec
    }

    fun listIsolatedCustomerScreens(): List<IsolatedCustomerScreenSpec> =
        registeredIsolatedScreens.values.toList()

    /**
     * Wired server-side fail-closed refusal for `DISABLED_VERIFIED` branches (`0` DB rows, `0` model calls).
     */
    fun refuseDisabledBranch(branch: DisabledBranchId, context: String = ""): Nothing {
        try {
            Bt05ShadowScopeGate.assertBranchNotDisabled(scopeConfig, branch, context)
        } catch (ex: OnboardingError) {
            throw WebWorkbenchError(ex.code, ex.message, httpStatus = 403)
        }
        throw WebWorkbenchError(
            branch.errorCode,
            "${branch.displayLabel} is DISABLED_VERIFIED",
            httpStatus = 403,
        )
    }

    /**
     * Stage 1: Flat Source Doc intake (`CS-021`, `BT-02`, `BT-05`).
     * Validates scope and authenticated human maker identity, scrubs PII locally using an opaque PII-free
     * source label (`upload_<sha256Prefix16>.<ext>`), parses deterministically (`0` model calls), and persists `SOURCE_DOC`.
     */
    fun stage1UploadSourceDoc(
        entityId: EntityId,
        fileName: String,
        contentBytes: ByteArray,
        makerActor: ActorRef,
        workflowCode: String = Firm1ShadowScopeConfig.P2P_SHADOW_WORKFLOW_CODE,
        nowUtc: Instant = Instant.now(),
    ): ShadowWorkflowCaseView {
        val rawCleanName = CanonicalJson.normalizeNfc(fileName).trim()
        if (rawCleanName.isEmpty() ||
            rawCleanName.contains("..") ||
            rawCleanName.contains('/') ||
            rawCleanName.contains('\\') ||
            rawCleanName.any { it.code < 0x20 || it.code == 0x7F }
        ) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_INVALID_FILE_NAME",
                "Invalid upload file name (path separators or control characters rejected)",
                httpStatus = 400,
            )
        }
        validateMakerActorShape(makerActor)

        val format = guardScope {
            Bt05ShadowScopeGate.assertSourceFileWithinShadowScope(
                scope = scopeConfig,
                entityId = entityId,
                fileName = rawCleanName,
                contentBytes = contentBytes,
                workflowCode = workflowCode,
            )
        }
        val sourceSha = CanonicalJson.sha256Tagged(contentBytes)
        val safeSourceLabel = buildOpaqueFileLabel("upload", sourceSha, format)

        val scrubbed = guardScope {
            Sw00LocalPiiScrubber.scrubOffline(
                descriptor = Sw00IntakeDescriptor(fileName = safeSourceLabel, contentBytes = contentBytes),
                localSalt = localScrubberSalt,
                entityId = entityId,
                nowUtc = nowUtc,
            )
        }
        val ledger = guardScope {
            Sw00ErpNormalizer.normalizeScrubbedArtifact(scrubbed)
        }
        guardScope {
            Bt05ShadowScopeGate.assertJournalLinesWithinShadowScope(scopeConfig, ledger.lines)
        }

        val totalDebit = ledger.lines.fold(0L) { acc, l -> Math.addExact(acc, l.debitKrw) }
        val totalCredit = ledger.lines.fold(0L) { acc, l -> Math.addExact(acc, l.creditKrw) }
        if (totalDebit <= 0L || totalDebit != totalCredit) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_UNBALANCED_SOURCE_DOC",
                "Source doc must satisfy exact ₩0 balance conservation (debit=$totalDebit, credit=$totalCredit)",
                httpStatus = 422,
            )
        }
        val voucherBalances = linkedMapOf<Pair<String, String>, Long>()
        for (l in ledger.lines) {
            val key = l.postingDate.toString() to l.voucherNo
            val delta = Math.subtractExact(l.debitKrw, l.creditKrw)
            voucherBalances[key] = Math.addExact(voucherBalances[key] ?: 0L, delta)
        }
        val unbalancedVouchers = voucherBalances.filterValues { it != 0L }
        if (unbalancedVouchers.isNotEmpty()) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_UNBALANCED_VOUCHER",
                "Every (postingDate, voucher) in source doc must independently balance to ₩0; unbalanced=$unbalancedVouchers",
                httpStatus = 422,
            )
        }
        val distinctPeriods = ledger.lines.map { it.postingDate.format(periodFmt) }.distinct().sorted()
        if (distinctPeriods.size != 1) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_MULTI_PERIOD_UPLOAD",
                "Shadow workbench case must belong to a single attributed period; found $distinctPeriods",
                httpStatus = 422,
            )
        }
        val period = PeriodId(distinctPeriods.single())

        val normalizedDtos = ledger.lines.map { toLegDto(it) }
        val voucherCount = ledger.lines.map { it.postingDate.toString() to it.voucherNo }.distinct().size
        val caseId = UUID.randomUUID()
        val linesJson = serializeLegDtos(normalizedDtos)

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityId.value)
                val verifiedMaker = try {
                    WriteGate.verifyActiveHumanSeatInfo(conn, entityId, makerActor, nowUtc)
                } catch (ex: Layer0Error) {
                    throw WebWorkbenchError(
                        "ERR_WORKBENCH_MAKER_IDENTITY_REQUIRED",
                        "Stage 1 maker identity verification failed: ${ex.code}: ${ex.message}",
                        httpStatus = 403,
                    )
                }
                assertStatutoryPeriodOpen(conn, entityId, period)
                val makerPersonTok = makerActor.personTokenId!!
                val makerPrincipalKey = verifiedMaker.principalKeyId
                val makerSeat = verifiedMaker.seatId

                conn.prepareStatement(
                    """
                    INSERT INTO web_workbench.shadow_workflow_case (
                        case_id, entity_id, workflow_code, source_format, source_file_name, source_sha256,
                        stage, lane5a_mode, staff_ai_enabled, daily_double_approval_enabled,
                        total_debit_krw, total_credit_krw, voucher_count, normalized_lines_json,
                        maker_person_token_id, maker_principal_key_id, maker_seat_id,
                        created_at_utc, updated_at_utc
                    ) VALUES (?,?,?,?,?,?,?,?,FALSE,FALSE,?,?,?,?::jsonb,?,?,?,?,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, caseId)
                    ps.setString(2, entityId.value)
                    ps.setString(3, Firm1ShadowScopeConfig.P2P_SHADOW_WORKFLOW_CODE)
                    ps.setString(4, format.name)
                    ps.setString(5, safeSourceLabel)
                    ps.setString(6, sourceSha)
                    ps.setString(7, WorkbenchStage.SOURCE_DOC.name)
                    ps.setString(8, Firm1ShadowScopeConfig.LANE5A_SIMULATED_ONLY)
                    ps.setLong(9, totalDebit)
                    ps.setLong(10, totalCredit)
                    ps.setInt(11, voucherCount)
                    ps.setString(12, linesJson)
                    ps.setString(13, makerPersonTok)
                    ps.setString(14, makerPrincipalKey)
                    ps.setString(15, makerSeat)
                    ps.setTimestamp(16, Timestamp.from(nowUtc))
                    ps.setTimestamp(17, Timestamp.from(nowUtc))
                    ps.executeUpdate()
                }
                insertStageAudit(
                    conn = conn,
                    caseId = caseId,
                    entityId = entityId.value,
                    stage = WorkbenchStage.SOURCE_DOC,
                    actorLabel = "${makerActor.actorId}:$makerSeat",
                    detail = mapOf(
                        "source_file" to safeSourceLabel,
                        "voucher_count" to voucherCount,
                        "total_debit_krw" to totalDebit,
                        "maker_seat_id" to makerSeat,
                    ),
                    nowUtc = nowUtc,
                )
                conn.commit()
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
        return loadCaseOrThrow(caseId)
    }

    /**
     * Stage 2: Deterministic P2P Draft generation (`Lane 5A = SIMULATED_ONLY` per `BT-01`).
     * Requires an authenticated active human [actor] (zero hardcoded fallback actor label).
     */
    fun stage2GenerateDraft(
        caseId: UUID,
        actor: ActorRef,
        requestLane5aLiveAutoPost: Boolean = false,
        nowUtc: Instant = Instant.now(),
    ): ShadowWorkflowCaseView {
        guardScope {
            Bt05ShadowScopeGate.assertLane5aSimulatedOnly(scopeConfig, requestLane5aLiveAutoPost)
        }
        validateOperatorActorShape(actor, "Stage 2 draft generation")
        val existing = loadCaseOrThrow(caseId)
        if (existing.stage != WorkbenchStage.SOURCE_DOC || existing.signedB1Ref != null || existing.signedT3Ref != null) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_STAGE_ORDER",
                "Draft generation requires unsigned SOURCE_DOC stage (current=${existing.stage})",
                409,
            )
        }
        val draftLegs = existing.normalizedLines
        val netSum = draftLegs.fold(0L) { acc, l -> Math.addExact(acc, l.signedAmountKrw) }
        if (netSum != 0L) {
            throw WebWorkbenchError("ERR_WORKBENCH_DRAFT_UNBALANCED", "Draft legs failed ₩0 sum conservation (net=$netSum)", 422)
        }
        val draftJson = serializeLegDtos(draftLegs)

        val updatedView = writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                OnboardingDatabaseBootstrap.setLocalEntityContext(conn, existing.entityId)
                val verifiedActor = verifyActiveOperatorSeat(conn, EntityId(existing.entityId), actor, nowUtc, "Stage 2 draft generation")
                val row = conn.prepareStatement(
                    """
                    UPDATE web_workbench.shadow_workflow_case
                    SET stage = ?, draft_json = ?::jsonb, updated_at_utc = ?
                    WHERE case_id = ? AND entity_id = ? AND stage = 'SOURCE_DOC' AND signed_b1_ref IS NULL AND signed_t3_ref IS NULL
                    RETURNING $CASE_SELECT_COLUMNS
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, WorkbenchStage.DRAFT_READY.name)
                    ps.setString(2, draftJson)
                    ps.setTimestamp(3, Timestamp.from(nowUtc))
                    ps.setObject(4, caseId)
                    ps.setString(5, existing.entityId)
                    ps.executeQuery().use { rs -> if (rs.next()) readCaseRow(rs) else null }
                } ?: throw WebWorkbenchError(
                    "ERR_WORKBENCH_STAGE_ORDER",
                    "Case '$caseId' is no longer in unsigned SOURCE_DOC stage",
                    409,
                )
                insertStageAudit(
                    conn = conn,
                    caseId = caseId,
                    entityId = existing.entityId,
                    stage = WorkbenchStage.DRAFT_READY,
                    actorLabel = "${actor.actorId}:${verifiedActor.seatId}",
                    detail = mapOf("lane5a_mode" to Firm1ShadowScopeConfig.LANE5A_SIMULATED_ONLY, "leg_count" to draftLegs.size),
                    nowUtc = nowUtc,
                )
                conn.commit()
                row
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
        return updatedView
    }

    /**
     * Stage 3: Incumbent ERP Diff (`BT-03` primary shadow label source; surfaces diffs/exceptions only).
     * Keys comparison rows on `(postingDate, voucherNo, accountCode, counterpartyCode)`, binds BOTH `draft_json`
     * and `diff_json` into `diff_sha256`, atomically increments `diff_revision`, and returns the updated row
     * from the same `UPDATE ... RETURNING` transaction (`PR28-M03`, `PR28-M05`, `PR28-m03`).
     */
    fun stage3ComputeIncumbentDiff(
        caseId: UUID,
        incumbentErpCsvBytes: ByteArray,
        actor: ActorRef,
        incumbentFileName: String = "incumbent_erp_posting.csv",
        nowUtc: Instant = Instant.now(),
    ): ShadowWorkflowCaseView {
        validateOperatorActorShape(actor, "Stage 3 incumbent diff")
        val existing = loadCaseOrThrow(caseId)
        if (existing.draftLegs.isEmpty() ||
            existing.stage !in setOf(WorkbenchStage.DRAFT_READY, WorkbenchStage.DIFF_READY) ||
            existing.signedB1Ref != null ||
            existing.signedT3Ref != null
        ) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_STAGE_ORDER",
                "Incumbent ERP diff requires unsigned DRAFT_READY or DIFF_READY stage (current=${existing.stage})",
                409,
            )
        }
        val incSha = CanonicalJson.sha256Tagged(incumbentErpCsvBytes)
        val safeIncumbentLabel = buildOpaqueFileLabel("incumbent", incSha, scopeConfig.allowedFormat)
        val incumbentScrubbed = guardScope {
            Sw00LocalPiiScrubber.scrubOffline(
                descriptor = Sw00IntakeDescriptor(fileName = safeIncumbentLabel, contentBytes = incumbentErpCsvBytes),
                localSalt = localScrubberSalt,
                entityId = EntityId(existing.entityId),
                nowUtc = nowUtc,
            )
        }
        val incumbentLedger = guardScope {
            Sw00ErpNormalizer.normalizeScrubbedArtifact(incumbentScrubbed)
        }
        guardScope {
            Bt05ShadowScopeGate.assertJournalLinesWithinShadowScope(scopeConfig, incumbentLedger.lines)
        }

        val osByKey = linkedMapOf<DiffKey, Long>()
        for (l in existing.draftLegs) {
            val k = DiffKey(
                postingDate = l.postingDate,
                voucherNo = l.voucherNo,
                accountCode = l.accountCode,
                counterpartyCode = l.counterpartyCode,
            )
            osByKey[k] = Math.addExact(osByKey[k] ?: 0L, l.signedAmountKrw)
        }
        val incByKey = linkedMapOf<DiffKey, Long>()
        for (l in incumbentLedger.lines) {
            val k = DiffKey(
                postingDate = l.postingDate.toString(),
                voucherNo = l.voucherNo,
                accountCode = l.accountCode,
                counterpartyCode = l.counterpartyCode,
            )
            incByKey[k] = Math.addExact(incByKey[k] ?: 0L, Math.subtractExact(l.debitKrw, l.creditKrw))
        }

        val allKeys = (osByKey.keys + incByKey.keys).sorted()
        val diffs = mutableListOf<IncumbentDiffRowDto>()
        var exceptionCount = 0
        for (k in allKeys) {
            val osAmt = osByKey[k] ?: 0L
            val incAmt = incByKey[k] ?: 0L
            val delta = Math.subtractExact(osAmt, incAmt)
            val status = when {
                k in osByKey && k in incByKey && delta == 0L -> "MATCHED"
                k in osByKey && k !in incByKey -> "MISSING_IN_ERP"
                k !in osByKey && k in incByKey -> "EXTRA_IN_ERP"
                else -> "AMOUNT_DRIFT"
            }
            if (status != "MATCHED") exceptionCount++
            diffs.add(
                IncumbentDiffRowDto(
                    voucherNo = k.voucherNo,
                    postingDate = k.postingDate,
                    accountCode = k.accountCode,
                    counterpartyCode = k.counterpartyCode,
                    osNetKrw = osAmt,
                    incumbentNetKrw = incAmt,
                    deltaKrw = delta,
                    status = status,
                ),
            )
        }

        val draftCanonicalJson = serializeLegDtos(existing.draftLegs)
        val diffJson = serializeDiffDtos(diffs)
        val diffSha256 = computeBoundDiffSha256(draftCanonicalJson, diffJson, exceptionCount)
        val updatedView = writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                OnboardingDatabaseBootstrap.setLocalEntityContext(conn, existing.entityId)
                val verifiedActor = verifyActiveOperatorSeat(conn, EntityId(existing.entityId), actor, nowUtc, "Stage 3 incumbent diff")
                val row = conn.prepareStatement(
                    """
                    UPDATE web_workbench.shadow_workflow_case
                    SET stage = ?, diff_json = ?::jsonb, diff_exception_count = ?,
                        diff_sha256 = ?, diff_revision = diff_revision + 1, updated_at_utc = ?
                    WHERE case_id = ? AND entity_id = ? AND stage IN ('DRAFT_READY', 'DIFF_READY')
                      AND signed_b1_ref IS NULL AND signed_t3_ref IS NULL
                    RETURNING $CASE_SELECT_COLUMNS
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, WorkbenchStage.DIFF_READY.name)
                    ps.setString(2, diffJson)
                    ps.setInt(3, exceptionCount)
                    ps.setString(4, diffSha256)
                    ps.setTimestamp(5, Timestamp.from(nowUtc))
                    ps.setObject(6, caseId)
                    ps.setString(7, existing.entityId)
                    ps.executeQuery().use { rs -> if (rs.next()) readCaseRow(rs) else null }
                } ?: throw WebWorkbenchError(
                    "ERR_WORKBENCH_STAGE_ORDER",
                    "Case '$caseId' is no longer in unsigned DRAFT_READY/DIFF_READY stage",
                    409,
                )
                insertStageAudit(
                    conn = conn,
                    caseId = caseId,
                    entityId = existing.entityId,
                    stage = WorkbenchStage.DIFF_READY,
                    actorLabel = "${actor.actorId}:${verifiedActor.seatId}",
                    detail = mapOf(
                        "diff_row_count" to diffs.size,
                        "exception_count" to exceptionCount,
                        "diff_sha256" to diffSha256,
                        "diff_revision" to row.diffRevision,
                    ),
                    nowUtc = nowUtc,
                )
                conn.commit()
                row
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
        return updatedView
    }

    /**
     * Stage 4: Operator Diff/Exception Review (`BT-03` — zero daily double approval).
     * Runs atomically inside `writeGate.withEntityChainTx`: locks `shadow_workflow_case FOR UPDATE`,
     * enforces strict `maker != checker` across `(personTokenId, principalKeyId, seatId)`, verifies single-use
     * step-up 2FA proof and `(diff_sha256, diff_revision)` CAS, scrubs `rationaleNote` through
     * `Sw00LocalPiiScrubber`, and commits per-voucher `postingDate` statutory GL events via `tx.commitEventWithAct`.
     */
    fun stage4SubmitReviewerDecision(
        caseId: UUID,
        reviewerActor: ActorRef,
        decision: ReviewerDecisionKind,
        rationaleNote: String,
        expectedDiffSha256: String,
        expectedDiffRevision: Int,
        stepUpProof: WorkbenchStepUpProof,
        requestDailyDoubleApproval: Boolean = false,
        nowUtc: Instant = Instant.now(),
    ): ShadowWorkflowCaseView {
        guardScope {
            Bt05ShadowScopeGate.assertNoDailyDoubleApproval(scopeConfig, requestDailyDoubleApproval)
        }
        if (reviewerActor.actorKind != ActorKind.HUMAN ||
            reviewerActor.seatId.isNullOrBlank() ||
            reviewerActor.personTokenId.isNullOrBlank() ||
            reviewerActor.principalKeyId.isNullOrBlank() ||
            reviewerActor.seatId!!.uppercase().startsWith("AI_") ||
            reviewerActor.seatId!!.uppercase().startsWith("AGENT_")
        ) {
            throw WebWorkbenchError("ERR_AGENT_NO_JEONGYEOL", "Human active seat required to sign shadow sample", 403)
        }
        if (!reviewerActor.hw2faVerified) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_REVIEWER_2FA_REQUIRED",
                "Verified hardware 2FA human session required to sign shadow sample",
                403,
            )
        }
        if (stepUpProof.caseId != caseId ||
            stepUpProof.entityId != scopeConfig.allowedEntityId ||
            stepUpProof.actor != reviewerActor ||
            stepUpProof.diffSha256 != expectedDiffSha256 ||
            stepUpProof.diffRevision != expectedDiffRevision ||
            stepUpProof.decision != decision
        ) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                "Step-up 2FA proof does not match target (entity, case, reviewer, diff_sha256, diff_revision, decision)",
                httpStatus = 403,
            )
        }

        val (scrubbedRationale, noteRedactions) = sanitizeReviewerNote(
            rawNote = rationaleNote,
            entityId = scopeConfig.allowedEntityId,
            nowUtc = nowUtc,
        )
        val noteShaHex = CanonicalJson.sha256Tagged(scrubbedRationale).removePrefix("sha256:")
        val stepUpProofShaHex = stepUpProof.proofSha256.removePrefix("sha256:")

        writeGate.withEntityChainTx(
            entityId = scopeConfig.allowedEntityId,
            requestedNowUtc = nowUtc,
        ) { tx ->
            val verifiedReviewer = tx.verifyActiveHumanSeatInfo(reviewerActor)
            if ("FINANCE" !in verifiedReviewer.compartments) {
                throw WebWorkbenchError(
                    "ERR_WORKBENCH_COMPARTMENT_DENIED",
                    "Reviewer seat '${verifiedReviewer.seatId}' lacks FINANCE compartment",
                    httpStatus = 403,
                )
            }
            verifyShadowModuleEntitlementInTx(tx, scopeConfig.allowedEntityId)

            val exec = tx.moduleExecutor()
            val locked = exec.queryModuleOwnedForUpdate(
                allowedSchema = WebWorkbenchModule.SCHEMA_NAME,
                sql = """
                    SELECT case_id, entity_id, workflow_code, source_sha256, stage, lane5a_mode,
                           total_debit_krw, total_credit_krw, draft_json, diff_exception_count,
                           diff_sha256, diff_revision,
                           maker_person_token_id, maker_principal_key_id, maker_seat_id,
                           signed_b1_ref, signed_t3_ref
                    FROM web_workbench.shadow_workflow_case
                    WHERE case_id = ? AND entity_id = ?
                    FOR UPDATE
                """.trimIndent(),
                binder = { ps ->
                    ps.setObject(1, caseId)
                    ps.setString(2, scopeConfig.allowedEntityId.value)
                },
                mapper = { rs ->
                    if (!rs.next()) {
                        null
                    } else {
                        val draftJson = rs.getString("draft_json")
                        LockedCaseForReview(
                            caseId = rs.getObject("case_id") as UUID,
                            entityId = rs.getString("entity_id"),
                            workflowCode = rs.getString("workflow_code"),
                            sourceSha256 = rs.getString("source_sha256"),
                            stage = WorkbenchStage.valueOf(rs.getString("stage")),
                            lane5aMode = rs.getString("lane5a_mode"),
                            totalDebitKrw = rs.getLong("total_debit_krw"),
                            totalCreditKrw = rs.getLong("total_credit_krw"),
                            draftLegs = if (draftJson.isNullOrBlank()) emptyList() else deserializeLegDtos(draftJson),
                            diffExceptionCount = rs.getInt("diff_exception_count"),
                            diffSha256 = rs.getString("diff_sha256"),
                            diffRevision = rs.getInt("diff_revision"),
                            makerPersonTokenId = rs.getString("maker_person_token_id"),
                            makerPrincipalKeyId = rs.getString("maker_principal_key_id"),
                            makerSeatId = rs.getString("maker_seat_id"),
                            signedB1Ref = rs.getObject("signed_b1_ref") as? UUID,
                            signedT3Ref = rs.getObject("signed_t3_ref") as? UUID,
                        )
                    }
                },
            ) ?: throw WebWorkbenchError("ERR_WORKBENCH_CASE_NOT_FOUND", "Shadow workflow case '$caseId' not found", 404)

            if (locked.stage != WorkbenchStage.DIFF_READY || locked.signedB1Ref != null || locked.signedT3Ref != null) {
                throw WebWorkbenchError("ERR_WORKBENCH_STAGE_ORDER", "Case must reach unsigned DIFF_READY before reviewer decision", 409)
            }

            // CG4-WB-B01: Strict maker != checker across personTokenId, principalKeyId, AND seatId BEFORE any B1/T3 commit.
            val makerPerson = locked.makerPersonTokenId?.takeIf { it.isNotBlank() }
                ?: throw WebWorkbenchError("ERR_WORKBENCH_MAKER_CHECKER_VIOLATION", "Case '$caseId' missing structured maker_person_token_id", 403)
            val makerPrincipal = locked.makerPrincipalKeyId?.takeIf { it.isNotBlank() }
                ?: throw WebWorkbenchError("ERR_WORKBENCH_MAKER_CHECKER_VIOLATION", "Case '$caseId' missing structured maker_principal_key_id", 403)
            val makerSeat = locked.makerSeatId?.takeIf { it.isNotBlank() }
                ?: throw WebWorkbenchError("ERR_WORKBENCH_MAKER_CHECKER_VIOLATION", "Case '$caseId' missing structured maker_seat_id", 403)

            val reviewerPerson = reviewerActor.personTokenId!!
            val reviewerPrincipal = verifiedReviewer.principalKeyId
            val reviewerSeat = verifiedReviewer.seatId
            if (makerPerson == reviewerPerson ||
                makerPrincipal == reviewerPrincipal ||
                makerPrincipal == reviewerActor.principalKeyId ||
                makerSeat == reviewerSeat
            ) {
                throw WebWorkbenchError(
                    "ERR_WORKBENCH_MAKER_CHECKER_VIOLATION",
                    "Maker cannot review/sign own shadow case '$caseId' (makerSeat=$makerSeat reviewerSeat=$reviewerSeat)",
                    httpStatus = 403,
                )
            }

            // CG4-WB-B03: Verify diff_sha256 & diff_revision against locked row BEFORE committing B1/T3.
            if (locked.diffSha256 == null ||
                locked.diffSha256 != expectedDiffSha256 ||
                locked.diffRevision != expectedDiffRevision
            ) {
                throw WebWorkbenchError(
                    "ERR_WORKBENCH_DIFF_STALE",
                    "Concurrent /diff mutation detected on case '$caseId' (expected rev=$expectedDiffRevision sha=$expectedDiffSha256; locked rev=${locked.diffRevision} sha=${locked.diffSha256})",
                    httpStatus = 409,
                )
            }

            val parsedDates = locked.draftLegs.map { LocalDate.parse(it.postingDate) }
            val distinctPeriods = parsedDates.map { it.format(periodFmt) }.distinct().sorted()
            if (distinctPeriods.size != 1) {
                throw WebWorkbenchError(
                    "ERR_WORKBENCH_MULTI_PERIOD_UPLOAD",
                    "Case draft legs must belong to a single attributed period; found $distinctPeriods",
                    422,
                )
            }
            val period = PeriodId(distinctPeriods.single())
            tx.assertPeriodProvisioned(period)
            assertStatutoryPeriodOpenInTx(tx, scopeConfig.allowedEntityId, period)

            val canonicalReviewerActor = reviewerActor.copy(
                seatId = reviewerSeat,
                personTokenId = reviewerPerson,
                principalKeyId = reviewerPrincipal,
            )
            val committedRefs = mutableListOf<SignedCommitRefDto>()
            var primaryEventId: UUID? = null
            var primaryActId: UUID? = null
            var totalLegsPosted = 0

            if (decision == ReviewerDecisionKind.ACCEPT_OS_DRAFT) {
                // Major 1: Group legs by distinct postingDate so multi-date single-month vouchers preserve exact occurred_on.
                val legsByDate = locked.draftLegs.groupBy { LocalDate.parse(it.postingDate) }.toSortedMap()
                val dateGroupCount = legsByDate.size
                var dateIdx = 0
                for ((postingDate, dateDraftLegs) in legsByDate) {
                    val dateNet = dateDraftLegs.fold(0L) { acc, l -> Math.addExact(acc, l.signedAmountKrw) }
                    if (dateNet != 0L) {
                        throw WebWorkbenchError(
                            "ERR_WORKBENCH_UNBALANCED_VOUCHER",
                            "Draft legs on $postingDate failed ₩0 conservation (net=$dateNet)",
                            httpStatus = 422,
                        )
                    }
                    val dateLegs = dateDraftLegs.map { l ->
                        LedgerLegInput(
                            bookId = "STATUTORY",
                            compartmentId = "FINANCE",
                            resourceClass = "CURRENCY",
                            accountOrBinId = l.accountCode,
                            stockStatus = "N_A",
                            amount = MinorAmount(l.signedAmountKrw, "KRW", 0),
                            functionalCurrency = "KRW",
                            functionalAmount = l.signedAmountKrw,
                            partyId = l.counterpartyCode.ifBlank { null },
                        )
                    }
                    val payloadMap = linkedMapOf<String, Any?>(
                        "case_id" to locked.caseId.toString(),
                        "source_sha256_hex" to locked.sourceSha256.removePrefix("sha256:"),
                        "diff_sha256_hex" to locked.diffSha256.removePrefix("sha256:"),
                        "diff_revision" to locked.diffRevision,
                        "step_up_proof_sha256_hex" to stepUpProofShaHex,
                        "reviewer_note_sha256_hex" to noteShaHex,
                        "posting_date" to postingDate.toString(),
                        "date_group_index" to dateIdx,
                        "date_group_count" to dateGroupCount,
                        "workflow_code" to locked.workflowCode,
                        "lane5a_mode" to locked.lane5aMode,
                        "bt03_diff_review_mode" to "DIFF_AND_EXCEPTION_ONLY",
                        "diff_exception_count" to locked.diffExceptionCount,
                        "reviewer_decision" to decision.name,
                        "total_debit_krw" to locked.totalDebitKrw,
                        "total_credit_krw" to locked.totalCreditKrw,
                        "statutory_legs_posted" to dateLegs.size,
                    )
                    CanonicalJson.assertNoFloats(payloadMap)
                    CanonicalJson.assertNoSurveillanceKeys(payloadMap)
                    CanonicalJson.assertStructuredPayloadOnly(payloadMap)

                    val receipt = tx.commitEventWithAct(
                        actKind = "COMMIT:fin.p2p_shadow_signed_sample",
                        outcome = "COMMITTED",
                        uiLaneLabel = "5C",
                        authorityBasis = "DIRECT_COMMIT",
                        actor = canonicalReviewerActor,
                        occurredOn = postingDate,
                        attributedPeriod = period,
                        bookId = "STATUTORY",
                        packId = "vendor.onboarding.v1",
                        recordType = "fin.p2p_shadow_signed_sample",
                        recordId = UUID.randomUUID(),
                        status = "POSTED",
                        compartmentId = "FINANCE",
                        parentEventId = primaryEventId,
                        causalRootEventId = primaryEventId,
                        causalHopDepth = if (primaryEventId == null) 0 else 1,
                        payloadJson = CanonicalJson.serialize(payloadMap),
                        taint = TaintEnvelope(origin = OriginTaint.INTERNAL_TRUSTED, verified = true),
                        legs = dateLegs,
                    )
                    if (primaryEventId == null) {
                        primaryEventId = receipt.eventId
                        primaryActId = receipt.actId
                    }
                    totalLegsPosted += dateLegs.size
                    committedRefs.add(
                        SignedCommitRefDto(
                            eventId = receipt.eventId,
                            actId = receipt.actId,
                            occurredOn = postingDate.toString(),
                        ),
                    )
                    dateIdx++
                }
            } else {
                val eventStatus = when (decision) {
                    ReviewerDecisionKind.FLAG_EXCEPTION -> "EXCEPTION_FLAGGED"
                    ReviewerDecisionKind.ACCEPT_INCUMBENT_OVERRIDE -> "INCUMBENT_OVERRIDE_RECORDED"
                    ReviewerDecisionKind.ACCEPT_OS_DRAFT -> error("unreachable")
                }
                val firstDate = parsedDates.min()
                val payloadMap = linkedMapOf<String, Any?>(
                    "case_id" to locked.caseId.toString(),
                    "source_sha256_hex" to locked.sourceSha256.removePrefix("sha256:"),
                    "diff_sha256_hex" to locked.diffSha256.removePrefix("sha256:"),
                    "diff_revision" to locked.diffRevision,
                    "step_up_proof_sha256_hex" to stepUpProofShaHex,
                    "reviewer_note_sha256_hex" to noteShaHex,
                    "posting_date" to firstDate.toString(),
                    "workflow_code" to locked.workflowCode,
                    "lane5a_mode" to locked.lane5aMode,
                    "bt03_diff_review_mode" to "DIFF_AND_EXCEPTION_ONLY",
                    "diff_exception_count" to locked.diffExceptionCount,
                    "reviewer_decision" to decision.name,
                    "total_debit_krw" to locked.totalDebitKrw,
                    "total_credit_krw" to locked.totalCreditKrw,
                    "statutory_legs_posted" to 0,
                )
                if (decision == ReviewerDecisionKind.ACCEPT_INCUMBENT_OVERRIDE) {
                    payloadMap["override_statutory_posting"] = "INCUMBENT_ERP_AUTHORITATIVE_NO_OS_LEGS"
                }
                CanonicalJson.assertNoFloats(payloadMap)
                CanonicalJson.assertNoSurveillanceKeys(payloadMap)
                CanonicalJson.assertStructuredPayloadOnly(payloadMap)

                val receipt = tx.commitEventWithAct(
                    actKind = "COMMIT:fin.p2p_shadow_signed_sample",
                    outcome = "COMMITTED",
                    uiLaneLabel = "5C",
                    authorityBasis = "DIRECT_COMMIT",
                    actor = canonicalReviewerActor,
                    occurredOn = firstDate,
                    attributedPeriod = period,
                    bookId = "STATUTORY",
                    packId = "vendor.onboarding.v1",
                    recordType = "fin.p2p_shadow_signed_sample",
                    recordId = UUID.randomUUID(),
                    status = eventStatus,
                    compartmentId = "FINANCE",
                    payloadJson = CanonicalJson.serialize(payloadMap),
                    taint = TaintEnvelope(origin = OriginTaint.INTERNAL_TRUSTED, verified = true),
                    legs = emptyList(),
                )
                primaryEventId = receipt.eventId
                primaryActId = receipt.actId
                committedRefs.add(
                    SignedCommitRefDto(
                        eventId = receipt.eventId,
                        actId = receipt.actId,
                        occurredOn = firstDate.toString(),
                    ),
                )
            }

            val finalEventId = primaryEventId
                ?: throw WebWorkbenchError("ERR_WORKBENCH_COMMIT_MISSING_EVENT", "WriteGate did not emit committed B1 event", 500)
            val finalActId = primaryActId
                ?: throw WebWorkbenchError("ERR_WORKBENCH_COMMIT_MISSING_EVENT", "WriteGate did not emit committed T3 act", 500)
            val commitRefsJson = serializeSignedCommitRefs(committedRefs)

            val updated = exec.executeModuleOwnedWrite(
                allowedSchema = WebWorkbenchModule.SCHEMA_NAME,
                sql = """
                    UPDATE web_workbench.shadow_workflow_case
                    SET stage = ?, reviewer_seat_id = ?, reviewer_person_token_id = ?, reviewer_principal_key_id = ?,
                        reviewer_decision = ?, reviewer_note = ?,
                        signed_t3_ref = ?, signed_b1_ref = ?, signed_commit_refs_json = ?::jsonb, updated_at_utc = ?
                    WHERE case_id = ? AND entity_id = ? AND stage = 'DIFF_READY'
                      AND signed_b1_ref IS NULL AND signed_t3_ref IS NULL
                      AND diff_sha256 = ? AND diff_revision = ?
                """.trimIndent(),
                binder = { ps ->
                    ps.setString(1, WorkbenchStage.REVIEWER_SIGNED.name)
                    ps.setString(2, reviewerSeat)
                    ps.setString(3, reviewerPerson)
                    ps.setString(4, reviewerPrincipal)
                    ps.setString(5, decision.name)
                    ps.setString(6, scrubbedRationale)
                    ps.setObject(7, finalActId)
                    ps.setObject(8, finalEventId)
                    ps.setString(9, commitRefsJson)
                    ps.setTimestamp(10, Timestamp.from(tx.effNow))
                    ps.setObject(11, caseId)
                    ps.setString(12, locked.entityId)
                    ps.setString(13, expectedDiffSha256)
                    ps.setInt(14, expectedDiffRevision)
                },
            )
            if (updated != 1) {
                throw WebWorkbenchError(
                    "ERR_WORKBENCH_DIFF_STALE",
                    "Case '$caseId' diff or stage mutated concurrently during signing",
                    httpStatus = 409,
                )
            }

            exec.executeModuleOwnedWrite(
                allowedSchema = WebWorkbenchModule.SCHEMA_NAME,
                sql = """
                    INSERT INTO web_workbench.shadow_stage_audit (
                        audit_id, case_ref, entity_id, stage, actor_label, detail_json, recorded_at_utc
                    ) VALUES (?,?,?,?,?,?::jsonb,?)
                """.trimIndent(),
                binder = { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setObject(2, caseId)
                    ps.setString(3, locked.entityId)
                    ps.setString(4, WorkbenchStage.REVIEWER_SIGNED.name)
                    ps.setString(5, "${canonicalReviewerActor.actorId}:$reviewerSeat")
                    ps.setString(
                        6,
                        CanonicalJson.serialize(
                            mapOf(
                                "decision" to decision.name,
                                "statutory_legs_posted" to totalLegsPosted,
                                "committed_event_count" to committedRefs.size,
                                "diff_sha256" to expectedDiffSha256,
                                "diff_revision" to expectedDiffRevision,
                                "step_up_proof_sha256" to stepUpProof.proofSha256,
                                "reviewer_note_pii_redactions" to noteRedactions,
                                "signed_t3_ref" to finalActId.toString(),
                                "signed_b1_ref" to finalEventId.toString(),
                            ),
                        ),
                    )
                    ps.setTimestamp(7, Timestamp.from(tx.effNow))
                },
            )
        }

        return loadCaseOrThrow(caseId)
    }

    /**
     * Stage 5: Exports real zero-PII `SW01` bundle under `l0_auditor_readonly` and runs offline `Sw01OfflineVerifier`.
     * Enforces entity-scoped auditor/export role authorization (`CG4-WB-B05`), verifies bundle attests to the case's
     * exact `signed_b1_ref` and `signed_t3_ref`, writes to a staging directory with rollback cleanup (`Major 2`),
     * and preserves original `SW01_VERIFIED` receipt columns immutably (recording re-verifications append-only).
     */
    fun stage5VerifySw01Receipt(
        caseId: UUID,
        auditorActor: ActorRef,
        fiscalYear: Int? = null,
        nowUtc: Instant = Instant.now(),
    ): Pair<ShadowWorkflowCaseView, Sw01VerificationReport> =
        stage5VerifySw01ReceiptInternal(
            caseId = caseId,
            auditorActor = auditorActor,
            fiscalYear = fiscalYear,
            nowUtc = nowUtc,
            preCommitTestHook = null,
        )

    internal fun stage5VerifySw01ReceiptInternal(
        caseId: UUID,
        auditorActor: ActorRef,
        fiscalYear: Int? = null,
        nowUtc: Instant = Instant.now(),
        preCommitTestHook: (() -> Unit)? = null,
        postCommitTestHook: (() -> Unit)? = null,
    ): Pair<ShadowWorkflowCaseView, Sw01VerificationReport> {
        val existing = loadCaseOrThrow(caseId)
        if (existing.signedT3Ref == null ||
            existing.signedB1Ref == null ||
            existing.stage !in setOf(WorkbenchStage.REVIEWER_SIGNED, WorkbenchStage.SW01_VERIFIED)
        ) {
            throw WebWorkbenchError("ERR_WORKBENCH_STAGE_ORDER", "Reviewer must sign sample before SW01 verification", 409)
        }

        val entityId = EntityId(existing.entityId)
        val verifiedAuditor = verifyAuditorExportRole(entityId, auditorActor, nowUtc)
        val callerActorLabel = "${auditorActor.actorId}:${verifiedAuditor.seatId}"

        val derivedFiscalYear = existing.draftLegs.firstOrNull()?.let { LocalDate.parse(it.postingDate).year }
            ?: existing.normalizedLines.firstOrNull()?.let { LocalDate.parse(it.postingDate).year }
            ?: throw WebWorkbenchError("ERR_WORKBENCH_MISSING_POSTING_DATE", "Cannot derive fiscal year from case '$caseId'", 422)
        if (fiscalYear != null && fiscalYear != derivedFiscalYear) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_FISCAL_YEAR_MISMATCH",
                "Explicit fiscalYear=$fiscalYear does not match case posting fiscal year $derivedFiscalYear",
                httpStatus = 422,
            )
        }

        writeGate.sealStatutoryKeyState(entityId)

        val bundleName = "sw01_${caseId}_${nowUtc.toEpochMilli()}_${UUID.randomUUID().toString().take(8)}"
        val stagingDir = sw01ArtifactRoot.resolve(".staging_$bundleName")
        val finalBundleDir = sw01ArtifactRoot.resolve(bundleName)
        Files.createDirectories(sw01ArtifactRoot)
        Files.createDirectories(stagingDir)

        var movedToFinal = false
        var dbCommitted = false
        val finalReport: Sw01VerificationReport
        try {
            CpaAuditSchemaBootstrap.createAuditorReadOnlyPool(cpaCfg, poolName = "wb-sw01-auditor", maxPoolSize = 2).use { audPool ->
                audPool.connection.use { aConn ->
                    Sw01BundleExporter.exportBundle(
                        auditorConn = aConn,
                        entityId = entityId,
                        fiscalYear = derivedFiscalYear,
                        outputDir = stagingDir,
                    )
                }
            }

            val rawReport = Sw01OfflineVerifier.verifyBundle(stagingDir)
            if (!rawReport.isPass()) {
                throw WebWorkbenchError(
                    "ERR_WORKBENCH_SW01_VERIFICATION_FAILED",
                    "Offline SW01 verifier failed (${rawReport.checksPassed}/${rawReport.checksTotal}): ${rawReport.defects.take(3)}",
                    httpStatus = 422,
                )
            }
            verifySw01BundleAttestsCaseRefs(
                bundleDir = stagingDir,
                caseView = existing,
                expectedFiscalYear = derivedFiscalYear,
            )
            finalReport = rawReport.copy(bundleDir = finalBundleDir.toString())
            val receiptJson = CanonicalJson.serialize(finalReport.toCanonicalMap())
            val expectedRefs = collectExpectedCommitRefs(existing)

            writerPool.connection.use { conn ->
                conn.autoCommit = false
                try {
                    OnboardingDatabaseBootstrap.setLocalEntityContext(conn, existing.entityId)
                    val lockedState = conn.prepareStatement(
                        """
                        SELECT stage, sw01_manifest_sha256, sw01_bundle_dir
                        FROM web_workbench.shadow_workflow_case
                        WHERE case_id = ? AND entity_id = ?
                        FOR UPDATE
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setObject(1, caseId)
                        ps.setString(2, existing.entityId)
                        ps.executeQuery().use { rs ->
                            if (!rs.next()) {
                                null
                            } else {
                                Triple(
                                    WorkbenchStage.valueOf(rs.getString("stage")),
                                    rs.getString("sw01_manifest_sha256"),
                                    rs.getString("sw01_bundle_dir"),
                                )
                            }
                        }
                    } ?: throw WebWorkbenchError("ERR_WORKBENCH_CASE_NOT_FOUND", "Shadow workflow case '$caseId' not found", 404)

                    val (lockedStage, originalManifestSha, originalBundleDir) = lockedState
                    when (lockedStage) {
                        WorkbenchStage.REVIEWER_SIGNED -> {
                            val updated = conn.prepareStatement(
                                """
                                UPDATE web_workbench.shadow_workflow_case
                                SET stage = ?, sw01_verdict = ?, sw01_manifest_sha256 = ?,
                                    sw01_checks_passed = ?, sw01_checks_total = ?,
                                    sw01_receipt_json = ?::jsonb, sw01_bundle_dir = ?,
                                    sw01_verified_at_utc = ?, updated_at_utc = ?
                                WHERE case_id = ? AND entity_id = ? AND stage = 'REVIEWER_SIGNED'
                                  AND signed_b1_ref IS NOT NULL AND signed_t3_ref IS NOT NULL
                                  AND sw01_verdict IS NULL
                                """.trimIndent(),
                            ).use { ps ->
                                ps.setString(1, WorkbenchStage.SW01_VERIFIED.name)
                                ps.setString(2, finalReport.verdict)
                                ps.setString(3, finalReport.manifestSha256)
                                ps.setInt(4, finalReport.checksPassed)
                                ps.setInt(5, finalReport.checksTotal)
                                ps.setString(6, receiptJson)
                                ps.setString(7, finalBundleDir.toString())
                                ps.setTimestamp(8, Timestamp.from(nowUtc))
                                ps.setTimestamp(9, Timestamp.from(nowUtc))
                                ps.setObject(10, caseId)
                                ps.setString(11, existing.entityId)
                                ps.executeUpdate()
                            }
                            if (updated != 1) {
                                throw WebWorkbenchError(
                                    "ERR_WORKBENCH_STAGE_ORDER",
                                    "Case '$caseId' is no longer eligible for initial SW01 receipt sealing",
                                    409,
                                )
                            }
                            insertStageAudit(
                                conn = conn,
                                caseId = caseId,
                                entityId = existing.entityId,
                                stage = WorkbenchStage.SW01_VERIFIED,
                                actorLabel = callerActorLabel,
                                detail = mapOf(
                                    "reverification" to false,
                                    "verdict" to finalReport.verdict,
                                    "checks_passed" to finalReport.checksPassed,
                                    "checks_total" to finalReport.checksTotal,
                                    "manifest_sha256" to finalReport.manifestSha256,
                                    "bundle_dir" to finalBundleDir.toString(),
                                    "fiscal_year" to derivedFiscalYear,
                                    "auditor_seat_id" to verifiedAuditor.seatId,
                                    "auditor_person_token_id" to auditorActor.personTokenId,
                                    "auditor_principal_key_id" to verifiedAuditor.principalKeyId,
                                    "attested_b1_refs" to expectedRefs.map { it.eventId.toString() },
                                    "attested_t3_refs" to expectedRefs.map { it.actId.toString() },
                                ),
                                nowUtc = nowUtc,
                            )
                        }
                        WorkbenchStage.SW01_VERIFIED -> {
                            insertStageAudit(
                                conn = conn,
                                caseId = caseId,
                                entityId = existing.entityId,
                                stage = WorkbenchStage.SW01_VERIFIED,
                                actorLabel = callerActorLabel,
                                detail = mapOf(
                                    "reverification" to true,
                                    "verdict" to finalReport.verdict,
                                    "checks_passed" to finalReport.checksPassed,
                                    "checks_total" to finalReport.checksTotal,
                                    "original_manifest_sha256" to originalManifestSha,
                                    "original_bundle_dir" to originalBundleDir,
                                    "reverified_manifest_sha256" to finalReport.manifestSha256,
                                    "reverified_bundle_dir" to finalBundleDir.toString(),
                                    "fiscal_year" to derivedFiscalYear,
                                    "auditor_seat_id" to verifiedAuditor.seatId,
                                    "auditor_person_token_id" to auditorActor.personTokenId,
                                    "auditor_principal_key_id" to verifiedAuditor.principalKeyId,
                                    "attested_b1_refs" to expectedRefs.map { it.eventId.toString() },
                                    "attested_t3_refs" to expectedRefs.map { it.actId.toString() },
                                ),
                                nowUtc = nowUtc,
                            )
                        }
                        else -> throw WebWorkbenchError(
                            "ERR_WORKBENCH_STAGE_ORDER",
                            "Case '$caseId' must remain in signed REVIEWER_SIGNED/SW01_VERIFIED stage (got $lockedStage)",
                            409,
                        )
                    }

                    preCommitTestHook?.invoke()
                    moveStagingToFinal(stagingDir, finalBundleDir)
                    movedToFinal = true
                    conn.commit()
                    dbCommitted = true
                    postCommitTestHook?.invoke()
                } catch (e: Throwable) {
                    if (!dbCommitted) {
                        runCatching { conn.rollback() }
                    }
                    throw e
                }
            }
        } catch (e: Throwable) {
            if (movedToFinal && !dbCommitted) {
                runCatching { deleteDirectoryRecursively(finalBundleDir) }.onFailure { e.addSuppressed(it) }
            }
            if (!dbCommitted) {
                runCatching { deleteDirectoryRecursively(stagingDir) }.onFailure { e.addSuppressed(it) }
            }
            throw e
        }
        return loadCaseOrThrow(caseId) to finalReport
    }

    fun listCases(): List<ShadowWorkflowCaseView> {
        val out = mutableListOf<ShadowWorkflowCaseView>()
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                OnboardingDatabaseBootstrap.setLocalEntityContext(conn, scopeConfig.allowedEntityId.value)
                conn.prepareStatement(
                    """
                    SELECT case_id, entity_id, workflow_code, source_format, source_file_name, source_sha256,
                           stage, lane5a_mode, staff_ai_enabled, daily_double_approval_enabled,
                           total_debit_krw, total_credit_krw, voucher_count,
                           normalized_lines_json, draft_json, diff_json, diff_exception_count,
                           diff_sha256, diff_revision,
                           maker_person_token_id, maker_principal_key_id, maker_seat_id,
                           reviewer_seat_id, reviewer_person_token_id, reviewer_principal_key_id,
                           reviewer_decision, reviewer_note,
                           signed_t3_ref, signed_b1_ref, signed_commit_refs_json,
                           sw01_verdict, sw01_manifest_sha256, sw01_checks_passed, sw01_checks_total,
                           sw01_bundle_dir, sw01_verified_at_utc,
                           created_at_utc, updated_at_utc
                    FROM web_workbench.shadow_workflow_case
                    WHERE entity_id = ?
                    ORDER BY created_at_utc DESC
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, scopeConfig.allowedEntityId.value)
                    ps.executeQuery().use { rs ->
                        while (rs.next()) {
                            out.add(readCaseRow(rs))
                        }
                    }
                }
                conn.commit()
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
        return out
    }

    fun loadCaseOrThrow(caseId: UUID): ShadowWorkflowCaseView {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                OnboardingDatabaseBootstrap.setLocalEntityContext(conn, scopeConfig.allowedEntityId.value)
                val row = conn.prepareStatement(
                    """
                    SELECT case_id, entity_id, workflow_code, source_format, source_file_name, source_sha256,
                           stage, lane5a_mode, staff_ai_enabled, daily_double_approval_enabled,
                           total_debit_krw, total_credit_krw, voucher_count,
                           normalized_lines_json, draft_json, diff_json, diff_exception_count,
                           diff_sha256, diff_revision,
                           maker_person_token_id, maker_principal_key_id, maker_seat_id,
                           reviewer_seat_id, reviewer_person_token_id, reviewer_principal_key_id,
                           reviewer_decision, reviewer_note,
                           signed_t3_ref, signed_b1_ref, signed_commit_refs_json,
                           sw01_verdict, sw01_manifest_sha256, sw01_checks_passed, sw01_checks_total,
                           sw01_bundle_dir, sw01_verified_at_utc,
                           created_at_utc, updated_at_utc
                    FROM web_workbench.shadow_workflow_case
                    WHERE case_id = ? AND entity_id = ?
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, caseId)
                    ps.setString(2, scopeConfig.allowedEntityId.value)
                    ps.executeQuery().use { rs ->
                        if (rs.next()) readCaseRow(rs) else null
                    }
                }
                conn.commit()
                return row ?: throw WebWorkbenchError("ERR_WORKBENCH_CASE_NOT_FOUND", "Shadow workflow case '$caseId' not found", 404)
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    private fun validateMakerActorShape(actor: ActorRef) {
        validateOperatorActorShape(actor, "Stage 1 upload", errorCode = "ERR_WORKBENCH_MAKER_IDENTITY_REQUIRED")
    }

    private fun validateOperatorActorShape(
        actor: ActorRef,
        stageLabel: String,
        errorCode: String = "ERR_WORKBENCH_OPERATOR_IDENTITY_REQUIRED",
    ) {
        if (actor.actorKind != ActorKind.HUMAN ||
            actor.seatId.isNullOrBlank() ||
            actor.personTokenId.isNullOrBlank() ||
            actor.principalKeyId.isNullOrBlank() ||
            actor.seatId!!.uppercase().startsWith("AI_") ||
            actor.seatId!!.uppercase().startsWith("AGENT_")
        ) {
            throw WebWorkbenchError(
                errorCode,
                "$stageLabel requires an authenticated human actor with seatId, personTokenId, and principalKeyId",
                httpStatus = 403,
            )
        }
    }

    private fun verifyActiveOperatorSeat(
        conn: java.sql.Connection,
        entityId: EntityId,
        actor: ActorRef,
        nowUtc: Instant,
        stageLabel: String,
    ): VerifiedSeatInfo = try {
        WriteGate.verifyActiveHumanSeatInfo(conn, entityId, actor, nowUtc)
    } catch (ex: Layer0Error) {
        throw WebWorkbenchError(
            "ERR_WORKBENCH_OPERATOR_IDENTITY_REQUIRED",
            "$stageLabel operator identity verification failed: ${ex.code}: ${ex.message}",
            httpStatus = 403,
        )
    }

    internal fun computeBoundDiffSha256(draftCanonicalJson: String, diffJson: String, diffExceptionCount: Int): String =
        CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                linkedMapOf(
                    "draft_sha256" to CanonicalJson.sha256Tagged(draftCanonicalJson),
                    "diff_json_sha256" to CanonicalJson.sha256Tagged(diffJson),
                    "diff_exception_count" to diffExceptionCount,
                ),
            ),
        )

    private fun verifyShadowModuleEntitlementInTx(tx: WriteGate.WriteGateTx, entityId: EntityId) {
        val ok = tx.queryReadOnly(
            sql = """
                SELECT activation_state, eval_passed, eval_rung
                FROM public.entitlement_module
                WHERE entity_id = ? AND module_id = 'P2P_AP_VOUCHER_SHADOW' AND valid_to_seq IS NULL
                ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
            binder = { ps -> ps.setString(1, entityId.value) },
            mapper = { rs ->
                if (!rs.next()) {
                    throw Layer0Error("ERR_MODULE_NOT_LIVE", "Module 'P2P_AP_VOUCHER_SHADOW' not provisioned")
                }
                val st = rs.getString("activation_state")
                val passed = rs.getBoolean("eval_passed")
                val rung = rs.getString("eval_rung")
                if (st != "LIVE" || !passed) {
                    throw Layer0Error("ERR_MODULE_NOT_LIVE", "Module 'P2P_AP_VOUCHER_SHADOW' state=$st eval_passed=$passed")
                }
                if (rung == "RUNG_1_READ") {
                    throw Layer0Error("ERR_RUNG1_READ_ONLY_MODULE", "Module 'P2P_AP_VOUCHER_SHADOW' is read-only (RUNG_1_READ)")
                }
                true
            },
        )
        if (!ok) {
            throw Layer0Error("ERR_MODULE_NOT_LIVE", "Module 'P2P_AP_VOUCHER_SHADOW' entitlement verification failed")
        }
    }

    private fun assertStatutoryPeriodOpenInTx(
        tx: WriteGate.WriteGateTx,
        entityId: EntityId,
        period: PeriodId,
    ) {
        val state = tx.queryReadOnly(
            sql = STATUTORY_PERIOD_STATE_SQL,
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, period.value)
            },
            mapper = { rs -> if (rs.next()) rs.getString(1) else null },
        )
        assertPeriodStateOpen(entityId, period, state)
    }

    private fun assertStatutoryPeriodOpen(
        conn: java.sql.Connection,
        entityId: EntityId,
        period: PeriodId,
    ) {
        val state = conn.prepareStatement(STATUTORY_PERIOD_STATE_SQL).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, period.value)
            ps.executeQuery().use { rs -> if (rs.next()) rs.getString(1) else null }
        }
        assertPeriodStateOpen(entityId, period, state)
    }

    private fun assertPeriodStateOpen(
        entityId: EntityId,
        period: PeriodId,
        state: String?,
    ) {
        when (state) {
            "OPEN" -> return
            "FILED_LOCKED" -> throw WebWorkbenchError(
                "ERR_WORKBENCH_PERIOD_FILED_LOCKED",
                "WR-01 hard-locked closed period '${period.value}' (entity=${entityId.value}, book=STATUTORY, state=FILED_LOCKED) forbids direct posting; post reversing/adjusting entry in the next OPEN period",
                httpStatus = 409,
            )
            "CLOSED", "CLOSED_CORRECTION_WINDOW" -> throw WebWorkbenchError(
                "ERR_WORKBENCH_CLOSED_PERIOD_LOCKED",
                "WR-01 hard-locked closed period '${period.value}' (entity=${entityId.value}, book=STATUTORY, state=$state) forbids direct posting; post reversing/adjusting entry in the next OPEN period",
                httpStatus = 409,
            )
            "CLOSING" -> throw WebWorkbenchError(
                "ERR_WORKBENCH_PERIOD_CLOSING_LOCKED",
                "WR-01 period '${period.value}' (entity=${entityId.value}, book=STATUTORY, state=CLOSING) forbids routine operational posting; post reversing/adjusting entry in the next OPEN period",
                httpStatus = 409,
            )
            null -> throw WebWorkbenchError(
                "ERR_WORKBENCH_PERIOD_NOT_OPEN",
                "WR-01 period '${period.value}' (entity=${entityId.value}, book=STATUTORY) has no active OPEN row in public.period; direct posting refused",
                httpStatus = 409,
            )
            else -> throw WebWorkbenchError(
                "ERR_WORKBENCH_CLOSED_PERIOD_LOCKED",
                "WR-01 period '${period.value}' (entity=${entityId.value}, book=STATUTORY, state=$state) is not OPEN; post reversing/adjusting entry in the next OPEN period",
                httpStatus = 409,
            )
        }
    }

    private fun verifyAuditorExportRole(
        entityId: EntityId,
        auditorActor: ActorRef,
        nowUtc: Instant,
    ): VerifiedSeatInfo {
        if (auditorActor.actorKind != ActorKind.HUMAN ||
            auditorActor.seatId.isNullOrBlank() ||
            auditorActor.personTokenId.isNullOrBlank() ||
            auditorActor.principalKeyId.isNullOrBlank()
        ) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_AUDITOR_ROLE_REQUIRED",
                "Authenticated entity-scoped auditor seat required for /verify-sw01",
                httpStatus = 403,
            )
        }
        val seatInfo = writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityId.value)
                val info = try {
                    WriteGate.verifyActiveHumanSeatInfo(conn, entityId, auditorActor, nowUtc)
                } catch (ex: Layer0Error) {
                    throw WebWorkbenchError(
                        "ERR_WORKBENCH_AUDITOR_ROLE_REQUIRED",
                        "Entity-scoped auditor seat verification failed: ${ex.code}: ${ex.message}",
                        httpStatus = 403,
                    )
                }
                conn.commit()
                info
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
        val normalizedTags = seatInfo.roleTags.map { it.trim().uppercase() }.toSet()
        if (normalizedTags.none { it in AUDITOR_EXPORT_ROLE_TAGS }) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_AUDITOR_ROLE_REQUIRED",
                "Seat '${seatInfo.seatId}' lacks required entity-scoped auditor/export role tag ($AUDITOR_EXPORT_ROLE_TAGS); found $normalizedTags",
                httpStatus = 403,
            )
        }
        return seatInfo
    }

    internal fun verifySw01BundleAttestsCaseRefs(
        bundleDir: Path,
        caseView: ShadowWorkflowCaseView,
        expectedFiscalYear: Int,
    ) {
        val primaryB1 = caseView.signedB1Ref
            ?: throw WebWorkbenchError(
                "ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING",
                "Case '${caseView.caseId}' has no primary signed_b1_ref to attest",
                httpStatus = 422,
            )
        val primaryT3 = caseView.signedT3Ref
            ?: throw WebWorkbenchError(
                "ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING",
                "Case '${caseView.caseId}' has no primary signed_t3_ref to attest",
                httpStatus = 422,
            )
        val expectedRefs = collectExpectedCommitRefs(caseView)
        if (expectedRefs.isEmpty() || expectedRefs.none { it.eventId == primaryB1 && it.actId == primaryT3 }) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING",
                "Primary (signed_b1_ref=$primaryB1, signed_t3_ref=$primaryT3) missing from expected commit refs on case '${caseView.caseId}'",
                httpStatus = 422,
            )
        }

        val manifestPath = bundleDir.resolve("exit_manifest_v1.json")
        if (!Files.isRegularFile(manifestPath)) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING",
                "SW01 bundle missing exit_manifest_v1.json",
                httpStatus = 422,
            )
        }
        val manifestNode = CanonicalJson.mapper.readTree(Files.readString(manifestPath, StandardCharsets.UTF_8))
        if (manifestNode.path("entity_id").asText() != caseView.entityId ||
            !manifestNode.path("fiscal_year").isIntegralNumber ||
            manifestNode.path("fiscal_year").intValue() != expectedFiscalYear
        ) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING",
                "SW01 manifest entity/fiscal_year mismatch for case '${caseView.caseId}'",
                httpStatus = 422,
            )
        }

        val eventsById = linkedMapOf<String, JsonNode>()
        val eventsPath = bundleDir.resolve("b1_events.jsonl")
        if (Files.isRegularFile(eventsPath)) {
            for (line in Files.readAllLines(eventsPath, StandardCharsets.UTF_8)) {
                if (line.isBlank()) continue
                val n = CanonicalJson.mapper.readTree(line)
                eventsById[n.path("event_id").asText()] = n
            }
        }

        val actsById = linkedMapOf<String, JsonNode>()
        val actsPath = bundleDir.resolve("t3_sealed_acts.jsonl")
        if (Files.isRegularFile(actsPath)) {
            for (line in Files.readAllLines(actsPath, StandardCharsets.UTF_8)) {
                if (line.isBlank()) continue
                val n = CanonicalJson.mapper.readTree(line)
                actsById[n.path("act_id").asText()] = n
            }
        }

        val expectedDiffShaHex = caseView.diffSha256?.removePrefix("sha256:")
        for (ref in expectedRefs) {
            val evIdStr = ref.eventId.toString()
            val actIdStr = ref.actId.toString()
            val evNode = eventsById[evIdStr]
                ?: throw WebWorkbenchError(
                    "ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING",
                    "SW01 bundle b1_events.jsonl does not contain case signed_b1_ref '$evIdStr'",
                    httpStatus = 422,
                )
            if (evNode.path("entity_id").asText() != caseView.entityId ||
                evNode.path("authority_act_id").asText() != actIdStr
            ) {
                throw WebWorkbenchError(
                    "ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING",
                    "SW01 event '$evIdStr' entity/authority_act_id does not match case signed_t3_ref '$actIdStr'",
                    httpStatus = 422,
                )
            }
            if (ref.occurredOn.isNotBlank() && evNode.path("occurred_on").asText() != ref.occurredOn) {
                throw WebWorkbenchError(
                    "ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING",
                    "SW01 event '$evIdStr' occurred_on '${evNode.path("occurred_on").asText()}' does not match expected '${ref.occurredOn}'",
                    httpStatus = 422,
                )
            }
            val payloadNode = evNode.path("payload_json")
            if (payloadNode.path("case_id").asText() != caseView.caseId.toString()) {
                throw WebWorkbenchError(
                    "ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING",
                    "SW01 event '$evIdStr' payload_json.case_id does not match '${caseView.caseId}'",
                    httpStatus = 422,
                )
            }
            if (expectedDiffShaHex != null && payloadNode.path("diff_sha256_hex").asText() != expectedDiffShaHex) {
                throw WebWorkbenchError(
                    "ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING",
                    "SW01 event '$evIdStr' payload_json.diff_sha256_hex does not match case diff_sha256",
                    httpStatus = 422,
                )
            }
            val diffRevNode = payloadNode.path("diff_revision")
            if (!diffRevNode.isIntegralNumber || diffRevNode.intValue() != caseView.diffRevision) {
                throw WebWorkbenchError(
                    "ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING",
                    "SW01 event '$evIdStr' payload_json.diff_revision does not match case diff_revision=${caseView.diffRevision}",
                    httpStatus = 422,
                )
            }
            val expectedDecision = caseView.reviewerDecision?.name
            if (expectedDecision != null && payloadNode.path("reviewer_decision").asText() != expectedDecision) {
                throw WebWorkbenchError(
                    "ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING",
                    "SW01 event '$evIdStr' payload_json.reviewer_decision does not match '$expectedDecision'",
                    httpStatus = 422,
                )
            }

            val actNode = actsById[actIdStr]
                ?: throw WebWorkbenchError(
                    "ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING",
                    "SW01 bundle t3_sealed_acts.jsonl does not contain case signed_t3_ref '$actIdStr'",
                    httpStatus = 422,
                )
            if (actNode.path("entity_id").asText() != caseView.entityId) {
                throw WebWorkbenchError(
                    "ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING",
                    "SW01 sealed act '$actIdStr' entity_id mismatch",
                    httpStatus = 422,
                )
            }
            val committedIds = actNode.path("committed_ids").map { it.asText() }.toSet()
            if (evIdStr !in committedIds) {
                throw WebWorkbenchError(
                    "ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING",
                    "SW01 sealed act '$actIdStr' committed_ids does not attest event '$evIdStr'",
                    httpStatus = 422,
                )
            }
            val hasEventRowHash = actNode.path("b1_row_hashes_json").any { entry ->
                entry.path("table").asText() == "event" && entry.path("id").asText() == evIdStr
            }
            if (!hasEventRowHash) {
                throw WebWorkbenchError(
                    "ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING",
                    "SW01 sealed act '$actIdStr' b1_row_hashes_json does not attest event '$evIdStr'",
                    httpStatus = 422,
                )
            }
        }

        val expectedEventToAct = expectedRefs.associate { it.eventId.toString() to it.actId.toString() }
        val actualLegsByEvent = linkedMapOf<String, MutableMap<ExportedLegTuple, Int>>()
        var matchedLegs = 0
        val legsPath = bundleDir.resolve("b1_ledger_legs.jsonl")
        if (Files.isRegularFile(legsPath)) {
            for (line in Files.readAllLines(legsPath, StandardCharsets.UTF_8)) {
                if (line.isBlank()) continue
                val n = CanonicalJson.mapper.readTree(line)
                val evId = n.path("event_id").asText()
                val expectedAct = expectedEventToAct[evId] ?: continue
                if (n.path("authority_act_id").asText() != expectedAct) {
                    throw WebWorkbenchError(
                        "ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING",
                        "SW01 ledger leg for event '$evId' has mismatched authority_act_id",
                        httpStatus = 422,
                    )
                }
                val funcAmtNode = n.get("functional_amount")
                if (funcAmtNode == null || !funcAmtNode.isIntegralNumber || !funcAmtNode.canConvertToLong()) {
                    throw WebWorkbenchError(
                        "ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING",
                        "SW01 ledger leg for event '$evId' has non-int64 functional_amount",
                        httpStatus = 422,
                    )
                }
                val partyNode = n.get("party_id")
                val partyStr = if (partyNode != null && partyNode.isTextual) partyNode.asText() else ""
                val tuple = ExportedLegTuple(
                    account = n.path("account_or_bin_id").asText(),
                    party = partyStr,
                    functionalAmount = funcAmtNode.longValue(),
                    occurredOn = n.path("occurred_on").asText(),
                )
                val bucket = actualLegsByEvent.getOrPut(evId) { linkedMapOf() }
                bucket[tuple] = (bucket[tuple] ?: 0) + 1
                matchedLegs++
            }
        }

        if (caseView.reviewerDecision == ReviewerDecisionKind.ACCEPT_OS_DRAFT) {
            if (matchedLegs != caseView.draftLegs.size) {
                throw WebWorkbenchError(
                    "ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING",
                    "SW01 bundle contains $matchedLegs statutory legs for case '${caseView.caseId}'; expected ${caseView.draftLegs.size}",
                    httpStatus = 422,
                )
            }
            val expectedByDate = caseView.draftLegs.groupBy { it.postingDate }
            for (ref in expectedRefs) {
                val evIdStr = ref.eventId.toString()
                val draftSlice = if (ref.occurredOn.isNotBlank()) {
                    expectedByDate[ref.occurredOn].orEmpty()
                } else {
                    caseView.draftLegs
                }
                val expectedMultiset = linkedMapOf<ExportedLegTuple, Int>()
                for (l in draftSlice) {
                    val t = ExportedLegTuple(
                        account = l.accountCode,
                        party = l.counterpartyCode,
                        functionalAmount = l.signedAmountKrw,
                        occurredOn = l.postingDate,
                    )
                    expectedMultiset[t] = (expectedMultiset[t] ?: 0) + 1
                }
                val actualMultiset = actualLegsByEvent[evIdStr] ?: emptyMap()
                if (actualMultiset != expectedMultiset) {
                    throw WebWorkbenchError(
                        "ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING",
                        "SW01 bundle ledger leg multiset mismatch for event '$evIdStr' (expected=$expectedMultiset, actual=$actualMultiset)",
                        httpStatus = 422,
                    )
                }
            }
        } else {
            if (matchedLegs != 0) {
                throw WebWorkbenchError(
                    "ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING",
                    "SW01 bundle contains $matchedLegs unexpected statutory legs for non-posting decision ${caseView.reviewerDecision}",
                    httpStatus = 422,
                )
            }
        }
    }

    private fun collectExpectedCommitRefs(caseView: ShadowWorkflowCaseView): List<SignedCommitRefDto> {
        if (caseView.signedCommitRefs.isNotEmpty()) {
            return caseView.signedCommitRefs
        }
        val b1 = caseView.signedB1Ref ?: return emptyList()
        val t3 = caseView.signedT3Ref ?: return emptyList()
        val firstDate = caseView.draftLegs.firstOrNull()?.postingDate ?: ""
        return listOf(SignedCommitRefDto(eventId = b1, actId = t3, occurredOn = firstDate))
    }

    internal fun sanitizeReviewerNote(
        rawNote: String,
        entityId: EntityId,
        nowUtc: Instant,
    ): Pair<String, Int> {
        val cleaned = CanonicalJson.normalizeNfc(rawNote)
            .replace("\u0000", "")
            .replace(Regex("""[\r\n\t]+"""), " ")
            .trim()
            .ifBlank { "BT-03 diff review signed" }
        if (cleaned.length > MAX_REVIEWER_NOTE_CHARS) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_REVIEWER_NOTE_TOO_LONG",
                "Reviewer rationale note exceeds max $MAX_REVIEWER_NOTE_CHARS characters (got ${cleaned.length})",
                httpStatus = 422,
            )
        }
        val csvQuoted = "\"${cleaned.replace("\"", "\"\"")}\""
        val wrappedCsv = "비고\n$csvQuoted\n".toByteArray(StandardCharsets.UTF_8)
        val scrubbed = guardScope {
            Sw00LocalPiiScrubber.scrubOffline(
                descriptor = Sw00IntakeDescriptor(fileName = "reviewer_note.csv", contentBytes = wrappedCsv),
                localSalt = localScrubberSalt,
                entityId = entityId,
                nowUtc = nowUtc,
            )
        }
        guardScope {
            Sw00LocalPiiScrubber.assertAirLockZeroPii(scrubbed)
        }
        val scrubbedLines = String(scrubbed.scrubbedBytes, StandardCharsets.UTF_8)
            .split('\n')
            .filter { it.isNotEmpty() }
        if (scrubbedLines.size < 2) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_RAW_PII_IN_NOTE",
                "Reviewer rationale note failed zero-PII scrubber extraction",
                httpStatus = 422,
            )
        }
        val scrubbedNote = unquoteSingleCsvCell(scrubbedLines[1]).trim()
        if (RESIDUAL_NOTE_PII_REGEX.containsMatchIn(scrubbedNote)) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_RAW_PII_IN_NOTE",
                "Residual raw Class-0 PII detected in reviewer rationale note after scrubbing",
                httpStatus = 422,
            )
        }
        return scrubbedNote to scrubbed.certificate.totalRedactions
    }

    private fun unquoteSingleCsvCell(rawCell: String): String {
        if (rawCell.length >= 2 && rawCell.startsWith("\"") && rawCell.endsWith("\"")) {
            return rawCell.substring(1, rawCell.length - 1).replace("\"\"", "\"")
        }
        return rawCell
    }

    private fun buildOpaqueFileLabel(prefix: String, contentSha256: String, format: Sw00InputFormat): String {
        val hexPrefix = contentSha256.removePrefix("sha256:").take(16)
        return "${prefix}_${hexPrefix}.${format.name.lowercase()}"
    }

    private fun moveStagingToFinal(stagingDir: Path, finalBundleDir: Path): Path {
        return try {
            Files.move(stagingDir, finalBundleDir, StandardCopyOption.ATOMIC_MOVE)
        } catch (_: AtomicMoveNotSupportedException) {
            return Files.move(stagingDir, finalBundleDir)
        }
    }

    private fun deleteDirectoryRecursively(dir: Path) {
        if (!Files.exists(dir)) return
        Files.walk(dir).use { stream ->
            stream.sorted(Comparator.reverseOrder()).forEach { p ->
                Files.deleteIfExists(p)
            }
        }
    }

    private fun readCaseRow(rs: java.sql.ResultSet): ShadowWorkflowCaseView {
        val normJson = rs.getString("normalized_lines_json")
        val draftJson = rs.getString("draft_json")
        val diffJson = rs.getString("diff_json")
        val commitRefsJson = rs.getString("signed_commit_refs_json")
        return ShadowWorkflowCaseView(
            caseId = rs.getObject("case_id") as UUID,
            entityId = rs.getString("entity_id"),
            workflowCode = rs.getString("workflow_code"),
            sourceFormat = Sw00InputFormat.valueOf(rs.getString("source_format")),
            sourceFileName = rs.getString("source_file_name"),
            sourceSha256 = rs.getString("source_sha256"),
            stage = WorkbenchStage.valueOf(rs.getString("stage")),
            lane5aMode = rs.getString("lane5a_mode"),
            staffAiEnabled = rs.getBoolean("staff_ai_enabled"),
            dailyDoubleApprovalEnabled = rs.getBoolean("daily_double_approval_enabled"),
            totalDebitKrw = rs.getLong("total_debit_krw"),
            totalCreditKrw = rs.getLong("total_credit_krw"),
            voucherCount = rs.getInt("voucher_count"),
            normalizedLines = deserializeLegDtos(normJson),
            draftLegs = if (draftJson.isNullOrBlank()) emptyList() else deserializeLegDtos(draftJson),
            incumbentDiffRows = if (diffJson.isNullOrBlank()) emptyList() else deserializeDiffDtos(diffJson),
            diffExceptionCount = rs.getInt("diff_exception_count"),
            diffSha256 = rs.getString("diff_sha256"),
            diffRevision = rs.getInt("diff_revision"),
            makerPersonTokenId = rs.getString("maker_person_token_id"),
            makerPrincipalKeyId = rs.getString("maker_principal_key_id"),
            makerSeatId = rs.getString("maker_seat_id"),
            reviewerSeatId = rs.getString("reviewer_seat_id"),
            reviewerPersonTokenId = rs.getString("reviewer_person_token_id"),
            reviewerPrincipalKeyId = rs.getString("reviewer_principal_key_id"),
            reviewerDecision = rs.getString("reviewer_decision")?.let { ReviewerDecisionKind.valueOf(it) },
            reviewerNote = rs.getString("reviewer_note"),
            signedT3Ref = rs.getObject("signed_t3_ref") as? UUID,
            signedB1Ref = rs.getObject("signed_b1_ref") as? UUID,
            signedCommitRefs = if (commitRefsJson.isNullOrBlank()) emptyList() else deserializeSignedCommitRefs(commitRefsJson),
            sw01Verdict = rs.getString("sw01_verdict"),
            sw01ManifestSha256 = rs.getString("sw01_manifest_sha256"),
            sw01ChecksPassed = rs.getObject("sw01_checks_passed")?.let { (it as Number).toInt() },
            sw01ChecksTotal = rs.getObject("sw01_checks_total")?.let { (it as Number).toInt() },
            sw01BundleDir = rs.getString("sw01_bundle_dir"),
            sw01VerifiedAtUtc = rs.getTimestamp("sw01_verified_at_utc")?.toInstant(),
            createdAtUtc = rs.getTimestamp("created_at_utc").toInstant(),
            updatedAtUtc = rs.getTimestamp("updated_at_utc").toInstant(),
        )
    }

    private fun insertStageAudit(
        conn: java.sql.Connection,
        caseId: UUID,
        entityId: String,
        stage: WorkbenchStage,
        actorLabel: String,
        detail: Map<String, Any?>,
        nowUtc: Instant,
    ) {
        conn.prepareStatement(
            """
            INSERT INTO web_workbench.shadow_stage_audit (
                audit_id, case_ref, entity_id, stage, actor_label, detail_json, recorded_at_utc
            ) VALUES (?,?,?,?,?,?::jsonb,?)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setObject(2, caseId)
            ps.setString(3, entityId)
            ps.setString(4, stage.name)
            ps.setString(5, actorLabel)
            ps.setString(6, CanonicalJson.serialize(detail))
            ps.setTimestamp(7, Timestamp.from(nowUtc))
            ps.executeUpdate()
        }
    }

    private fun toLegDto(line: NormalizedJournalLine): DraftVoucherLegDto = DraftVoucherLegDto(
        voucherNo = line.voucherNo,
        postingDate = line.postingDate.toString(),
        accountCode = line.accountCode,
        accountName = line.accountName,
        counterpartyCode = line.counterpartyCode,
        signedAmountKrw = Math.subtractExact(line.debitKrw, line.creditKrw),
        debitKrw = line.debitKrw,
        creditKrw = line.creditKrw,
        memo = line.memo,
    )

    private fun serializeLegDtos(legs: List<DraftVoucherLegDto>): String = CanonicalJson.serialize(
        legs.map { l ->
            linkedMapOf(
                "voucher_no" to l.voucherNo,
                "posting_date" to l.postingDate,
                "account_code" to l.accountCode,
                "account_name" to l.accountName,
                "counterparty_code" to l.counterpartyCode,
                "signed_amount_krw" to l.signedAmountKrw,
                "debit_krw" to l.debitKrw,
                "credit_krw" to l.creditKrw,
                "memo" to l.memo,
            )
        },
    )

    internal fun deserializeLegDtos(json: String): List<DraftVoucherLegDto> {
        val arr = CanonicalJson.mapper.readTree(json)
        if (!arr.isArray) {
            throw WebWorkbenchError("ERR_WORKBENCH_INVALID_MONETARY_JSON", "Leg JSONB payload must be an array", 422)
        }
        val out = ArrayList<DraftVoucherLegDto>(arr.size())
        for (i in 0 until arr.size()) {
            val n = arr[i]
            if (!n.isObject) {
                throw WebWorkbenchError("ERR_WORKBENCH_INVALID_MONETARY_JSON", "Leg JSONB entry[$i] must be an object", 422)
            }
            val signedAmt = requireStrictLong(n, "signed_amount_krw")
            val debitAmt = requireStrictLong(n, "debit_krw")
            val creditAmt = requireStrictLong(n, "credit_krw")
            if (debitAmt < 0L || creditAmt < 0L || Math.subtractExact(debitAmt, creditAmt) != signedAmt) {
                throw WebWorkbenchError(
                    "ERR_WORKBENCH_INVALID_MONETARY_JSON",
                    "Leg JSONB entry[$i] violated debit/credit/signed conservation (debit=$debitAmt credit=$creditAmt signed=$signedAmt)",
                    httpStatus = 422,
                )
            }
            out.add(
                DraftVoucherLegDto(
                    voucherNo = requireStrictText(n, "voucher_no"),
                    postingDate = requireStrictText(n, "posting_date"),
                    accountCode = requireStrictText(n, "account_code"),
                    accountName = requireStrictText(n, "account_name"),
                    counterpartyCode = requireStrictText(n, "counterparty_code"),
                    signedAmountKrw = signedAmt,
                    debitKrw = debitAmt,
                    creditKrw = creditAmt,
                    memo = requireStrictText(n, "memo"),
                ),
            )
        }
        return out
    }

    private fun serializeDiffDtos(diffs: List<IncumbentDiffRowDto>): String = CanonicalJson.serialize(
        diffs.map { d ->
            linkedMapOf(
                "voucher_no" to d.voucherNo,
                "posting_date" to d.postingDate,
                "account_code" to d.accountCode,
                "counterparty_code" to d.counterpartyCode,
                "os_net_krw" to d.osNetKrw,
                "incumbent_net_krw" to d.incumbentNetKrw,
                "delta_krw" to d.deltaKrw,
                "status" to d.status,
            )
        },
    )

    internal fun deserializeDiffDtos(json: String): List<IncumbentDiffRowDto> {
        val arr = CanonicalJson.mapper.readTree(json)
        if (!arr.isArray) {
            throw WebWorkbenchError("ERR_WORKBENCH_INVALID_MONETARY_JSON", "Diff JSONB payload must be an array", 422)
        }
        val out = ArrayList<IncumbentDiffRowDto>(arr.size())
        for (i in 0 until arr.size()) {
            val n = arr[i]
            if (!n.isObject) {
                throw WebWorkbenchError("ERR_WORKBENCH_INVALID_MONETARY_JSON", "Diff JSONB entry[$i] must be an object", 422)
            }
            val osNet = requireStrictLong(n, "os_net_krw")
            val incNet = requireStrictLong(n, "incumbent_net_krw")
            val delta = requireStrictLong(n, "delta_krw")
            if (Math.subtractExact(osNet, incNet) != delta) {
                throw WebWorkbenchError(
                    "ERR_WORKBENCH_INVALID_MONETARY_JSON",
                    "Diff JSONB entry[$i] violated os - incumbent = delta conservation",
                    httpStatus = 422,
                )
            }
            val dateNode = n.get("posting_date")
            val postingDate = if (dateNode != null && dateNode.isTextual) dateNode.asText() else ""
            out.add(
                IncumbentDiffRowDto(
                    voucherNo = requireStrictText(n, "voucher_no"),
                    postingDate = postingDate,
                    accountCode = requireStrictText(n, "account_code"),
                    counterpartyCode = requireStrictText(n, "counterparty_code"),
                    osNetKrw = osNet,
                    incumbentNetKrw = incNet,
                    deltaKrw = delta,
                    status = requireStrictText(n, "status"),
                ),
            )
        }
        return out
    }

    private fun serializeSignedCommitRefs(refs: List<SignedCommitRefDto>): String = CanonicalJson.serialize(
        refs.map { r ->
            linkedMapOf(
                "event_id" to r.eventId.toString(),
                "act_id" to r.actId.toString(),
                "occurred_on" to r.occurredOn,
            )
        },
    )

    private fun deserializeSignedCommitRefs(json: String): List<SignedCommitRefDto> {
        val arr = CanonicalJson.mapper.readTree(json)
        if (!arr.isArray) {
            throw WebWorkbenchError("ERR_WORKBENCH_INVALID_MONETARY_JSON", "signed_commit_refs_json must be an array", 422)
        }
        val out = ArrayList<SignedCommitRefDto>(arr.size())
        for (i in 0 until arr.size()) {
            val n = arr[i]
            if (!n.isObject) {
                throw WebWorkbenchError("ERR_WORKBENCH_INVALID_MONETARY_JSON", "signed_commit_refs_json[$i] must be an object", 422)
            }
            out.add(
                SignedCommitRefDto(
                    eventId = UUID.fromString(requireStrictText(n, "event_id")),
                    actId = UUID.fromString(requireStrictText(n, "act_id")),
                    occurredOn = requireStrictText(n, "occurred_on"),
                ),
            )
        }
        return out
    }

    private fun requireStrictLong(parent: JsonNode, field: String): Long {
        val node = parent.get(field)
            ?: throw WebWorkbenchError(
                "ERR_WORKBENCH_INVALID_MONETARY_JSON",
                "Missing required signed 64-bit integer field '$field'",
                httpStatus = 422,
            )
        if (!node.isIntegralNumber || !node.canConvertToLong()) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_INVALID_MONETARY_JSON",
                "Field '$field' must be a signed 64-bit integer (got $node)",
                httpStatus = 422,
            )
        }
        return node.longValue()
    }

    private fun requireStrictText(parent: JsonNode, field: String): String {
        val node = parent.get(field)
            ?: throw WebWorkbenchError(
                "ERR_WORKBENCH_INVALID_MONETARY_JSON",
                "Missing required string field '$field'",
                httpStatus = 422,
            )
        if (!node.isTextual) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_INVALID_MONETARY_JSON",
                "Field '$field' must be a JSON string (got $node)",
                httpStatus = 422,
            )
        }
        return node.asText()
    }

    private inline fun <T> guardScope(block: () -> T): T {
        return try {
            block()
        } catch (ex: OnboardingError) {
            val status = if (ex.code.contains("DISABLED_VERIFIED") ||
                ex.code.contains("FORBIDDEN") ||
                ex.code.contains("SCOPE") ||
                ex.code.contains("SIMULATION_ONLY") ||
                ex.code.contains("DISABLED")
            ) {
                403
            } else {
                400
            }
            throw WebWorkbenchError(ex.code, ex.message, httpStatus = status)
        }
    }

    companion object {
        const val MAX_REVIEWER_NOTE_CHARS: Int = 512

        private const val STATUTORY_PERIOD_STATE_SQL: String = """
            SELECT state
            FROM public.period
            WHERE entity_id = ? AND book_id = 'STATUTORY' AND period_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
        """

        private const val CASE_SELECT_COLUMNS: String = """
            case_id, entity_id, workflow_code, source_format, source_file_name, source_sha256,
            stage, lane5a_mode, staff_ai_enabled, daily_double_approval_enabled,
            total_debit_krw, total_credit_krw, voucher_count,
            normalized_lines_json, draft_json, diff_json, diff_exception_count,
            diff_sha256, diff_revision,
            maker_person_token_id, maker_principal_key_id, maker_seat_id,
            reviewer_seat_id, reviewer_person_token_id, reviewer_principal_key_id,
            reviewer_decision, reviewer_note,
            signed_t3_ref, signed_b1_ref, signed_commit_refs_json,
            sw01_verdict, sw01_manifest_sha256, sw01_checks_passed, sw01_checks_total,
            sw01_bundle_dir, sw01_verified_at_utc,
            created_at_utc, updated_at_utc
        """

        val AUDITOR_EXPORT_ROLE_TAGS: Set<String> = setOf(
            "SW01_AUDITOR",
            "CPA_AUDITOR",
            "AUDIT_EXPORTER",
            "EXTERNAL_AUDITOR",
            "INTERNAL_AUDITOR",
        )

        private val RESIDUAL_NOTE_PII_REGEX = Regex(
            """\b\d{6}[- ]?[1-8]\d{6}\b|\b\(?01[016789]\)?[- .]?\d{3,4}[- .]?\d{4}\b|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}""",
        )

        fun formatAbsKrw(amount: Long): String =
            "₩%,d".format(Locale.US, BigInteger.valueOf(amount).abs())
    }
}
