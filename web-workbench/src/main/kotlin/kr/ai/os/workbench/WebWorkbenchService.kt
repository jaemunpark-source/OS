package kr.ai.os.workbench

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.OriginSurface
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.PeriodId
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.TaintEnvelope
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
import java.nio.file.Files
import java.nio.file.Path
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import kotlin.math.abs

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
    val accountCode: String,
    val counterpartyCode: String,
    val osNetKrw: Long,
    val incumbentNetKrw: Long,
    val deltaKrw: Long,
    val status: String,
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
    val reviewerSeatId: String?,
    val reviewerDecision: ReviewerDecisionKind?,
    val reviewerNote: String?,
    val signedT3Ref: UUID?,
    val signedB1Ref: UUID?,
    val sw01Verdict: String?,
    val sw01ManifestSha256: String?,
    val sw01ChecksPassed: Int?,
    val sw01ChecksTotal: Int?,
    val createdAtUtc: Instant,
    val updatedAtUtc: Instant,
)

/**
 * Clickable Week-1 `:web-workbench` backend orchestrating Firm #1's narrowed flat P2P shadow workflow (`BT-05`):
 * `Source Doc -> Draft -> Incumbent ERP Diff -> Reviewer Decision (BT-03) -> Signed Sample + SW01 Receipt`.
 * Enforces `BT-01` (Lane 5A simulated only), `BT-02` (OCR disabled), `BT-03` (zero daily double approval),
 * `M4` Staff AI OFF pre-cutover, and `FB-Skip-Update` (`0` core forks, `0` UI math).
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
     * Validates scope, scrubs PII locally, parses deterministically (`0` model calls), and persists `SOURCE_DOC`.
     */
    fun stage1UploadSourceDoc(
        entityId: EntityId,
        fileName: String,
        contentBytes: ByteArray,
        workflowCode: String = Firm1ShadowScopeConfig.P2P_SHADOW_WORKFLOW_CODE,
        actorLabel: String = "operator:acct_mgr",
        nowUtc: Instant = Instant.now(),
    ): ShadowWorkflowCaseView {
        val format = guardScope {
            Bt05ShadowScopeGate.assertSourceFileWithinShadowScope(
                scope = scopeConfig,
                entityId = entityId,
                fileName = fileName,
                contentBytes = contentBytes,
                workflowCode = workflowCode,
            )
        }
        val scrubbed = guardScope {
            Sw00LocalPiiScrubber.scrubOffline(
                descriptor = Sw00IntakeDescriptor(fileName = fileName, contentBytes = contentBytes),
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
        val voucherBalances = linkedMapOf<String, Long>()
        for (l in ledger.lines) {
            val delta = Math.subtractExact(l.debitKrw, l.creditKrw)
            voucherBalances[l.voucherNo] = Math.addExact(voucherBalances[l.voucherNo] ?: 0L, delta)
        }
        val unbalancedVouchers = voucherBalances.filterValues { it != 0L }
        if (unbalancedVouchers.isNotEmpty()) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_UNBALANCED_VOUCHER",
                "Every voucher in source doc must independently balance to ₩0; unbalanced=$unbalancedVouchers",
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

        val normalizedDtos = ledger.lines.map { toLegDto(it) }
        val voucherCount = ledger.lines.map { it.voucherNo }.distinct().size
        val caseId = UUID.randomUUID()
        val sourceSha = CanonicalJson.sha256Tagged(contentBytes)
        val linesJson = serializeLegDtos(normalizedDtos)

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityId.value)
                conn.prepareStatement(
                    """
                    INSERT INTO web_workbench.shadow_workflow_case (
                        case_id, entity_id, workflow_code, source_format, source_file_name, source_sha256,
                        stage, lane5a_mode, staff_ai_enabled, daily_double_approval_enabled,
                        total_debit_krw, total_credit_krw, voucher_count, normalized_lines_json,
                        created_at_utc, updated_at_utc
                    ) VALUES (?,?,?,?,?,?,?,?,FALSE,FALSE,?,?,?,?::jsonb,?,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, caseId)
                    ps.setString(2, entityId.value)
                    ps.setString(3, Firm1ShadowScopeConfig.P2P_SHADOW_WORKFLOW_CODE)
                    ps.setString(4, format.name)
                    ps.setString(5, CanonicalJson.normalizeNfc(fileName).trim())
                    ps.setString(6, sourceSha)
                    ps.setString(7, WorkbenchStage.SOURCE_DOC.name)
                    ps.setString(8, Firm1ShadowScopeConfig.LANE5A_SIMULATED_ONLY)
                    ps.setLong(9, totalDebit)
                    ps.setLong(10, totalCredit)
                    ps.setInt(11, voucherCount)
                    ps.setString(12, linesJson)
                    ps.setTimestamp(13, Timestamp.from(nowUtc))
                    ps.setTimestamp(14, Timestamp.from(nowUtc))
                    ps.executeUpdate()
                }
                insertStageAudit(
                    conn = conn,
                    caseId = caseId,
                    entityId = entityId.value,
                    stage = WorkbenchStage.SOURCE_DOC,
                    actorLabel = actorLabel,
                    detail = mapOf("source_file" to fileName, "voucher_count" to voucherCount, "total_debit_krw" to totalDebit),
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
     */
    fun stage2GenerateDraft(
        caseId: UUID,
        requestLane5aLiveAutoPost: Boolean = false,
        actorLabel: String = "operator:acct_mgr",
        nowUtc: Instant = Instant.now(),
    ): ShadowWorkflowCaseView {
        guardScope {
            Bt05ShadowScopeGate.assertLane5aSimulatedOnly(scopeConfig, requestLane5aLiveAutoPost)
        }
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

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                OnboardingDatabaseBootstrap.setLocalEntityContext(conn, existing.entityId)
                val updated = conn.prepareStatement(
                    """
                    UPDATE web_workbench.shadow_workflow_case
                    SET stage = ?, draft_json = ?::jsonb, updated_at_utc = ?
                    WHERE case_id = ? AND entity_id = ? AND stage = 'SOURCE_DOC' AND signed_b1_ref IS NULL AND signed_t3_ref IS NULL
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, WorkbenchStage.DRAFT_READY.name)
                    ps.setString(2, draftJson)
                    ps.setTimestamp(3, Timestamp.from(nowUtc))
                    ps.setObject(4, caseId)
                    ps.setString(5, existing.entityId)
                    ps.executeUpdate()
                }
                if (updated != 1) {
                    throw WebWorkbenchError(
                        "ERR_WORKBENCH_STAGE_ORDER",
                        "Case '$caseId' is no longer in unsigned SOURCE_DOC stage",
                        409,
                    )
                }
                insertStageAudit(
                    conn = conn,
                    caseId = caseId,
                    entityId = existing.entityId,
                    stage = WorkbenchStage.DRAFT_READY,
                    actorLabel = actorLabel,
                    detail = mapOf("lane5a_mode" to Firm1ShadowScopeConfig.LANE5A_SIMULATED_ONLY, "leg_count" to draftLegs.size),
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
     * Stage 3: Incumbent ERP Diff (`BT-03` primary shadow label source; surfaces diffs/exceptions only).
     */
    fun stage3ComputeIncumbentDiff(
        caseId: UUID,
        incumbentErpCsvBytes: ByteArray,
        incumbentFileName: String = "incumbent_erp_posting.csv",
        actorLabel: String = "operator:acct_mgr",
        nowUtc: Instant = Instant.now(),
    ): ShadowWorkflowCaseView {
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
        val incumbentScrubbed = guardScope {
            Sw00LocalPiiScrubber.scrubOffline(
                descriptor = Sw00IntakeDescriptor(fileName = incumbentFileName, contentBytes = incumbentErpCsvBytes),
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

        val osByKey = linkedMapOf<Triple<String, String, String>, Long>()
        for (l in existing.draftLegs) {
            val k = Triple(l.voucherNo, l.accountCode, l.counterpartyCode)
            osByKey[k] = Math.addExact(osByKey[k] ?: 0L, l.signedAmountKrw)
        }
        val incByKey = linkedMapOf<Triple<String, String, String>, Long>()
        for (l in incumbentLedger.lines) {
            val k = Triple(l.voucherNo, l.accountCode, l.counterpartyCode)
            incByKey[k] = Math.addExact(incByKey[k] ?: 0L, Math.subtractExact(l.debitKrw, l.creditKrw))
        }

        val allKeys = (osByKey.keys + incByKey.keys).sortedWith(
            compareBy<Triple<String, String, String>> { it.first }.thenBy { it.second }.thenBy { it.third },
        )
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
                    voucherNo = k.first,
                    accountCode = k.second,
                    counterpartyCode = k.third,
                    osNetKrw = osAmt,
                    incumbentNetKrw = incAmt,
                    deltaKrw = delta,
                    status = status,
                ),
            )
        }

        val diffJson = serializeDiffDtos(diffs)
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                OnboardingDatabaseBootstrap.setLocalEntityContext(conn, existing.entityId)
                val updated = conn.prepareStatement(
                    """
                    UPDATE web_workbench.shadow_workflow_case
                    SET stage = ?, diff_json = ?::jsonb, diff_exception_count = ?, updated_at_utc = ?
                    WHERE case_id = ? AND entity_id = ? AND stage IN ('DRAFT_READY', 'DIFF_READY') AND signed_b1_ref IS NULL AND signed_t3_ref IS NULL
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, WorkbenchStage.DIFF_READY.name)
                    ps.setString(2, diffJson)
                    ps.setInt(3, exceptionCount)
                    ps.setTimestamp(4, Timestamp.from(nowUtc))
                    ps.setObject(5, caseId)
                    ps.setString(6, existing.entityId)
                    ps.executeUpdate()
                }
                if (updated != 1) {
                    throw WebWorkbenchError(
                        "ERR_WORKBENCH_STAGE_ORDER",
                        "Case '$caseId' is no longer in unsigned DRAFT_READY/DIFF_READY stage",
                        409,
                    )
                }
                insertStageAudit(
                    conn = conn,
                    caseId = caseId,
                    entityId = existing.entityId,
                    stage = WorkbenchStage.DIFF_READY,
                    actorLabel = actorLabel,
                    detail = mapOf("diff_row_count" to diffs.size, "exception_count" to exceptionCount),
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
     * Stage 4: Operator Diff/Exception Review (`BT-03` — zero daily double approval).
     * Atomically enforces single-commit CAS (`WHERE stage = 'DIFF_READY'`) and commits the signed sample
     * through `:core-layer0` `WriteGate.submitWithTx` (`BL-02`). Only `ACCEPT_OS_DRAFT` posts statutory
     * GL legs into `public.ledger_leg`; `FLAG_EXCEPTION` and `ACCEPT_INCUMBENT_OVERRIDE` emit zero OS draft legs.
     */
    fun stage4SubmitReviewerDecision(
        caseId: UUID,
        reviewerActor: ActorRef,
        decision: ReviewerDecisionKind,
        rationaleNote: String,
        requestDailyDoubleApproval: Boolean = false,
        nowUtc: Instant = Instant.now(),
    ): ShadowWorkflowCaseView {
        guardScope {
            Bt05ShadowScopeGate.assertNoDailyDoubleApproval(scopeConfig, requestDailyDoubleApproval)
        }
        if (reviewerActor.actorKind != ActorKind.HUMAN ||
            reviewerActor.seatId.isNullOrBlank() ||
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

        val existing = loadCaseOrThrow(caseId)
        if (existing.stage != WorkbenchStage.DIFF_READY || existing.signedB1Ref != null || existing.signedT3Ref != null) {
            throw WebWorkbenchError("ERR_WORKBENCH_STAGE_ORDER", "Case must reach unsigned DIFF_READY before reviewer decision", 409)
        }

        val parsedDates = existing.draftLegs.map { LocalDate.parse(it.postingDate) }
        val distinctPeriods = parsedDates.map { it.format(periodFmt) }.distinct().sorted()
        if (distinctPeriods.size != 1) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_MULTI_PERIOD_UPLOAD",
                "Case draft legs must belong to a single attributed period; found $distinctPeriods",
                422,
            )
        }
        val firstDate = parsedDates.first()
        val period = PeriodId(distinctPeriods.single())

        val (eventStatus, legs) = when (decision) {
            ReviewerDecisionKind.ACCEPT_OS_DRAFT -> "POSTED" to existing.draftLegs.map { l ->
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
            ReviewerDecisionKind.FLAG_EXCEPTION -> "EXCEPTION_FLAGGED" to emptyList()
            ReviewerDecisionKind.ACCEPT_INCUMBENT_OVERRIDE -> "INCUMBENT_OVERRIDE_RECORDED" to emptyList()
        }

        val normalizedRationale = CanonicalJson.normalizeNfc(rationaleNote.ifBlank { "BT-03 diff review signed" })
        val payloadMap = linkedMapOf<String, Any?>(
            "case_id" to existing.caseId.toString(),
            "source_sha256_hex" to existing.sourceSha256.removePrefix("sha256:"),
            "reviewer_note_sha256_hex" to CanonicalJson.sha256Tagged(normalizedRationale).removePrefix("sha256:"),
            "workflow_code" to existing.workflowCode,
            "lane5a_mode" to existing.lane5aMode,
            "bt03_diff_review_mode" to "DIFF_AND_EXCEPTION_ONLY",
            "diff_exception_count" to existing.diffExceptionCount,
            "reviewer_decision" to decision.name,
            "total_debit_krw" to existing.totalDebitKrw,
            "total_credit_krw" to existing.totalCreditKrw,
            "statutory_legs_posted" to legs.size,
        )
        if (decision == ReviewerDecisionKind.ACCEPT_INCUMBENT_OVERRIDE) {
            payloadMap["override_statutory_posting"] = "INCUMBENT_ERP_AUTHORITATIVE_NO_OS_LEGS"
        }

        val submitResult = writeGate.submitWithTx(
            SubmitBundle(
                entityId = EntityId(existing.entityId),
                actor = reviewerActor,
                packId = "vendor.onboarding.v1",
                moduleId = "P2P_AP_VOUCHER_SHADOW",
                recordType = "fin.p2p_shadow_signed_sample",
                occurredOn = firstDate,
                attributedPeriod = period,
                bookId = "STATUTORY",
                compartmentId = "FINANCE",
                status = eventStatus,
                payload = payloadMap,
                legs = legs,
                taint = TaintEnvelope(origin = OriginTaint.INTERNAL_TRUSTED, verified = true),
                originSurface = OriginSurface.APPROVAL_DESK_R5,
                uiLaneLabel = "5C",
                nowUtc = nowUtc,
            ),
        ) { tx, eventId ->
            val t3Ref = tx.queryReadOnly(
                sql = "SELECT authority_act_id FROM public.event WHERE entity_id = ? AND attributed_period = ? AND event_id = ?",
                binder = { ps ->
                    ps.setString(1, existing.entityId)
                    ps.setString(2, period.value)
                    ps.setObject(3, eventId)
                },
                mapper = { rs -> if (rs.next()) rs.getObject(1) as UUID else null },
            ) ?: throw WebWorkbenchError("ERR_WORKBENCH_COMMIT_MISSING_EVENT", "WriteGate did not emit committed B1 event", 500)

            val exec = tx.moduleExecutor()
            val updated = exec.executeModuleOwnedWrite(
                allowedSchema = WebWorkbenchModule.SCHEMA_NAME,
                sql = """
                    UPDATE web_workbench.shadow_workflow_case
                    SET stage = ?, reviewer_seat_id = ?, reviewer_decision = ?, reviewer_note = ?,
                        signed_t3_ref = ?, signed_b1_ref = ?, updated_at_utc = ?
                    WHERE case_id = ? AND entity_id = ? AND stage = 'DIFF_READY' AND signed_b1_ref IS NULL AND signed_t3_ref IS NULL
                """.trimIndent(),
                binder = { ps ->
                    ps.setString(1, WorkbenchStage.REVIEWER_SIGNED.name)
                    ps.setString(2, reviewerActor.seatId)
                    ps.setString(3, decision.name)
                    ps.setString(4, CanonicalJson.normalizeNfc(rationaleNote))
                    ps.setObject(5, t3Ref)
                    ps.setObject(6, eventId)
                    ps.setTimestamp(7, Timestamp.from(nowUtc))
                    ps.setObject(8, caseId)
                    ps.setString(9, existing.entityId)
                },
            )
            if (updated != 1) {
                throw WebWorkbenchError(
                    "ERR_WORKBENCH_STAGE_ORDER",
                    "Case '$caseId' is no longer in DIFF_READY (concurrent review conflict)",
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
                    ps.setString(3, existing.entityId)
                    ps.setString(4, WorkbenchStage.REVIEWER_SIGNED.name)
                    ps.setString(5, "${reviewerActor.actorId}:${reviewerActor.seatId}")
                    ps.setString(
                        6,
                        CanonicalJson.serialize(
                            mapOf(
                                "decision" to decision.name,
                                "statutory_legs_posted" to legs.size,
                                "signed_t3_ref" to t3Ref.toString(),
                                "signed_b1_ref" to eventId.toString(),
                            ),
                        ),
                    )
                    ps.setTimestamp(7, Timestamp.from(nowUtc))
                },
            )
        }

        if (submitResult.eventId == null) {
            throw WebWorkbenchError("ERR_WORKBENCH_COMMIT_MISSING_EVENT", "WriteGate did not emit committed B1 event", 500)
        }
        return loadCaseOrThrow(caseId)
    }

    /**
     * Stage 5: Exports real zero-PII `SW01` bundle under `l0_auditor_readonly` and runs offline `Sw01OfflineVerifier`.
     * Derives `fiscalYear` dynamically from the case's `postingDate.year` when not explicitly specified (`MN-01`).
     */
    fun stage5VerifySw01Receipt(
        caseId: UUID,
        fiscalYear: Int? = null,
        actorLabel: String = "auditor:sw01_offline",
        nowUtc: Instant = Instant.now(),
    ): Pair<ShadowWorkflowCaseView, Sw01VerificationReport> {
        val existing = loadCaseOrThrow(caseId)
        if (existing.signedT3Ref == null ||
            existing.signedB1Ref == null ||
            existing.stage !in setOf(WorkbenchStage.REVIEWER_SIGNED, WorkbenchStage.SW01_VERIFIED)
        ) {
            throw WebWorkbenchError("ERR_WORKBENCH_STAGE_ORDER", "Reviewer must sign sample before SW01 verification", 409)
        }
        val resolvedFiscalYear = fiscalYear
            ?: existing.draftLegs.firstOrNull()?.let { LocalDate.parse(it.postingDate).year }
            ?: existing.normalizedLines.firstOrNull()?.let { LocalDate.parse(it.postingDate).year }
            ?: throw WebWorkbenchError("ERR_WORKBENCH_MISSING_POSTING_DATE", "Cannot derive fiscal year from case '$caseId'", 422)

        val entityId = EntityId(existing.entityId)
        writeGate.sealStatutoryKeyState(entityId)

        val bundleDir = sw01ArtifactRoot.resolve("sw01_${caseId}_${nowUtc.toEpochMilli()}")
        Files.createDirectories(bundleDir)

        CpaAuditSchemaBootstrap.createAuditorReadOnlyPool(cpaCfg, poolName = "wb-sw01-auditor", maxPoolSize = 2).use { audPool ->
            audPool.connection.use { aConn ->
                Sw01BundleExporter.exportBundle(
                    auditorConn = aConn,
                    entityId = entityId,
                    fiscalYear = resolvedFiscalYear,
                    outputDir = bundleDir,
                )
            }
        }

        val report = Sw01OfflineVerifier.verifyBundle(bundleDir)
        val receiptJson = CanonicalJson.serialize(report.toCanonicalMap())

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                OnboardingDatabaseBootstrap.setLocalEntityContext(conn, existing.entityId)
                val updated = conn.prepareStatement(
                    """
                    UPDATE web_workbench.shadow_workflow_case
                    SET stage = ?, sw01_verdict = ?, sw01_manifest_sha256 = ?,
                        sw01_checks_passed = ?, sw01_checks_total = ?,
                        sw01_receipt_json = ?::jsonb, updated_at_utc = ?
                    WHERE case_id = ? AND entity_id = ? AND stage IN ('REVIEWER_SIGNED', 'SW01_VERIFIED') AND signed_b1_ref IS NOT NULL AND signed_t3_ref IS NOT NULL
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, WorkbenchStage.SW01_VERIFIED.name)
                    ps.setString(2, report.verdict)
                    ps.setString(3, report.manifestSha256)
                    ps.setInt(4, report.checksPassed)
                    ps.setInt(5, report.checksTotal)
                    ps.setString(6, receiptJson)
                    ps.setTimestamp(7, Timestamp.from(nowUtc))
                    ps.setObject(8, caseId)
                    ps.setString(9, existing.entityId)
                    ps.executeUpdate()
                }
                if (updated != 1) {
                    throw WebWorkbenchError(
                        "ERR_WORKBENCH_STAGE_ORDER",
                        "Case '$caseId' must remain in signed REVIEWER_SIGNED/SW01_VERIFIED stage for SW01 verification",
                        409,
                    )
                }
                insertStageAudit(
                    conn = conn,
                    caseId = caseId,
                    entityId = existing.entityId,
                    stage = WorkbenchStage.SW01_VERIFIED,
                    actorLabel = actorLabel,
                    detail = mapOf(
                        "verdict" to report.verdict,
                        "checks_passed" to report.checksPassed,
                        "checks_total" to report.checksTotal,
                        "manifest_sha256" to report.manifestSha256,
                    ),
                    nowUtc = nowUtc,
                )
                conn.commit()
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
        return loadCaseOrThrow(caseId) to report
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
                           reviewer_seat_id, reviewer_decision, reviewer_note,
                           signed_t3_ref, signed_b1_ref,
                           sw01_verdict, sw01_manifest_sha256, sw01_checks_passed, sw01_checks_total,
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
                           reviewer_seat_id, reviewer_decision, reviewer_note,
                           signed_t3_ref, signed_b1_ref,
                           sw01_verdict, sw01_manifest_sha256, sw01_checks_passed, sw01_checks_total,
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

    private fun readCaseRow(rs: java.sql.ResultSet): ShadowWorkflowCaseView {
        val normJson = rs.getString("normalized_lines_json")
        val draftJson = rs.getString("draft_json")
        val diffJson = rs.getString("diff_json")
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
            reviewerSeatId = rs.getString("reviewer_seat_id"),
            reviewerDecision = rs.getString("reviewer_decision")?.let { ReviewerDecisionKind.valueOf(it) },
            reviewerNote = rs.getString("reviewer_note"),
            signedT3Ref = rs.getObject("signed_t3_ref") as? UUID,
            signedB1Ref = rs.getObject("signed_b1_ref") as? UUID,
            sw01Verdict = rs.getString("sw01_verdict"),
            sw01ManifestSha256 = rs.getString("sw01_manifest_sha256"),
            sw01ChecksPassed = rs.getObject("sw01_checks_passed")?.let { (it as Number).toInt() },
            sw01ChecksTotal = rs.getObject("sw01_checks_total")?.let { (it as Number).toInt() },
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

    private fun deserializeLegDtos(json: String): List<DraftVoucherLegDto> {
        val arr = CanonicalJson.mapper.readTree(json)
        val out = ArrayList<DraftVoucherLegDto>(arr.size())
        for (i in 0 until arr.size()) {
            val n = arr[i]
            out.add(
                DraftVoucherLegDto(
                    voucherNo = n.path("voucher_no").asText(),
                    postingDate = n.path("posting_date").asText(),
                    accountCode = n.path("account_code").asText(),
                    accountName = n.path("account_name").asText(),
                    counterpartyCode = n.path("counterparty_code").asText(),
                    signedAmountKrw = n.path("signed_amount_krw").asLong(),
                    debitKrw = n.path("debit_krw").asLong(),
                    creditKrw = n.path("credit_krw").asLong(),
                    memo = n.path("memo").asText(),
                ),
            )
        }
        return out
    }

    private fun serializeDiffDtos(diffs: List<IncumbentDiffRowDto>): String = CanonicalJson.serialize(
        diffs.map { d ->
            linkedMapOf(
                "voucher_no" to d.voucherNo,
                "account_code" to d.accountCode,
                "counterparty_code" to d.counterpartyCode,
                "os_net_krw" to d.osNetKrw,
                "incumbent_net_krw" to d.incumbentNetKrw,
                "delta_krw" to d.deltaKrw,
                "status" to d.status,
            )
        },
    )

    private fun deserializeDiffDtos(json: String): List<IncumbentDiffRowDto> {
        val arr = CanonicalJson.mapper.readTree(json)
        val out = ArrayList<IncumbentDiffRowDto>(arr.size())
        for (i in 0 until arr.size()) {
            val n = arr[i]
            out.add(
                IncumbentDiffRowDto(
                    voucherNo = n.path("voucher_no").asText(),
                    accountCode = n.path("account_code").asText(),
                    counterpartyCode = n.path("counterparty_code").asText(),
                    osNetKrw = n.path("os_net_krw").asLong(),
                    incumbentNetKrw = n.path("incumbent_net_krw").asLong(),
                    deltaKrw = n.path("delta_krw").asLong(),
                    status = n.path("status").asText(),
                ),
            )
        }
        return out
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
        fun formatAbsKrw(amount: Long): String = "₩%,d".format(abs(amount))
    }
}
