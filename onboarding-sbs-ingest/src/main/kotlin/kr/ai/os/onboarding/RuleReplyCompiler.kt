package kr.ai.os.onboarding

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.core.WriteGate
import java.sql.Timestamp
import java.time.Instant
import java.util.Locale
import java.util.UUID

enum class RuleReplyActionKind {
    RECLASSIFY_ACCOUNT,
    NORMALIZE_COUNTERPARTY,
    ASSIGN_COST_CENTER,
    SET_EVIDENCE_TYPE,
    SPLIT_GROSS_TO_NET_AND_VAT_10PCT,
}

data class RuleReplyPredicate(
    val accountCodeEquals: String? = null,
    val counterpartyEquals: String? = null,
    val memoContains: String? = null,
    val evidenceTypeEquals: String? = null,
) {
    init {
        if (accountCodeEquals.isNullOrBlank() &&
            counterpartyEquals.isNullOrBlank() &&
            memoContains.isNullOrBlank() &&
            evidenceTypeEquals.isNullOrBlank()
        ) {
            throw OnboardingError(
                "ERR_RULE_REPLY_EMPTY_PREDICATE",
                "Ratified rule-discovery reply requires at least one non-blank predicate field",
            )
        }
    }

    // G3-M05 & G4-M04(c): NFC-normalize and Locale.ROOT-lowercase predicate strings identically across
    // matches() and canonicalSignature() so Unicode case-folding quirks ("ß" vs "SS") never yield identical
    // programSha256 with divergent runtime matching!
    private val normAccountCode: String? = accountCodeEquals?.let { CanonicalJson.normalizeNfc(it) }
    private val normCounterparty: String? = counterpartyEquals?.let { CanonicalJson.normalizeNfc(it) }
    private val normMemoFolded: String? = memoContains?.let { foldPredicateCase(it) }
    private val normEvidenceFolded: String? = evidenceTypeEquals?.let { foldPredicateCase(it) }

    fun matches(line: NormalizedJournalLine): Boolean {
        if (!normAccountCode.isNullOrBlank() && CanonicalJson.normalizeNfc(line.accountCode) != normAccountCode) return false
        if (!normCounterparty.isNullOrBlank() && CanonicalJson.normalizeNfc(line.counterpartyCode) != normCounterparty) return false
        if (!normMemoFolded.isNullOrBlank() && !foldPredicateCase(line.memo).contains(normMemoFolded)) return false
        if (!normEvidenceFolded.isNullOrBlank() && foldPredicateCase(line.evidenceType) != normEvidenceFolded) return false
        return true
    }

    fun canonicalSignature(): String = CanonicalJson.serialize(
        linkedMapOf(
            "account_code_equals" to (normAccountCode ?: ""),
            "counterparty_equals" to (normCounterparty ?: ""),
            "memo_contains" to (normMemoFolded ?: ""),
            "evidence_type_equals" to (normEvidenceFolded ?: ""),
        ),
    )

    companion object {
        private fun foldPredicateCase(s: String): String = CanonicalJson.normalizeNfc(s).lowercase(Locale.ROOT)
    }
}

data class RatifiedRuleReply(
    val ruleId: String,
    val predicate: RuleReplyPredicate,
    val actionKind: RuleReplyActionKind,
    val targetAccountCode: String? = null,
    val targetAccountName: String? = null,
    val targetCounterpartyCode: String? = null,
    val targetCostCenter: String? = null,
    val targetEvidenceType: String? = null,
    // G4-M04(b): Null defaults direction-aware (debit -> 13500 부가세대급금, credit -> 25500 부가세예수금).
    val vatAccountCode: String? = null,
    val vatAccountName: String? = null,
    val ratifiedBySeatId: String,
    val ratifiedAtUtc: Instant,
    val managerReplyNoteKo: String,
)

data class CompiledRuleReplyProgram(
    val entityId: EntityId,
    val ratifiedBySeatId: String,
    val ratifiedAtUtc: Instant,
    val rules: List<RatifiedRuleReply>,
    val programSha256: String,
)

data class TransformedVoucherRecord(
    val voucherNo: String,
    val appliedRuleIds: List<String>,
    val lines: List<NormalizedJournalLine>,
    val debitKrw: Long,
    val creditKrw: Long,
    val beforeSha256: String,
    val afterSha256: String,
)

data class RuleReplyBatchTransformResult(
    val compilationId: UUID,
    val entityId: EntityId,
    val runKey: String,
    val program: CompiledRuleReplyProgram,
    val totalVoucherCount: Int,
    val matchedVoucherCount: Int,
    val transformedVoucherCount: Int,
    val transformedVouchers: List<TransformedVoucherRecord>,
    val allOutputLines: List<NormalizedJournalLine>,
    val totalDebitKrw: Long,
    val totalCreditKrw: Long,
    val trialBalanceDriftKrw: Long,
)

/**
 * Seam 1 closure: compiles ratified accounting-manager (`회계팀장`) rule-discovery replies into deterministic
 * Room-1 batch transforms across 100% of matching vouchers (eliminating the silent Tier-1 skip seam),
 * enforcing exact integer `₩0` per-voucher and batch conservation with atomic PG18 commit/rollback.
 */
object RuleReplyCompiler {
    private val AI_SEAT_PREFIX_REGEX = Regex("""^(AI_|AGENT_)""", RegexOption.IGNORE_CASE)

    fun compile(
        entityId: EntityId,
        replies: List<RatifiedRuleReply>,
    ): CompiledRuleReplyProgram {
        if (replies.isEmpty()) {
            throw OnboardingError("ERR_RULE_REPLY_EMPTY_LIST", "At least one ratified rule reply is required")
        }
        val seenRuleIds = linkedSetOf<String>()
        val seenPredicateTarget = linkedMapOf<Pair<String, RuleReplyActionKind>, String>()
        val ratifiedSeat = replies.first().ratifiedBySeatId.trim()
        val ratifiedAt = replies.maxOf { it.ratifiedAtUtc }

        for (r in replies) {
            val rid = CanonicalJson.normalizeNfc(r.ruleId).trim()
            if (rid.isEmpty()) {
                throw OnboardingError("ERR_RULE_REPLY_INVALID_ID", "Rule reply ruleId must not be blank")
            }
            if (!seenRuleIds.add(rid)) {
                throw OnboardingError("ERR_RULE_REPLY_DUPLICATE_ID", "Duplicate ratified ruleId '$rid'")
            }
            val seat = CanonicalJson.normalizeNfc(r.ratifiedBySeatId).trim()
            if (seat.isEmpty()) {
                throw OnboardingError("ERR_RULE_REPLY_UNRATIFIED", "Rule '$rid' missing ratifiedBySeatId")
            }
            if (AI_SEAT_PREFIX_REGEX.containsMatchIn(seat)) {
                throw OnboardingError("ERR_AGENT_NO_JEONGYEOL", "AI/AGENT seat '$seat' cannot ratify accounting rule replies")
            }
            if (r.managerReplyNoteKo.isBlank()) {
                throw OnboardingError("ERR_RULE_REPLY_MISSING_RATIONALE", "Rule '$rid' missing accounting-manager reply note")
            }

            when (r.actionKind) {
                RuleReplyActionKind.RECLASSIFY_ACCOUNT -> {
                    if (r.targetAccountCode.isNullOrBlank()) {
                        throw OnboardingError("ERR_RULE_REPLY_MISSING_TARGET", "RECLASSIFY_ACCOUNT requires targetAccountCode ($rid)")
                    }
                }
                RuleReplyActionKind.NORMALIZE_COUNTERPARTY -> {
                    if (r.targetCounterpartyCode.isNullOrBlank()) {
                        throw OnboardingError("ERR_RULE_REPLY_MISSING_TARGET", "NORMALIZE_COUNTERPARTY requires targetCounterpartyCode ($rid)")
                    }
                }
                RuleReplyActionKind.ASSIGN_COST_CENTER -> {
                    if (r.targetCostCenter.isNullOrBlank()) {
                        throw OnboardingError("ERR_RULE_REPLY_MISSING_TARGET", "ASSIGN_COST_CENTER requires targetCostCenter ($rid)")
                    }
                }
                RuleReplyActionKind.SET_EVIDENCE_TYPE -> {
                    if (r.targetEvidenceType.isNullOrBlank()) {
                        throw OnboardingError("ERR_RULE_REPLY_MISSING_TARGET", "SET_EVIDENCE_TYPE requires targetEvidenceType ($rid)")
                    }
                }
                RuleReplyActionKind.SPLIT_GROSS_TO_NET_AND_VAT_10PCT -> {
                    if (r.vatAccountCode != null && r.vatAccountCode.isBlank()) {
                        throw OnboardingError("ERR_RULE_REPLY_MISSING_TARGET", "SPLIT_GROSS_TO_NET_AND_VAT_10PCT requires non-blank vatAccountCode ($rid)")
                    }
                }
            }

            val conflictKey = r.predicate.canonicalSignature() to r.actionKind
            val prevRuleId = seenPredicateTarget.putIfAbsent(conflictKey, rid)
            if (prevRuleId != null) {
                throw OnboardingError(
                    "ERR_RULE_REPLY_CONFLICT",
                    "Conflicting rules '$prevRuleId' and '$rid' target the same predicate and action ${r.actionKind}",
                )
            }
        }

        val canonicalRules = replies.map { r ->
            linkedMapOf(
                "rule_id" to r.ruleId,
                "predicate" to r.predicate.canonicalSignature(),
                "action_kind" to r.actionKind.name,
                "target_account_code" to (r.targetAccountCode ?: ""),
                // CG4 Major #9: Include target/VAT account names & manager rationale in canonical program digest.
                "target_account_name" to (r.targetAccountName ?: ""),
                "target_counterparty_code" to (r.targetCounterpartyCode ?: ""),
                "target_cost_center" to (r.targetCostCenter ?: ""),
                "target_evidence_type" to (r.targetEvidenceType ?: ""),
                "vat_account_code" to (r.vatAccountCode ?: ""),
                "vat_account_name" to (r.vatAccountName ?: ""),
                "ratified_by_seat_id" to r.ratifiedBySeatId,
                "ratified_at_utc" to r.ratifiedAtUtc.toString(),
                "manager_reply_note_ko" to r.managerReplyNoteKo,
            )
        }
        val programSha = CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                linkedMapOf(
                    "entity_id" to entityId.value,
                    "ratified_by_seat_id" to ratifiedSeat,
                    "rules" to canonicalRules,
                ),
            ),
        )
        return CompiledRuleReplyProgram(
            entityId = entityId,
            ratifiedBySeatId = ratifiedSeat,
            ratifiedAtUtc = ratifiedAt,
            rules = replies.toList(),
            programSha256 = programSha,
        )
    }

    /**
     * Applies compiled rule replies deterministically across ALL matching vouchers in a single batch.
     * Enforces strict `₩0` balance conservation on every transformed and untouched voucher.
     */
    fun applyBatchDeterministic(
        program: CompiledRuleReplyProgram,
        runKey: String,
        inputLines: List<NormalizedJournalLine>,
        compilationId: UUID = UUID.randomUUID(),
    ): RuleReplyBatchTransformResult {
        if (runKey.isBlank()) {
            throw OnboardingError("ERR_RULE_REPLY_INVALID_RUN_KEY", "runKey must not be blank")
        }
        // CG4 Major #8(a): Group vouchers by (postingDate, voucherNo) so daily-resetting ERP voucher numbers
        // (e.g., `0001` on 2026-11-01 and `0001` on 2026-11-02) are never merged into one voucher.
        val voucherDatesByNo = inputLines.groupBy { it.voucherNo }.mapValues { (_, ls) -> ls.map { it.postingDate }.toSet() }
        val byVoucher = inputLines.groupBy { it.postingDate to it.voucherNo }
        val transformedVouchers = mutableListOf<TransformedVoucherRecord>()
        val outputLines = ArrayList<NormalizedJournalLine>(inputLines.size)

        var totalDebit = 0L
        var totalCredit = 0L

        for ((voucherKey, vLines) in byVoucher) {
            val (postingDate, rawVoucherNo) = voucherKey
            val voucherNo = if ((voucherDatesByNo[rawVoucherNo]?.size ?: 0) > 1) {
                "$postingDate:$rawVoucherNo"
            } else {
                rawVoucherNo
            }
            val origDr = vLines.fold(0L) { acc, l -> addExactKrw(acc, l.debitKrw, "ruleReply.origDr@$voucherNo") }
            val origCr = vLines.fold(0L) { acc, l -> addExactKrw(acc, l.creditKrw, "ruleReply.origCr@$voucherNo") }
            if (origDr != origCr) {
                throw OnboardingError(
                    "ERR_RULE_REPLY_CONSERVATION_BROKEN",
                    "Input voucher '$voucherNo' is already unbalanced (debit=$origDr credit=$origCr)",
                )
            }

            val appliedIds = linkedSetOf<String>()
            val nextLines = mutableListOf<NormalizedJournalLine>()
            // G3-M05 & G4-M04(a): Detect pre-existing OR dynamically in-batch reclassified VAT legs cleanly.
            fun isVatAccount(code: String, name: String): Boolean {
                val cls = KoreanAccountClassifier.classify(code, name)
                val trimmedCode = code.trim()
                return cls == CanonicalKoreanAccountClass.VAT_INPUT ||
                    cls == CanonicalKoreanAccountClass.VAT_OUTPUT ||
                    trimmedCode in setOf("13500", "1350", "25500", "2550")
            }
            fun isVatInputAccount(code: String, name: String): Boolean {
                val cls = KoreanAccountClassifier.classify(code, name)
                val trimmedCode = code.trim()
                return cls == CanonicalKoreanAccountClass.VAT_INPUT || trimmedCode in setOf("13500", "1350")
            }
            fun isVatOutputAccount(code: String, name: String): Boolean {
                val cls = KoreanAccountClassifier.classify(code, name)
                val trimmedCode = code.trim()
                return cls == CanonicalKoreanAccountClass.VAT_OUTPUT || trimmedCode in setOf("25500", "2550")
            }
            val voucherInitiallyHadVatLeg = vLines.any { isVatAccount(it.accountCode, it.accountName) }
            var voucherDidSplitVat = false

            for (origLine in vLines) {
                var cur = origLine
                var splitEmittedVat: NormalizedJournalLine? = null
                for (rule in program.rules) {
                    if (!rule.predicate.matches(cur)) continue
                    appliedIds.add(rule.ruleId)
                    when (rule.actionKind) {
                        RuleReplyActionKind.RECLASSIFY_ACCOUNT -> {
                            val newCode = rule.targetAccountCode!!
                            val newName = rule.targetAccountName?.ifBlank { newCode } ?: newCode
                            if (voucherDidSplitVat && isVatAccount(newCode, newName)) {
                                throw OnboardingError(
                                    "ERR_RULE_REPLY_CANNOT_SPLIT_LINE",
                                    "Voucher '$voucherNo' already split VAT in this batch; refusing in-batch reclassification to VAT account '$newCode' (rule=${rule.ruleId})",
                                )
                            }
                            cur = cur.copy(
                                accountCode = newCode,
                                accountName = newName,
                            )
                        }
                        RuleReplyActionKind.NORMALIZE_COUNTERPARTY -> {
                            cur = cur.copy(counterpartyCode = rule.targetCounterpartyCode!!)
                        }
                        RuleReplyActionKind.ASSIGN_COST_CENTER -> {
                            cur = cur.copy(costCenter = rule.targetCostCenter!!)
                        }
                        RuleReplyActionKind.SET_EVIDENCE_TYPE -> {
                            cur = cur.copy(evidenceType = rule.targetEvidenceType!!)
                        }
                        RuleReplyActionKind.SPLIT_GROSS_TO_NET_AND_VAT_10PCT -> {
                            if (splitEmittedVat != null) {
                                throw OnboardingError(
                                    "ERR_RULE_REPLY_CANNOT_SPLIT_LINE",
                                    "Line in voucher '$voucherNo' was already split by an earlier rule (rule=${rule.ruleId})",
                                )
                            }
                            // G3-M05, G4-M04(a) & D4-m01: Dynamically re-check VAT legs AND voucherDidSplitVat so even
                            // a custom non-standard vatAccountCode (e.g. "99999") can NEVER split twice in one voucher!
                            val emittedHasVatLeg = nextLines.any { isVatAccount(it.accountCode, it.accountName) }
                            if (voucherInitiallyHadVatLeg ||
                                voucherDidSplitVat ||
                                emittedHasVatLeg ||
                                (cur.vatAmountKrw != null && cur.vatAmountKrw != 0L) ||
                                isVatAccount(cur.accountCode, cur.accountName)
                            ) {
                                throw OnboardingError(
                                    "ERR_RULE_REPLY_CANNOT_SPLIT_LINE",
                                    "Voucher '$voucherNo' already carries a VAT leg or nonzero vatAmountKrw=${cur.vatAmountKrw}; refusing double-VAT split (rule=${rule.ruleId})",
                                )
                            }
                            if (cur.debitKrw > 0L && cur.creditKrw == 0L) {
                                val resolvedVatCode = rule.vatAccountCode ?: "13500"
                                val resolvedVatName = rule.vatAccountName?.ifBlank { null }
                                    ?: if (resolvedVatCode == "13500") "부가세대급금" else resolvedVatCode
                                if (isVatOutputAccount(resolvedVatCode, resolvedVatName)) {
                                    throw OnboardingError(
                                        "ERR_RULE_REPLY_INVALID_VAT_DIRECTION",
                                        "Debit-side VAT split in voucher '$voucherNo' cannot post to output-VAT account '$resolvedVatCode' (rule=${rule.ruleId})",
                                    )
                                }
                                val gross = cur.debitKrw
                                val vat = gross / 11L
                                if (vat <= 0L) {
                                    throw OnboardingError(
                                        "ERR_RULE_REPLY_CANNOT_SPLIT_LINE",
                                        "Cannot split debit line with gross=$gross KRW (<11 KRW yields 0 VAT) in voucher '$voucherNo' (rule=${rule.ruleId})",
                                    )
                                }
                                val supply = subtractExactKrw(gross, vat, "ruleReply.splitDebit@$voucherNo")
                                val baseForVat = cur
                                cur = cur.copy(
                                    accountCode = rule.targetAccountCode?.ifBlank { cur.accountCode } ?: cur.accountCode,
                                    accountName = rule.targetAccountName?.ifBlank { cur.accountName } ?: cur.accountName,
                                    debitKrw = supply,
                                    supplyAmountKrw = supply,
                                    vatAmountKrw = vat,
                                )
                                // M-03 & G2-M10: Copy emitted VAT leg from `cur` and clear supplyAmountKrw + vatAmountKrw
                                // (VAT posting amount lives in debitKrw; never double line-level VAT metadata across both legs).
                                splitEmittedVat = baseForVat.copy(
                                    accountCode = resolvedVatCode,
                                    accountName = resolvedVatName,
                                    debitKrw = vat,
                                    creditKrw = 0L,
                                    supplyAmountKrw = null,
                                    vatAmountKrw = null,
                                )
                                voucherDidSplitVat = true
                            } else if (cur.creditKrw > 0L && cur.debitKrw == 0L) {
                                // G4-M04(b): Default credit-side VAT splits to output VAT (`25500 부가세예수금`) and reject input-VAT accounts!
                                val resolvedVatCode = rule.vatAccountCode ?: "25500"
                                val resolvedVatName = rule.vatAccountName?.ifBlank { null }
                                    ?: if (resolvedVatCode == "25500") "부가세예수금" else resolvedVatCode
                                if (isVatInputAccount(resolvedVatCode, resolvedVatName)) {
                                    throw OnboardingError(
                                        "ERR_RULE_REPLY_INVALID_VAT_DIRECTION",
                                        "Credit-side VAT split in voucher '$voucherNo' cannot post to input-VAT account '$resolvedVatCode' (rule=${rule.ruleId})",
                                    )
                                }
                                val gross = cur.creditKrw
                                val vat = gross / 11L
                                if (vat <= 0L) {
                                    throw OnboardingError(
                                        "ERR_RULE_REPLY_CANNOT_SPLIT_LINE",
                                        "Cannot split credit line with gross=$gross KRW (<11 KRW yields 0 VAT) in voucher '$voucherNo' (rule=${rule.ruleId})",
                                    )
                                }
                                val supply = subtractExactKrw(gross, vat, "ruleReply.splitCredit@$voucherNo")
                                val baseForVat = cur
                                cur = cur.copy(
                                    accountCode = rule.targetAccountCode?.ifBlank { cur.accountCode } ?: cur.accountCode,
                                    accountName = rule.targetAccountName?.ifBlank { cur.accountName } ?: cur.accountName,
                                    creditKrw = supply,
                                    supplyAmountKrw = supply,
                                    vatAmountKrw = vat,
                                )
                                // M-03 & G2-M10: Copy emitted VAT leg from `cur` and clear supplyAmountKrw + vatAmountKrw.
                                splitEmittedVat = baseForVat.copy(
                                    accountCode = resolvedVatCode,
                                    accountName = resolvedVatName,
                                    debitKrw = 0L,
                                    creditKrw = vat,
                                    supplyAmountKrw = null,
                                    vatAmountKrw = null,
                                )
                                voucherDidSplitVat = true
                            } else {
                                throw OnboardingError(
                                    "ERR_RULE_REPLY_CANNOT_SPLIT_LINE",
                                    "SPLIT_GROSS_TO_NET_AND_VAT_10PCT requires a strictly single-sided positive line " +
                                        "(voucher='$voucherNo', debit=${cur.debitKrw}, credit=${cur.creditKrw}, rule=${rule.ruleId})",
                                )
                            }
                        }
                    }
                }
                nextLines.add(cur)
                if (splitEmittedVat != null) {
                    // G2-M10: Sync post-split rule dimensions onto emitted VAT leg after rule loop completes.
                    nextLines.add(
                        splitEmittedVat.copy(
                            costCenter = cur.costCenter,
                            counterpartyCode = cur.counterpartyCode,
                            evidenceType = cur.evidenceType,
                        ),
                    )
                }
            }

            val nextDr = nextLines.fold(0L) { acc, l -> addExactKrw(acc, l.debitKrw, "ruleReply.nextDr@$voucherNo") }
            val nextCr = nextLines.fold(0L) { acc, l -> addExactKrw(acc, l.creditKrw, "ruleReply.nextCr@$voucherNo") }
            if (nextDr != nextCr || nextDr != origDr || nextCr != origCr) {
                throw OnboardingError(
                    "ERR_RULE_REPLY_CONSERVATION_BROKEN",
                    "Voucher '$voucherNo' violated exact ₩0 conservation after transform " +
                        "(before=$origDr/$origCr, after=$nextDr/$nextCr)",
                )
            }
            totalDebit = addExactKrw(totalDebit, nextDr, "ruleReply.totalDebit")
            totalCredit = addExactKrw(totalCredit, nextCr, "ruleReply.totalCredit")
            outputLines.addAll(nextLines)

            if (appliedIds.isNotEmpty()) {
                transformedVouchers.add(
                    TransformedVoucherRecord(
                        voucherNo = voucherNo,
                        appliedRuleIds = appliedIds.toList(),
                        lines = nextLines,
                        debitKrw = nextDr,
                        creditKrw = nextCr,
                        beforeSha256 = hashVoucherLines(vLines),
                        afterSha256 = hashVoucherLines(nextLines),
                    ),
                )
            }
        }

        val drift = subtractExactKrw(totalDebit, totalCredit, "ruleReply.batchDrift")
        if (drift != 0L) {
            throw OnboardingError(
                "ERR_RULE_REPLY_CONSERVATION_BROKEN",
                "Batch '$runKey' violated aggregate ₩0 conservation (drift=$drift)",
            )
        }

        return RuleReplyBatchTransformResult(
            compilationId = compilationId,
            entityId = program.entityId,
            runKey = runKey,
            program = program,
            totalVoucherCount = byVoucher.size,
            matchedVoucherCount = transformedVouchers.size,
            transformedVoucherCount = transformedVouchers.size,
            transformedVouchers = transformedVouchers,
            allOutputLines = outputLines,
            totalDebitKrw = totalDebit,
            totalCreditKrw = totalCredit,
            trialBalanceDriftKrw = drift,
        )
    }

    private fun hashVoucherLines(lines: List<NormalizedJournalLine>): String = CanonicalJson.sha256Tagged(
        CanonicalJson.serialize(
            lines.map { l ->
                linkedMapOf(
                    "posting_date" to l.postingDate.toString(),
                    "voucher_no" to l.voucherNo,
                    "account_code" to l.accountCode,
                    "account_name" to l.accountName,
                    "counterparty_code" to l.counterpartyCode,
                    "cost_center" to l.costCenter,
                    "evidence_type" to l.evidenceType,
                    "debit_krw" to l.debitKrw,
                    "credit_krw" to l.creditKrw,
                    "supply_amount_krw" to l.supplyAmountKrw,
                    "vat_amount_krw" to l.vatAmountKrw,
                )
            },
        ),
    )
}

class RuleReplyBatchService(
    private val writerPool: HikariDataSource,
    private val writeGate: WriteGate = WriteGate(writerPool),
) {
    /**
     * Compiles, applies across ALL matching vouchers, verifies active tenant-bound human finance seat
     * (`CG4-OB-B11`), and persists atomically in PG18 via `WriteGate`.
     * An optional `beforeCommitHook` enables deterministic crash/rollback fault injection in tests.
     */
    fun compileApplyAndPersistAtomically(
        entityId: EntityId,
        runKey: String,
        replies: List<RatifiedRuleReply>,
        inputLines: List<NormalizedJournalLine>,
        actor: ActorRef,
        nowUtc: Instant = Instant.now(),
        beforeCommitHook: ((RuleReplyBatchTransformResult) -> Unit)? = null,
    ): RuleReplyBatchTransformResult {
        val program = RuleReplyCompiler.compile(entityId, replies)
        val result = RuleReplyCompiler.applyBatchDeterministic(program, runKey, inputLines)
        val claimedSeats = (listOf(program.ratifiedBySeatId) + program.rules.map { it.ratifiedBySeatId }).distinct()

        return writeGate.withEntityChainTx(
            entityId = entityId,
            requestedNowUtc = null,
        ) { tx ->
            verifyOnboardingFinanceSeat(
                tx = tx,
                actor = actor,
                claimedSeatIds = claimedSeats,
            )
            val exec = tx.moduleExecutor()
            // CG4 Major #9: Persist all compiled action targets so audit rows can replay transforms deterministically.
            val rulesJson = CanonicalJson.serialize(
                program.rules.map { r ->
                    linkedMapOf(
                        "rule_id" to r.ruleId,
                        "action_kind" to r.actionKind.name,
                        "predicate" to r.predicate.canonicalSignature(),
                        "target_account_code" to (r.targetAccountCode ?: ""),
                        "target_account_name" to (r.targetAccountName ?: ""),
                        "target_counterparty_code" to (r.targetCounterpartyCode ?: ""),
                        "target_cost_center" to (r.targetCostCenter ?: ""),
                        "target_evidence_type" to (r.targetEvidenceType ?: ""),
                        "vat_account_code" to (r.vatAccountCode ?: ""),
                        "vat_account_name" to (r.vatAccountName ?: ""),
                        "ratified_by_seat_id" to r.ratifiedBySeatId,
                        "ratified_at_utc" to r.ratifiedAtUtc.toString(),
                        "manager_reply_note_ko" to r.managerReplyNoteKo,
                    )
                },
            )
            exec.executeModuleOwnedWrite(
                allowedSchema = "onboarding",
                sql = """
                    INSERT INTO onboarding.rule_reply_compilation (
                        compilation_id, entity_id, run_key, ratified_by_seat_id, ratified_at_utc,
                        rule_count, total_voucher_count, matched_voucher_count, transformed_voucher_count,
                        total_debit_krw, total_credit_krw, tb_drift_krw,
                        compiled_rules_json, compilation_sha256, created_at_utc
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?::jsonb,?,?)
                """.trimIndent(),
                binder = { ps ->
                    ps.setObject(1, result.compilationId)
                    ps.setString(2, entityId.value)
                    ps.setString(3, runKey)
                    ps.setString(4, program.ratifiedBySeatId)
                    ps.setTimestamp(5, Timestamp.from(program.ratifiedAtUtc))
                    ps.setInt(6, program.rules.size)
                    ps.setInt(7, result.totalVoucherCount)
                    ps.setInt(8, result.matchedVoucherCount)
                    ps.setInt(9, result.transformedVoucherCount)
                    ps.setLong(10, result.totalDebitKrw)
                    ps.setLong(11, result.totalCreditKrw)
                    ps.setLong(12, result.trialBalanceDriftKrw)
                    ps.setString(13, rulesJson)
                    ps.setString(14, program.programSha256)
                    ps.setTimestamp(15, Timestamp.from(nowUtc))
                },
            )

            for (tv in result.transformedVouchers) {
                exec.executeModuleOwnedWrite(
                    allowedSchema = "onboarding",
                    sql = """
                        INSERT INTO onboarding.rule_reply_voucher_transform (
                            transform_id, compilation_ref, entity_id, voucher_no, applied_rule_ids,
                            debit_krw, credit_krw, before_sha256, after_sha256, created_at_utc
                        ) VALUES (?,?,?,?,?,?,?,?,?,?)
                    """.trimIndent(),
                    binder = { ps ->
                        ps.setObject(1, UUID.randomUUID())
                        ps.setObject(2, result.compilationId)
                        ps.setString(3, entityId.value)
                        ps.setString(4, tv.voucherNo)
                        ps.setArray(5, exec.createArrayOf("text", tv.appliedRuleIds.toTypedArray()))
                        ps.setLong(6, tv.debitKrw)
                        ps.setLong(7, tv.creditKrw)
                        ps.setString(8, tv.beforeSha256)
                        ps.setString(9, tv.afterSha256)
                        ps.setTimestamp(10, Timestamp.from(nowUtc))
                    },
                )
            }

            beforeCommitHook?.invoke(result)
            result
        }
    }
}
