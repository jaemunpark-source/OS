package kr.ai.os.onboarding

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import java.sql.Timestamp
import java.time.Instant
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

    fun matches(line: NormalizedJournalLine): Boolean {
        if (!accountCodeEquals.isNullOrBlank() && line.accountCode != accountCodeEquals) return false
        if (!counterpartyEquals.isNullOrBlank() && line.counterpartyCode != counterpartyEquals) return false
        if (!memoContains.isNullOrBlank() && !line.memo.contains(memoContains, ignoreCase = true)) return false
        if (!evidenceTypeEquals.isNullOrBlank() && !line.evidenceType.equals(evidenceTypeEquals, ignoreCase = true)) return false
        return true
    }

    fun canonicalSignature(): String = CanonicalJson.serialize(
        linkedMapOf(
            "account_code_equals" to (accountCodeEquals ?: ""),
            "counterparty_equals" to (counterpartyEquals ?: ""),
            "memo_contains" to CanonicalJson.normalizeNfc(memoContains ?: "").lowercase(),
            "evidence_type_equals" to (evidenceTypeEquals?.uppercase() ?: ""),
        ),
    )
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
    val vatAccountCode: String = "13500",
    val vatAccountName: String = "부가세대급금",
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
                    if (r.vatAccountCode.isBlank()) {
                        throw OnboardingError("ERR_RULE_REPLY_MISSING_TARGET", "SPLIT_GROSS_TO_NET_AND_VAT_10PCT requires vatAccountCode ($rid)")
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
                "target_counterparty_code" to (r.targetCounterpartyCode ?: ""),
                "target_cost_center" to (r.targetCostCenter ?: ""),
                "target_evidence_type" to (r.targetEvidenceType ?: ""),
                "vat_account_code" to r.vatAccountCode,
                "ratified_by_seat_id" to r.ratifiedBySeatId,
                "ratified_at_utc" to r.ratifiedAtUtc.toString(),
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
        val byVoucher = inputLines.groupBy { it.voucherNo }
        val transformedVouchers = mutableListOf<TransformedVoucherRecord>()
        val outputLines = ArrayList<NormalizedJournalLine>(inputLines.size)

        var totalDebit = 0L
        var totalCredit = 0L

        for ((voucherNo, vLines) in byVoucher) {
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

            for (origLine in vLines) {
                var cur = origLine
                var splitEmittedVat: NormalizedJournalLine? = null
                for (rule in program.rules) {
                    if (!rule.predicate.matches(cur)) continue
                    appliedIds.add(rule.ruleId)
                    when (rule.actionKind) {
                        RuleReplyActionKind.RECLASSIFY_ACCOUNT -> {
                            cur = cur.copy(
                                accountCode = rule.targetAccountCode!!,
                                accountName = rule.targetAccountName?.ifBlank { rule.targetAccountCode } ?: rule.targetAccountCode,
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
                            if (cur.debitKrw > 0L && cur.creditKrw == 0L) {
                                val gross = cur.debitKrw
                                val vat = gross / 11L
                                if (vat <= 0L) {
                                    throw OnboardingError(
                                        "ERR_RULE_REPLY_CANNOT_SPLIT_LINE",
                                        "Cannot split debit line with gross=$gross KRW (<11 KRW yields 0 VAT) in voucher '$voucherNo' (rule=${rule.ruleId})",
                                    )
                                }
                                val supply = Math.subtractExact(gross, vat)
                                cur = cur.copy(
                                    accountCode = rule.targetAccountCode?.ifBlank { cur.accountCode } ?: cur.accountCode,
                                    accountName = rule.targetAccountName?.ifBlank { cur.accountName } ?: cur.accountName,
                                    debitKrw = supply,
                                    supplyAmountKrw = supply,
                                    vatAmountKrw = vat,
                                )
                                splitEmittedVat = origLine.copy(
                                    accountCode = rule.vatAccountCode,
                                    accountName = rule.vatAccountName,
                                    debitKrw = vat,
                                    creditKrw = 0L,
                                    supplyAmountKrw = supply,
                                    vatAmountKrw = vat,
                                )
                            } else if (cur.creditKrw > 0L && cur.debitKrw == 0L) {
                                val gross = cur.creditKrw
                                val vat = gross / 11L
                                if (vat <= 0L) {
                                    throw OnboardingError(
                                        "ERR_RULE_REPLY_CANNOT_SPLIT_LINE",
                                        "Cannot split credit line with gross=$gross KRW (<11 KRW yields 0 VAT) in voucher '$voucherNo' (rule=${rule.ruleId})",
                                    )
                                }
                                val supply = Math.subtractExact(gross, vat)
                                cur = cur.copy(
                                    accountCode = rule.targetAccountCode?.ifBlank { cur.accountCode } ?: cur.accountCode,
                                    accountName = rule.targetAccountName?.ifBlank { cur.accountName } ?: cur.accountName,
                                    creditKrw = supply,
                                    supplyAmountKrw = supply,
                                    vatAmountKrw = vat,
                                )
                                splitEmittedVat = origLine.copy(
                                    accountCode = rule.vatAccountCode,
                                    accountName = rule.vatAccountName,
                                    debitKrw = 0L,
                                    creditKrw = vat,
                                    supplyAmountKrw = supply,
                                    vatAmountKrw = vat,
                                )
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
                    nextLines.add(splitEmittedVat)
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

        val drift = totalDebit - totalCredit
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
                    "voucher_no" to l.voucherNo,
                    "account_code" to l.accountCode,
                    "counterparty_code" to l.counterpartyCode,
                    "cost_center" to l.costCenter,
                    "evidence_type" to l.evidenceType,
                    "debit_krw" to l.debitKrw,
                    "credit_krw" to l.creditKrw,
                )
            },
        ),
    )
}

class RuleReplyBatchService(private val writerPool: HikariDataSource) {
    /**
     * Compiles, applies across ALL matching vouchers, and persists atomically in PG18.
     * An optional `beforeCommitHook` enables deterministic crash/rollback fault injection in tests.
     */
    fun compileApplyAndPersistAtomically(
        entityId: EntityId,
        runKey: String,
        replies: List<RatifiedRuleReply>,
        inputLines: List<NormalizedJournalLine>,
        nowUtc: Instant = Instant.now(),
        beforeCommitHook: ((RuleReplyBatchTransformResult) -> Unit)? = null,
    ): RuleReplyBatchTransformResult {
        val program = RuleReplyCompiler.compile(entityId, replies)
        val result = RuleReplyCompiler.applyBatchDeterministic(program, runKey, inputLines)

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityId.value)
                val rulesJson = CanonicalJson.serialize(
                    program.rules.map { r ->
                        linkedMapOf(
                            "rule_id" to r.ruleId,
                            "action_kind" to r.actionKind.name,
                            "predicate" to r.predicate.canonicalSignature(),
                            "ratified_by_seat_id" to r.ratifiedBySeatId,
                            "manager_reply_note_ko" to r.managerReplyNoteKo,
                        )
                    },
                )
                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.rule_reply_compilation (
                        compilation_id, entity_id, run_key, ratified_by_seat_id, ratified_at_utc,
                        rule_count, total_voucher_count, matched_voucher_count, transformed_voucher_count,
                        total_debit_krw, total_credit_krw, tb_drift_krw,
                        compiled_rules_json, compilation_sha256, created_at_utc
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?::jsonb,?,?)
                    """.trimIndent(),
                ).use { ps ->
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
                    ps.executeUpdate()
                }

                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.rule_reply_voucher_transform (
                        transform_id, compilation_ref, entity_id, voucher_no, applied_rule_ids,
                        debit_krw, credit_krw, before_sha256, after_sha256, created_at_utc
                    ) VALUES (?,?,?,?,?,?,?,?,?,?)
                    """.trimIndent(),
                ).use { ps ->
                    for (tv in result.transformedVouchers) {
                        ps.setObject(1, UUID.randomUUID())
                        ps.setObject(2, result.compilationId)
                        ps.setString(3, entityId.value)
                        ps.setString(4, tv.voucherNo)
                        ps.setArray(5, conn.createArrayOf("text", tv.appliedRuleIds.toTypedArray()))
                        ps.setLong(6, tv.debitKrw)
                        ps.setLong(7, tv.creditKrw)
                        ps.setString(8, tv.beforeSha256)
                        ps.setString(9, tv.afterSha256)
                        ps.setTimestamp(10, Timestamp.from(nowUtc))
                        ps.addBatch()
                    }
                    ps.executeBatch()
                }

                beforeCommitHook?.invoke(result)
                conn.commit()
                return result
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }
}
