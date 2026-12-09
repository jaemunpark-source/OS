package kr.ai.os.onboarding

import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId

/**
 * Capability branches visibly switched off (`DISABLED_VERIFIED`) during Firm #1's narrowed shadow proof
 * (`BT-01`, `BT-02`, `BT-03`, `BT-05`, `CS-021`, `D1`, `CS-051`, `M4`).
 */
enum class DisabledBranchId(
    val code: String,
    val displayLabel: String,
    val rulingRef: String,
    val errorCode: String,
) {
    BT02_OCR_IMAGE_PDF_INTAKE(
        code = "bt02_ocr_image_pdf_intake",
        displayLabel = "OCR / Image & PDF Intake (BT-02)",
        rulingRef = "BT-02 / CS-021",
        errorCode = "ERR_BT02_OCR_IMAGE_PDF_DISABLED_VERIFIED",
    ),
    BT05_FIXED_ASSETS_20XX_8180(
        code = "fixed_assets_ledger_and_depreciation_20xx_8180",
        displayLabel = "Fixed Assets & Depreciation 20xx/8180 (BT-05)",
        rulingRef = "BT-05",
        errorCode = "ERR_BT05_FIXED_ASSETS_DISABLED_VERIFIED",
    ),
    BT05_MULTI_ENTITY_CONSOLIDATION(
        code = "multi_entity_rollup_consolidation",
        displayLabel = "Multi-Entity Consolidation (BT-05 / CS-043)",
        rulingRef = "BT-05 / CS-043",
        errorCode = "ERR_BT05_MULTI_ENTITY_CONSOLIDATION_DISABLED_VERIFIED",
    ),
    BT05_TX03B_PLANT_STANDARD_COSTING(
        code = "multi_stage_plant_standard_costing_tx03b",
        displayLabel = "Multi-Stage Plant Standard Costing TX-03b (BT-05 / D1)",
        rulingRef = "BT-05 / D1",
        errorCode = "ERR_BT05_TX03B_PLANT_COSTING_DISABLED_VERIFIED",
    ),
    BT05_HR03_PAYROLL(
        code = "employee_wage_payroll_hr03",
        displayLabel = "HR-03 Employee Wage Payroll (BT-05 / CS-051)",
        rulingRef = "BT-05 / CS-051",
        errorCode = "ERR_BT05_HR03_PAYROLL_DISABLED_VERIFIED",
    ),
    M4_STAFF_AI_PRE_CUTOVER(
        code = "m4_staff_ai_assistant",
        displayLabel = "Staff AI Assistant M4 (OFF until post-cutover R1)",
        rulingRef = "M4 / R1",
        errorCode = "ERR_M4_STAFF_AI_DISABLED_PRE_CUTOVER",
    ),
    BT01_LANE5A_LIVE_AUTOPOST(
        code = "bt01_lane5a_live_autopost",
        displayLabel = "Lane 5A Live Auto-Post (Simulation-Only in Shadow Year)",
        rulingRef = "BT-01",
        errorCode = "ERR_BT01_LANE5A_SIMULATION_ONLY",
    ),
    BT03_DAILY_DOUBLE_APPROVAL(
        code = "bt03_daily_double_approval",
        displayLabel = "Daily Double Approval (Zero Double Approval in Shadow Mode)",
        rulingRef = "BT-03",
        errorCode = "ERR_BT03_DOUBLE_APPROVAL_DISABLED_IN_SHADOW",
    ),
}

data class DisabledCapabilityStatus(
    val branch: DisabledBranchId,
    val status: String = "DISABLED_VERIFIED",
    val code: String = branch.code,
    val displayLabel: String = branch.displayLabel,
    val rulingRef: String = branch.rulingRef,
    val refusalErrorCode: String = branch.errorCode,
)

/**
 * Firm #1 narrowed flat P2P shadow scope (`BT-05`: 1 entity, 1 flat format, 1 P2P workflow).
 * Enforces `BT-01` (Lane 5A simulation-only), `BT-03` (zero daily double approval), and `M4` Staff AI OFF.
 */
data class Firm1ShadowScopeConfig(
    val allowedEntityId: EntityId,
    val allowedFormat: Sw00InputFormat = Sw00InputFormat.CSV,
    val allowedWorkflowCode: String = P2P_SHADOW_WORKFLOW_CODE,
    val lane5aMode: String = LANE5A_SIMULATED_ONLY,
    val staffAiEnabled: Boolean = false,
    val dailyDoubleApprovalEnabled: Boolean = false,
    val disabledBranches: Set<DisabledBranchId> = DisabledBranchId.entries.toSet(),
) {
    init {
        if (allowedWorkflowCode != P2P_SHADOW_WORKFLOW_CODE) {
            throw OnboardingError(
                "ERR_BT05_INVALID_SHADOW_WORKFLOW",
                "Firm #1 shadow scope permits strictly '$P2P_SHADOW_WORKFLOW_CODE'; got '$allowedWorkflowCode'",
            )
        }
        if (lane5aMode != LANE5A_SIMULATED_ONLY) {
            throw OnboardingError(
                "ERR_BT01_LANE5A_SIMULATION_ONLY",
                "Lane 5A must remain '$LANE5A_SIMULATED_ONLY' throughout Firm #1 shadow year; got '$lane5aMode'",
            )
        }
        if (staffAiEnabled) {
            throw OnboardingError(
                "ERR_M4_STAFF_AI_DISABLED_PRE_CUTOVER",
                "Staff AI (M4) must remain strictly OFF until post-cutover (R1)",
            )
        }
        if (dailyDoubleApprovalEnabled) {
            throw OnboardingError(
                "ERR_BT03_DOUBLE_APPROVAL_DISABLED_IN_SHADOW",
                "BT-03 prohibits daily double approval in shadow mode (use ERP diffs + exception review only)",
            )
        }
        val missingMandatory = DisabledBranchId.entries.toSet() - disabledBranches
        if (missingMandatory.isNotEmpty()) {
            throw OnboardingError(
                "ERR_BT05_MANDATORY_DISABLED_BRANCH_OVERRIDE_FORBIDDEN",
                "Mandatory Firm #1 DISABLED_VERIFIED branches cannot be overridden or omitted: ${missingMandatory.map { it.code }}",
            )
        }
    }

    fun disabledCapabilityMatrix(): List<DisabledCapabilityStatus> =
        DisabledBranchId.entries.map { DisabledCapabilityStatus(branch = it) }

    companion object {
        const val P2P_SHADOW_WORKFLOW_CODE: String = "P2P_AP_VOUCHER_SHADOW"
        const val LANE5A_SIMULATED_ONLY: String = "SIMULATED_ONLY"
    }
}

/**
 * Single-source-of-truth fail-closed gate for Firm #1 shadow entry points (`BT-01`, `BT-02`, `BT-03`, `BT-05`).
 * Must be invoked strictly BEFORE opening any DB transaction or calling any AI model so every refusal
 * guarantees `0` DB rows written and `0` model calls invoked.
 */
object Bt05ShadowScopeGate {
    private val IMAGE_OR_PDF_EXTS = setOf("pdf", "png", "jpg", "jpeg", "tif", "tiff", "bmp", "webp", "heic")
    private val PDF_MAGIC = "%PDF-".toByteArray(Charsets.US_ASCII)
    private val PNG_MAGIC = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47)
    private val JPEG_MAGIC = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte())
    private val TIFF_LE_MAGIC = byteArrayOf(0x49, 0x49, 0x2A, 0x00)
    private val TIFF_BE_MAGIC = byteArrayOf(0x4D, 0x4D, 0x00, 0x2A)

    // D4-B05: Collapse ALL Unicode separators (\p{Z}, e.g. U+2028 line separator) & format chars (\p{Cf})!
    private val WHITESPACE_COLLAPSE_REGEX = Regex("""[\s\p{Z}\p{Cf}]+""")
    // D4-M05: Strict static allowlist of known file extensions for refusal messages (blocks `.01012345678` phone echo!).
    private val ALLOWED_DISPLAY_EXTS = setOf(
        "csv", "tsv", "xlsx", "xls", "xml", "pdf", "png", "jpg", "jpeg", "tif", "tiff", "txt", "json",
    )

    private val FIXED_ASSET_KEYWORDS = listOf(
        "고정자산", "유형자산", "감가상각", "취득원가", "기계장치", "차량운반구", "비품", "FIXED_ASSET", "DEPRECIATION",
    )
    // G3-M02: Include canonical Korean payroll roots (`급여`, `임금`, `상여`, `퇴직금`, `노무비`, `제수당`)
    // so non-standard payroll account codes (e.g. `89990 / 급여`) cannot bypass BT-05 HR-03 shadow scope refusal.
    private val PAYROLL_KEYWORDS = listOf(
        "임직원급여", "월급여", "상여금", "퇴직급여", "급여", "임금", "상여", "퇴직금", "노무비", "제수당",
        "원천징수이행상황", "4대보험", "PAYROLL", "HR-03", "HR03", "WAGE_PAYROLL",
    )
    private val CONSOLIDATION_KEYWORDS = listOf(
        "연결분개", "연결조정", "내부거래제거", "MULTI_ENTITY", "CONSOLIDATION", "INTERCOMPANY_ELIM",
    )
    private val TX03B_KEYWORDS = listOf(
        "TX-03B", "TX03B", "MULTI_STAGE_PLANT_STANDARD_COSTING", "표준원가배부", "다단계공정원가", "STANDARD_COST_VARIANCE",
    )

    fun assertBranchNotDisabled(scope: Firm1ShadowScopeConfig, branch: DisabledBranchId, context: String = "") {
        val effectiveDisabled = scope.disabledBranches + DisabledBranchId.entries
        if (branch in effectiveDisabled) {
            val detail = if (context.isBlank()) "" else " ($context)"
            throw OnboardingError(
                branch.errorCode,
                "${branch.displayLabel} is DISABLED_VERIFIED under ${branch.rulingRef}$detail",
            )
        }
    }

    fun assertEntityAndWorkflowInScope(
        scope: Firm1ShadowScopeConfig,
        entityIds: Collection<EntityId>,
        workflowCode: String,
    ) {
        val distinctEntities = entityIds.distinct()
        if (distinctEntities.size > 1) {
            assertBranchNotDisabled(
                scope,
                DisabledBranchId.BT05_MULTI_ENTITY_CONSOLIDATION,
                "attempted ${distinctEntities.size} entities: ${distinctEntities.map { it.value }}",
            )
        }
        val targetEntity = distinctEntities.singleOrNull()
            ?: throw OnboardingError("ERR_BT05_SCOPE_ENTITY_MISSING", "Exactly 1 entity_id is required in Firm #1 shadow scope")
        if (targetEntity != scope.allowedEntityId) {
            throw OnboardingError(
                "ERR_BT05_SCOPE_ENTITY_MISMATCH",
                "Firm #1 shadow scope is pinned to single entity '${scope.allowedEntityId.value}'; rejected '${targetEntity.value}'",
            )
        }
        val wfNorm = CanonicalJson.normalizeNfc(workflowCode).trim().uppercase()
        when {
            wfNorm.contains("FIXED_ASSET") || wfNorm.contains("20XX") || wfNorm.contains("8180") ->
                assertBranchNotDisabled(scope, DisabledBranchId.BT05_FIXED_ASSETS_20XX_8180, "workflow=$workflowCode")
            wfNorm.contains("CONSOLIDAT") || wfNorm.contains("MULTI_ENTITY") || wfNorm.contains("TX07") || wfNorm.contains("TX-07") ->
                assertBranchNotDisabled(scope, DisabledBranchId.BT05_MULTI_ENTITY_CONSOLIDATION, "workflow=$workflowCode")
            wfNorm.contains("TX03B") || wfNorm.contains("TX-03B") || wfNorm.contains("PLANT_STANDARD_COST") ->
                assertBranchNotDisabled(scope, DisabledBranchId.BT05_TX03B_PLANT_STANDARD_COSTING, "workflow=$workflowCode")
            wfNorm.contains("HR03") || wfNorm.contains("HR-03") || wfNorm.contains("PAYROLL") ->
                assertBranchNotDisabled(scope, DisabledBranchId.BT05_HR03_PAYROLL, "workflow=$workflowCode")
            wfNorm.contains("OCR") || wfNorm.contains("IMAGE") || wfNorm.contains("PDF") ->
                assertBranchNotDisabled(scope, DisabledBranchId.BT02_OCR_IMAGE_PDF_INTAKE, "workflow=$workflowCode")
            wfNorm.contains("STAFF_AI") || wfNorm == "M4" ->
                assertBranchNotDisabled(scope, DisabledBranchId.M4_STAFF_AI_PRE_CUTOVER, "workflow=$workflowCode")
            wfNorm.contains("LANE5A_LIVE") || wfNorm.contains("AUTO_POST_LIVE") ->
                assertBranchNotDisabled(scope, DisabledBranchId.BT01_LANE5A_LIVE_AUTOPOST, "workflow=$workflowCode")
            wfNorm.contains("DOUBLE_APPROVAL") ->
                assertBranchNotDisabled(scope, DisabledBranchId.BT03_DAILY_DOUBLE_APPROVAL, "workflow=$workflowCode")
        }
        // Always enforce exact P2P shadow allowlist unconditionally after disabled-branch classification.
        if (wfNorm != scope.allowedWorkflowCode) {
            throw OnboardingError(
                "ERR_BT05_WORKFLOW_NOT_IN_SHADOW_SCOPE",
                "Firm #1 shadow scope allows strictly '${scope.allowedWorkflowCode}'; rejected '$workflowCode'",
            )
        }
    }

    fun assertSourceFileWithinShadowScope(
        scope: Firm1ShadowScopeConfig,
        entityId: EntityId,
        fileName: String,
        contentBytes: ByteArray,
        workflowCode: String = Firm1ShadowScopeConfig.P2P_SHADOW_WORKFLOW_CODE,
    ): Sw00InputFormat {
        assertEntityAndWorkflowInScope(scope, listOf(entityId), workflowCode)
        val cleanName = CanonicalJson.normalizeNfc(fileName.trim())
        val ext = cleanName.substringAfterLast('.', "").lowercase()
        // G4-m02 & D4-M05: Never echo raw unverified fileName or non-allowlisted extensions (e.g. `.01012345678`) into refusal messages.
        val safeExtLabel = if (ext in ALLOWED_DISPLAY_EXTS) ".$ext" else "<redacted>"
        val safeFileRef = "ext=$safeExtLabel,name_sha=${CanonicalJson.sha256Tagged(cleanName).removePrefix("sha256:").take(12)},len=${cleanName.length}"
        if (ext in IMAGE_OR_PDF_EXTS || hasImageOrPdfMagic(contentBytes)) {
            assertBranchNotDisabled(
                scope,
                DisabledBranchId.BT02_OCR_IMAGE_PDF_INTAKE,
                safeFileRef,
            )
        }
        val detectedFormat = when (ext) {
            "csv" -> Sw00InputFormat.CSV
            "tsv" -> Sw00InputFormat.TSV
            "xlsx" -> Sw00InputFormat.XLSX
            "xml" -> Sw00InputFormat.XML
            else -> throw OnboardingError(
                "ERR_BT05_SCOPE_FORMAT_MISMATCH",
                "Unsupported file extension '$safeExtLabel' for Firm #1 flat export scope (pinned to ${scope.allowedFormat}, $safeFileRef)",
            )
        }
        if (detectedFormat != scope.allowedFormat) {
            throw OnboardingError(
                "ERR_BT05_SCOPE_FORMAT_MISMATCH",
                "Firm #1 shadow scope is pinned to 1 format (${scope.allowedFormat}); rejected $detectedFormat ($safeFileRef)",
            )
        }
        return detectedFormat
    }

    fun assertJournalLinesWithinShadowScope(
        scope: Firm1ShadowScopeConfig,
        lines: List<NormalizedJournalLine>,
    ) {
        if (lines.isEmpty()) {
            throw OnboardingError("ERR_BT05_EMPTY_P2P_LEDGER", "Flat P2P source document produced 0 normalized lines")
        }
        for (line in lines) {
            val code = CanonicalJson.normalizeNfc(line.accountCode).trim()
            val text = CanonicalJson.normalizeNfc("${line.accountName} ${line.memo} ${line.evidenceType}").uppercase()
            // G4-B06: Also match whitespace-collapsed accountName & evidenceType so spaced Korean labels
            // (e.g. `89990 / 급 여`, `89991 / 감가 상각비`) cannot bypass BT-05 disabled-branch refusal.
            val compactAccount = CanonicalJson.normalizeNfc(line.accountName).replace(WHITESPACE_COLLAPSE_REGEX, "").uppercase()
            val compactEvidence = CanonicalJson.normalizeNfc(line.evidenceType).replace(WHITESPACE_COLLAPSE_REGEX, "").uppercase()
            fun matchesDisabledKeywords(keywords: List<String>): Boolean = keywords.any { kw ->
                val kwUp = kw.uppercase()
                val kwCompact = kwUp.replace(WHITESPACE_COLLAPSE_REGEX, "")
                text.contains(kwUp) || compactAccount.contains(kwCompact) || compactEvidence.contains(kwCompact)
            }

            if (isFixedAssetAccountCode(code) || matchesDisabledKeywords(FIXED_ASSET_KEYWORDS)) {
                assertBranchNotDisabled(
                    scope,
                    DisabledBranchId.BT05_FIXED_ASSETS_20XX_8180,
                    "voucher=${line.voucherNo} account=$code",
                )
            }
            if (isHr03PayrollAccountCode(code) || matchesDisabledKeywords(PAYROLL_KEYWORDS)) {
                assertBranchNotDisabled(
                    scope,
                    DisabledBranchId.BT05_HR03_PAYROLL,
                    "voucher=${line.voucherNo} account=$code",
                )
            }
            if (matchesDisabledKeywords(CONSOLIDATION_KEYWORDS)) {
                assertBranchNotDisabled(
                    scope,
                    DisabledBranchId.BT05_MULTI_ENTITY_CONSOLIDATION,
                    "voucher=${line.voucherNo}",
                )
            }
            if (matchesDisabledKeywords(TX03B_KEYWORDS)) {
                assertBranchNotDisabled(
                    scope,
                    DisabledBranchId.BT05_TX03B_PLANT_STANDARD_COSTING,
                    "voucher=${line.voucherNo}",
                )
            }
            // CG4-OB-B01: Enforce positive P2P AP allowlist unconditionally AFTER disabled-branch classification.
            val acctClass = KoreanAccountClassifier.classify(code, line.accountName)
            if (acctClass !in ALLOWED_P2P_SHADOW_ACCOUNT_CLASSES) {
                throw OnboardingError(
                    "ERR_BT05_NON_P2P_LEDGER_OUT_OF_SHADOW_SCOPE",
                    "Account '$code' (${line.accountName}, class=$acctClass) on voucher '${line.voucherNo}' " +
                        "is outside Firm #1 narrowed P2P AP shadow allowlist",
                )
            }
        }
    }

    private val ALLOWED_P2P_SHADOW_ACCOUNT_CLASSES = setOf(
        CanonicalKoreanAccountClass.COGS,
        CanonicalKoreanAccountClass.INVENTORY,
        CanonicalKoreanAccountClass.SGA_EXPENSE,
        CanonicalKoreanAccountClass.VAT_INPUT,
        CanonicalKoreanAccountClass.ACCOUNTS_PAYABLE,
        CanonicalKoreanAccountClass.OTHER_PAYABLE,
        CanonicalKoreanAccountClass.CASH_AND_BANK,
    )

    fun assertLane5aSimulatedOnly(scope: Firm1ShadowScopeConfig, requestedLiveAutoPost: Boolean) {
        if (requestedLiveAutoPost) {
            assertBranchNotDisabled(scope, DisabledBranchId.BT01_LANE5A_LIVE_AUTOPOST, "requestedLiveAutoPost=true")
        }
    }

    fun assertStaffAiOff(scope: Firm1ShadowScopeConfig, requestedStaffAi: Boolean) {
        if (requestedStaffAi) {
            assertBranchNotDisabled(scope, DisabledBranchId.M4_STAFF_AI_PRE_CUTOVER, "requestedStaffAi=true")
        }
    }

    fun assertNoDailyDoubleApproval(scope: Firm1ShadowScopeConfig, requestedDailyDoubleApproval: Boolean) {
        if (requestedDailyDoubleApproval) {
            assertBranchNotDisabled(scope, DisabledBranchId.BT03_DAILY_DOUBLE_APPROVAL, "requestedDailyDoubleApproval=true")
        }
    }

    private fun isFixedAssetAccountCode(code: String): Boolean {
        val digits = code.filter { it.isDigit() }
        if (digits.isEmpty()) return false
        return digits.startsWith("20") || digits == "8180" || digits == "81800" || digits.startsWith("818")
    }

    private fun isHr03PayrollAccountCode(code: String): Boolean {
        val digits = code.filter { it.isDigit() }
        return digits in setOf("8010", "80100", "8020", "80200", "8030", "80300", "8040", "80400", "8060", "80600")
    }

    private fun hasImageOrPdfMagic(bytes: ByteArray): Boolean =
        startsWith(bytes, PDF_MAGIC) ||
            startsWith(bytes, PNG_MAGIC) ||
            startsWith(bytes, JPEG_MAGIC) ||
            startsWith(bytes, TIFF_LE_MAGIC) ||
            startsWith(bytes, TIFF_BE_MAGIC)

    private fun startsWith(data: ByteArray, prefix: ByteArray): Boolean {
        if (data.size < prefix.size) return false
        for (i in prefix.indices) {
            if (data[i] != prefix[i]) return false
        }
        return true
    }
}
