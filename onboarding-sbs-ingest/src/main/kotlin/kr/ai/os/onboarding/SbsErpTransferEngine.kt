package kr.ai.os.onboarding

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.OutboxClaimedItem
import kr.ai.os.core.WriteGate
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.Charset
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.sql.Date
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.time.temporal.ChronoUnit
import java.util.Locale
import java.util.UUID

enum class SbsErpProfile { DOUZONE, YOUNGLIMWON, ECOUNT, SAP_B1_DTW, GENERIC_KR_ERP }

enum class SbsFileEncoding { UTF8_BOM, CP949_STRICT }

enum class SbsBatchKind { INITIAL, DELTA_RETRY, CONTRA_REVERSAL }

enum class SbsTransportMode {
    MODE1_HUMAN_FILE_EXPORT,
    MODE2_OFFICIAL_TOKEN_API,
    LEGACY_DB_DIRECT,
    PORTAL_PASSWORD_LOGIN,
    RPA_SCREEN_SCRAPE,
}

enum class ErpVoucherStatus { POSTED, PENDING }

enum class SbsReconcileStatus { RECONCILED_CLEAN, ACTION_REQUIRED }

data class SbsTransportConfig(
    val mode: SbsTransportMode = SbsTransportMode.MODE1_HUMAN_FILE_EXPORT,
    val endpointUrl: String? = null,
    val authParams: Map<String, String> = emptyMap(),
)

data class SbsMasterSnapshot(
    val snapshotId: UUID = UUID.randomUUID(),
    val entityId: EntityId,
    val erpProfile: SbsErpProfile,
    val capturedAtUtc: Instant,
    val accountCodes: Set<String>,
    val partnerCodes: Set<String>,
    val costCenterCodes: Set<String> = emptySet(),
    val vatCodes: Set<String> = emptySet(),
)

data class SbsVoucherLine(
    val lineNo: Int,
    val accountCode: String,
    val partnerCode: String,
    val debitKrw: Long,
    val creditKrw: Long,
    val lineMemo: String,
    val costCenterCode: String = "",
    val vatCode: String = "",
)

data class SbsVoucherInput(
    val sourceEventId: UUID,
    val revisionNo: Int = 1,
    val postingDate: LocalDate,
    val voucherType: String = "GENERAL",
    val headerMemo: String,
    val isReversal: Boolean = false,
    val reversalOfTag: String? = null,
    val reversalOfKey: String? = null,
    val lines: List<SbsVoucherLine>,
)

data class SbsExportedFile(
    val fileName: String,
    val chunkIndex: Int,
    val lineCount: Int,
    val encoding: SbsFileEncoding,
    val bytes: ByteArray,
    val sha256: String,
)

data class SbsManifestVoucherEntry(
    val shortRefTag: String,
    val voucherIdempotencyKey: String,
    val postingDate: LocalDate,
    val debitKrw: Long,
    val creditKrw: Long,
    val lineCount: Int,
    val isReversal: Boolean,
    val reversalOfTag: String?,
    val reversalOfKey: String?,
    val taggedMemo20ByteSafe: String,
    val accountNetVector: Map<String, Long>,
)

data class SbsBatchManifest(
    val batchId: String,
    val entityId: EntityId,
    val businessDate: LocalDate,
    val batchKind: SbsBatchKind,
    val parentBatchId: String?,
    val erpProfile: SbsErpProfile,
    val encoding: SbsFileEncoding,
    val voucherCount: Int,
    val lineCount: Int,
    val totalDebitKrw: Long,
    val totalCreditKrw: Long,
    val trialBalanceVector: Map<String, Long>,
    val fileChecksums: Map<String, String>,
    val payloadSha256: String,
    val vouchers: List<SbsManifestVoucherEntry>,
    val manifestSha256: String,
    val exportedAtUtc: Instant,
    val masterSnapshotStaleWarning: Boolean,
)

data class SbsExportBundle(
    val manifest: SbsBatchManifest,
    val files: List<SbsExportedFile>,
    val vouchersByTag: Map<String, SbsVoucherInput>,
)

data class ErpPostingLogRow(
    val erpVoucherNo: String,
    val postingDate: LocalDate,
    val status: ErpVoucherStatus,
    val debitKrw: Long,
    val creditKrw: Long,
    val lineCount: Int,
    val memo: String,
    val externalRef: String = "",
)

data class ErpTrialBalanceEntry(
    val accountCode: String,
    val netBalanceKrw: Long,
)

data class SbsDuplicateDetail(
    val shortRefTag: String,
    val postedCount: Int,
    val excessCount: Int,
    val resolvedReversalCount: Int,
    val unresolvedExcessCount: Int,
    val excessErpVoucherNos: List<String>,
    val excessOverpostKrw: Long,
)

data class SbsFieldMismatch(
    val shortRefTag: String,
    val erpVoucherNo: String,
    val reason: String,
    val debitVarianceKrw: Long,
)

data class SbsReconciliationReport(
    val reconcileId: UUID,
    val entityId: EntityId,
    val batchId: String,
    val status: SbsReconcileStatus,
    val matchedCount: Int,
    val missingShortRefTags: List<String>,
    val duplicateDetails: List<SbsDuplicateDetail>,
    val unresolvedDuplicateTags: List<String>,
    val resolvedDuplicateCount: Int,
    val pendingUnapprovedTags: List<String>,
    val fieldMismatches: List<SbsFieldMismatch>,
    val reversalIssues: List<String>,
    val outOfBandErpVoucherNos: List<String>,
    val netDebitDriftKrw: Long,
    val tbVerified: Boolean,
    val tbAccountDrifts: Map<String, Long>,
    val watermarkStampedUtc: Instant?,
)

object SbsSecurityFirewall {
    private val LEGACY_DB_RAW_TOKENS = listOf(
        "jdbc:", "odbc:", "sqlserver://", "mssql://", "oracle:",
        "postgresql://", "postgres://", "mysql://", "mariadb://", "hana://", "sapdb://",
        "dsn=", "sp_insert",
    )
    private val LEGACY_DB_COMPACT_TOKENS = listOf(
        "sautodocud", "storedproc", "dbdsn", "legacydb", "directsql", "spinsert", "stagingtable",
    )
    private val PORTAL_LOGIN_RAW_TOKENS = listOf(
        "/b1s/v1/login", "/b1s/v2/login",
    )
    private val PORTAL_LOGIN_COMPACT_TOKENS = listOf(
        "b1session", "portalpassword", "erppassword", "portaluser",
        "userpassword", "loginpassword", "sappassword", "userpw", "loginpw",
    )
    private val BARE_PASSWORD_KEYS = setOf("password", "passwd", "pw", "userpw", "loginpw")
    private val CERT_CUSTODY_RAW_TOKENS = listOf(
        ".pfx", ".p12", ".der", ".pem", ".key", "signpri.key", "signcert.der",
        "-----begin " + "private key", "-----begin rsa " + "private key",
        "-----begin ec " + "private key", "-----begin encrypted " + "private key",
        "공동인증서", "공인인증서", "인감",
    )
    private val CERT_CUSTODY_COMPACT_TOKENS = listOf(
        "derfile", "keyfile", "certfile", "pkcs12", "certpassword", "certpasswd",
        "otpcode", "otpsecret", "privatekey", "signpri", "signcert",
        "공동인증서", "공인인증서", "인감",
    )
    private val RPA_COMPACT_TOKENS = listOf(
        "playwright", "selenium", "puppeteer", "uipath", "headless",
        "screenscrape", "guiclicker", "autohotkey", "rpabot", "rpascraper", "rpaengine", "rpaagent",
    )
    private val RPA_WORD_REGEX = Regex("""(?<![a-z0-9])rpa(?![a-z0-9])""")
    private val COMPACT_SEP_REGEX = Regex("""[_\-\s]+""")
    private val RRN_FRN_MEMO_REGEX = Regex("""(?<!\d)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[-‐‑‒–— ]?[1-8]\d{6}(?!\d)""")
    // CG4-OB-B05(f): Match parenthesized `(010)`, `+82 (010)`, dot, unicode-dash, and NBSP mobile phone forms.
    private const val MEMO_PHONE_SEP = """(?:[\s\u00A0]*[-‐‑‒–—\u2212\u2015\uFE63.][\s\u00A0]*|[\s\u00A0]+)?"""
    private val PHONE_MEMO_REGEX = Regex(
        """(?<!\d)(?:(?:\+?82$MEMO_PHONE_SEP(?:\(0?1[016789]\)|0?1[016789])|(?:\(01[016789]\)|01[016789]))$MEMO_PHONE_SEP\d{3,4}$MEMO_PHONE_SEP\d{4})(?!\d)""",
    )

    private fun compact(value: String): String =
        CanonicalJson.normalizeNfc(value).lowercase().replace(COMPACT_SEP_REGEX, "")

    fun enforceTransportSecurity(config: SbsTransportConfig) {
        when (config.mode) {
            SbsTransportMode.LEGACY_DB_DIRECT -> throw OnboardingError(
                "ERR_LEGACY_DB_ACCESS_FORBIDDEN",
                "Direct legacy ERP database / staging-table / stored-procedure writes are permanently forbidden",
            )
            SbsTransportMode.PORTAL_PASSWORD_LOGIN -> throw OnboardingError(
                "ERR_ERP_PORTAL_LOGIN_FORBIDDEN",
                "Storing human ERP portal logins or password-based login endpoints is permanently forbidden",
            )
            SbsTransportMode.RPA_SCREEN_SCRAPE -> throw OnboardingError(
                "ERR_RPA_FORBIDDEN",
                "RPA / headless-browser / screen-scraping ERP automation is permanently forbidden",
            )
            SbsTransportMode.MODE1_HUMAN_FILE_EXPORT, SbsTransportMode.MODE2_OFFICIAL_TOKEN_API -> Unit
        }

        val rawParts = mutableListOf<String>()
        val compactParts = mutableListOf<String>()
        config.endpointUrl?.let {
            val nl = CanonicalJson.normalizeNfc(it).lowercase()
            rawParts.add(nl)
            compactParts.add(compact(nl))
        }
        for ((k, v) in config.authParams) {
            val kl = CanonicalJson.normalizeNfc(k).lowercase()
            val vl = CanonicalJson.normalizeNfc(v).lowercase()
            rawParts.add("$kl=$vl")
            compactParts.add(compact(kl))
            compactParts.add(compact(vl))
        }
        val combinedRaw = rawParts.joinToString(" ")
        val combinedCompact = compactParts.joinToString(" ")

        if (LEGACY_DB_RAW_TOKENS.any { combinedRaw.contains(it) } ||
            LEGACY_DB_COMPACT_TOKENS.any { combinedCompact.contains(it) }
        ) {
            throw OnboardingError("ERR_LEGACY_DB_ACCESS_FORBIDDEN", "Forbidden legacy DB token in SBS transport config")
        }
        if (CERT_CUSTODY_RAW_TOKENS.any { combinedRaw.contains(it) } ||
            CERT_CUSTODY_COMPACT_TOKENS.any { combinedCompact.contains(it) }
        ) {
            throw OnboardingError("ERR_CERT_CUSTODY_FORBIDDEN", "Forbidden certificate/private-key/OTP custody token in SBS transport config")
        }
        val hasBarePasswordKey = config.authParams.keys.any { k ->
            val kc = compact(k)
            kc in BARE_PASSWORD_KEYS ||
                (kc.endsWith("password") && !kc.contains("cert")) ||
                (kc.endsWith("passwd") && !kc.contains("cert"))
        }
        if (hasBarePasswordKey ||
            PORTAL_LOGIN_RAW_TOKENS.any { combinedRaw.contains(it) } ||
            PORTAL_LOGIN_COMPACT_TOKENS.any { combinedCompact.contains(it) }
        ) {
            throw OnboardingError("ERR_ERP_PORTAL_LOGIN_FORBIDDEN", "Forbidden ERP portal password/login token in SBS transport config")
        }
        if (RPA_COMPACT_TOKENS.any { combinedCompact.contains(it) } ||
            RPA_WORD_REGEX.containsMatchIn(combinedRaw)
        ) {
            throw OnboardingError("ERR_RPA_FORBIDDEN", "Forbidden RPA token in SBS transport config")
        }

        if (config.mode == SbsTransportMode.MODE2_OFFICIAL_TOKEN_API) {
            val url = config.endpointUrl?.let { CanonicalJson.normalizeNfc(it).trim() }.orEmpty()
            if (!url.lowercase().startsWith("https://")) {
                throw OnboardingError(
                    "ERR_SBS_INSECURE_TRANSPORT_TLS_REQUIRED",
                    "Mode-2 official ERP API requires an https:// endpointUrl (TLS 1.3 only)",
                )
            }
        }
    }

    fun assertZeroRawPiiInMemo(memo: String, context: String) {
        val folded = Sw00LocalPiiScrubber.foldFullWidthAscii(CanonicalJson.normalizeNfc(memo))
        if (RRN_FRN_MEMO_REGEX.containsMatchIn(folded) || PHONE_MEMO_REGEX.containsMatchIn(folded)) {
            throw OnboardingError(
                "ERR_RAW_PII_IN_VOUCHER_MEMO",
                "Raw RRN/FRN or personal mobile number forbidden in SBS voucher memo ($context)",
            )
        }
        // M-07: Reuse Sw00LocalPiiScrubber stateless PII detector so multi-space RRN ("850412  1234561"),
        // compact RRN, split bank accounts, emails, sole-prop BizNos, and role-labeled/spaced names cannot slip through.
        val leaks = Sw00LocalPiiScrubber.detectResidualPiiInText(
            location = context,
            text = memo,
            allowBareNameCheck = false,
        )
        if (leaks.isNotEmpty()) {
            throw OnboardingError(
                "ERR_RAW_PII_IN_VOUCHER_MEMO",
                "Raw Class-0 PII forbidden in SBS voucher memo ($context): ${leaks.take(3)}",
            )
        }
    }
}

object SbsTransferProtocol {
    val CP949: Charset = Charset.forName("x-windows-949")
    private val YYMMDD_FMT: DateTimeFormatter = DateTimeFormatter.ofPattern("yyMMdd")
    private val SHORT_REF_TAG_REGEX = Regex("""\[(F[BR]\d{6}-\d{4})\]""")
    private val UTF8_BOM_BYTES = byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte())
    private val FORMULA_PREFIX_CHARS = setOf('=', '+', '-', '\u0040', '\t', '\r', '\n')
    private val FORMULA_LEADING_OPS = setOf('=', '+', '-', '\u0040')
    private const val MASTER_STALE_DAYS = 7L

    fun formatShortRefTag(businessDate: LocalDate, seqNo: Int, isReversal: Boolean): String {
        if (seqNo !in 1..9_999) {
            throw OnboardingError("ERR_SBS_TAG_SEQUENCE_OVERFLOW", "Daily SBS sequence must be 1..9999, got $seqNo")
        }
        val prefix = if (isReversal) "FR" else "FB"
        val tag = "[$prefix${businessDate.format(YYMMDD_FMT)}-${String.format(Locale.ROOT, "%04d", seqNo)}]"
        check(tag.toByteArray(StandardCharsets.US_ASCII).size == 15) { "shortRefTag must be strictly 15 ASCII bytes" }
        return tag
    }

    fun extractShortRefTag(text: String): String? {
        val match = SHORT_REF_TAG_REGEX.find(CanonicalJson.normalizeNfc(text)) ?: return null
        return "[${match.groupValues[1]}]"
    }

    /**
     * Prepends the 15-byte pure-ASCII `[FBYYMMDD-NNNN]` / `[FRYYMMDD-NNNN]` correlation tag at byte 0 of 적요
     * and proves safe CP949 character-boundary truncation <=20 bytes preserving the full 15-byte tag intact.
     */
    fun buildTaggedMemoAnd20ByteSafe(
        shortRefTag: String,
        rawMemo: String,
        strictCp949: Boolean = false,
    ): Pair<String, String> {
        val cleanMemo = CanonicalJson.normalizeNfc(rawMemo).replace("\r", " ").replace("\n", " ").trim()
        val fullTagged = if (cleanMemo.isEmpty()) shortRefTag else "$shortRefTag $cleanMemo"
        if (strictCp949) {
            encodeStrict(fullTagged, SbsFileEncoding.CP949_STRICT)
        }
        val truncated20 = truncateCp949Safe(fullTagged, 20, failOnUnmappable = strictCp949)
        if (extractShortRefTag(truncated20) != shortRefTag) {
            throw OnboardingError(
                "ERR_SBS_TAG_TRUNCATION_INTEGRITY",
                "15-byte prefix tag '$shortRefTag' failed 20-byte CP949 truncation defense",
            )
        }
        return fullTagged to truncated20
    }

    fun truncateCp949Safe(input: String, maxBytes: Int = 20, failOnUnmappable: Boolean = true): String {
        val norm = CanonicalJson.normalizeNfc(input)
        val encoder = CP949.newEncoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        val sb = StringBuilder()
        var usedBytes = 0
        for (ch in norm) {
            val encoded = try {
                encoder.reset().encode(CharBuffer.wrap(charArrayOf(ch)))
            } catch (ex: CharacterCodingException) {
                if (failOnUnmappable) {
                    throw OnboardingError(
                        "ERR_CP949_ENCODING_LOSS",
                        "Character '$ch' cannot be losslessly encoded in strict CP949: ${ex.message}",
                    )
                }
                break
            }
            val chLen = encoded.remaining()
            if (usedBytes + chLen > maxBytes) break
            sb.append(ch)
            usedBytes += chLen
        }
        return sb.toString()
    }

    private fun sanitizeControlChars(textCell: String, replaceTabs: Boolean): String {
        var norm = CanonicalJson.normalizeNfc(textCell).replace("\r", " ").replace("\n", " ")
        if (replaceTabs) {
            norm = norm.replace("\t", " ")
        }
        return norm
    }

    fun neutralizeFormulaInjection(textCell: String): String {
        val norm = CanonicalJson.normalizeNfc(textCell)
        if (norm.isEmpty()) return norm
        val trimmedFirst = norm.trimStart().firstOrNull()
        if (norm[0] in FORMULA_PREFIX_CHARS || (trimmedFirst != null && trimmedFirst in FORMULA_LEADING_OPS)) {
            return "'$norm"
        }
        return norm
    }

    fun computeVoucherIdempotencyKey(entityId: EntityId, voucher: SbsVoucherInput): String {
        val canonicalLines = voucher.lines.map { l ->
            linkedMapOf(
                "line_no" to l.lineNo,
                "account_code" to CanonicalJson.normalizeNfc(l.accountCode),
                "partner_code" to CanonicalJson.normalizeNfc(l.partnerCode),
                "debit_krw" to l.debitKrw,
                "credit_krw" to l.creditKrw,
                "line_memo" to CanonicalJson.normalizeNfc(l.lineMemo),
                "cost_center_code" to CanonicalJson.normalizeNfc(l.costCenterCode),
                "vat_code" to CanonicalJson.normalizeNfc(l.vatCode),
            )
        }
        return CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                linkedMapOf(
                    "entity_id" to entityId.value,
                    "posting_date" to voucher.postingDate.toString(),
                    "source_event_id" to voucher.sourceEventId.toString(),
                    "revision_no" to voucher.revisionNo,
                    "voucher_type" to voucher.voucherType,
                    "header_memo" to CanonicalJson.normalizeNfc(voucher.headerMemo),
                    "is_reversal" to voucher.isReversal,
                    "reversal_of_key" to voucher.reversalOfKey,
                    "lines" to canonicalLines,
                ),
            ),
        )
    }

    fun validateMasterCodes(
        entityId: EntityId,
        vouchers: List<SbsVoucherInput>,
        masterSnapshot: SbsMasterSnapshot,
        nowUtc: Instant,
        expectedErpProfile: SbsErpProfile? = null,
    ): Boolean {
        if (masterSnapshot.entityId != entityId) {
            throw OnboardingError(
                "ERR_MASTER_SNAPSHOT_TENANT_MISMATCH",
                "ERP master snapshot belongs to '${masterSnapshot.entityId.value}', not '${entityId.value}'",
            )
        }
        // M-11: Verify ERP master snapshot profile matches requested export erpProfile.
        if (expectedErpProfile != null && masterSnapshot.erpProfile != expectedErpProfile) {
            throw OnboardingError(
                "ERR_MASTER_SNAPSHOT_PROFILE_MISMATCH",
                "ERP master snapshot profile '${masterSnapshot.erpProfile}' does not match export profile '$expectedErpProfile'",
            )
        }
        val missing = linkedSetOf<String>()
        for (v in vouchers) {
            for (l in v.lines) {
                if (l.accountCode !in masterSnapshot.accountCodes) {
                    missing.add("ACCOUNT:${l.accountCode}")
                }
                if (l.partnerCode.isNotBlank() && l.partnerCode !in masterSnapshot.partnerCodes) {
                    missing.add("PARTNER:${l.partnerCode}")
                }
                if (l.costCenterCode.isNotBlank() && l.costCenterCode !in masterSnapshot.costCenterCodes) {
                    missing.add("COST_CENTER:${l.costCenterCode}")
                }
                if (l.vatCode.isNotBlank() && l.vatCode !in masterSnapshot.vatCodes) {
                    missing.add("VAT:${l.vatCode}")
                }
            }
        }
        if (missing.isNotEmpty()) {
            throw OnboardingError(
                "ERR_UNMAPPED_MASTER_CODE",
                "Pre-export master gate blocked ${missing.size} unmapped ERP master code(s): ${missing.sorted()}",
            )
        }
        val ageDays = ChronoUnit.DAYS.between(masterSnapshot.capturedAtUtc, nowUtc)
        return ageDays > MASTER_STALE_DAYS
    }

    /**
     * Generates a deterministic, balanced, SHA-256-sealed daily SBS export bundle.
     */
    fun exportDailyBatch(
        batchId: String,
        entityId: EntityId,
        businessDate: LocalDate,
        erpProfile: SbsErpProfile,
        encoding: SbsFileEncoding,
        vouchers: List<SbsVoucherInput>,
        masterSnapshot: SbsMasterSnapshot,
        transportConfig: SbsTransportConfig = SbsTransportConfig(),
        batchKind: SbsBatchKind = SbsBatchKind.INITIAL,
        parentBatchId: String? = null,
        explicitTagsByIndex: List<String>? = null,
        startingTagSequence: Int = 1,
        maxLinesPerChunk: Int = 300,
        nowUtc: Instant = Instant.now(),
    ): SbsExportBundle {
        SbsSecurityFirewall.enforceTransportSecurity(transportConfig)
        if (vouchers.isEmpty()) {
            throw OnboardingError("ERR_SBS_EMPTY_BATCH", "Cannot export empty SBS voucher batch")
        }
        if (maxLinesPerChunk < 2) {
            throw OnboardingError("ERR_SBS_INVALID_CHUNK_CAP", "maxLinesPerChunk must be >= 2")
        }
        val staleMasterWarning = validateMasterCodes(entityId, vouchers, masterSnapshot, nowUtc, expectedErpProfile = erpProfile)

        val entries = ArrayList<SbsManifestVoucherEntry>(vouchers.size)
        val vouchersByTag = linkedMapOf<String, SbsVoucherInput>()
        val seenIdempKeys = linkedSetOf<String>()
        val taggedMemosByTag = linkedMapOf<String, Pair<String, String>>()
        val batchTbVector = linkedMapOf<String, Long>()
        var totalDebit = 0L
        var totalCredit = 0L
        var totalLines = 0

        for ((idx, v) in vouchers.withIndex()) {
            if (v.lines.size < 2) {
                throw OnboardingError("ERR_VOUCHER_UNBALANCED", "Voucher ${v.sourceEventId} requires >=2 lines")
            }
            SbsSecurityFirewall.assertZeroRawPiiInMemo(v.headerMemo, "voucher#${idx + 1}.header")
            var vDr = 0L
            var vCr = 0L
            val acctNet = linkedMapOf<String, Long>()
            val strictCp949 = encoding == SbsFileEncoding.CP949_STRICT
            for (l in v.lines) {
                if (l.debitKrw < 0L || l.creditKrw < 0L || (l.debitKrw == 0L && l.creditKrw == 0L)) {
                    throw OnboardingError("ERR_VOUCHER_UNBALANCED", "Voucher ${v.sourceEventId} line ${l.lineNo} has invalid debit/credit")
                }
                SbsSecurityFirewall.assertZeroRawPiiInMemo(l.lineMemo, "voucher#${idx + 1}.line#${l.lineNo}")
                if (strictCp949) {
                    encodeStrict(l.lineMemo, SbsFileEncoding.CP949_STRICT)
                }
                // DEF-03 & CG4-OB-B10: Strict overflow-safe integer KRW arithmetic.
                vDr = addExactKrw(vDr, l.debitKrw, "sbs.export.vDr")
                vCr = addExactKrw(vCr, l.creditKrw, "sbs.export.vCr")
                val delta = subtractExactKrw(l.debitKrw, l.creditKrw, "sbs.export.lineDelta")
                acctNet[l.accountCode] = addExactKrw(acctNet[l.accountCode] ?: 0L, delta, "sbs.export.acctNet")
                batchTbVector[l.accountCode] = addExactKrw(batchTbVector[l.accountCode] ?: 0L, delta, "sbs.export.tbVector")
            }
            if (vDr <= 0L || vDr != vCr) {
                throw OnboardingError(
                    "ERR_VOUCHER_UNBALANCED",
                    "Voucher ${v.sourceEventId} fails ₩0 conservation: debit=$vDr credit=$vCr",
                )
            }

            val tag = explicitTagsByIndex?.get(idx)
                ?: formatShortRefTag(businessDate, startingTagSequence + idx, v.isReversal)
            if (v.isReversal && !tag.startsWith("[FR")) {
                throw OnboardingError("ERR_SBS_INVALID_REVERSAL_TAG", "Reversal voucher must use [FR...] tag, got '$tag'")
            }
            if (!v.isReversal && !tag.startsWith("[FB")) {
                throw OnboardingError("ERR_SBS_INVALID_ORIGINAL_TAG", "Original/retry voucher must use [FB...] tag, got '$tag'")
            }
            if (tag in vouchersByTag) {
                throw OnboardingError("ERR_SBS_DUPLICATE_TAG_IN_BATCH", "Duplicate shortRefTag '$tag' inside batch '$batchId'")
            }
            val (fullTaggedMemo, safe20Memo) = buildTaggedMemoAnd20ByteSafe(tag, v.headerMemo, strictCp949 = strictCp949)
            val idempKey = computeVoucherIdempotencyKey(entityId, v)
            // G2-M09: Reject duplicate voucherIdempotencyKey within the same batch instead of doubling trial balance.
            if (!seenIdempKeys.add(idempKey)) {
                throw OnboardingError(
                    "ERR_SBS_DUPLICATE_VOUCHER_IN_BATCH",
                    "Duplicate voucherIdempotencyKey '$idempKey' (sourceEventId=${v.sourceEventId}, revisionNo=${v.revisionNo}) inside batch '$batchId'",
                )
            }

            vouchersByTag[tag] = v
            taggedMemosByTag[tag] = fullTaggedMemo to safe20Memo
            totalDebit = addExactKrw(totalDebit, vDr, "sbs.export.totalDebit")
            totalCredit = addExactKrw(totalCredit, vCr, "sbs.export.totalCredit")
            totalLines += v.lines.size

            entries.add(
                SbsManifestVoucherEntry(
                    shortRefTag = tag,
                    voucherIdempotencyKey = idempKey,
                    postingDate = v.postingDate,
                    debitKrw = vDr,
                    creditKrw = vCr,
                    lineCount = v.lines.size,
                    isReversal = v.isReversal,
                    reversalOfTag = v.reversalOfTag,
                    reversalOfKey = v.reversalOfKey,
                    taggedMemo20ByteSafe = safe20Memo,
                    accountNetVector = acctNet.toSortedMap(),
                ),
            )
        }

        val tbVectorSum = batchTbVector.values.fold(0L) { acc, v -> addExactKrw(acc, v, "sbs.export.tbVectorSum") }
        if (totalDebit != totalCredit || tbVectorSum != 0L) {
            throw OnboardingError("ERR_VOUCHER_UNBALANCED", "Batch '$batchId' failed aggregate ₩0 conservation")
        }

        val files = renderErpFiles(
            batchId = batchId,
            erpProfile = erpProfile,
            encoding = encoding,
            entries = entries,
            vouchersByTag = vouchersByTag,
            taggedMemosByTag = taggedMemosByTag,
            maxLinesPerChunk = maxLinesPerChunk,
        )
        val fileChecksums = files.associate { it.fileName to it.sha256 }.toSortedMap()
        val payloadSha = CanonicalJson.sha256Tagged(CanonicalJson.serialize(fileChecksums))
        val sortedTb = batchTbVector.toSortedMap()

        val manifestSha = computeManifestSha256(
            batchId = batchId,
            entityId = entityId,
            businessDate = businessDate,
            batchKind = batchKind,
            parentBatchId = parentBatchId,
            erpProfile = erpProfile,
            encoding = encoding,
            voucherCount = entries.size,
            lineCount = totalLines,
            totalDebitKrw = totalDebit,
            totalCreditKrw = totalCredit,
            trialBalanceVector = sortedTb,
            fileChecksums = fileChecksums,
            payloadSha256 = payloadSha,
            vouchers = entries,
            exportedAtUtc = nowUtc,
            masterSnapshotStaleWarning = staleMasterWarning,
        )

        val manifest = SbsBatchManifest(
            batchId = batchId,
            entityId = entityId,
            businessDate = businessDate,
            batchKind = batchKind,
            parentBatchId = parentBatchId,
            erpProfile = erpProfile,
            encoding = encoding,
            voucherCount = entries.size,
            lineCount = totalLines,
            totalDebitKrw = totalDebit,
            totalCreditKrw = totalCredit,
            trialBalanceVector = sortedTb,
            fileChecksums = fileChecksums,
            payloadSha256 = payloadSha,
            vouchers = entries,
            manifestSha256 = manifestSha,
            exportedAtUtc = nowUtc,
            masterSnapshotStaleWarning = staleMasterWarning,
        )
        return SbsExportBundle(manifest = manifest, files = files, vouchersByTag = vouchersByTag)
    }

    /**
     * Cryptographically verifies manifest SHA-256 and every exported payload file's SHA-256.
     */
    fun verifyBatchSeal(manifest: SbsBatchManifest, files: List<SbsExportedFile>? = null) {
        val expectedManifestSha = computeManifestSha256(
            batchId = manifest.batchId,
            entityId = manifest.entityId,
            businessDate = manifest.businessDate,
            batchKind = manifest.batchKind,
            parentBatchId = manifest.parentBatchId,
            erpProfile = manifest.erpProfile,
            encoding = manifest.encoding,
            voucherCount = manifest.voucherCount,
            lineCount = manifest.lineCount,
            totalDebitKrw = manifest.totalDebitKrw,
            totalCreditKrw = manifest.totalCreditKrw,
            trialBalanceVector = manifest.trialBalanceVector,
            fileChecksums = manifest.fileChecksums,
            payloadSha256 = manifest.payloadSha256,
            vouchers = manifest.vouchers,
            exportedAtUtc = manifest.exportedAtUtc,
            masterSnapshotStaleWarning = manifest.masterSnapshotStaleWarning,
        )
        if (expectedManifestSha != manifest.manifestSha256) {
            throw OnboardingError(
                "ERR_BATCH_TAMPER_DETECTED",
                "Manifest SHA-256 verification failed on batch '${manifest.batchId}'",
            )
        }
        val expectedPayloadSha = CanonicalJson.sha256Tagged(CanonicalJson.serialize(manifest.fileChecksums.toSortedMap()))
        if (expectedPayloadSha != manifest.payloadSha256) {
            throw OnboardingError(
                "ERR_BATCH_TAMPER_DETECTED",
                "Payload aggregate SHA-256 mismatch on batch '${manifest.batchId}'",
            )
        }
        if (files != null) {
            val fileByName = files.associateBy { it.fileName }
            if (files.size != manifest.fileChecksums.size || fileByName.size != files.size) {
                throw OnboardingError(
                    "ERR_BATCH_TAMPER_DETECTED",
                    "Missing, duplicate, or unexpected exported file in batch '${manifest.batchId}'",
                )
            }
            for ((name, expectedSha) in manifest.fileChecksums) {
                val file = fileByName[name]
                    ?: throw OnboardingError("ERR_BATCH_TAMPER_DETECTED", "Missing sealed file '$name' in batch '${manifest.batchId}'")
                val actualSha = CanonicalJson.sha256Tagged(file.bytes)
                if (actualSha != expectedSha) {
                    throw OnboardingError(
                        "ERR_BATCH_TAMPER_DETECTED",
                        "Payload file '$name' SHA-256 tampered (expected $expectedSha, actual $actualSha)",
                    )
                }
            }
        }
    }

    /**
     * Cryptographically binds `bundle.vouchersByTag` to `bundle.manifest` and `bundle.files` (`CG4-OB-B01(c)`).
     * Rejects emptied, swapped, truncated, or memo-mutated `vouchersByTag` before persistence, retry, or reversal.
     */
    fun verifyBundleBinding(bundle: SbsExportBundle) {
        verifyBatchSeal(bundle.manifest, bundle.files)
        val manifest = bundle.manifest
        val expectedTags = manifest.vouchers.map { it.shortRefTag }.toSet()
        if (expectedTags.size != manifest.vouchers.size || bundle.vouchersByTag.keys != expectedTags) {
            throw OnboardingError(
                "ERR_BATCH_TAMPER_DETECTED",
                "Bundle vouchersByTag keys do not exactly match sealed manifest tags on batch '${manifest.batchId}'",
            )
        }
        val strictCp949 = manifest.encoding == SbsFileEncoding.CP949_STRICT
        val recomputedTb = linkedMapOf<String, Long>()
        for (entry in manifest.vouchers) {
            val v = bundle.vouchersByTag[entry.shortRefTag]
                ?: throw OnboardingError("ERR_BATCH_TAMPER_DETECTED", "Missing voucher for tag '${entry.shortRefTag}'")
            val actualIdempKey = computeVoucherIdempotencyKey(manifest.entityId, v)
            if (actualIdempKey != entry.voucherIdempotencyKey ||
                v.postingDate != entry.postingDate ||
                v.lines.size != entry.lineCount ||
                v.isReversal != entry.isReversal ||
                v.reversalOfTag != entry.reversalOfTag ||
                v.reversalOfKey != entry.reversalOfKey
            ) {
                throw OnboardingError(
                    "ERR_BATCH_TAMPER_DETECTED",
                    "Bundle voucher for tag '${entry.shortRefTag}' does not match sealed manifest entry",
                )
            }
            var vDr = 0L
            var vCr = 0L
            val acctNet = linkedMapOf<String, Long>()
            for (l in v.lines) {
                vDr = addExactKrw(vDr, l.debitKrw, "sbs.verify.vDr")
                vCr = addExactKrw(vCr, l.creditKrw, "sbs.verify.vCr")
                val delta = subtractExactKrw(l.debitKrw, l.creditKrw, "sbs.verify.delta")
                acctNet[l.accountCode] = addExactKrw(acctNet[l.accountCode] ?: 0L, delta, "sbs.verify.acctNet")
                recomputedTb[l.accountCode] = addExactKrw(recomputedTb[l.accountCode] ?: 0L, delta, "sbs.verify.tb")
            }
            if (vDr != entry.debitKrw || vCr != entry.creditKrw || acctNet.toSortedMap() != entry.accountNetVector) {
                throw OnboardingError(
                    "ERR_BATCH_TAMPER_DETECTED",
                    "Bundle voucher amounts/TB vector mismatch for tag '${entry.shortRefTag}'",
                )
            }
            val (_, safe20) = buildTaggedMemoAnd20ByteSafe(entry.shortRefTag, v.headerMemo, strictCp949 = strictCp949)
            if (safe20 != entry.taggedMemo20ByteSafe) {
                throw OnboardingError(
                    "ERR_BATCH_TAMPER_DETECTED",
                    "Bundle voucher memo digest mismatch for tag '${entry.shortRefTag}'",
                )
            }
        }
        if (recomputedTb.toSortedMap() != manifest.trialBalanceVector) {
            throw OnboardingError(
                "ERR_BATCH_TAMPER_DETECTED",
                "Bundle aggregate TB vector mismatch on batch '${manifest.batchId}'",
            )
        }
    }

    /**
     * Generates a filtered, sealed DELTA_RETRY batch containing strictly the missing vouchers
     * while preserving their original 15-byte `[FBYYMMDD-NNNN]` tags and idempotency keys.
     */
    fun generateDeltaRetryBatch(
        retryBatchId: String,
        originalBundle: SbsExportBundle,
        missingShortRefTags: List<String>,
        masterSnapshot: SbsMasterSnapshot,
        transportConfig: SbsTransportConfig = SbsTransportConfig(),
        maxLinesPerChunk: Int = 300,
        nowUtc: Instant = Instant.now(),
    ): SbsExportBundle {
        verifyBundleBinding(originalBundle)
        if (missingShortRefTags.isEmpty()) {
            throw OnboardingError("ERR_SBS_NO_MISSING_VOUCHERS", "DELTA_RETRY requested with empty missingShortRefTags")
        }
        val distinctMissing = missingShortRefTags.distinct()
        val missingVouchers = distinctMissing.map { tag ->
            originalBundle.vouchersByTag[tag]
                ?: throw OnboardingError("ERR_SBS_UNKNOWN_TAG", "Missing tag '$tag' not found in original batch '${originalBundle.manifest.batchId}'")
        }
        return exportDailyBatch(
            batchId = retryBatchId,
            entityId = originalBundle.manifest.entityId,
            businessDate = originalBundle.manifest.businessDate,
            erpProfile = originalBundle.manifest.erpProfile,
            encoding = originalBundle.manifest.encoding,
            vouchers = missingVouchers,
            masterSnapshot = masterSnapshot,
            transportConfig = transportConfig,
            batchKind = SbsBatchKind.DELTA_RETRY,
            parentBatchId = originalBundle.manifest.batchId,
            explicitTagsByIndex = distinctMissing,
            maxLinesPerChunk = maxLinesPerChunk,
            nowUtc = nowUtc,
        )
    }

    /**
     * Generates a sealed balanced CONTRA_REVERSAL (`역분개`) batch flipping every DR<->CR leg strictly
     * for the excess duplicate upload copies, assigning monotonic same-day `[FRYYMMDD-NNNN]` tags.
     */
    fun generateContraReversalBatch(
        reversalBatchId: String,
        originalBundle: SbsExportBundle,
        duplicateDetails: List<SbsDuplicateDetail>,
        masterSnapshot: SbsMasterSnapshot,
        existingReversalManifests: List<SbsBatchManifest> = emptyList(),
        transportConfig: SbsTransportConfig = SbsTransportConfig(),
        maxLinesPerChunk: Int = 300,
        nowUtc: Instant = Instant.now(),
    ): SbsExportBundle {
        verifyBundleBinding(originalBundle)
        val priorCountByOrigTag = linkedMapOf<String, Int>()
        var existingReversalSeqMax = 0
        for (revManifest in existingReversalManifests) {
            verifyBatchSeal(revManifest)
            if (revManifest.batchKind != SbsBatchKind.CONTRA_REVERSAL ||
                revManifest.entityId != originalBundle.manifest.entityId ||
                revManifest.parentBatchId != originalBundle.manifest.batchId
            ) {
                throw OnboardingError(
                    "ERR_SBS_INVALID_REVERSAL_MANIFEST",
                    "Existing reversal manifest '${revManifest.batchId}' does not match parent batch '${originalBundle.manifest.batchId}'",
                )
            }
            for (v in revManifest.vouchers) {
                if (v.shortRefTag.startsWith("[FR")) {
                    val seq = v.shortRefTag.substring(10, 14).toInt()
                    if (seq > existingReversalSeqMax) existingReversalSeqMax = seq
                }
                v.reversalOfTag?.let { origTag ->
                    priorCountByOrigTag[origTag] = (priorCountByOrigTag[origTag] ?: 0) + 1
                }
            }
        }

        val reversalVouchers = mutableListOf<SbsVoucherInput>()
        val originalEntryByTag = originalBundle.manifest.vouchers.associateBy { it.shortRefTag }

        for (dup in duplicateDetails) {
            if (dup.unresolvedExcessCount <= 0) continue
            // CG4 Major #12: Require distinct, non-blank ERP voucher numbers for every excess copy being reversed.
            val normalizedExcessNos = dup.excessErpVoucherNos.map { it.trim() }.filter { it.isNotEmpty() }
            if (normalizedExcessNos.size < dup.unresolvedExcessCount ||
                normalizedExcessNos.distinct().size != dup.excessErpVoucherNos.size
            ) {
                throw OnboardingError(
                    "ERR_SBS_INVALID_DUPLICATE_DETAIL",
                    "Duplicate detail for '${dup.shortRefTag}' must provide distinct non-blank excessErpVoucherNos for ${dup.unresolvedExcessCount} excess copy(ies)",
                )
            }
            val origVoucher = originalBundle.vouchersByTag[dup.shortRefTag]
                ?: throw OnboardingError("ERR_SBS_UNKNOWN_TAG", "Duplicate tag '${dup.shortRefTag}' not in original batch")
            val origEntry = originalEntryByTag.getValue(dup.shortRefTag)
            val priorCount = priorCountByOrigTag[dup.shortRefTag] ?: 0
            for (copyIdx in 1..dup.unresolvedExcessCount) {
                val flippedLines = origVoucher.lines.map { l ->
                    l.copy(
                        debitKrw = l.creditKrw,
                        creditKrw = l.debitKrw,
                        lineMemo = "역분개 ${dup.shortRefTag} ${l.lineMemo}".trim(),
                    )
                }
                reversalVouchers.add(
                    SbsVoucherInput(
                        sourceEventId = origVoucher.sourceEventId,
                        revisionNo = origVoucher.revisionNo + priorCount + copyIdx,
                        postingDate = origVoucher.postingDate,
                        voucherType = "CONTRA_REVERSAL",
                        headerMemo = "중복업로드 역분개 ${dup.shortRefTag}",
                        isReversal = true,
                        reversalOfTag = dup.shortRefTag,
                        reversalOfKey = origEntry.voucherIdempotencyKey,
                        lines = flippedLines,
                    ),
                )
            }
        }
        if (reversalVouchers.isEmpty()) {
            throw OnboardingError("ERR_SBS_NO_DUPLICATES_TO_REVERSE", "No unresolved excess duplicates to reverse")
        }
        return exportDailyBatch(
            batchId = reversalBatchId,
            entityId = originalBundle.manifest.entityId,
            businessDate = originalBundle.manifest.businessDate,
            erpProfile = originalBundle.manifest.erpProfile,
            encoding = originalBundle.manifest.encoding,
            vouchers = reversalVouchers,
            masterSnapshot = masterSnapshot,
            transportConfig = transportConfig,
            batchKind = SbsBatchKind.CONTRA_REVERSAL,
            parentBatchId = originalBundle.manifest.batchId,
            startingTagSequence = existingReversalSeqMax + 1,
            maxLinesPerChunk = maxLinesPerChunk,
            nowUtc = nowUtc,
        )
    }

    /**
     * 1-Click Fail-Closed Posting-Log Reconciler (`G7` / `SBS-erp-transfer-spec.md §2.2-2.3`).
     */
    fun reconcilePostingLog(
        originalManifest: SbsBatchManifest,
        erpPostingLog: List<ErpPostingLogRow>,
        reversalManifests: List<SbsBatchManifest> = emptyList(),
        erpTrialBalance: List<ErpTrialBalanceEntry>? = null,
        nowUtc: Instant = Instant.now(),
    ): SbsReconciliationReport {
        // 1. Cryptographically verify manifest_sha256 on original & ALL reversal manifests unconditionally.
        verifyBatchSeal(originalManifest)
        val seenReversalTags = linkedSetOf<String>()
        val reversalEntriesByTag = linkedMapOf<String, SbsManifestVoucherEntry>()
        val origByTag = originalManifest.vouchers.associateBy { it.shortRefTag }
        for (revManifest in reversalManifests) {
            verifyBatchSeal(revManifest)
            if (revManifest.batchKind != SbsBatchKind.CONTRA_REVERSAL) {
                throw OnboardingError("ERR_SBS_INVALID_REVERSAL_MANIFEST", "Manifest '${revManifest.batchId}' is not CONTRA_REVERSAL")
            }
            if (revManifest.entityId != originalManifest.entityId) {
                throw OnboardingError(
                    "ERR_SBS_INVALID_REVERSAL_MANIFEST",
                    "Reversal manifest '${revManifest.batchId}' entity '${revManifest.entityId.value}' != '${originalManifest.entityId.value}'",
                )
            }
            if (revManifest.parentBatchId != originalManifest.batchId) {
                throw OnboardingError(
                    "ERR_SBS_INVALID_REVERSAL_MANIFEST",
                    "Reversal manifest '${revManifest.batchId}' parentBatchId '${revManifest.parentBatchId}' != '${originalManifest.batchId}'",
                )
            }
            for (v in revManifest.vouchers) {
                if (!v.isReversal || !v.shortRefTag.startsWith("[FR")) {
                    throw OnboardingError(
                        "ERR_SBS_INVALID_REVERSAL_MANIFEST",
                        "Reversal voucher '${v.shortRefTag}' is missing reversal marker or [FR...] tag",
                    )
                }
                if (!seenReversalTags.add(v.shortRefTag)) {
                    throw OnboardingError("ERR_REVERSAL_TAG_COLLISION", "Colliding reversal tag '${v.shortRefTag}' across reversal manifests")
                }
                val targetOrig = v.reversalOfTag?.let { origByTag[it] }
                    ?: throw OnboardingError(
                        "ERR_SBS_INVALID_REVERSAL_MANIFEST",
                        "Reversal '${v.shortRefTag}' references unknown original tag '${v.reversalOfTag}'",
                    )
                if (v.reversalOfKey != targetOrig.voucherIdempotencyKey) {
                    throw OnboardingError(
                        "ERR_SBS_INVALID_REVERSAL_MANIFEST",
                        "Reversal '${v.shortRefTag}' reversalOfKey '${v.reversalOfKey}' != target key '${targetOrig.voucherIdempotencyKey}'",
                    )
                }
                if (v.postingDate != targetOrig.postingDate ||
                    v.debitKrw != targetOrig.debitKrw ||
                    v.creditKrw != targetOrig.creditKrw ||
                    v.lineCount != targetOrig.lineCount
                ) {
                    throw OnboardingError(
                        "ERR_SBS_INVALID_REVERSAL_MANIFEST",
                        "Reversal '${v.shortRefTag}' date/amount/lineCount does not match original '${targetOrig.shortRefTag}'",
                    )
                }
                val expectedNegated = targetOrig.accountNetVector.mapValues { (_, net) -> negateExactKrw(net, "sbs.reconcile.negateTb") }
                if (v.accountNetVector != expectedNegated) {
                    throw OnboardingError(
                        "ERR_SBS_UNFLIPPED_REVERSAL_MANIFEST",
                        "Reversal '${v.shortRefTag}' does not invert DR/CR polarity of '${targetOrig.shortRefTag}'",
                    )
                }
                reversalEntriesByTag[v.shortRefTag] = v
            }
        }

        val pendingTags = linkedSetOf<String>()
        val postedOrigByTag = linkedMapOf<String, MutableList<ErpPostingLogRow>>()
        val postedRevByTag = linkedMapOf<String, MutableList<ErpPostingLogRow>>()
        val outOfBand = mutableListOf<String>()
        val mismatches = mutableListOf<SbsFieldMismatch>()
        val reversalIssues = mutableListOf<String>()

        var hasAnyReversalRowsInLog = false

        // CG4 Major #12 & G4-M07(a): Deduplicate repeated identical export rows sharing the SAME (postingDate, erpVoucherNo)
        // so daily-resetting ERP voucher numbers (e.g. "0001" on Nov 1 & Nov 2) NEVER false-fail as conflicting duplicates!
        val seenByErpVoucherNo = linkedMapOf<Pair<LocalDate, String>, Pair<String?, ErpPostingLogRow>>()
        for (row in erpPostingLog) {
            val tag = extractShortRefTag(row.externalRef) ?: extractShortRefTag(row.memo)
            val normErpNo = CanonicalJson.normalizeNfc(row.erpVoucherNo).trim()
            if (normErpNo.isNotEmpty()) {
                val erpNoKey = row.postingDate to normErpNo
                val prev = seenByErpVoucherNo[erpNoKey]
                if (prev != null) {
                    val (prevTag, prevRow) = prev
                    val identical = prevTag == tag &&
                        prevRow.postingDate == row.postingDate &&
                        prevRow.status == row.status &&
                        prevRow.debitKrw == row.debitKrw &&
                        prevRow.creditKrw == row.creditKrw &&
                        prevRow.lineCount == row.lineCount
                    if (identical) {
                        continue
                    } else {
                        mismatches.add(
                            SbsFieldMismatch(
                                shortRefTag = tag ?: prevTag ?: "UNKNOWN",
                                erpVoucherNo = normErpNo,
                                reason = "CONFLICTING_DUPLICATE_ERP_VOUCHER_NO",
                                debitVarianceKrw = subtractExactKrw(row.debitKrw, prevRow.debitKrw, "sbs.reconcile.dupErpNoDiff"),
                            ),
                        )
                        continue
                    }
                }
                seenByErpVoucherNo[erpNoKey] = tag to row
            }
            if (tag == null) {
                outOfBand.add(row.erpVoucherNo)
                continue
            }
            if (tag.startsWith("[FR")) hasAnyReversalRowsInLog = true

            if (row.status == ErpVoucherStatus.PENDING) {
                if (tag in origByTag || tag in reversalEntriesByTag) {
                    pendingTags.add(tag)
                } else {
                    outOfBand.add(row.erpVoucherNo)
                }
                continue
            }

            when {
                tag in origByTag -> postedOrigByTag.getOrPut(tag) { mutableListOf() }.add(row)
                tag in reversalEntriesByTag -> postedRevByTag.getOrPut(tag) { mutableListOf() }.add(row)
                else -> outOfBand.add(row.erpVoucherNo)
            }
        }

        // Reconciling ANY contra-reversal REQUIRES ERP Trial Balance to prove exact DR/CR polarity.
        if ((reversalManifests.isNotEmpty() || hasAnyReversalRowsInLog) && erpTrialBalance.isNullOrEmpty()) {
            throw OnboardingError(
                "ERR_REVERSAL_REQUIRES_TRIAL_BALANCE",
                "Reconciling contra-reversal (역분개) batches requires ERP Trial Balance (합계잔액시산표) polarity verification",
            )
        }

        // Verify posted reversal rows match reversal manifests cleanly (no missing/mutated/double-uploaded reversals).
        val validPostedReversalsByOrigTag = linkedMapOf<String, Int>()
        var actualPostedRevDebit = 0L
        for ((revTag, revEntry) in reversalEntriesByTag) {
            val rows = postedRevByTag[revTag].orEmpty()
            if (rows.isEmpty()) {
                reversalIssues.add("MISSING_REVERSAL:$revTag")
                continue
            }
            if (rows.size > 1) {
                reversalIssues.add("DOUBLE_UPLOADED_REVERSAL:$revTag(count=${rows.size})")
            }
            var cleanMatches = 0
            for (r in rows) {
                actualPostedRevDebit = addExactKrw(actualPostedRevDebit, r.debitKrw, "sbs.reconcile.actualPostedRevDebit")
                val fieldErr = checkRowMatchesEntry(r, revEntry)
                if (fieldErr != null) {
                    mismatches.add(fieldErr)
                    reversalIssues.add("MUTATED_REVERSAL:$revTag:${fieldErr.reason}")
                } else {
                    cleanMatches++
                }
            }
            if (cleanMatches == 1 && rows.size == 1 && revEntry.reversalOfTag != null) {
                validPostedReversalsByOrigTag[revEntry.reversalOfTag] =
                    (validPostedReversalsByOrigTag[revEntry.reversalOfTag] ?: 0) + 1
            }
        }

        // Match original vouchers.
        val missingTags = mutableListOf<String>()
        val duplicateDetails = mutableListOf<SbsDuplicateDetail>()
        val unresolvedDuplicateTags = mutableListOf<String>()
        var matchedCount = 0
        var resolvedDuplicateCount = 0
        var actualPostedOrigDebit = 0L

        for ((tag, origEntry) in origByTag) {
            val rows = postedOrigByTag[tag].orEmpty()
            val revApplied = validPostedReversalsByOrigTag[tag] ?: 0
            if (rows.isEmpty()) {
                // M-11: Do not double-count PENDING unapproved vouchers as MISSING.
                if (tag !in pendingTags) {
                    missingTags.add(tag)
                }
                if (revApplied > 0) {
                    reversalIssues.add("OVER_REVERSED:$tag(excess=0,reversals=$revApplied)")
                }
                continue
            }
            var validRows = 0
            for (r in rows) {
                actualPostedOrigDebit = addExactKrw(actualPostedOrigDebit, r.debitKrw, "sbs.reconcile.actualPostedOrigDebit")
                val err = checkRowMatchesEntry(r, origEntry)
                if (err != null) {
                    mismatches.add(err)
                } else {
                    validRows++
                }
            }
            if (validRows >= 1) matchedCount++

            val excessCount = (rows.size - 1).coerceAtLeast(0)
            if (revApplied > excessCount) {
                reversalIssues.add("OVER_REVERSED:$tag(excess=$excessCount,reversals=$revApplied)")
            }

            if (rows.size > 1) {
                val resolved = minOf(excessCount, revApplied)
                val unresolved = excessCount - resolved
                resolvedDuplicateCount += resolved
                val excessVoucherNos = rows.drop(1).map { it.erpVoucherNo }
                val excessOverpost = multiplyExactKrw(excessVoucherNos.size.toLong(), origEntry.debitKrw, "sbs.reconcile.excessOverpost")
                duplicateDetails.add(
                    SbsDuplicateDetail(
                        shortRefTag = tag,
                        postedCount = rows.size,
                        excessCount = excessCount,
                        resolvedReversalCount = resolved,
                        unresolvedExcessCount = unresolved,
                        excessErpVoucherNos = excessVoucherNos,
                        excessOverpostKrw = excessOverpost,
                    ),
                )
                if (unresolved > 0) {
                    unresolvedDuplicateTags.add(tag)
                }
            }
        }

        // Per-account Trial Balance parity check (exact ₩0 drift across every account).
        val tbAccountDrifts = linkedMapOf<String, Long>()
        val tbVerified = !erpTrialBalance.isNullOrEmpty()
        if (erpTrialBalance != null && erpTrialBalance.isNotEmpty()) {
            val actualTbMap = linkedMapOf<String, Long>()
            for (tbEntry in erpTrialBalance) {
                val normAcct = CanonicalJson.normalizeNfc(tbEntry.accountCode).trim()
                if (actualTbMap.putIfAbsent(normAcct, tbEntry.netBalanceKrw) != null) {
                    throw OnboardingError(
                        "ERR_SBS_DUPLICATE_TB_ACCOUNT",
                        "Duplicate ERP Trial Balance account entry '$normAcct'",
                    )
                }
            }
            val allAccounts = (originalManifest.trialBalanceVector.keys + actualTbMap.keys).sorted()
            for (acct in allAccounts) {
                val expectedNet = originalManifest.trialBalanceVector[acct] ?: 0L
                val actualNet = actualTbMap[acct] ?: 0L
                val drift = subtractExactKrw(actualNet, expectedNet, "sbs.reconcile.tbDrift@$acct")
                if (drift != 0L) {
                    tbAccountDrifts[acct] = drift
                }
            }
        }

        val netDebitDriftKrw = subtractExactKrw(
            subtractExactKrw(actualPostedOrigDebit, actualPostedRevDebit, "sbs.reconcile.netPosted"),
            originalManifest.totalDebitKrw,
            "sbs.reconcile.netDebitDrift",
        )
        val isClean = missingTags.isEmpty() &&
            unresolvedDuplicateTags.isEmpty() &&
            pendingTags.isEmpty() &&
            mismatches.isEmpty() &&
            reversalIssues.isEmpty() &&
            outOfBand.isEmpty() &&
            netDebitDriftKrw == 0L &&
            tbVerified &&
            tbAccountDrifts.isEmpty()

        return SbsReconciliationReport(
            reconcileId = UUID.randomUUID(),
            entityId = originalManifest.entityId,
            batchId = originalManifest.batchId,
            status = if (isClean) SbsReconcileStatus.RECONCILED_CLEAN else SbsReconcileStatus.ACTION_REQUIRED,
            matchedCount = matchedCount,
            missingShortRefTags = missingTags,
            duplicateDetails = duplicateDetails,
            unresolvedDuplicateTags = unresolvedDuplicateTags,
            resolvedDuplicateCount = resolvedDuplicateCount,
            pendingUnapprovedTags = pendingTags.toList(),
            fieldMismatches = mismatches,
            reversalIssues = reversalIssues,
            outOfBandErpVoucherNos = outOfBand,
            netDebitDriftKrw = netDebitDriftKrw,
            tbVerified = tbVerified,
            tbAccountDrifts = tbAccountDrifts,
            watermarkStampedUtc = if (isClean) nowUtc else null,
        )
    }

    private fun checkRowMatchesEntry(row: ErpPostingLogRow, expected: SbsManifestVoucherEntry): SbsFieldMismatch? {
        if (row.postingDate != expected.postingDate) {
            return SbsFieldMismatch(
                expected.shortRefTag,
                row.erpVoucherNo,
                "DATE_MISMATCH:${row.postingDate}!=${expected.postingDate}",
                subtractExactKrw(row.debitKrw, expected.debitKrw, "sbs.reconcile.dateMismatchDiff"),
            )
        }
        if (row.debitKrw != expected.debitKrw || row.creditKrw != expected.creditKrw) {
            return SbsFieldMismatch(
                expected.shortRefTag,
                row.erpVoucherNo,
                "AMOUNT_MISMATCH:dr=${row.debitKrw}/${expected.debitKrw},cr=${row.creditKrw}/${expected.creditKrw}",
                subtractExactKrw(row.debitKrw, expected.debitKrw, "sbs.reconcile.amountMismatchDiff"),
            )
        }
        if (row.lineCount != expected.lineCount) {
            return SbsFieldMismatch(expected.shortRefTag, row.erpVoucherNo, "LINE_COUNT_MISMATCH:${row.lineCount}!=${expected.lineCount}", 0L)
        }
        return null
    }

    private fun renderErpFiles(
        batchId: String,
        erpProfile: SbsErpProfile,
        encoding: SbsFileEncoding,
        entries: List<SbsManifestVoucherEntry>,
        vouchersByTag: Map<String, SbsVoucherInput>,
        taggedMemosByTag: Map<String, Pair<String, String>>,
        maxLinesPerChunk: Int,
    ): List<SbsExportedFile> {
        val strictCp949 = encoding == SbsFileEncoding.CP949_STRICT
        if (erpProfile == SbsErpProfile.SAP_B1_DTW) {
            val ojdtLines = mutableListOf("RecordKey\tRefDate\tTaxDate\tMemo\tRef1\tRef2\tU_FableBatchKey")
            val jdt1Lines = mutableListOf("ParentKey\tLineNum\tAccountCode\tShortName\tDebit\tCredit\tLineMemo\tCostingCode\tVatGroup")
            var totalJdtLines = 0
            for ((idx, entry) in entries.withIndex()) {
                val recordKey = idx + 1
                val v = vouchersByTag.getValue(entry.shortRefTag)
                // CG4 Major #11: Write 20-byte CP949-safe truncated memos into exported ERP files.
                val safe20HeaderMemo = taggedMemosByTag.getValue(entry.shortRefTag).second
                ojdtLines.add(
                    listOf(
                        recordKey.toString(),
                        v.postingDate.format(DateTimeFormatter.BASIC_ISO_DATE),
                        v.postingDate.format(DateTimeFormatter.BASIC_ISO_DATE),
                        neutralizeFormulaInjection(sanitizeControlChars(safe20HeaderMemo, replaceTabs = true)),
                        neutralizeFormulaInjection(sanitizeControlChars(batchId, replaceTabs = true)),
                        entry.shortRefTag,
                        entry.voucherIdempotencyKey,
                    ).joinToString("\t"),
                )
                for ((lIdx, l) in v.lines.withIndex()) {
                    totalJdtLines++
                    val cleanLineMemo = sanitizeControlChars(l.lineMemo, replaceTabs = true).trim()
                    val safe20LineMemo = buildTaggedMemoAnd20ByteSafe(entry.shortRefTag, cleanLineMemo, strictCp949 = strictCp949).second
                    jdt1Lines.add(
                        listOf(
                            recordKey.toString(),
                            lIdx.toString(),
                            neutralizeFormulaInjection(sanitizeControlChars(l.accountCode, replaceTabs = true)),
                            neutralizeFormulaInjection(sanitizeControlChars(l.partnerCode, replaceTabs = true)),
                            l.debitKrw.toString(),
                            l.creditKrw.toString(),
                            neutralizeFormulaInjection(safe20LineMemo),
                            neutralizeFormulaInjection(sanitizeControlChars(l.costCenterCode, replaceTabs = true)),
                            neutralizeFormulaInjection(sanitizeControlChars(l.vatCode, replaceTabs = true)),
                        ).joinToString("\t"),
                    )
                }
            }
            val ojdtBytes = encodeStrict(ojdtLines.joinToString("\r\n") + "\r\n", encoding)
            val jdt1Bytes = encodeStrict(jdt1Lines.joinToString("\r\n") + "\r\n", encoding)
            return listOf(
                SbsExportedFile("OJDT_$batchId.tsv", 1, entries.size, encoding, ojdtBytes, CanonicalJson.sha256Tagged(ojdtBytes)),
                SbsExportedFile("JDT1_$batchId.tsv", 1, totalJdtLines, encoding, jdt1Bytes, CanonicalJson.sha256Tagged(jdt1Bytes)),
            )
        }

        // Whole-voucher chunking for CSV profiles (never splits a voucher across chunk files).
        val chunks = mutableListOf<List<SbsManifestVoucherEntry>>()
        var curChunk = mutableListOf<SbsManifestVoucherEntry>()
        var curLines = 0
        for (entry in entries) {
            if (curChunk.isNotEmpty() && curLines + entry.lineCount > maxLinesPerChunk) {
                chunks.add(curChunk)
                curChunk = mutableListOf()
                curLines = 0
            }
            curChunk.add(entry)
            curLines += entry.lineCount
        }
        if (curChunk.isNotEmpty()) chunks.add(curChunk)

        val headerCols = when (erpProfile) {
            SbsErpProfile.DOUZONE -> listOf("회계일자", "전표번호", "라인번호", "계정코드", "거래처코드", "차변금액", "대변금액", "적요", "부서코드", "세무구분", "외부참조태그")
            SbsErpProfile.YOUNGLIMWON -> listOf("기표일자", "결의번호", "행번호", "계정과목코드", "거래처코드", "차변", "대변", "적요내용", "귀속부서", "증빙유형", "외부참조태그")
            SbsErpProfile.ECOUNT -> listOf("일자", "순번", "계정코드", "거래처코드", "차변금액", "대변금액", "적요", "부서", "부가세유형", "참조키")
            else -> listOf("전표일자", "전표번호", "라인", "계정코드", "거래처코드", "차변금액", "대변금액", "적요", "코스트센터", "세무구분", "참조태그")
        }

        return chunks.mapIndexed { chunkIdx, chunkEntries ->
            val csvLines = mutableListOf(Sw00LocalPiiScrubber.formatDelimitedLine(headerCols, ','))
            var chunkLineCount = 0
            for ((vIdx, entry) in chunkEntries.withIndex()) {
                val v = vouchersByTag.getValue(entry.shortRefTag)
                val fullMemo = taggedMemosByTag.getValue(entry.shortRefTag).first
                val seqGroup = (vIdx + 1).toString()
                for (l in v.lines) {
                    chunkLineCount++
                    val rawLineMemo = l.lineMemo.ifBlank { fullMemo.removePrefix(entry.shortRefTag).trim() }
                    // CG4 Major #11: Write 20-byte CP949-safe truncated memos into exported ERP CSV files.
                    val safe20LineMemo = buildTaggedMemoAnd20ByteSafe(
                        shortRefTag = entry.shortRefTag,
                        rawMemo = sanitizeControlChars(rawLineMemo, replaceTabs = false),
                        strictCp949 = strictCp949,
                    ).second
                    val rowCols = if (erpProfile == SbsErpProfile.ECOUNT) {
                        listOf(
                            v.postingDate.format(DateTimeFormatter.BASIC_ISO_DATE),
                            seqGroup,
                            neutralizeFormulaInjection(sanitizeControlChars(l.accountCode, replaceTabs = false)),
                            neutralizeFormulaInjection(sanitizeControlChars(l.partnerCode, replaceTabs = false)),
                            l.debitKrw.toString(),
                            l.creditKrw.toString(),
                            neutralizeFormulaInjection(safe20LineMemo),
                            neutralizeFormulaInjection(sanitizeControlChars(l.costCenterCode, replaceTabs = false)),
                            neutralizeFormulaInjection(sanitizeControlChars(l.vatCode, replaceTabs = false)),
                            entry.shortRefTag,
                        )
                    } else {
                        listOf(
                            v.postingDate.toString(),
                            entry.shortRefTag.removeSurrounding("[", "]"),
                            l.lineNo.toString(),
                            neutralizeFormulaInjection(sanitizeControlChars(l.accountCode, replaceTabs = false)),
                            neutralizeFormulaInjection(sanitizeControlChars(l.partnerCode, replaceTabs = false)),
                            l.debitKrw.toString(),
                            l.creditKrw.toString(),
                            neutralizeFormulaInjection(safe20LineMemo),
                            neutralizeFormulaInjection(sanitizeControlChars(l.costCenterCode, replaceTabs = false)),
                            neutralizeFormulaInjection(sanitizeControlChars(l.vatCode, replaceTabs = false)),
                            entry.shortRefTag,
                        )
                    }
                    csvLines.add(Sw00LocalPiiScrubber.formatDelimitedLine(rowCols, ','))
                }
            }
            val bytes = encodeStrict(csvLines.joinToString("\r\n") + "\r\n", encoding)
            val fileName = if (chunks.size == 1) {
                "${batchId}_${erpProfile.name.lowercase()}.csv"
            } else {
                "${batchId}_${erpProfile.name.lowercase()}_part${chunkIdx + 1}.csv"
            }
            SbsExportedFile(fileName, chunkIdx + 1, chunkLineCount, encoding, bytes, CanonicalJson.sha256Tagged(bytes))
        }
    }

    fun encodeStrict(text: String, encoding: SbsFileEncoding): ByteArray {
        val norm = CanonicalJson.normalizeNfc(text)
        return when (encoding) {
            SbsFileEncoding.UTF8_BOM -> UTF8_BOM_BYTES + norm.toByteArray(StandardCharsets.UTF_8)
            SbsFileEncoding.CP949_STRICT -> {
                val enc = CP949.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                val bb: ByteBuffer = try {
                    enc.encode(CharBuffer.wrap(norm))
                } catch (ex: CharacterCodingException) {
                    throw OnboardingError(
                        "ERR_CP949_ENCODING_LOSS",
                        "Strict CP949 encoding rejected unmappable character(s): ${ex.message}",
                    )
                }
                val out = ByteArray(bb.remaining())
                bb.get(out)
                out
            }
        }
    }

    internal fun computeManifestSha256(
        batchId: String,
        entityId: EntityId,
        businessDate: LocalDate,
        batchKind: SbsBatchKind,
        parentBatchId: String?,
        erpProfile: SbsErpProfile,
        encoding: SbsFileEncoding,
        voucherCount: Int,
        lineCount: Int,
        totalDebitKrw: Long,
        totalCreditKrw: Long,
        trialBalanceVector: Map<String, Long>,
        fileChecksums: Map<String, String>,
        payloadSha256: String,
        vouchers: List<SbsManifestVoucherEntry>,
        exportedAtUtc: Instant,
        masterSnapshotStaleWarning: Boolean,
    ): String {
        val vList = vouchers.map { v ->
            linkedMapOf(
                "short_ref_tag" to v.shortRefTag,
                "voucher_idempotency_key" to v.voucherIdempotencyKey,
                "posting_date" to v.postingDate.toString(),
                "debit_krw" to v.debitKrw,
                "credit_krw" to v.creditKrw,
                "line_count" to v.lineCount,
                "is_reversal" to v.isReversal,
                "reversal_of_tag" to v.reversalOfTag,
                "reversal_of_key" to v.reversalOfKey,
                "tagged_memo_20b_safe" to v.taggedMemo20ByteSafe,
                "account_net_vector" to v.accountNetVector.toSortedMap(),
            )
        }
        return CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                linkedMapOf(
                    "batch_id" to batchId,
                    "entity_id" to entityId.value,
                    "business_date" to businessDate.toString(),
                    "batch_kind" to batchKind.name,
                    "parent_batch_id" to parentBatchId,
                    "erp_profile" to erpProfile.name,
                    "encoding" to encoding.name,
                    "voucher_count" to voucherCount,
                    "line_count" to lineCount,
                    "total_debit_krw" to totalDebitKrw,
                    "total_credit_krw" to totalCreditKrw,
                    "trial_balance_vector" to trialBalanceVector.toSortedMap(),
                    "file_checksums" to fileChecksums.toSortedMap(),
                    "payload_sha256" to payloadSha256,
                    "vouchers" to vList,
                    "exported_at_utc" to exportedAtUtc.toString(),
                    "master_snapshot_stale_warning" to masterSnapshotStaleWarning,
                ),
            ),
        )
    }
}

class SbsErpTransferService(
    private val writerPool: HikariDataSource,
    private val writeGate: WriteGate,
    private val watermarkPort: MirrorWatermarkPort = WriteGateMirrorWatermarkPort,
    private val shadowScope: Firm1ShadowScopeConfig? = null,
) {
    private fun enforceShadowScopeOnBundle(
        bundle: SbsExportBundle,
        workflowCode: String,
    ) {
        val scope = shadowScope ?: return
        val m = bundle.manifest
        Bt05ShadowScopeGate.assertEntityAndWorkflowInScope(scope, listOf(m.entityId), workflowCode)
        val pseudoLines = bundle.vouchersByTag.values.flatMap { v ->
            v.lines.mapIndexed { idx, l ->
                NormalizedJournalLine(
                    sourceLineNo = idx + 1,
                    erpProfile = Sw00ErpProfile.DOUZONE,
                    voucherNo = v.sourceEventId.toString(),
                    postingDate = v.postingDate,
                    accountCode = l.accountCode,
                    accountName = l.accountCode,
                    counterpartyCode = l.partnerCode,
                    debitKrw = l.debitKrw,
                    creditKrw = l.creditKrw,
                    memo = "${v.headerMemo} ${l.lineMemo}".trim(),
                    costCenter = l.costCenterCode,
                    evidenceType = v.voucherType,
                )
            }
        }
        val tbPseudoLines = m.trialBalanceVector.entries.mapIndexed { idx, (acct, net) ->
            NormalizedJournalLine(
                sourceLineNo = idx + 1,
                erpProfile = Sw00ErpProfile.DOUZONE,
                voucherNo = m.batchId,
                postingDate = m.businessDate,
                accountCode = acct,
                accountName = acct,
                counterpartyCode = "",
                debitKrw = if (net >= 0L) net else 0L,
                creditKrw = if (net < 0L) negateExactKrw(net, "sbs.scope.tbNet") else 0L,
                memo = "",
            )
        }
        val allLines = pseudoLines + tbPseudoLines
        if (allLines.isNotEmpty()) {
            Bt05ShadowScopeGate.assertJournalLinesWithinShadowScope(scope, allLines)
        }
    }

    fun persistMasterSnapshot(
        snapshot: SbsMasterSnapshot,
        workflowCode: String = Firm1ShadowScopeConfig.P2P_SHADOW_WORKFLOW_CODE,
    ): String {
        shadowScope?.let { scope ->
            Bt05ShadowScopeGate.assertEntityAndWorkflowInScope(scope, listOf(snapshot.entityId), workflowCode)
        }
        val sha = CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                linkedMapOf(
                    "snapshot_id" to snapshot.snapshotId.toString(),
                    "entity_id" to snapshot.entityId.value,
                    "erp_profile" to snapshot.erpProfile.name,
                    "captured_at_utc" to snapshot.capturedAtUtc.toString(),
                    "account_codes" to snapshot.accountCodes.sorted(),
                    "partner_codes" to snapshot.partnerCodes.sorted(),
                    "cost_center_codes" to snapshot.costCenterCodes.sorted(),
                    "vat_codes" to snapshot.vatCodes.sorted(),
                ),
            ),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                OnboardingDatabaseBootstrap.setLocalEntityContext(conn, snapshot.entityId.value)
                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.sbs_erp_master_snapshot (
                        snapshot_id, entity_id, erp_profile, captured_at_utc,
                        account_codes, partner_codes, cost_center_codes, vat_codes, snapshot_sha256
                    ) VALUES (?,?,?,?,?,?,?,?,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, snapshot.snapshotId)
                    ps.setString(2, snapshot.entityId.value)
                    ps.setString(3, snapshot.erpProfile.name)
                    ps.setTimestamp(4, Timestamp.from(snapshot.capturedAtUtc))
                    ps.setArray(5, conn.createArrayOf("text", snapshot.accountCodes.sorted().toTypedArray()))
                    ps.setArray(6, conn.createArrayOf("text", snapshot.partnerCodes.sorted().toTypedArray()))
                    ps.setArray(7, conn.createArrayOf("text", snapshot.costCenterCodes.sorted().toTypedArray()))
                    ps.setArray(8, conn.createArrayOf("text", snapshot.vatCodes.sorted().toTypedArray()))
                    ps.setString(9, sha)
                    ps.executeUpdate()
                }
                conn.commit()
                return sha
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    private fun assertOutboxBoundToSbsBatch(
        outboxId: UUID,
        targetChannel: String,
        exportBatchKey: String,
        batchId: String,
        linkedEventId: UUID?,
    ) {
        // B-07: Refuse non-SBS outbox channels (e.g., HOMETAX_FILING / TAX_FILING) and mismatched export_batch_key.
        if (targetChannel != "SBS_ERP_FILE") {
            throw OnboardingError(
                "ERR_OUTBOX_CHANNEL_MISMATCH",
                "Outbox $outboxId has target_channel='$targetChannel'; SBS requires strictly 'SBS_ERP_FILE'",
            )
        }
        // G2-M08 & G3-m04: When unlinked (linkedEventId == null), require strict exact exportBatchKey == batchId
        // (eliminating 'B-KEY' suffix collision between batch_id='B' and 'B-KEY'). When linked to a signed event
        // (mandatory manifest_sha256 match), allow exact or fixed canonical full-key suffix (`-KEY`, `-OUTBOX`, `-OUTBOX-KEY`).
        val keyMatchesBatch = if (linkedEventId == null) {
            exportBatchKey == batchId
        } else {
            exportBatchKey == batchId ||
                exportBatchKey == "$batchId-KEY" ||
                exportBatchKey == "$batchId-OUTBOX" ||
                exportBatchKey == "$batchId-OUTBOX-KEY"
        }
        if (!keyMatchesBatch) {
            throw OnboardingError(
                "ERR_OUTBOX_BATCH_KEY_MISMATCH",
                "Outbox $outboxId export_batch_key='$exportBatchKey' is not canonically bound to SBS batch_id='$batchId'",
            )
        }
    }

    /**
     * Persists a sealed SBS batch into PG18, honoring Room-1 outbox HOLD_UNWIND fences when linked to an outbox row.
     */
    fun persistExportBundle(
        bundle: SbsExportBundle,
        outboxId: UUID? = null,
        workflowCode: String = Firm1ShadowScopeConfig.P2P_SHADOW_WORKFLOW_CODE,
    ): SbsExportBundle {
        // CG4-OB-B01(c): Cryptographically verify bundle + vouchersByTag binding BEFORE shadow scope & persistence!
        SbsTransferProtocol.verifyBundleBinding(bundle)
        enforceShadowScopeOnBundle(bundle, workflowCode)
        val m = bundle.manifest

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                OnboardingDatabaseBootstrap.setLocalEntityContext(conn, m.entityId.value)
                if (outboxId != null) {
                    val outboxRow = conn.prepareStatement(
                        "SELECT status, entity_id, target_channel, export_batch_key, linked_event_id FROM public.outbound_dispatch_outbox WHERE outbox_id = ? FOR UPDATE",
                    ).use { ps ->
                        ps.setObject(1, outboxId)
                        ps.executeQuery().use { rs ->
                            if (rs.next()) {
                                arrayOf(
                                    rs.getString("status"),
                                    rs.getString("entity_id"),
                                    rs.getString("target_channel"),
                                    rs.getString("export_batch_key"),
                                    rs.getObject("linked_event_id"),
                                )
                            } else {
                                null
                            }
                        }
                    } ?: throw OnboardingError("ERR_OUTBOX_NOT_FOUND", "Outbox row $outboxId not found")

                    val outboxStatus = outboxRow[0] as String
                    val outboxEntityId = outboxRow[1] as String
                    val outboxChannel = outboxRow[2] as String
                    val outboxExportKey = outboxRow[3] as String
                    val linkedEventId = outboxRow[4] as UUID?
                    if (outboxEntityId != m.entityId.value) {
                        throw OnboardingError(
                            "ERR_OUTBOX_TENANT_MISMATCH",
                            "Outbox $outboxId belongs to entity '$outboxEntityId', not '${m.entityId.value}'",
                        )
                    }
                    if (outboxStatus in setOf("HOLD_UNWIND", "CANCELLED", "HALTED")) {
                        throw OnboardingError(
                            "ERR_OUTBOX_HOLD_UNWIND_FROZEN",
                            "Outbox $outboxId is frozen/terminated (status=$outboxStatus); SBS export aborted",
                        )
                    }
                    assertOutboxBoundToSbsBatch(outboxId, outboxChannel, outboxExportKey, m.batchId, linkedEventId)
                    if (linkedEventId != null) {
                        // G2-M08: Require linked event row AND mandatory manifest_sha256 match (fail closed on missing/blank digest).
                        val linkedManifestRow = conn.prepareStatement(
                            "SELECT payload_json->>'manifest_sha256' FROM public.event WHERE entity_id = ? AND event_id = ?",
                        ).use { ps ->
                            ps.setString(1, m.entityId.value)
                            ps.setObject(2, linkedEventId)
                            ps.executeQuery().use { rs -> if (rs.next()) Pair(true, rs.getString(1)) else null }
                        } ?: throw OnboardingError(
                            "ERR_OUTBOX_LINKED_EVENT_MISSING",
                            "Outbox $outboxId references missing linked_event_id=$linkedEventId for entity '${m.entityId.value}'",
                        )
                        val linkedManifestSha = linkedManifestRow.second
                        if (linkedManifestSha.isNullOrBlank() ||
                            linkedManifestSha.removePrefix("sha256:") != m.manifestSha256.removePrefix("sha256:")
                        ) {
                            throw OnboardingError(
                                "ERR_BATCH_TAMPER_DETECTED",
                                "Outbox $outboxId linked event manifest_sha256='$linkedManifestSha' missing or != '${m.manifestSha256}'",
                            )
                        }
                    }
                }

                val manifestMap = linkedMapOf(
                    "batch_id" to m.batchId,
                    "entity_id" to m.entityId.value,
                    "batch_kind" to m.batchKind.name,
                    "erp_profile" to m.erpProfile.name,
                    "encoding" to m.encoding.name,
                    "voucher_count" to m.voucherCount,
                    "line_count" to m.lineCount,
                    "total_debit_krw" to m.totalDebitKrw,
                    "total_credit_krw" to m.totalCreditKrw,
                    "trial_balance_vector" to m.trialBalanceVector.toSortedMap(),
                    "file_checksums" to m.fileChecksums.toSortedMap(),
                    "payload_sha256" to m.payloadSha256,
                    "manifest_sha256" to m.manifestSha256,
                )

                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.sbs_export_batch (
                        batch_id, entity_id, business_date, batch_kind, parent_batch_id,
                        erp_profile, encoding_name, outbox_id, voucher_count, line_count,
                        total_debit_krw, total_credit_krw, payload_sha256, manifest_sha256,
                        manifest_json, created_at_utc
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?::jsonb,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, m.batchId)
                    ps.setString(2, m.entityId.value)
                    ps.setDate(3, Date.valueOf(m.businessDate))
                    ps.setString(4, m.batchKind.name)
                    ps.setString(5, m.parentBatchId)
                    ps.setString(6, m.erpProfile.name)
                    ps.setString(7, m.encoding.name)
                    if (outboxId != null) ps.setObject(8, outboxId) else ps.setNull(8, java.sql.Types.OTHER)
                    ps.setInt(9, m.voucherCount)
                    ps.setInt(10, m.lineCount)
                    ps.setLong(11, m.totalDebitKrw)
                    ps.setLong(12, m.totalCreditKrw)
                    ps.setString(13, m.payloadSha256)
                    ps.setString(14, m.manifestSha256)
                    ps.setString(15, CanonicalJson.serialize(manifestMap))
                    ps.setTimestamp(16, Timestamp.from(m.exportedAtUtc))
                    ps.executeUpdate()
                }

                val insVoucher = """
                    INSERT INTO onboarding.sbs_export_voucher (
                        batch_id, entity_id, short_ref_tag, voucher_idempotency_key,
                        posting_date, debit_krw, credit_krw, line_count,
                        is_reversal, reversal_of_tag, reversal_of_key, tagged_memo_20b_safe
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                """.trimIndent()
                conn.prepareStatement(insVoucher).use { ps ->
                    for (v in m.vouchers) {
                        ps.setString(1, m.batchId)
                        ps.setString(2, m.entityId.value)
                        ps.setString(3, v.shortRefTag)
                        ps.setString(4, v.voucherIdempotencyKey)
                        ps.setDate(5, Date.valueOf(v.postingDate))
                        ps.setLong(6, v.debitKrw)
                        ps.setLong(7, v.creditKrw)
                        ps.setInt(8, v.lineCount)
                        ps.setBoolean(9, v.isReversal)
                        ps.setString(10, v.reversalOfTag)
                        ps.setString(11, v.reversalOfKey)
                        ps.setString(12, v.taggedMemo20ByteSafe)
                        ps.addBatch()
                    }
                    ps.executeBatch()
                }

                conn.commit()
                return bundle
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    /**
     * Executes 1-Click Posting-Log Reconciliation, persists the run, and on RECONCILED_CLEAN
     * monotonically advances `public.mirror_sync_watermark(entity_id, 'SBS_ERP_GL')` in UTC
     * (and finalizes any claimed Room-1 outbox lease).
     */
    fun reconcileAndStampWatermark(
        originalManifest: SbsBatchManifest,
        erpPostingLog: List<ErpPostingLogRow>,
        reversalManifests: List<SbsBatchManifest> = emptyList(),
        erpTrialBalance: List<ErpTrialBalanceEntry>? = null,
        outboxClaim: OutboxClaimedItem? = null,
        nowUtc: Instant = Instant.now(),
        workflowCode: String = Firm1ShadowScopeConfig.P2P_SHADOW_WORKFLOW_CODE,
        beforeCommitHook: (() -> Unit)? = null,
        afterOutboxFinalizeHook: (() -> Unit)? = null,
    ): SbsReconciliationReport {
        shadowScope?.let { scope ->
            Bt05ShadowScopeGate.assertEntityAndWorkflowInScope(scope, listOf(originalManifest.entityId), workflowCode)
            val tbPseudoLines = originalManifest.trialBalanceVector.entries.mapIndexed { idx, (acct, net) ->
                NormalizedJournalLine(
                    sourceLineNo = idx + 1,
                    erpProfile = Sw00ErpProfile.DOUZONE,
                    voucherNo = originalManifest.batchId,
                    postingDate = originalManifest.businessDate,
                    accountCode = acct,
                    accountName = acct,
                    counterpartyCode = "",
                    debitKrw = if (net >= 0L) net else 0L,
                    creditKrw = if (net < 0L) negateExactKrw(net, "sbs.reconcile.tbNet") else 0L,
                    memo = "",
                )
            }
            if (tbPseudoLines.isNotEmpty()) {
                Bt05ShadowScopeGate.assertJournalLinesWithinShadowScope(scope, tbPseudoLines)
            }
        }
        if (outboxClaim != null && outboxClaim.entityId != originalManifest.entityId.value) {
            throw OnboardingError(
                "ERR_OUTBOX_TENANT_MISMATCH",
                "Outbox claim ${outboxClaim.outboxId} belongs to '${outboxClaim.entityId}', not '${originalManifest.entityId.value}'",
            )
        }
        // G3-B06(a): Reconcile & watermark advancement MUST anchor on the full INITIAL batch (never an unbound partial DELTA_RETRY/CONTRA_REVERSAL).
        if (originalManifest.batchKind != SbsBatchKind.INITIAL) {
            throw OnboardingError(
                "ERR_SBS_INITIAL_BATCH_REQUIRED",
                "reconcileAndStampWatermark requires an INITIAL batch manifest (got ${originalManifest.batchKind} '${originalManifest.batchId}')",
            )
        }

        val rawReport = SbsTransferProtocol.reconcilePostingLog(
            originalManifest = originalManifest,
            erpPostingLog = erpPostingLog,
            reversalManifests = reversalManifests,
            erpTrialBalance = erpTrialBalance,
            nowUtc = nowUtc,
        )

        var stampedWatermarkUtc: Instant? = null
        var effectiveReconcileId = rawReport.reconcileId
        writeGate.withEntityChainTx(
            entityId = rawReport.entityId,
            requestedNowUtc = null,
        ) { tx ->
            // CG4-OB-B07: Unconditionally require persisted sbs_export_batch row for originalManifest (and all
            // reversalManifests) inside reconcile TX, verify stored manifest_sha256 == supplied manifestSha256,
            // distinguish absent vs unlinked batches, and require exact outbox_id binding before finalizing any lease!
            val persistedBatch = tx.queryReadOnly(
                sql = "SELECT outbox_id, manifest_sha256, batch_kind FROM onboarding.sbs_export_batch WHERE entity_id = ? AND batch_id = ?",
                binder = { ps ->
                    ps.setString(1, rawReport.entityId.value)
                    ps.setString(2, rawReport.batchId)
                },
                mapper = { rs ->
                    if (!rs.next()) null
                    else Triple(
                        rs.getObject("outbox_id") as UUID?,
                        rs.getString("manifest_sha256"),
                        rs.getString("batch_kind"),
                    )
                },
            ) ?: throw OnboardingError(
                "ERR_SBS_BATCH_NOT_PERSISTED",
                "Export batch '${rawReport.batchId}' is not persisted in onboarding.sbs_export_batch for entity '${rawReport.entityId.value}'",
            )
            val (batchOutboxId, storedManifestSha, storedBatchKind) = persistedBatch
            if (storedManifestSha != originalManifest.manifestSha256 || storedBatchKind != originalManifest.batchKind.name) {
                throw OnboardingError(
                    "ERR_BATCH_TAMPER_DETECTED",
                    "Supplied manifest for batch '${rawReport.batchId}' does not match persisted manifest_sha256/batch_kind",
                )
            }
            for (revManifest in reversalManifests) {
                // G3-B06(b): Select outbox_id on EVERY reversalManifest and verify it is NOT HOLD_UNWIND/CANCELLED/HALTED!
                val persistedRev = tx.queryReadOnly(
                    sql = "SELECT manifest_sha256, batch_kind, parent_batch_id, outbox_id FROM onboarding.sbs_export_batch WHERE entity_id = ? AND batch_id = ?",
                    binder = { ps ->
                        ps.setString(1, rawReport.entityId.value)
                        ps.setString(2, revManifest.batchId)
                    },
                    mapper = { rs ->
                        if (!rs.next()) null
                        else arrayOf(
                            rs.getString("manifest_sha256"),
                            rs.getString("batch_kind"),
                            rs.getString("parent_batch_id"),
                            rs.getObject("outbox_id"),
                        )
                    },
                ) ?: throw OnboardingError(
                    "ERR_SBS_BATCH_NOT_PERSISTED",
                    "Reversal batch '${revManifest.batchId}' is not persisted in onboarding.sbs_export_batch",
                )
                val revManifestSha = persistedRev[0] as String
                val revBatchKind = persistedRev[1] as String
                val revParentBatchId = persistedRev[2] as String?
                val revOutboxId = persistedRev[3] as UUID?
                if (revManifestSha != revManifest.manifestSha256 ||
                    revBatchKind != SbsBatchKind.CONTRA_REVERSAL.name ||
                    revParentBatchId != originalManifest.batchId
                ) {
                    throw OnboardingError(
                        "ERR_BATCH_TAMPER_DETECTED",
                        "Supplied reversal manifest '${revManifest.batchId}' does not match persisted batch record",
                    )
                }
                if (revOutboxId != null) {
                    val revOutbox = tx.queryReadOnly(
                        sql = "SELECT status, entity_id, target_channel, export_batch_key, linked_event_id FROM public.outbound_dispatch_outbox WHERE outbox_id = ?",
                        binder = { ps -> ps.setObject(1, revOutboxId) },
                        mapper = { rs ->
                            if (rs.next()) {
                                arrayOf(
                                    rs.getString("status"),
                                    rs.getString("entity_id"),
                                    rs.getString("target_channel"),
                                    rs.getString("export_batch_key"),
                                    rs.getObject("linked_event_id"),
                                )
                            } else {
                                null
                            }
                        },
                    ) ?: throw OnboardingError("ERR_OUTBOX_NOT_FOUND", "Bound outbox row $revOutboxId for reversal batch '${revManifest.batchId}' not found")
                    val revStatus = revOutbox[0] as String
                    val revEntity = revOutbox[1] as String
                    val revChannel = revOutbox[2] as String
                    val revExportKey = revOutbox[3] as String
                    val revLinkedEventId = revOutbox[4] as UUID?
                    if (revEntity != rawReport.entityId.value) {
                        throw OnboardingError(
                            "ERR_OUTBOX_TENANT_MISMATCH",
                            "Reversal outbox $revOutboxId belongs to '$revEntity', not '${rawReport.entityId.value}'",
                        )
                    }
                    if (revStatus in setOf("HOLD_UNWIND", "CANCELLED", "HALTED")) {
                        throw OnboardingError(
                            "ERR_OUTBOX_HOLD_UNWIND_FROZEN",
                            "Reversal batch '${revManifest.batchId}' bound outbox $revOutboxId is frozen/terminated (status=$revStatus); watermark not stamped",
                        )
                    }
                    assertOutboxBoundToSbsBatch(revOutboxId, revChannel, revExportKey, revManifest.batchId, revLinkedEventId)
                    // G4-M07(b): Enforce linked_event_id manifest_sha256 digest match on reversal outboxes identically to initial batches!
                    if (revLinkedEventId != null) {
                        val revLinkedRow = tx.queryReadOnly(
                            sql = "SELECT payload_json->>'manifest_sha256' FROM public.event WHERE entity_id = ? AND event_id = ?",
                            binder = { ps ->
                                ps.setString(1, rawReport.entityId.value)
                                ps.setObject(2, revLinkedEventId)
                            },
                            mapper = { rs -> if (rs.next()) Pair(true, rs.getString(1)) else null },
                        ) ?: throw OnboardingError(
                            "ERR_OUTBOX_LINKED_EVENT_MISSING",
                            "Reversal outbox $revOutboxId references missing linked_event_id=$revLinkedEventId",
                        )
                        val revLinkedSha = revLinkedRow.second
                        if (revLinkedSha.isNullOrBlank() ||
                            revLinkedSha.removePrefix("sha256:") != revManifest.manifestSha256.removePrefix("sha256:")
                        ) {
                            throw OnboardingError(
                                "ERR_BATCH_TAMPER_DETECTED",
                                "Reversal outbox $revOutboxId linked event manifest_sha256='$revLinkedSha' missing or != '${revManifest.manifestSha256}'",
                            )
                        }
                    }
                }
            }

            // CG4-OB-B07: Unconditionally reject an unbound batch receiving an outboxClaim (or mismatched outboxClaim
            // after checking whether the batch's own bound outbox is HOLD_UNWIND-frozen).
            if (batchOutboxId == null && outboxClaim != null) {
                throw OnboardingError(
                    "ERR_OUTBOX_LEASE_FENCE_LOST",
                    "Batch '${rawReport.batchId}' was persisted without an outbox binding (outbox_id IS NULL); " +
                        "refusing to bind or finalize unrelated outbox ${outboxClaim.outboxId}",
                )
            }

            var alreadyFinalizedSameBatch = false
            var receiptWatermarkUtc: Instant? = null
            if (rawReport.status == SbsReconcileStatus.RECONCILED_CLEAN) {
                if (batchOutboxId != null) {
                    val boundRow = tx.queryReadOnly(
                        sql = "SELECT status, entity_id, target_channel, export_batch_key, linked_event_id FROM public.outbound_dispatch_outbox WHERE outbox_id = ?",
                        binder = { ps -> ps.setObject(1, batchOutboxId) },
                        mapper = { rs ->
                            if (rs.next()) {
                                arrayOf(
                                    rs.getString("status"),
                                    rs.getString("entity_id"),
                                    rs.getString("target_channel"),
                                    rs.getString("export_batch_key"),
                                    rs.getObject("linked_event_id"),
                                )
                            } else {
                                null
                            }
                        },
                    ) ?: throw OnboardingError("ERR_OUTBOX_NOT_FOUND", "Bound outbox row $batchOutboxId for batch '${rawReport.batchId}' not found")
                    val boundStatusStr = boundRow[0] as String
                    val boundEntityStr = boundRow[1] as String
                    val boundChannelStr = boundRow[2] as String
                    val boundExportKeyStr = boundRow[3] as String
                    val boundLinkedEventId = boundRow[4] as UUID?
                    if (boundEntityStr != rawReport.entityId.value) {
                        throw OnboardingError(
                            "ERR_OUTBOX_TENANT_MISMATCH",
                            "Bound outbox $batchOutboxId belongs to '$boundEntityStr', not '${rawReport.entityId.value}'",
                        )
                    }
                    if (boundStatusStr in setOf("HOLD_UNWIND", "CANCELLED", "HALTED")) {
                        throw OnboardingError(
                            "ERR_OUTBOX_HOLD_UNWIND_FROZEN",
                            "Batch '${rawReport.batchId}' bound outbox $batchOutboxId is frozen/terminated (status=$boundStatusStr); watermark not stamped",
                        )
                    }
                    assertOutboxBoundToSbsBatch(batchOutboxId, boundChannelStr, boundExportKeyStr, rawReport.batchId, boundLinkedEventId)
                    if (outboxClaim == null || outboxClaim.outboxId != batchOutboxId) {
                        throw OnboardingError(
                            "ERR_OUTBOX_LEASE_FENCE_LOST",
                            "Batch '${rawReport.batchId}' is bound to outbox $batchOutboxId; supplied outboxClaim=${outboxClaim?.outboxId} rejected",
                        )
                    }
                }

                if (outboxClaim != null) {
                    val outboxCheck = tx.queryReadOnly(
                        sql = "SELECT status, entity_id, target_channel, export_batch_key, claimed_by, dispatch_attempts, vendor_receipt_json::text, linked_event_id FROM public.outbound_dispatch_outbox WHERE outbox_id = ?",
                        binder = { ps -> ps.setObject(1, outboxClaim.outboxId) },
                        mapper = { rs ->
                            if (rs.next()) {
                                arrayOf(
                                    rs.getString("status"),
                                    rs.getString("entity_id"),
                                    rs.getString("target_channel"),
                                    rs.getString("export_batch_key"),
                                    rs.getString("claimed_by"),
                                    rs.getInt("dispatch_attempts"),
                                    rs.getString(7),
                                    rs.getObject("linked_event_id"),
                                )
                            } else {
                                null
                            }
                        },
                    ) ?: throw OnboardingError("ERR_OUTBOX_NOT_FOUND", "Outbox row ${outboxClaim.outboxId} not found")

                    val statusDb = outboxCheck[0] as String
                    val entityIdDb = outboxCheck[1] as String
                    val channelDb = outboxCheck[2] as String
                    val exportKeyDb = outboxCheck[3] as String
                    val claimedByDb = outboxCheck[4] as String?
                    val attemptsDb = outboxCheck[5] as Int
                    val vendorReceiptRaw = outboxCheck[6] as String?
                    val linkedEventIdDb = outboxCheck[7] as UUID?
                    if (entityIdDb != rawReport.entityId.value) {
                        throw OnboardingError(
                            "ERR_OUTBOX_TENANT_MISMATCH",
                            "Outbox ${outboxClaim.outboxId} belongs to '$entityIdDb', not '${rawReport.entityId.value}'",
                        )
                    }
                    if (statusDb in setOf("HOLD_UNWIND", "CANCELLED", "HALTED")) {
                        throw OnboardingError(
                            "ERR_OUTBOX_HOLD_UNWIND_FROZEN",
                            "Outbox ${outboxClaim.outboxId} is frozen/terminated (status=$statusDb); watermark not stamped",
                        )
                    }
                    assertOutboxBoundToSbsBatch(outboxClaim.outboxId, channelDb, exportKeyDb, rawReport.batchId, linkedEventIdDb)
                    if (linkedEventIdDb != null) {
                        val linkedManifestRow = tx.queryReadOnly(
                            sql = "SELECT payload_json->>'manifest_sha256' FROM public.event WHERE entity_id = ? AND event_id = ?",
                            binder = { ps ->
                                ps.setString(1, rawReport.entityId.value)
                                ps.setObject(2, linkedEventIdDb)
                            },
                            mapper = { rs -> if (rs.next()) Pair(true, rs.getString(1)) else null },
                        ) ?: throw OnboardingError(
                            "ERR_OUTBOX_LINKED_EVENT_MISSING",
                            "Outbox ${outboxClaim.outboxId} references missing linked_event_id=$linkedEventIdDb",
                        )
                        val linkedManifestSha = linkedManifestRow.second
                        if (linkedManifestSha.isNullOrBlank() ||
                            linkedManifestSha.removePrefix("sha256:") != originalManifest.manifestSha256.removePrefix("sha256:")
                        ) {
                            throw OnboardingError(
                                "ERR_BATCH_TAMPER_DETECTED",
                                "Outbox ${outboxClaim.outboxId} linked event manifest_sha256='$linkedManifestSha' missing or != '${originalManifest.manifestSha256}'",
                            )
                        }
                    }
                    if (statusDb == "DISPATCHED") {
                        val receiptNode = if (!vendorReceiptRaw.isNullOrBlank()) {
                            try {
                                CanonicalJson.mapper.readTree(vendorReceiptRaw)
                            } catch (ex: Exception) {
                                throw OnboardingError(
                                    "ERR_OUTBOX_CORRUPT_RECEIPT",
                                    "Outbox ${outboxClaim.outboxId} vendor_receipt_json is malformed: ${ex.message}",
                                )
                            }
                        } else {
                            null
                        }
                        val receiptBatchId = receiptNode?.path("batch_id")?.asText("").orEmpty()
                        if (receiptBatchId == rawReport.batchId &&
                            claimedByDb == outboxClaim.claimedBy &&
                            attemptsDb == outboxClaim.dispatchAttempts
                        ) {
                            alreadyFinalizedSameBatch = true
                            // G3-M06: Reuse persisted receipt reconcile_id UUID on crash-recovery INSERT (zero orphaned receipt ID).
                            val rawRecId = receiptNode?.path("reconcile_id")?.asText("").orEmpty()
                            if (rawRecId.isNotBlank()) {
                                effectiveReconcileId = try {
                                    UUID.fromString(rawRecId)
                                } catch (ex: Exception) {
                                    throw OnboardingError(
                                        "ERR_OUTBOX_CORRUPT_RECEIPT",
                                        "Outbox ${outboxClaim.outboxId} vendor_receipt_json.reconcile_id is invalid '$rawRecId': ${ex.message}",
                                    )
                                }
                            }
                            val rawWm = receiptNode?.path("watermark_utc")?.asText("").orEmpty()
                            receiptWatermarkUtc = if (rawWm.isNotBlank()) {
                                try {
                                    Instant.parse(rawWm)
                                } catch (ex: Exception) {
                                    throw OnboardingError(
                                        "ERR_OUTBOX_CORRUPT_RECEIPT",
                                        "Outbox ${outboxClaim.outboxId} vendor_receipt_json.watermark_utc is invalid '$rawWm': ${ex.message}",
                                    )
                                }
                            } else {
                                null
                            }
                        } else {
                            throw OnboardingError(
                                "ERR_OUTBOX_LEASE_FENCE_LOST",
                                "Outbox ${outboxClaim.outboxId} already finalized for a different batch or lease (receiptBatchId='$receiptBatchId', expected='${rawReport.batchId}')",
                            )
                        }
                    } else if (statusDb != "DISPATCHING" || claimedByDb != outboxClaim.claimedBy || attemptsDb != outboxClaim.dispatchAttempts) {
                        throw OnboardingError(
                            "ERR_OUTBOX_LEASE_FENCE_LOST",
                            "Stale outbox lease for ${outboxClaim.outboxId} (worker=${outboxClaim.claimedBy}, attempt=${outboxClaim.dispatchAttempts}, status=$statusDb)",
                        )
                    }
                }
            }

            // G4-M07(c) & D4-M06: Order-independent canonical evidence digest for stale clean-reconcile replay detection
            // on unbound batches (prevents reversed posting_log row ordering from forging a fresh evidence_sha256).
            val evidenceSha256 = CanonicalJson.sha256Tagged(
                CanonicalJson.serialize(
                    linkedMapOf(
                        "batch_id" to rawReport.batchId,
                        "status" to rawReport.status.name,
                        "matched_count" to rawReport.matchedCount,
                        "resolved_duplicate_count" to rawReport.resolvedDuplicateCount,
                        "tb_verified" to rawReport.tbVerified,
                        "reversal_batch_ids" to reversalManifests.map { it.batchId }.sorted(),
                        "posting_log" to erpPostingLog
                            .sortedWith(
                                compareBy<ErpPostingLogRow>(
                                    { it.postingDate.toString() },
                                    { CanonicalJson.normalizeNfc(it.erpVoucherNo).trim() },
                                    { it.externalRef },
                                    { it.status.name },
                                    { it.debitKrw },
                                    { it.creditKrw },
                                    { it.lineCount },
                                    { it.memo },
                                ),
                            )
                            .map { r ->
                                linkedMapOf(
                                    "erp_no" to CanonicalJson.normalizeNfc(r.erpVoucherNo).trim(),
                                    "date" to r.postingDate.toString(),
                                    "status" to r.status.name,
                                    "dr" to r.debitKrw,
                                    "cr" to r.creditKrw,
                                    "lines" to r.lineCount,
                                    "ref" to r.externalRef,
                                )
                            },
                    ),
                ),
            )

            // M-04 & G4-M07(c): On alreadyFinalizedSameBatch stale replay OR unbound stale clean replay (latest run already
            // RECONCILED_CLEAN with no new reversals, or exact evidence_sha256 already reconciled cleanly), return persisted
            // reconciliation receipt WITHOUT re-advancing mirror_sync_watermark to a newer nowUtc!
            if (alreadyFinalizedSameBatch) {
                val existingRun = tx.queryReadOnly(
                    sql = """
                        SELECT reconcile_id, watermark_stamped_utc
                        FROM onboarding.sbs_reconciliation_run
                        WHERE entity_id = ? AND batch_id = ? AND status = 'RECONCILED_CLEAN'
                        ORDER BY created_at_utc DESC, reconcile_id DESC LIMIT 1
                    """.trimIndent(),
                    binder = { ps ->
                        ps.setString(1, rawReport.entityId.value)
                        ps.setString(2, rawReport.batchId)
                    },
                    mapper = { rs ->
                        if (rs.next()) {
                            (rs.getObject("reconcile_id") as UUID) to rs.getTimestamp("watermark_stamped_utc")?.toInstant()
                        } else {
                            null
                        }
                    },
                )
                if (existingRun != null) {
                    effectiveReconcileId = existingRun.first
                    stampedWatermarkUtc = existingRun.second ?: receiptWatermarkUtc
                    return@withEntityChainTx
                }
            } else if (rawReport.status == SbsReconcileStatus.RECONCILED_CLEAN && batchOutboxId == null) {
                val matchingStaleEvidenceRun = tx.queryReadOnly(
                    sql = """
                        SELECT reconcile_id, watermark_stamped_utc
                        FROM onboarding.sbs_reconciliation_run
                        WHERE entity_id = ? AND batch_id = ? AND status = 'RECONCILED_CLEAN'
                          AND report_json->>'evidence_sha256' = ?
                        ORDER BY created_at_utc DESC, reconcile_id DESC LIMIT 1
                    """.trimIndent(),
                    binder = { ps ->
                        ps.setString(1, rawReport.entityId.value)
                        ps.setString(2, rawReport.batchId)
                        ps.setString(3, evidenceSha256)
                    },
                    mapper = { rs ->
                        if (rs.next()) {
                            (rs.getObject("reconcile_id") as UUID) to rs.getTimestamp("watermark_stamped_utc")?.toInstant()
                        } else {
                            null
                        }
                    },
                )
                val latestRun = if (matchingStaleEvidenceRun == null) {
                    tx.queryReadOnly(
                        sql = """
                            SELECT reconcile_id, status, resolved_duplicate_count, watermark_stamped_utc
                            FROM onboarding.sbs_reconciliation_run
                            WHERE entity_id = ? AND batch_id = ?
                            ORDER BY created_at_utc DESC, reconcile_id DESC LIMIT 1
                        """.trimIndent(),
                        binder = { ps ->
                            ps.setString(1, rawReport.entityId.value)
                            ps.setString(2, rawReport.batchId)
                        },
                        mapper = { rs ->
                            if (rs.next()) {
                                val st = rs.getString("status")
                                val resDup = rs.getInt("resolved_duplicate_count")
                                if (st == "RECONCILED_CLEAN" && resDup == rawReport.resolvedDuplicateCount) {
                                    (rs.getObject("reconcile_id") as UUID) to rs.getTimestamp("watermark_stamped_utc")?.toInstant()
                                } else {
                                    null
                                }
                            } else {
                                null
                            }
                        },
                    )
                } else {
                    matchingStaleEvidenceRun
                }
                if (latestRun != null) {
                    effectiveReconcileId = latestRun.first
                    stampedWatermarkUtc = latestRun.second
                    return@withEntityChainTx
                }
            }

            if (rawReport.status == SbsReconcileStatus.RECONCILED_CLEAN) {
                val targetWatermarkUtc = if (alreadyFinalizedSameBatch && receiptWatermarkUtc != null) {
                    receiptWatermarkUtc
                } else {
                    nowUtc
                }
                stampedWatermarkUtc = watermarkPort.upsertMirrorSyncWatermarkUtc(
                    tx = tx,
                    subledgerDomain = OnboardingSbsIngestModule.SUBLEDGER_SBS_ERP_GL,
                    syncedThroughUtc = targetWatermarkUtc,
                )
            }

            val reportJson = CanonicalJson.serialize(
                linkedMapOf(
                    "reconcile_id" to effectiveReconcileId.toString(),
                    "batch_id" to rawReport.batchId,
                    "status" to rawReport.status.name,
                    "evidence_sha256" to evidenceSha256,
                    "matched_count" to rawReport.matchedCount,
                    "missing_tags" to rawReport.missingShortRefTags,
                    "unresolved_duplicate_tags" to rawReport.unresolvedDuplicateTags,
                    "resolved_duplicate_count" to rawReport.resolvedDuplicateCount,
                    "pending_unapproved_tags" to rawReport.pendingUnapprovedTags,
                    "mismatch_count" to rawReport.fieldMismatches.size,
                    "reversal_issues" to rawReport.reversalIssues,
                    "out_of_band_erp_voucher_nos" to rawReport.outOfBandErpVoucherNos,
                    "net_debit_drift_krw" to rawReport.netDebitDriftKrw,
                    "tb_verified" to rawReport.tbVerified,
                    "tb_account_drifts" to rawReport.tbAccountDrifts.toSortedMap(),
                    "watermark_stamped_utc" to stampedWatermarkUtc?.toString(),
                ),
            )

            tx.moduleExecutor().executeModuleOwnedWrite(
                allowedSchema = OnboardingDatabaseBootstrap.SCHEMA_NAME,
                sql = """
                    INSERT INTO onboarding.sbs_reconciliation_run (
                        reconcile_id, entity_id, batch_id, status,
                        matched_count, missing_count, unresolved_duplicate_count,
                        resolved_duplicate_count, pending_unapproved_count, mismatch_count,
                        net_debit_drift_krw, tb_verified, tb_account_drift_count,
                        watermark_stamped_utc, report_json, created_at_utc
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?::jsonb,?)
                """.trimIndent(),
                binder = { ps ->
                    ps.setObject(1, effectiveReconcileId)
                    ps.setString(2, rawReport.entityId.value)
                    ps.setString(3, rawReport.batchId)
                    ps.setString(4, rawReport.status.name)
                    ps.setInt(5, rawReport.matchedCount)
                    ps.setInt(6, rawReport.missingShortRefTags.size)
                    ps.setInt(7, rawReport.unresolvedDuplicateTags.size)
                    ps.setInt(8, rawReport.resolvedDuplicateCount)
                    ps.setInt(9, rawReport.pendingUnapprovedTags.size)
                    ps.setInt(10, rawReport.fieldMismatches.size + rawReport.reversalIssues.size)
                    ps.setLong(11, rawReport.netDebitDriftKrw)
                    ps.setBoolean(12, rawReport.tbVerified)
                    ps.setInt(13, rawReport.tbAccountDrifts.size)
                    if (stampedWatermarkUtc != null) {
                        ps.setTimestamp(14, Timestamp.from(stampedWatermarkUtc))
                    } else {
                        ps.setNull(14, java.sql.Types.TIMESTAMP_WITH_TIMEZONE)
                    }
                    ps.setString(15, reportJson)
                    ps.setTimestamp(16, Timestamp.from(nowUtc))
                },
            )

            beforeCommitHook?.invoke()

            // Finalize outbox BEFORE TX 1 commits so any concurrent HOLD_UNWIND or lease loss rolls back
            // both sbs_reconciliation_run and mirror_sync_watermark atomically with zero split-brain.
            if (rawReport.status == SbsReconcileStatus.RECONCILED_CLEAN && outboxClaim != null && !alreadyFinalizedSameBatch) {
                try {
                    writeGate.outboxFinalize(
                        outboxId = outboxClaim.outboxId,
                        workerId = outboxClaim.claimedBy,
                        dispatchAttempts = outboxClaim.dispatchAttempts,
                        finalStatus = "DISPATCHED",
                        vendorReceipt = linkedMapOf(
                            "reconcile_id" to rawReport.reconcileId.toString(),
                            "batch_id" to rawReport.batchId,
                            "status" to "RECONCILED_CLEAN",
                            "watermark_utc" to (stampedWatermarkUtc ?: nowUtc).toString(),
                        ),
                    )
                } catch (err: Layer0Error) {
                    throw OnboardingError(err.code, err.message)
                }
            }

            afterOutboxFinalizeHook?.invoke()
        }

        return rawReport.copy(reconcileId = effectiveReconcileId, watermarkStampedUtc = stampedWatermarkUtc)
    }
}
