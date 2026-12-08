package kr.ai.os.accounting

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.CardRenderSanitizer
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.OutboxClaimedItem
import kr.ai.os.core.PeriodId
import kr.ai.os.core.SourceChannel
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.WriteGate
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.sql.Connection
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.util.Base64
import java.util.UUID

/**
 * Spec 11 v1.1 §1.2 Zero-Custody Input/Egress Firewall (`ERR_CERT_CUSTODY_FORBIDDEN`).
 * Hard-blocks `.der`/`.key`/`.pfx`/PKCS#12/`certPassword`/`otpCode`/`signPri.key`/`signCert.der`/NPKI/
 * `공동인증서`/`인감`/PEM private keys/raw DER bytes across Maps, Iterables, Arrays, Strings, and ByteArrays,
 * while strictly validating and exempting clean Base64 XMLDSig `<ds:X509Certificate>` public cert blocks
 * on `TAX_FEED` & `ESIGN_BILATERAL`.
 */
object CertCustodyFirewall {
    private val FORBIDDEN_COMPACT_KEYS = setOf(
        "derfile", "keyfile", "certfile", "pfx", "pfxbase64", "p12",
        "pkcs12", "pkcs12bytes", "pkcs8", "certpassword", "otpcode", "bankotp", "otp",
        "npki", "signpri", "signprikey", "signcert", "signcertder",
        "privatekey", "jointcert", "gongdongcert", "corporatesealkey",
        "공동인증서", "공인인증서", "법인인감", "인감",
    )

    private val FORBIDDEN_COMPACT_SUFFIXES = listOf(
        "derfile", "keyfile", "certfile", "certpassword", "pfx", "pkcs12", "pkcs8", "otp", "otpcode", "privatekey",
    )

    private val FORBIDDEN_VALUE_PATTERNS = listOf(
        Regex("-----BEGIN [A-Z0-9 ]*PRIVATE " + "KEY-----", RegexOption.IGNORE_CASE),
        Regex("(?i)signPri\\.key"),
        Regex("(?i)signCert\\.der"),
        Regex("(?i)\\.(?:pfx|p12|der|key)\\b"),
        Regex("(?i)\\bnpki\\b"),
        Regex("공동인증서|공인인증서|법인인감"),
    )

    private val XMLDSIG_PUBLIC_CERT_TAG = Regex(
        "<(?:ds:)?X509Certificate>(.*?)</(?:ds:)?X509Certificate>",
        setOf(RegexOption.DOT_MATCHES_ALL),
    )

    private val CLEAN_BASE64_PATTERN = Regex("^[A-Za-z0-9+/=\\r\\n\\t ]+$")

    fun assertNoCertOrOtpCustody(
        payload: Any?,
        inboundChannel: SourceChannel? = null,
        path: String = "$",
    ) {
        val allowInboundXmlPublicCert = inboundChannel == SourceChannel.TAX_FEED ||
            inboundChannel == SourceChannel.ESIGN_BILATERAL

        when (payload) {
            null -> Unit
            is Map<*, *> -> {
                for ((k, v) in payload) {
                    val keyRaw = CanonicalJson.normalizeNfc(k.toString())
                    val keyCompact = keyRaw.lowercase()
                        .replace("-", "")
                        .replace("_", "")
                        .replace(".", "")
                        .trim()
                    val forbiddenKey = keyCompact in FORBIDDEN_COMPACT_KEYS ||
                        FORBIDDEN_COMPACT_SUFFIXES.any { keyCompact.endsWith(it) } ||
                        keyCompact.contains("npki") ||
                        keyCompact.contains("공동인증서") ||
                        keyCompact.contains("공인인증서") ||
                        keyCompact.contains("법인인감")
                    if (forbiddenKey) {
                        throw Layer0Error(
                            "ERR_CERT_CUSTODY_FORBIDDEN",
                            "Zero-custody firewall blocked forbidden cert/OTP/seal field '$keyRaw' at $path",
                        )
                    }
                    assertNoCertOrOtpCustody(v, inboundChannel, "$path.$keyRaw")
                }
            }
            is Iterable<*> -> payload.forEachIndexed { idx, v ->
                assertNoCertOrOtpCustody(v, inboundChannel, "$path[$idx]")
            }
            is Array<*> -> payload.forEachIndexed { idx, v ->
                assertNoCertOrOtpCustody(v, inboundChannel, "$path[$idx]")
            }
            is ByteArray -> {
                // Reject ASN.1 DER / PKCS#12 / PKCS#8 raw binary certificate/key envelopes.
                if (payload.size >= 2 && payload[0] == 0x30.toByte() &&
                    (payload[1] == 0x80.toByte() || payload[1] == 0x81.toByte() ||
                        payload[1] == 0x82.toByte() || payload[1] == 0x83.toByte())
                ) {
                    throw Layer0Error(
                        "ERR_CERT_CUSTODY_FORBIDDEN",
                        "Zero-custody firewall blocked raw ASN.1 DER/PKCS binary material at $path",
                    )
                }
                val asText = String(payload, StandardCharsets.UTF_8)
                assertNoCertOrOtpCustody(asText, inboundChannel, path)
            }
            is String -> {
                val norm = CanonicalJson.normalizeNfc(payload)
                val scrubbedForPublicXml = if (allowInboundXmlPublicCert) {
                    XMLDSIG_PUBLIC_CERT_TAG.replace(norm) { match ->
                        val inner = match.groupValues[1].trim()
                        if (inner.isEmpty() || !CLEAN_BASE64_PATTERN.matches(inner)) {
                            throw Layer0Error(
                                "ERR_CERT_CUSTODY_FORBIDDEN",
                                "Zero-custody firewall rejected non-Base64 content inside <X509Certificate> at $path",
                            )
                        }
                        for (rx in FORBIDDEN_VALUE_PATTERNS) {
                            if (rx.containsMatchIn(inner)) {
                                throw Layer0Error(
                                    "ERR_CERT_CUSTODY_FORBIDDEN",
                                    "Zero-custody firewall blocked forbidden pattern smuggled inside <X509Certificate> at $path",
                                )
                            }
                        }
                        val compactB64 = inner.replace(Regex("\\s+"), "")
                        if (compactB64.length % 4 != 0) {
                            throw Layer0Error(
                                "ERR_CERT_CUSTODY_FORBIDDEN",
                                "Zero-custody firewall rejected non-padded/malformed Base64 inside <X509Certificate> at $path",
                            )
                        }
                        val decodedBytes = try {
                            Base64.getDecoder().decode(compactB64)
                        } catch (e: IllegalArgumentException) {
                            throw Layer0Error(
                                "ERR_CERT_CUSTODY_FORBIDDEN",
                                "Zero-custody firewall rejected malformed Base64 inside <X509Certificate> at $path: ${e.message}",
                            )
                        }
                        val decodedText = String(decodedBytes, StandardCharsets.UTF_8)
                        for (rx in FORBIDDEN_VALUE_PATTERNS) {
                            if (rx.containsMatchIn(decodedText)) {
                                throw Layer0Error(
                                    "ERR_CERT_CUSTODY_FORBIDDEN",
                                    "Zero-custody firewall blocked base64-encoded private key inside <X509Certificate> at $path",
                                )
                            }
                        }
                        "<X509_PUBLIC_EXEMPT/>"
                    }
                } else {
                    norm
                }
                for (rx in FORBIDDEN_VALUE_PATTERNS) {
                    if (rx.containsMatchIn(scrubbedForPublicXml)) {
                        throw Layer0Error(
                            "ERR_CERT_CUSTODY_FORBIDDEN",
                            "Zero-custody firewall blocked forbidden private-cert/key/seal pattern at $path",
                        )
                    }
                }
                if (!allowInboundXmlPublicCert && norm.contains("-----BEGIN CERTIFICATE-----", ignoreCase = true)) {
                    throw Layer0Error(
                        "ERR_CERT_CUSTODY_FORBIDDEN",
                        "Raw certificate material forbidden outside exempted TAX_FEED/ESIGN_BILATERAL XMLDSig blocks at $path",
                    )
                }
            }
            else -> Unit
        }
    }
}

/**
 * Spec 11 v1.1 §1.2 / §2.1 / §4.2 Per-Tenant Webhook Verification (`ERR_WEBHOOK_SIGNATURE_INVALID`).
 */
object AspWebhookVerifier {
    val POPBILL_ALLOWED_SOURCE_IPS: Set<String> = setOf("54.180.62.221", "13.124.72.158")

    fun verifyPopbillWebhook(
        sourceIp: String,
        headerCorpNum: String?,
        expectedVpcCorpNum: String,
        providedCustomAuth: String?,
        expectedCustomAuth: String,
    ) {
        if (expectedVpcCorpNum.isBlank() || expectedCustomAuth.isBlank()) {
            throw Layer0Error("ERR_WEBHOOK_SIGNATURE_INVALID", "Tenant Popbill webhook secret/CorpNum is unconfigured")
        }
        if (sourceIp !in POPBILL_ALLOWED_SOURCE_IPS) {
            throw Layer0Error("ERR_WEBHOOK_SIGNATURE_INVALID", "Popbill webhook source IP '$sourceIp' not allow-listed")
        }
        if (headerCorpNum.isNullOrBlank() || headerCorpNum != expectedVpcCorpNum) {
            throw Layer0Error(
                "ERR_WEBHOOK_SIGNATURE_INVALID",
                "Pb-Webhook-Corpnum mismatch: expected '$expectedVpcCorpNum', got '$headerCorpNum'",
            )
        }
        if (providedCustomAuth.isNullOrBlank() || !constantTimeEquals(providedCustomAuth, expectedCustomAuth)) {
            throw Layer0Error("ERR_WEBHOOK_SIGNATURE_INVALID", "Popbill webhook custom auth token mismatch")
        }
    }

    fun verifyModusignWebhook(
        providedCustomAuth: String?,
        expectedCustomAuth: String,
        modusignTimestampEpochSec: Long,
        nowUtc: Instant,
        maxSkewSeconds: Long = 300L,
    ) {
        if (expectedCustomAuth.isBlank()) {
            throw Layer0Error("ERR_WEBHOOK_SIGNATURE_INVALID", "Tenant Modusign webhook secret is unconfigured")
        }
        if (providedCustomAuth.isNullOrBlank() || !constantTimeEquals(providedCustomAuth, expectedCustomAuth)) {
            throw Layer0Error("ERR_WEBHOOK_SIGNATURE_INVALID", "Modusign custom auth header mismatch")
        }
        val skew = kotlin.math.abs(nowUtc.epochSecond - modusignTimestampEpochSec)
        if (skew > maxSkewSeconds) {
            throw Layer0Error("ERR_WEBHOOK_SIGNATURE_INVALID", "Modusign webhook timestamp skew ${skew}s > ${maxSkewSeconds}s")
        }
    }

    private fun constantTimeEquals(a: String, b: String): Boolean =
        MessageDigest.isEqual(a.toByteArray(StandardCharsets.UTF_8), b.toByteArray(StandardCharsets.UTF_8))
}

enum class KoreanBankTemplate(val bankCode: String, val displayName: String) {
    KB("004", "KB국민은행"),
    SHINHAN("088", "신한은행"),
    WOORI("020", "우리은행"),
    HANA("081", "하나은행"),
    IBK("003", "IBK기업은행"),
    NH("011", "NH농협은행"),
}

data class BankPayoutLine(
    val partyId: String,
    val recipientBankCode: String,
    val maskedAccountDisplay: String,
    val bankMasterHash: String,
    val amountKrw: Long,
    val beneficiaryLabel: String,
    val senderLabel: String,
    val referenceCode: String,
    val senderMemoLabel: String = senderLabel,
)

data class UnsignedBankTransferExport(
    val exportBatchKey: String,
    val bankTemplate: KoreanBankTemplate,
    val lineCount: Int,
    val totalKrw: Long,
    val unsignedCsvContent: String,
    val fileSha256: String,
    val payeeBankHashes: List<String>,
)

/**
 * Spec 11 v1.1 §3.4 Unsigned Korean Corporate Bank `대량이체` Exporter.
 * Never initiates bank transfers (`ERR_PAYMENT_INITIATION_FORBIDDEN`), hard-blocks CSV row/formula injection,
 * and enforces all 4 Room-1 pre-export gates.
 */
object UnsignedBankTransferExporter {
    private val BANK_CODE_REGEX = Regex("^[0-9]{3}$")
    private val AI_PREFIX_REGEX = Regex("^(?i)(AI_|AGENT_)")
    private val CSV_FORMULA_PREFIXES = setOf('=', '+', '-', '@', '\t')

    fun registerDualHumanBankMaster(
        conn: Connection,
        entityId: EntityId,
        partyId: String,
        bankCode: String,
        bankMasterHash: String,
        approver1: ActorRef,
        approver2: ActorRef,
        accountCheckVerified: Boolean,
        ntsStatus: String,
        authorityActId: UUID,
        nowUtc: Instant = Instant.now(),
    ) {
        if (!BANK_CODE_REGEX.matches(bankCode)) {
            throw Layer0Error("ERR_INVALID_BANK_CODE", "Korean bank code must be 3 digits, got '$bankCode'")
        }
        val humansOk = approver1.actorKind == ActorKind.HUMAN &&
            approver2.actorKind == ActorKind.HUMAN &&
            approver1.hw2faVerified &&
            approver2.hw2faVerified
        val p1 = approver1.personTokenId.orEmpty()
        val p2 = approver2.personTokenId.orEmpty()
        val k1 = approver1.principalKeyId.orEmpty()
        val k2 = approver2.principalKeyId.orEmpty()
        if (!humansOk || p1.isBlank() || p2.isBlank() || k1.isBlank() || k2.isBlank() ||
            p1 == p2 || k1 == k2 ||
            AI_PREFIX_REGEX.containsMatchIn(p1) || AI_PREFIX_REGEX.containsMatchIn(p2) ||
            AI_PREFIX_REGEX.containsMatchIn(k1) || AI_PREFIX_REGEX.containsMatchIn(k2)
        ) {
            throw Layer0Error(
                "ERR_BANK_MASTER_REQUIRES_DUAL_HUMAN_OP",
                "Bank master registration requires 2 distinct 2FA-verified human approvers on both person_token_id and principal_key_id",
            )
        }
        conn.prepareStatement(
            """
            INSERT INTO l1_acct.asp_bank_master_verification
                (entity_id, party_id, bank_code, bank_master_hash,
                 approver1_person_token_id, approver2_person_token_id,
                 approver1_principal_key_id, approver2_principal_key_id,
                 account_check_verified, nts_business_status, verified_at_utc, authority_act_id)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT (entity_id, party_id) DO UPDATE SET
                bank_code = EXCLUDED.bank_code,
                bank_master_hash = EXCLUDED.bank_master_hash,
                approver1_person_token_id = EXCLUDED.approver1_person_token_id,
                approver2_person_token_id = EXCLUDED.approver2_person_token_id,
                approver1_principal_key_id = EXCLUDED.approver1_principal_key_id,
                approver2_principal_key_id = EXCLUDED.approver2_principal_key_id,
                account_check_verified = EXCLUDED.account_check_verified,
                nts_business_status = EXCLUDED.nts_business_status,
                verified_at_utc = EXCLUDED.verified_at_utc,
                authority_act_id = EXCLUDED.authority_act_id
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, partyId)
            ps.setString(3, bankCode)
            ps.setString(4, bankMasterHash)
            ps.setString(5, p1)
            ps.setString(6, p2)
            ps.setString(7, k1)
            ps.setString(8, k2)
            ps.setBoolean(9, accountCheckVerified)
            ps.setString(10, ntsStatus)
            ps.setTimestamp(11, Timestamp.from(nowUtc))
            ps.setObject(12, authorityActId)
            ps.executeUpdate()
        }
    }

    fun generateUnsignedBulkTransferFile(
        conn: Connection,
        entityId: EntityId,
        bankTemplate: KoreanBankTemplate,
        exportBatchKey: String,
        outboxId: UUID?,
        lines: List<BankPayoutLine>,
        initiateDirectPayment: Boolean = false,
    ): UnsignedBankTransferExport {
        if (initiateDirectPayment) {
            throw Layer0Error(
                "ERR_PAYMENT_INITIATION_FORBIDDEN",
                "Direct bank payment execution is permanently forbidden; export unsigned 대량이체 file only",
            )
        }
        if (lines.isEmpty()) {
            throw Layer0Error("ERR_EMPTY_PAYOUT_BATCH", "Payout batch must contain >= 1 line")
        }

        if (outboxId != null) {
            val st = conn.prepareStatement(
                "SELECT status FROM public.outbound_dispatch_outbox WHERE entity_id = ? AND outbox_id = ?",
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setObject(2, outboxId)
                ps.executeQuery().use { rs -> if (rs.next()) rs.getString(1) else null }
            }
            when (st) {
                null -> throw Layer0Error("ERR_OUTBOX_NOT_FOUND", "Outbox $outboxId not found for entity '${entityId.value}'")
                "HOLD_UNWIND" -> throw Layer0Error("ERR_OUTBOX_HOLD_UNWIND_FROZEN", "Outbox $outboxId is frozen by r2d HOLD_UNWIND")
                "QUEUED", "DISPATCHING" -> Unit
                else -> throw Layer0Error("ERR_OUTBOX_NOT_EXPORTABLE", "Outbox $outboxId in terminal state '$st' cannot be exported")
            }
        }

        val sb = StringBuilder()
        sb.append("은행코드,입금계좌번호,이체금액,예금주표시,받는분통장표시,내통장표시,참조코드\n")
        var total = 0L
        val hashes = mutableListOf<String>()

        for (line in lines) {
            if (line.amountKrw <= 0L) {
                throw Layer0Error("ERR_INVALID_AMOUNT", "Payout line amount must be > 0 KRW for ${line.partyId}")
            }
            if (!BANK_CODE_REGEX.matches(line.recipientBankCode)) {
                throw Layer0Error("ERR_INVALID_BANK_CODE", "Recipient bank code must be 3 digits, got '${line.recipientBankCode}'")
            }
            conn.prepareStatement(
                """
                SELECT bank_code, bank_master_hash, account_check_verified, nts_business_status,
                       approver1_person_token_id, approver2_person_token_id,
                       approver1_principal_key_id, approver2_principal_key_id
                FROM l1_acct.asp_bank_master_verification
                WHERE entity_id = ? AND party_id = ?
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, line.partyId)
                ps.executeQuery().use { rs ->
                    if (!rs.next()) {
                        throw Layer0Error(
                            "ERR_BANK_MASTER_REQUIRES_DUAL_HUMAN_OP",
                            "Party '${line.partyId}' lacks 2-human-verified bank master registration",
                        )
                    }
                    val dbBankCode = rs.getString("bank_code")
                    val dbHash = rs.getString("bank_master_hash")
                    val acctOk = rs.getBoolean("account_check_verified")
                    val ntsStatus = rs.getString("nts_business_status")
                    val p1 = rs.getString("approver1_person_token_id")
                    val p2 = rs.getString("approver2_person_token_id")
                    val k1 = rs.getString("approver1_principal_key_id")
                    val k2 = rs.getString("approver2_principal_key_id")
                    if (p1 == p2 || k1 == k2 ||
                        AI_PREFIX_REGEX.containsMatchIn(p1) || AI_PREFIX_REGEX.containsMatchIn(p2) ||
                        AI_PREFIX_REGEX.containsMatchIn(k1) || AI_PREFIX_REGEX.containsMatchIn(k2)
                    ) {
                        throw Layer0Error("ERR_BANK_MASTER_REQUIRES_DUAL_HUMAN_OP", "Bank master approvers must be distinct humans")
                    }
                    if (!acctOk || dbHash != line.bankMasterHash || dbBankCode != line.recipientBankCode) {
                        throw Layer0Error(
                            "ERR_BANK_MASTER_HASH_MISMATCH",
                            "AccountCheck/bank_code/bank_master_hash mismatch for party '${line.partyId}'",
                        )
                    }
                    if (ntsStatus != "ACTIVE_CONTINUING") {
                        throw Layer0Error(
                            "ERR_COUNTERPARTY_NTS_NOT_ACTIVE",
                            "Party '${line.partyId}' NTS status is '$ntsStatus' (requires ACTIVE_CONTINUING)",
                        )
                    }
                }
            }
            total = Math.addExact(total, line.amountKrw)
            hashes.add(line.bankMasterHash)
            sb.append(
                listOf(
                    sanitizeCsvCell(line.recipientBankCode, "recipientBankCode"),
                    sanitizeCsvCell(line.maskedAccountDisplay, "maskedAccountDisplay"),
                    line.amountKrw.toString(),
                    sanitizeCsvCell(line.beneficiaryLabel, "beneficiaryLabel"),
                    sanitizeCsvCell(line.senderLabel, "senderLabel"),
                    sanitizeCsvCell(line.senderMemoLabel, "senderMemoLabel"),
                    sanitizeCsvCell(line.referenceCode, "referenceCode"),
                ).joinToString(","),
            ).append("\n")
        }

        val csv = sb.toString()
        return UnsignedBankTransferExport(
            exportBatchKey = exportBatchKey,
            bankTemplate = bankTemplate,
            lineCount = lines.size,
            totalKrw = total,
            unsignedCsvContent = csv,
            fileSha256 = CanonicalJson.sha256Tagged(csv),
            payeeBankHashes = hashes,
        )
    }

    private fun sanitizeCsvCell(raw: String, fieldName: String): String {
        val norm = CanonicalJson.normalizeNfc(raw)
        if (norm.any { ch -> ch == '\r' || ch == '\n' || ch.code < 0x20 }) {
            throw Layer0Error(
                "ERR_CSV_INJECTION_FORBIDDEN",
                "Control/newline character forbidden in bank transfer CSV field '$fieldName'",
            )
        }
        val trimmedStart = norm.trimStart()
        if (trimmedStart.isNotEmpty() && trimmedStart[0] in CSV_FORMULA_PREFIXES) {
            throw Layer0Error(
                "ERR_CSV_INJECTION_FORBIDDEN",
                "Spreadsheet formula trigger prefix forbidden in bank transfer CSV field '$fieldName'",
            )
        }
        return if (norm.contains(',') || norm.contains('"')) {
            "\"${norm.replace("\"", "\"\"")}\""
        } else {
            norm
        }
    }
}

/**
 * WR-01 Phase-1 Draft-Only Tax Invoice Stager (`TAX_INVOICE_DRAFT_XML`) and Zero-Live-Issuance Firewall.
 * Ensures zero live Popbill/NTS tax-invoice issuance credentials or signed issuance payloads ever enter Room 1,
 * while emitting deterministic unsigned draft XML & portal staging artifacts.
 */
object TaxInvoiceDraftStager {
    private val LIVE_ISSUANCE_CREDENTIAL_KEYS = setOf(
        "popbillsecretkey", "popbillissuekey", "popbilllivekey", "popbilllinkid", "popbilluserpwd",
        "popbillcert", "popbillpassword", "popbillapikey", "linkhubsecretkey", "linkhubkey",
        "linkhubuserid", "ntsissuancekey", "ntsapikey", "ntssecretkey", "hometaxissuecred",
        "hometaxapikey", "taxinvoiceissuekey", "taxinvoicecert", "taxinvoiceapikey",
        "etaxsigningkey", "etaxapikey",
    )

    private val LIVE_ISSUANCE_CHANNEL_MARKERS = listOf(
        "POPBILL", "HOMETAX", "LINKHUB", "ESERO", "NTS_", "_NTS", "ETAX_LIVE", "ETAX_ISSUE", "DIRECT_ISSUE",
    )

    private val LIVE_ISSUANCE_HOST_MARKERS = listOf(
        "popbill", "linkhub", "hometax.go.kr", "nts.go.kr", "esero.go.kr",
    )

    private val XML_SIGNATURE_REGEX = Regex("<(?:[A-Za-z0-9_-]+:)?Signature(?:\\b|\\s|>)", RegexOption.IGNORE_CASE)
    private val XML_SIGVAL_REGEX = Regex("<(?:[A-Za-z0-9_-]+:)?SignatureValue\\b", RegexOption.IGNORE_CASE)

    fun isLiveIssuanceChannel(channel: String): Boolean {
        val up = CanonicalJson.normalizeNfc(channel).trim().uppercase()
        if (up.isEmpty()) return false
        return LIVE_ISSUANCE_CHANNEL_MARKERS.any { up.contains(it) }
    }

    fun isLiveIssuanceHost(endpointHost: String): Boolean {
        val norm = CanonicalJson.normalizeNfc(endpointHost).lowercase().trim()
        if (norm.isEmpty()) return false
        return LIVE_ISSUANCE_HOST_MARKERS.any { norm.contains(it) }
    }

    private fun isForbiddenIssuanceCredentialKey(compact: String): Boolean {
        if (compact in LIVE_ISSUANCE_CREDENTIAL_KEYS) return true
        return compact.contains("popbill") ||
            compact.contains("linkhub") ||
            compact.startsWith("ntsissue") ||
            compact.startsWith("ntsapikey") ||
            compact.startsWith("ntssecret") ||
            compact.startsWith("hometaxissue") ||
            compact.startsWith("hometaxapi") ||
            compact.startsWith("taxinvoiceissue") ||
            compact.startsWith("taxinvoiceapi") ||
            compact.startsWith("taxinvoicekey") ||
            compact.startsWith("etaxsign") ||
            compact.startsWith("etaxissue") ||
            compact.startsWith("etaxapi")
    }

    fun assertNoLiveIssuanceCredentials(payload: Any?, path: String = "$") {
        CertCustodyFirewall.assertNoCertOrOtpCustody(payload, path = path)
        when (payload) {
            null -> Unit
            is Map<*, *> -> {
                for ((k, v) in payload) {
                    val keyRaw = CanonicalJson.normalizeNfc(k.toString())
                    val compact = keyRaw.lowercase().replace("-", "").replace("_", "").replace(".", "").trim()
                    if (isForbiddenIssuanceCredentialKey(compact)) {
                        throw Layer0Error(
                            "ERR_PHASE1_TAX_INVOICE_DRAFT_ONLY",
                            "WR-01 Phase 1 forbids live tax-invoice issuance credential '$keyRaw' in Room 1 at $path",
                        )
                    }
                    assertNoLiveIssuanceCredentials(v, "$path.$keyRaw")
                }
            }
            is Iterable<*> -> payload.forEachIndexed { idx, v -> assertNoLiveIssuanceCredentials(v, "$path[$idx]") }
            is Array<*> -> payload.forEachIndexed { idx, v -> assertNoLiveIssuanceCredentials(v, "$path[$idx]") }
            is String -> {
                val norm = CanonicalJson.normalizeNfc(payload)
                if (XML_SIGNATURE_REGEX.containsMatchIn(norm) ||
                    XML_SIGVAL_REGEX.containsMatchIn(norm) ||
                    norm.contains("LIVE_POPBILL_ISSUE_", ignoreCase = true) ||
                    norm.contains("NTS_DIRECT_ISSUE_", ignoreCase = true) ||
                    norm.contains("LINKHUB_TOKEN_", ignoreCase = true)
                ) {
                    throw Layer0Error(
                        "ERR_PHASE1_TAX_INVOICE_DRAFT_ONLY",
                        "WR-01 Phase 1 forbids signed/live tax-invoice issuance payload in Room 1 at $path",
                    )
                }
            }
            else -> Unit
        }
    }

    fun generateUnsignedDraftXml(
        invoiceId: UUID,
        entityId: EntityId,
        attributedPeriod: PeriodId,
        counterpartyId: String,
        taxKind: String,
        writeDate: LocalDate,
        issueDate: LocalDate,
        supplyAmountKrw: Long,
        vatAmountKrw: Long,
        totalAmountKrw: Long,
        zeroRateDocRef: String?,
        portalStagingBatchKey: String,
    ): TaxInvoiceDraftArtifact {
        assertNoLiveIssuanceCredentials(
            mapOf(
                "entityId" to entityId.value,
                "counterpartyId" to counterpartyId,
                "taxKind" to taxKind,
                "zeroRateDocRef" to zeroRateDocRef,
                "portalStagingBatchKey" to portalStagingBatchKey,
            ),
            path = "$.tax_invoice_draft_inputs",
        )
        val normEntity = xmlEscape(CanonicalJson.normalizeNfc(entityId.value).trim())
        val normParty = xmlEscape(CanonicalJson.normalizeNfc(counterpartyId).trim())
        val normTaxKind = xmlEscape(CanonicalJson.normalizeNfc(taxKind).trim())
        val normZeroRef = zeroRateDocRef?.let { xmlEscape(CanonicalJson.normalizeNfc(it).trim()) }.orEmpty()
        val normBatchKey = xmlEscape(CanonicalJson.normalizeNfc(portalStagingBatchKey).trim())
        val xml = """
            <?xml version="1.0" encoding="UTF-8"?>
            <TaxInvoiceDraft schema="TAX_INVOICE_DRAFT_XML" mode="PHASE1_UNSIGNED_DRAFT">
              <DraftInvoiceId>$invoiceId</DraftInvoiceId>
              <PortalStagingBatchKey>$normBatchKey</PortalStagingBatchKey>
              <EntityId>$normEntity</EntityId>
              <AttributedPeriod>${xmlEscape(attributedPeriod.value)}</AttributedPeriod>
              <CounterpartyId>$normParty</CounterpartyId>
              <TaxKind>$normTaxKind</TaxKind>
              <WriteDate>$writeDate</WriteDate>
              <ScheduledIssueDate>$issueDate</ScheduledIssueDate>
              <SupplyAmountKrw>$supplyAmountKrw</SupplyAmountKrw>
              <VatAmountKrw>$vatAmountKrw</VatAmountKrw>
              <TotalAmountKrw>$totalAmountKrw</TotalAmountKrw>
              <ZeroRateDocRef>$normZeroRef</ZeroRateDocRef>
              <SignatureState>UNSIGNED_PORTAL_DRAFT_ONLY</SignatureState>
            </TaxInvoiceDraft>
        """.trimIndent()
        assertNoLiveIssuanceCredentials(xml, path = "$.tax_invoice_draft_xml")
        val digest = MessageDigest.getInstance("SHA-256").digest(xml.toByteArray(StandardCharsets.UTF_8))
        val hex = digest.joinToString("") { "%02x".format(it) }
        return TaxInvoiceDraftArtifact(
            format = "TAX_INVOICE_DRAFT_XML",
            portalStagingChannel = "TAX_INVOICE_DRAFT_XML",
            xmlContent = xml,
            sha256 = "sha256:$hex",
            portalStagingBatchKey = portalStagingBatchKey,
        )
    }

    private fun xmlEscape(raw: String): String {
        for (ch in raw) {
            if (ch.code < 0x20 && ch != '\t') {
                throw Layer0Error("ERR_CONTROL_CHAR_FORBIDDEN", "Control character forbidden in TAX_INVOICE_DRAFT_XML")
            }
        }
        return raw
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\"", "&quot;")
            .replace("'", "&apos;")
    }
}

/**
 * Spec 11 v1.1 Outbox Crash-Lease Worker Gateway & TLS 1.3 External Call Auditor.
 * Delegates ALL outbox locking strictly to Layer-0 `WriteGate.outboxClaim` / `outboxFinalize`.
 */
class AspOutboxWorkerGateway(
    private val writerPool: HikariDataSource,
    private val writeGate: WriteGate,
    val phase1DraftOnlyTaxInvoice: Boolean = true,
) {
    init {
        if (!phase1DraftOnlyTaxInvoice) {
            throw Layer0Error(
                "ERR_PHASE1_TAX_INVOICE_DRAFT_ONLY",
                "WR-01 Phase 1 locks AspOutboxWorkerGateway to draft-only tax invoices in Room 1",
            )
        }
    }

    private val kstZone = ZoneId.of("Asia/Seoul")

    fun registerHometaxTenantReadiness(
        entityId: EntityId,
        corpNum: String,
        deptUserVerified: Boolean,
        signingCertValid: Boolean,
        certExpireDate: LocalDate?,
    ) {
        if (phase1DraftOnlyTaxInvoice && signingCertValid) {
            throw Layer0Error(
                "ERR_PHASE1_TAX_INVOICE_DRAFT_ONLY",
                "WR-01 Phase 1 forbids holding active tax-invoice signing certificates/issuance credentials in Room 1",
            )
        }
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                conn.prepareStatement(
                    """
                    INSERT INTO l1_acct.asp_hometax_tenant_readiness
                        (entity_id, corp_num, dept_user_verified, signing_cert_valid, cert_expire_date, last_checked_at_utc)
                    VALUES (?,?,?,?,?,now())
                    ON CONFLICT (entity_id) DO UPDATE SET
                        corp_num = EXCLUDED.corp_num,
                        dept_user_verified = EXCLUDED.dept_user_verified,
                        signing_cert_valid = EXCLUDED.signing_cert_valid,
                        cert_expire_date = EXCLUDED.cert_expire_date,
                        last_checked_at_utc = now()
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, corpNum)
                    ps.setBoolean(3, deptUserVerified)
                    ps.setBoolean(4, signingCertValid)
                    if (certExpireDate != null) ps.setObject(5, certExpireDate) else ps.setNull(5, java.sql.Types.DATE)
                    ps.executeUpdate()
                }
                conn.commit()
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    fun assertHometaxTenantReady(entityId: EntityId, todayKst: LocalDate = LocalDate.now(kstZone)) {
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                "SELECT dept_user_verified, signing_cert_valid, cert_expire_date FROM l1_acct.asp_hometax_tenant_readiness WHERE entity_id = ?",
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.executeQuery().use { rs ->
                    if (!rs.next() || !rs.getBoolean("dept_user_verified") || !rs.getBoolean("signing_cert_valid")) {
                        throw Layer0Error(
                            "ERR_HOMETAX_TENANT_UNVERIFIED",
                            "Entity '${entityId.value}' lacks verified Hometax dept user or signing cert via hosted Popbill popups",
                        )
                    }
                    val expireDate = rs.getObject("cert_expire_date", LocalDate::class.java)
                    if (expireDate == null || expireDate.isBefore(todayKst)) {
                        throw Layer0Error(
                            "ERR_HOMETAX_TENANT_UNVERIFIED",
                            "Entity '${entityId.value}' Popbill signing certificate expired ($expireDate < $todayKst)",
                        )
                    }
                }
            }
        }
    }

    fun claimNext(entityId: EntityId, workerId: String, leaseTtlSeconds: Long = 30L): OutboxClaimedItem? =
        writeGate.outboxClaim(entityId, workerId, leaseTtlSeconds)

    fun dispatchAndFinalize(
        claimed: OutboxClaimedItem,
        outboundRequestPayload: Map<String, Any?>,
        vendorId: String,
        endpointHost: String,
        tlsVersion: String,
        tlsCipher: String,
        serverCertAlg: String,
        httpStatus: Int,
        latencyMs: Int,
        vendorReceipt: Map<String, Any?>,
        todayKst: LocalDate = LocalDate.now(kstZone),
    ) {
        CertCustodyFirewall.assertNoCertOrOtpCustody(outboundRequestPayload)
        if (phase1DraftOnlyTaxInvoice) {
            TaxInvoiceDraftStager.assertNoLiveIssuanceCredentials(outboundRequestPayload)
            if (TaxInvoiceDraftStager.isLiveIssuanceChannel(claimed.targetChannel) ||
                TaxInvoiceDraftStager.isLiveIssuanceHost(endpointHost)
            ) {
                throw Layer0Error(
                    "ERR_PHASE1_TAX_INVOICE_DRAFT_ONLY",
                    "WR-01 Phase 1 forbids live Popbill/NTS tax-invoice issuance in Room 1 (channel='${claimed.targetChannel}', host='$endpointHost'); dispatch unsigned TAX_INVOICE_DRAFT_XML to portal staging instead",
                )
            }
        }
        if (tlsVersion != "TLSv1.3") {
            throw Layer0Error("ERR_TLS_VERSION_FORBIDDEN", "Only TLSv1.3 allowed on external ASP rails (got '$tlsVersion')")
        }
        if (!phase1DraftOnlyTaxInvoice && TaxInvoiceDraftStager.isLiveIssuanceChannel(claimed.targetChannel)) {
            assertHometaxTenantReady(EntityId(claimed.entityId), todayKst)
        }

        val finalStatus = if (httpStatus in 200..299) "DISPATCHED" else "FAILED"
        writeGate.outboxFinalize(
            outboxId = claimed.outboxId,
            workerId = claimed.claimedBy,
            dispatchAttempts = claimed.dispatchAttempts,
            finalStatus = finalStatus,
            vendorReceipt = vendorReceipt,
        )

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                conn.prepareStatement(
                    """
                    INSERT INTO l1_acct.asp_connector_audit_log
                        (call_id, entity_id, vendor_id, endpoint_host, tls_version, tls_cipher,
                         server_cert_alg, http_status, latency_ms, outbox_id)
                    VALUES (?,?,?,?,?,?,?,?,?,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, claimed.entityId)
                    ps.setString(3, vendorId)
                    ps.setString(4, endpointHost)
                    ps.setString(5, tlsVersion)
                    ps.setString(6, tlsCipher)
                    ps.setString(7, serverCertAlg)
                    ps.setShort(8, httpStatus.toShort())
                    ps.setInt(9, latencyMs)
                    ps.setObject(10, claimed.outboxId)
                    ps.executeUpdate()
                }
                conn.commit()
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }
}

enum class EtaxUnwindAction {
    NONE,
    DRAFT_CANCELLED_LOCAL,
    CANCELLED_PRE_NTS,
    STAGED_AMENDMENT_INVOICE,
    BLOCKED_POST_CLIFF_TAX_ACCOUNTANT_PACKET,
}

data class CascadeUnwindResult(
    val rootEventId: UUID,
    val reversalEventId: UUID,
    val reversalActId: UUID,
    val heldProposalIds: List<UUID>,
    val heldOutboxIds: List<UUID>,
    val etaxAction: EtaxUnwindAction,
    val amendmentEvaluation: VatAmendmentEvaluation?,
    val taxAccountantPacket: TaxAccountantReviewPacket?,
    val reversedInventoryLayerIds: List<UUID> = emptyList(),
    val reversedWithholdingIds: List<UUID> = emptyList(),
    val reversedSpendLogIds: List<UUID> = emptyList(),
    val purgedMemoryDocsCount: Int = 0,
)

data class PostCashRecoveryProposal(
    val stagedProposalId: UUID,
    val t3ActId: UUID,
    val alertCode: String,
    val exportBatchKeysToRecall: List<String>,
    val recoveryAmountKrw: Long,
)

/**
 * Spec 4C §1.3 & Spec 11 v1.1 §7 #5 `r2d` Atomic Pre-VAT Cascade Unwind Engine.
 * Executes Graph A recursive lineage, Graph B non-cash settlement reversals, Graph C record_link reversals,
 * 3-State payout boundary (`HELD_BY_UNWIND` / `HOLD_UNWIND` / `ERR_UNWIND_CASH_ALREADY_DISPATCHED`),
 * exact next-business-day 14:30 KST pre-NTS state machine, and compensating `역분개` inside ONE atomic commit.
 */
class CascadeUnwindEngine(
    private val writerPool: HikariDataSource,
    private val writeGate: WriteGate,
    private val coreService: KoreanAccountingCoreService,
) {
    private val kstZone = ZoneId.of("Asia/Seoul")

    private fun isTrueCashPayoutChannel(channel: String): Boolean {
        val up = channel.uppercase()
        return (up.contains("BANK") || up.contains("CMS") || up.contains("PAYOUT")) && !up.contains("UNSIGNED_FX_DECL")
    }

    fun executePreVatCascadeUnwind(
        entityId: EntityId,
        rootEventId: UUID,
        rootEventPeriod: PeriodId,
        actor: ActorRef,
        unwindPeriod: PeriodId,
        unwindReasonCode: String,
        amendmentGroundIfPostNts: VatAmendmentGround = VatAmendmentGround.ART70_6_NON_ERROR_CORRECTION,
        nowUtc: Instant = Instant.now(),
        inTxMemoryPurgeHook: ((Connection, EntityId, List<UUID>) -> Int)? = null,
    ): CascadeUnwindResult {
        if (actor.actorKind == ActorKind.AGENT) {
            val staticTemplate = CardRenderSanitizer.renderHardBlockDenial("ACCESS_DENIED", "agent-unwind-block")
            throw Layer0Error(
                "ERR_AGENT_NO_JEONGYEOL",
                "$staticTemplate | HARD_BLOCK: Agent '${actor.actorId}' cannot execute binding r2d cascade unwind",
            )
        }
        data class LineageEvent(val eventId: UUID, val period: String, val recordId: UUID)
        data class OriginalLeg(
            val legId: UUID,
            val period: String,
            val bookId: String,
            val compartmentId: String,
            val resourceClass: String,
            val itemId: String,
            val lotId: String,
            val accountOrBinId: String,
            val stockStatus: String,
            val unitCode: String,
            val unitScale: Short,
            val functionalCurrency: String,
            val txnAmount: Long,
            val functionalAmount: Long,
            val partyId: String?,
            val orderOrProjectId: String?,
            val isCashLeg: Boolean,
        )
        data class VatInvoiceMeta(
            val invoiceId: UUID,
            val direction: String,
            val taxKind: String,
            val counterpartyId: String,
            val writeDate: LocalDate,
            val issueDate: LocalDate,
            val supplyKrw: Long,
            val vatKrw: Long,
            val ntsConfirmNum: String?,
            val zeroRateDocRef: String?,
            val ntsHandoffMode: String,
            val ntsState: String,
            val draftMode: String,
        )

        val lineageEvents = mutableListOf<LineageEvent>()
        val originalLegs = mutableListOf<OriginalLeg>()
        val invoices = mutableListOf<VatInvoiceMeta>()
        var rootPeriodState = "OPEN"

        writerPool.connection.use { conn ->
            conn.autoCommit = true
            // Fast double-unwind guard before building reversal bundle (re-verified atomically inside preCommitHook).
            val alreadyReversed = conn.prepareStatement(
                "SELECT 1 FROM public.event WHERE entity_id = ? AND target_ref = ? AND status = 'REVERSED' LIMIT 1",
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setObject(2, rootEventId)
                ps.executeQuery().use { rs -> rs.next() }
            }
            if (alreadyReversed) {
                throw Layer0Error("ERR_EVENT_ALREADY_UNWOUND", "Root event $rootEventId has already been unwound")
            }

            // Graph A: recursive parent_event_id lineage traversal.
            conn.prepareStatement(
                """
                WITH RECURSIVE lineage AS (
                    SELECT event_id, attributed_period, record_id
                    FROM public.event
                    WHERE entity_id = ? AND attributed_period = ? AND event_id = ?
                    UNION ALL
                    SELECT c.event_id, c.attributed_period, c.record_id
                    FROM public.event c
                    JOIN lineage p ON c.entity_id = ? AND c.parent_event_id = p.event_id
                    WHERE c.status <> 'REVERSED'
                )
                SELECT event_id, attributed_period, record_id FROM lineage
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, rootEventPeriod.value)
                ps.setObject(3, rootEventId)
                ps.setString(4, entityId.value)
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        lineageEvents.add(
                            LineageEvent(
                                eventId = rs.getObject("event_id") as UUID,
                                period = rs.getString("attributed_period"),
                                recordId = rs.getObject("record_id") as UUID,
                            ),
                        )
                    }
                }
            }
            if (lineageEvents.isEmpty()) {
                throw Layer0Error("ERR_UNWIND_EVENT_NOT_FOUND", "Root event $rootEventId not found in $rootEventPeriod")
            }

            val lineageEventIds = lineageEvents.map { it.eventId }.toTypedArray()
            conn.prepareStatement(
                """
                SELECT leg_id, attributed_period, book_id, compartment_id, resource_class, item_id, lot_id,
                       account_or_bin_id, stock_status, unit_code, unit_scale,
                       functional_currency, txn_amount, functional_amount,
                       party_id, order_or_project_id, is_cash_leg
                FROM public.ledger_leg
                WHERE entity_id = ? AND event_id = ANY(?)
                ORDER BY recorded_seq ASC, leg_id ASC
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setArray(2, conn.createArrayOf("uuid", lineageEventIds))
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        originalLegs.add(
                            OriginalLeg(
                                legId = rs.getObject("leg_id") as UUID,
                                period = rs.getString("attributed_period"),
                                bookId = rs.getString("book_id"),
                                compartmentId = rs.getString("compartment_id"),
                                resourceClass = rs.getString("resource_class"),
                                itemId = rs.getString("item_id"),
                                lotId = rs.getString("lot_id"),
                                accountOrBinId = rs.getString("account_or_bin_id"),
                                stockStatus = rs.getString("stock_status"),
                                unitCode = rs.getString("unit_code"),
                                unitScale = rs.getShort("unit_scale"),
                                functionalCurrency = rs.getString("functional_currency"),
                                txnAmount = rs.getLong("txn_amount"),
                                functionalAmount = rs.getLong("functional_amount"),
                                partyId = rs.getString("party_id"),
                                orderOrProjectId = rs.getString("order_or_project_id"),
                                isCashLeg = rs.getBoolean("is_cash_leg"),
                            ),
                        )
                    }
                }
            }
            if (originalLegs.isEmpty()) {
                throw Layer0Error("ERR_UNWIND_EVENT_NOT_FOUND", "Root event $rootEventId has no ledger legs in $rootEventPeriod")
            }

            conn.prepareStatement(
                """
                SELECT invoice_id, direction, tax_kind, counterparty_id, write_date,
                       COALESCE(issue_date, write_date) AS eff_issue_date,
                       supply_amount_krw, vat_amount_krw, nts_confirm_num, zero_rate_doc_ref,
                       nts_handoff_mode, nts_state, draft_mode
                FROM l1_acct.vat_invoice_registry
                WHERE entity_id = ? AND event_id = ANY(?)
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setArray(2, conn.createArrayOf("uuid", lineageEventIds))
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        invoices.add(
                            VatInvoiceMeta(
                                invoiceId = rs.getObject("invoice_id") as UUID,
                                direction = rs.getString("direction"),
                                taxKind = rs.getString("tax_kind"),
                                counterpartyId = rs.getString("counterparty_id"),
                                writeDate = rs.getObject("write_date", LocalDate::class.java),
                                issueDate = rs.getObject("eff_issue_date", LocalDate::class.java),
                                supplyKrw = rs.getLong("supply_amount_krw"),
                                vatKrw = rs.getLong("vat_amount_krw"),
                                ntsConfirmNum = rs.getString("nts_confirm_num"),
                                zeroRateDocRef = rs.getString("zero_rate_doc_ref"),
                                ntsHandoffMode = rs.getString("nts_handoff_mode"),
                                ntsState = rs.getString("nts_state"),
                                draftMode = rs.getString("draft_mode"),
                            ),
                        )
                    }
                }
            }
            rootPeriodState = coreService.lookupPeriodState(conn, entityId, "STATUTORY", rootEventPeriod)
        }

        // Evaluate Spec 11 §2.3 Pre-NTS Cancellation State Machine using exact next-business-day 14:30 KST cutoff.
        val kstNow = nowUtc.atZone(kstZone)
        val unwindOccurredDate = kstNow.toLocalDate()
        var etaxAction = EtaxUnwindAction.NONE
        var amendEval: VatAmendmentEvaluation? = null
        var taxPacket: TaxAccountantReviewPacket? = null
        val primaryInvoice = invoices.firstOrNull()

        if (primaryInvoice != null) {
            if (primaryInvoice.draftMode == "PHASE1_DRAFT_ONLY") {
                etaxAction = EtaxUnwindAction.DRAFT_CANCELLED_LOCAL
            } else {
                val nextBizDay = KoreanHolidayCalendar.nextBusinessDayTaxNtba5(primaryInvoice.issueDate.plusDays(1))
                val preNtsCutoffUtc = nextBizDay
                    .atTime(
                        KoreanStatutoryConstants.ETAX_NEXT_DAY_CANCEL_CUTOFF_HOUR_KST,
                        KoreanStatutoryConstants.ETAX_NEXT_DAY_CANCEL_CUTOFF_MINUTE_KST,
                    )
                    .atZone(kstZone)
                    .toInstant()

                val canCancelPreNts = primaryInvoice.ntsHandoffMode == "NEXT_BUSINESS_DAY_1500" &&
                    primaryInvoice.ntsState == "ISSUED_PRE_NTS" &&
                    nowUtc.isBefore(preNtsCutoffUtc)

                if (canCancelPreNts) {
                    etaxAction = EtaxUnwindAction.CANCELLED_PRE_NTS
                } else {
                    val amendReq = VatAmendmentRequest(
                        ground = amendmentGroundIfPostNts,
                        originalSupplyDate = primaryInvoice.writeDate,
                        amendmentOccurredOn = unwindOccurredDate,
                        evaluationDate = unwindOccurredDate,
                        originalSupplyKrw = primaryInvoice.supplyKrw,
                        originalVatKrw = primaryInvoice.vatKrw,
                        correctedSupplyKrw = 0L,
                        correctedVatKrw = 0L,
                        orgNtsConfirmNum = primaryInvoice.ntsConfirmNum ?: "NTS-${primaryInvoice.invoiceId.toString().take(12)}",
                        originalPeriodState = rootPeriodState,
                    )
                    try {
                        amendEval = VatAmendmentEngine.evaluate(amendReq)
                        etaxAction = EtaxUnwindAction.STAGED_AMENDMENT_INVOICE
                    } catch (e: Layer0Error) {
                        if (e.code == "ERR_ETAX_BACKDATE_FORBIDDEN") {
                            if (!actor.hw2faVerified) {
                                throw Layer0Error(
                                    "ERR_HW_2FA_REQUIRED",
                                    "Post-cliff VAT unwind requires CFO 5D hw2fa (backdate blocked: ${e.message})",
                                )
                            }
                            taxPacket = VatAmendmentEngine.buildTaxAccountantReviewPacket(amendReq)
                            etaxAction = EtaxUnwindAction.BLOCKED_POST_CLIFF_TAX_ACCOUNTANT_PACKET
                        } else {
                            throw e
                        }
                    }
                }
            }
        }

        val reversalLegs = originalLegs.map { l ->
            LedgerLegInput(
                bookId = l.bookId,
                compartmentId = l.compartmentId,
                resourceClass = l.resourceClass,
                itemId = l.itemId,
                lotId = l.lotId,
                accountOrBinId = l.accountOrBinId,
                stockStatus = l.stockStatus,
                amount = MinorAmount(-l.txnAmount, l.unitCode, l.unitScale),
                functionalCurrency = l.functionalCurrency,
                functionalAmount = -l.functionalAmount,
                partyId = l.partyId,
                orderOrProjectId = l.orderOrProjectId,
                allowNegativeBin = l.resourceClass == "INVENTORY_LOT" && -l.txnAmount < 0L,
            )
        }

        val heldProposals = mutableListOf<UUID>()
        val heldOutboxes = mutableListOf<UUID>()
        val reversedInventoryLayers = mutableListOf<UUID>()
        val reversedWithholdings = mutableListOf<UUID>()
        val reversedSpendLogs = mutableListOf<UUID>()
        var purgedMemoryDocsCount = 0
        val lineageEventIds = lineageEvents.map { it.eventId }.toTypedArray()
        val lineageRecordIds = lineageEvents.map { it.recordId }.distinct().toTypedArray()

        val revSubmit = writeGate.submit(
            SubmitBundle(
                entityId = entityId,
                actor = actor,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                recordType = "fin.r2d_cascade_reversal",
                occurredOn = unwindOccurredDate,
                attributedPeriod = unwindPeriod,
                bookId = originalLegs.first().bookId,
                compartmentId = originalLegs.first().compartmentId,
                status = "REVERSED",
                targetRef = rootEventId,
                uiLaneLabel = if (etaxAction == EtaxUnwindAction.BLOCKED_POST_CLIFF_TAX_ACCOUNTANT_PACKET) "5D" else "5C",
                payload = mapOf(
                    "unwind_reason_code" to unwindReasonCode,
                    "root_event_id" to rootEventId.toString(),
                    "lineage_event_count" to lineageEvents.size,
                    "etax_unwind_action" to etaxAction.name,
                ),
                legs = reversalLegs,
                nowUtc = nowUtc,
            ),
        ) { conn, reversalEventId ->
            for (bk in originalLegs.map { it.bookId }.distinct()) {
                Layer1PeriodLockGuard.assertPeriodWritableInTx(
                    conn = conn,
                    entityId = entityId,
                    bookId = bk,
                    period = unwindPeriod,
                    actor = actor,
                    allowClosing = true,
                )
            }

            // Ensure reversing a physical inventory receipt never leaves a real warehouse bin negative.
            for (leg in reversalLegs) {
                if (leg.bookId == "PHYSICAL" &&
                    leg.resourceClass == "INVENTORY_LOT" &&
                    !leg.accountOrBinId.startsWith("V_") &&
                    leg.accountOrBinId != KoreanAccounts.PHYSICAL_VIRTUAL_CLEARING_BIN
                ) {
                    val postBal = conn.prepareStatement(
                        """
                        SELECT txn_balance
                        FROM public.balance_current
                        WHERE entity_id = ? AND book_id = 'PHYSICAL' AND resource_class = 'INVENTORY_LOT'
                          AND item_id = ? AND lot_id = ? AND account_or_bin_id = ? AND stock_status = ?
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setString(1, entityId.value)
                        ps.setString(2, leg.itemId)
                        ps.setString(3, leg.lotId)
                        ps.setString(4, leg.accountOrBinId)
                        ps.setString(5, leg.stockStatus)
                        ps.executeQuery().use { rs -> if (rs.next()) rs.getLong(1) else 0L }
                    }
                    if (postBal < 0L) {
                        throw Layer0Error(
                            "ERR_NEGATIVE_BIN_FORBIDDEN",
                            "Unwinding event $rootEventId would drive warehouse bin '${leg.accountOrBinId}' negative ($postBal)",
                        )
                    }
                }
            }

            // Double-unwind check under entity chain lock: only the current reversal event may exist for target_ref.
            val revCount = conn.prepareStatement(
                "SELECT COUNT(*) FROM public.event WHERE entity_id = ? AND target_ref = ? AND status = 'REVERSED'",
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setObject(2, rootEventId)
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            if (revCount > 1) {
                throw Layer0Error("ERR_EVENT_ALREADY_UNWOUND", "Root event $rootEventId has already been unwound")
            }

            // State (iii) check inside atomic commit: cash legs or cash settlements on any lineage event.
            var hasCashBoundary = originalLegs.any { it.isCashLeg }
            if (!hasCashBoundary) {
                conn.prepareStatement(
                    """
                    SELECT COUNT(*)
                    FROM public.leg_settlement_alloc a
                    JOIN public.ledger_leg l
                      ON l.entity_id = a.entity_id
                     AND l.attributed_period = a.settled_leg_period
                     AND l.leg_id = a.settled_leg_id
                    WHERE l.entity_id = ? AND l.event_id = ANY(?)
                      AND a.is_cash_settlement = TRUE AND a.is_reversal = FALSE
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setArray(2, conn.createArrayOf("uuid", lineageEventIds))
                    ps.executeQuery().use { rs ->
                        rs.next()
                        if (rs.getInt(1) > 0) hasCashBoundary = true
                    }
                }
            }

            // State (ii)/(iii) atomic lock + transition on outbound_dispatch_outbox in the SAME transaction!
            val dispatchedExportKeys = mutableListOf<String>()
            val holdableOutboxes = mutableListOf<UUID>()
            conn.prepareStatement(
                """
                SELECT outbox_id, export_batch_key, target_channel, status
                FROM public.outbound_dispatch_outbox
                WHERE entity_id = ? AND linked_event_id = ANY(?)
                FOR UPDATE
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setArray(2, conn.createArrayOf("uuid", lineageEventIds))
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        val oid = rs.getObject("outbox_id") as UUID
                        val key = rs.getString("export_batch_key")
                        val chan = rs.getString("target_channel")
                        val st = rs.getString("status")
                        if (st in setOf("DISPATCHED", "SENT") && isTrueCashPayoutChannel(chan)) {
                            dispatchedExportKeys.add(key)
                        } else if (st in setOf("QUEUED", "DISPATCHING")) {
                            holdableOutboxes.add(oid)
                        }
                    }
                }
            }

            if (hasCashBoundary || dispatchedExportKeys.isNotEmpty()) {
                throw Layer0Error(
                    "ERR_UNWIND_CASH_ALREADY_DISPATCHED",
                    "Cash/bank payout already dispatched or settled (batches=$dispatchedExportKeys); automatic 역분개 blocked — trigger STOP BANK TRANSMISSION alert & 5D overpayment AR recovery",
                )
            }

            for (oid in holdableOutboxes) {
                val updated = conn.prepareStatement(
                    """
                    UPDATE public.outbound_dispatch_outbox
                    SET status = 'HOLD_UNWIND', updated_at_utc = clock_timestamp()
                    WHERE entity_id = ? AND outbox_id = ? AND status IN ('QUEUED', 'DISPATCHING')
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setObject(2, oid)
                    ps.executeUpdate()
                }
                if (updated != 1) {
                    throw Layer0Error(
                        "ERR_UNWIND_CASH_ALREADY_DISPATCHED",
                        "Outbox $oid exited pre-dispatch window during unwind; rolling back automatic 역분개",
                    )
                }
                heldOutboxes.add(oid)
            }

            // State (i): Freeze un-approved staged proposals linked to lineage events or records -> HELD_BY_UNWIND.
            conn.prepareStatement(
                """
                UPDATE public.staged_proposal
                SET status = 'HELD_BY_UNWIND', updated_at_utc = ?
                WHERE entity_id = ?
                  AND (linked_event_id = ANY(?) OR record_id = ANY(?))
                  AND status IN ('PENDING_APPROVAL', 'HELD')
                RETURNING proposal_id
                """.trimIndent(),
            ).use { ps ->
                ps.setTimestamp(1, Timestamp.from(nowUtc))
                ps.setString(2, entityId.value)
                ps.setArray(3, conn.createArrayOf("uuid", lineageEventIds))
                ps.setArray(4, conn.createArrayOf("uuid", lineageRecordIds))
                ps.executeQuery().use { rs ->
                    while (rs.next()) heldProposals.add(rs.getObject(1) as UUID)
                }
            }

            val revSeq = lookupEventRecordedSeq(conn, entityId, unwindPeriod, reversalEventId)
            val revActId = lookupAuthorityActId(conn, entityId, unwindPeriod, reversalEventId)

            // Graph B: emit offsetting is_reversal=TRUE rows for non-cash settlements (상계) referencing lineage legs.
            data class ActiveAlloc(
                val settlingPeriod: String,
                val settlingLegId: UUID,
                val settledPeriod: String,
                val settledLegId: UUID,
                val unitCode: String,
                val unitScale: Short,
                val allocTxn: Long,
                val allocFunc: Long,
                val realizedFx: Long,
            )
            val nonCashAllocs = mutableListOf<ActiveAlloc>()
            val legIds = originalLegs.map { it.legId }.toTypedArray()
            // Lock active non-cash settlement pairs before aggregating net unreversed residual so concurrent/sequential endpoint unwinds never double-reverse (D-02).
            conn.prepareStatement(
                """
                SELECT alloc_id
                FROM public.leg_settlement_alloc
                WHERE entity_id = ?
                  AND is_cash_settlement = FALSE
                  AND (settling_leg_id, settled_leg_id) IN (
                      SELECT DISTINCT x.settling_leg_id, x.settled_leg_id
                      FROM public.leg_settlement_alloc x
                      WHERE x.entity_id = ?
                        AND x.is_cash_settlement = FALSE
                        AND (x.event_id = ANY(?) OR x.settled_leg_id = ANY(?) OR x.settling_leg_id = ANY(?))
                  )
                FOR UPDATE
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, entityId.value)
                ps.setArray(3, conn.createArrayOf("uuid", lineageEventIds))
                ps.setArray(4, conn.createArrayOf("uuid", legIds))
                ps.setArray(5, conn.createArrayOf("uuid", legIds))
                ps.executeQuery().close()
            }
            conn.prepareStatement(
                """
                SELECT a.settling_leg_period, a.settling_leg_id, a.settled_leg_period, a.settled_leg_id,
                       MIN(a.unit_code) AS unit_code, MIN(a.unit_scale)::SMALLINT AS unit_scale,
                       COALESCE(SUM(CASE WHEN a.is_reversal AND a.allocated_txn_amount > 0 THEN -a.allocated_txn_amount ELSE a.allocated_txn_amount END), 0)::BIGINT AS rem_txn,
                       COALESCE(SUM(CASE WHEN a.is_reversal AND a.allocated_functional_amount > 0 THEN -a.allocated_functional_amount ELSE a.allocated_functional_amount END), 0)::BIGINT AS rem_func,
                       COALESCE(SUM(CASE WHEN a.is_reversal AND a.allocated_txn_amount > 0 THEN -a.realized_fx_gain_loss_minor ELSE a.realized_fx_gain_loss_minor END), 0)::BIGINT AS rem_fx
                FROM public.leg_settlement_alloc a
                WHERE a.entity_id = ?
                  AND a.is_cash_settlement = FALSE
                  AND (a.settling_leg_id, a.settled_leg_id) IN (
                      SELECT DISTINCT x.settling_leg_id, x.settled_leg_id
                      FROM public.leg_settlement_alloc x
                      WHERE x.entity_id = ?
                        AND x.is_cash_settlement = FALSE
                        AND (x.event_id = ANY(?) OR x.settled_leg_id = ANY(?) OR x.settling_leg_id = ANY(?))
                  )
                GROUP BY a.settling_leg_period, a.settling_leg_id, a.settled_leg_period, a.settled_leg_id
                HAVING COALESCE(SUM(CASE WHEN a.is_reversal AND a.allocated_txn_amount > 0 THEN -a.allocated_txn_amount ELSE a.allocated_txn_amount END), 0) > 0
                ORDER BY a.settling_leg_id ASC, a.settled_leg_id ASC
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, entityId.value)
                ps.setArray(3, conn.createArrayOf("uuid", lineageEventIds))
                ps.setArray(4, conn.createArrayOf("uuid", legIds))
                ps.setArray(5, conn.createArrayOf("uuid", legIds))
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        nonCashAllocs.add(
                            ActiveAlloc(
                                settlingPeriod = rs.getString("settling_leg_period"),
                                settlingLegId = rs.getObject("settling_leg_id") as UUID,
                                settledPeriod = rs.getString("settled_leg_period"),
                                settledLegId = rs.getObject("settled_leg_id") as UUID,
                                unitCode = rs.getString("unit_code"),
                                unitScale = rs.getShort("unit_scale"),
                                allocTxn = rs.getLong("rem_txn"),
                                allocFunc = rs.getLong("rem_func"),
                                realizedFx = rs.getLong("rem_fx"),
                            ),
                        )
                    }
                }
            }
            for (al in nonCashAllocs) {
                conn.prepareStatement(
                    """
                    INSERT INTO public.leg_settlement_alloc
                        (alloc_id, entity_id, recorded_seq, occurred_on, attributed_period, event_id,
                         settling_leg_period, settling_leg_id, settled_leg_period, settled_leg_id,
                         unit_code, unit_scale, functional_currency, allocated_txn_amount,
                         allocated_functional_amount, realized_fx_gain_loss_minor, is_cash_settlement,
                         is_reversal, authority_act_id)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,'KRW',?,?,?,FALSE,TRUE,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId.value)
                    ps.setLong(3, revSeq)
                    ps.setObject(4, unwindOccurredDate)
                    ps.setString(5, unwindPeriod.value)
                    ps.setObject(6, reversalEventId)
                    ps.setString(7, al.settlingPeriod)
                    ps.setObject(8, al.settlingLegId)
                    ps.setString(9, al.settledPeriod)
                    ps.setObject(10, al.settledLegId)
                    ps.setString(11, al.unitCode)
                    ps.setShort(12, al.unitScale)
                    ps.setLong(13, -al.allocTxn)
                    ps.setLong(14, -al.allocFunc)
                    ps.setLong(15, -al.realizedFx)
                    ps.setObject(16, revActId)
                    ps.executeUpdate()
                }
            }

            // Graph C: emit offsetting is_reversal=TRUE rows for active record_link rows created by lineage events.
            data class ActiveLink(
                val linkId: UUID,
                val fromType: String,
                val fromId: UUID,
                val toType: String,
                val toId: UUID,
                val linkKind: String,
                val compartmentId: String,
            )
            val activeLinks = mutableListOf<ActiveLink>()
            conn.prepareStatement(
                """
                SELECT link_id, from_record_type, from_record_id, to_record_type, to_record_id, link_kind, compartment_id
                FROM public.record_link r
                WHERE r.entity_id = ? AND r.event_id = ANY(?) AND r.is_reversal = FALSE
                  AND NOT EXISTS (
                      SELECT 1
                      FROM public.record_link rev
                      WHERE rev.entity_id = r.entity_id
                        AND rev.is_reversal = TRUE
                        AND rev.reversal_of_link_id = r.link_id
                  )
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setArray(2, conn.createArrayOf("uuid", lineageEventIds))
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        activeLinks.add(
                            ActiveLink(
                                linkId = rs.getObject("link_id") as UUID,
                                fromType = rs.getString("from_record_type"),
                                fromId = rs.getObject("from_record_id") as UUID,
                                toType = rs.getString("to_record_type"),
                                toId = rs.getObject("to_record_id") as UUID,
                                linkKind = rs.getString("link_kind"),
                                compartmentId = rs.getString("compartment_id"),
                            ),
                        )
                    }
                }
            }
            for (lk in activeLinks) {
                conn.prepareStatement(
                    """
                    INSERT INTO public.record_link
                        (link_id, entity_id, recorded_seq, occurred_on, attributed_period, event_id,
                         from_record_type, from_record_id, to_record_type, to_record_id, link_kind,
                         is_reversal, reversal_of_link_id, compartment_id, authority_act_id)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,TRUE,?,?,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId.value)
                    ps.setLong(3, revSeq)
                    ps.setObject(4, unwindOccurredDate)
                    ps.setString(5, unwindPeriod.value)
                    ps.setObject(6, reversalEventId)
                    ps.setString(7, lk.fromType)
                    ps.setObject(8, lk.fromId)
                    ps.setString(9, lk.toType)
                    ps.setObject(10, lk.toId)
                    ps.setString(11, lk.linkKind)
                    ps.setObject(12, lk.linkId)
                    ps.setString(13, lk.compartmentId)
                    ps.setObject(14, revActId)
                    ps.executeUpdate()
                }
            }

            // Layer-1 Side-Table Immutable Contra-Reversals (zero orphans, preserving fn_forbid_mutation() & ₩0 net tie-outs):
            // 1) l1_acct.inventory_cost_layer
            data class ActiveInvLayer(
                val layerId: UUID,
                val itemId: String,
                val lotId: String,
                val qtyMinor: Long,
                val unitCode: String,
                val unitScale: Short,
                val unitCostKrw: Long,
                val totalCostKrw: Long,
            )
            val activeInvLayers = mutableListOf<ActiveInvLayer>()
            conn.prepareStatement(
                """
                SELECT orig.layer_id, orig.item_id, orig.lot_id, orig.qty_minor,
                       orig.unit_code, orig.unit_scale, orig.unit_cost_krw, orig.total_cost_krw
                FROM l1_acct.inventory_cost_layer orig
                WHERE orig.entity_id = ?
                  AND orig.event_id = ANY(?)
                  AND orig.is_reversal = FALSE
                  AND NOT EXISTS (
                      SELECT 1
                      FROM l1_acct.inventory_cost_layer rev
                      WHERE rev.entity_id = orig.entity_id
                        AND rev.is_reversal = TRUE
                        AND rev.reversal_of_id = orig.layer_id
                  )
                ORDER BY orig.created_at_utc ASC, orig.layer_id ASC
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setArray(2, conn.createArrayOf("uuid", lineageEventIds))
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        activeInvLayers.add(
                            ActiveInvLayer(
                                layerId = rs.getObject("layer_id") as UUID,
                                itemId = rs.getString("item_id"),
                                lotId = rs.getString("lot_id"),
                                qtyMinor = rs.getLong("qty_minor"),
                                unitCode = rs.getString("unit_code"),
                                unitScale = rs.getShort("unit_scale"),
                                unitCostKrw = rs.getLong("unit_cost_krw"),
                                totalCostKrw = rs.getLong("total_cost_krw"),
                            ),
                        )
                    }
                }
            }
            for (inv in activeInvLayers) {
                val contraId = UUID.randomUUID()
                conn.prepareStatement(
                    """
                    INSERT INTO l1_acct.inventory_cost_layer
                        (layer_id, entity_id, attributed_period, fiscal_year, item_id, lot_id,
                         movement_kind, occurred_on, qty_minor, unit_code, unit_scale,
                         unit_cost_krw, total_cost_krw, event_id, authority_act_id,
                         is_reversal, reversal_of_id, reversal_act_id)
                    VALUES (?,?,?,?,?,?,'CONTRA_REVERSAL',?,?,?,?,?,?,?,?,TRUE,?,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, contraId)
                    ps.setString(2, entityId.value)
                    ps.setString(3, unwindPeriod.value)
                    ps.setShort(4, unwindOccurredDate.year.toShort())
                    ps.setString(5, inv.itemId)
                    ps.setString(6, inv.lotId)
                    ps.setObject(7, unwindOccurredDate)
                    ps.setLong(8, -inv.qtyMinor)
                    ps.setString(9, inv.unitCode)
                    ps.setShort(10, inv.unitScale)
                    ps.setLong(11, inv.unitCostKrw)
                    ps.setLong(12, -inv.totalCostKrw)
                    ps.setObject(13, reversalEventId)
                    ps.setObject(14, revActId)
                    ps.setObject(15, inv.layerId)
                    ps.setObject(16, revActId)
                    ps.executeUpdate()
                }
                reversedInventoryLayers.add(contraId)
            }

            // 2) l1_acct.contractor_withholding_ledger
            data class ActiveWithholding(
                val withholdingId: UUID,
                val filingDueDate: LocalDate,
                val incomeKind: String,
                val contractorPartyId: String,
                val piiSubjectToken: String,
                val grossKrw: Long,
                val expenseKrw: Long,
                val taxableKrw: Long,
                val natTaxKrw: Long,
                val localTaxKrw: Long,
                val netPayableKrw: Long,
                val smallAmountExempt: Boolean,
                val exemptReason: String?,
            )
            val activeWithholdings = mutableListOf<ActiveWithholding>()
            conn.prepareStatement(
                """
                SELECT orig.withholding_id, orig.filing_due_date, orig.income_kind,
                       orig.contractor_party_id, orig.pii_subject_token,
                       orig.gross_amount_krw, orig.necessary_expense_krw, orig.taxable_base_krw,
                       orig.national_tax_krw, orig.local_tax_krw, orig.net_payable_krw,
                       orig.small_amount_exempt, orig.exempt_reason
                FROM l1_acct.contractor_withholding_ledger orig
                WHERE orig.entity_id = ?
                  AND orig.event_id = ANY(?)
                  AND orig.is_reversal = FALSE
                  AND NOT EXISTS (
                      SELECT 1
                      FROM l1_acct.contractor_withholding_ledger rev
                      WHERE rev.entity_id = orig.entity_id
                        AND rev.is_reversal = TRUE
                        AND rev.reversal_of_id = orig.withholding_id
                  )
                ORDER BY orig.created_at_utc ASC, orig.withholding_id ASC
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setArray(2, conn.createArrayOf("uuid", lineageEventIds))
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        activeWithholdings.add(
                            ActiveWithholding(
                                withholdingId = rs.getObject("withholding_id") as UUID,
                                filingDueDate = rs.getObject("filing_due_date", LocalDate::class.java),
                                incomeKind = rs.getString("income_kind"),
                                contractorPartyId = rs.getString("contractor_party_id"),
                                piiSubjectToken = rs.getString("pii_subject_token"),
                                grossKrw = rs.getLong("gross_amount_krw"),
                                expenseKrw = rs.getLong("necessary_expense_krw"),
                                taxableKrw = rs.getLong("taxable_base_krw"),
                                natTaxKrw = rs.getLong("national_tax_krw"),
                                localTaxKrw = rs.getLong("local_tax_krw"),
                                netPayableKrw = rs.getLong("net_payable_krw"),
                                smallAmountExempt = rs.getBoolean("small_amount_exempt"),
                                exemptReason = rs.getString("exempt_reason"),
                            ),
                        )
                    }
                }
            }
            for (wht in activeWithholdings) {
                val contraId = UUID.randomUUID()
                conn.prepareStatement(
                    """
                    INSERT INTO l1_acct.contractor_withholding_ledger
                        (withholding_id, entity_id, attributed_period, payment_date, filing_due_date,
                         income_kind, contractor_party_id, pii_subject_token,
                         gross_amount_krw, necessary_expense_krw, taxable_base_krw,
                         national_tax_krw, local_tax_krw, net_payable_krw,
                         small_amount_exempt, exempt_reason, event_id, authority_act_id,
                         is_reversal, reversal_of_id, reversal_act_id)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,TRUE,?,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, contraId)
                    ps.setString(2, entityId.value)
                    ps.setString(3, unwindPeriod.value)
                    ps.setObject(4, unwindOccurredDate)
                    ps.setObject(5, wht.filingDueDate)
                    ps.setString(6, wht.incomeKind)
                    ps.setString(7, wht.contractorPartyId)
                    ps.setString(8, wht.piiSubjectToken)
                    ps.setLong(9, -wht.grossKrw)
                    ps.setLong(10, -wht.expenseKrw)
                    ps.setLong(11, -wht.taxableKrw)
                    ps.setLong(12, -wht.natTaxKrw)
                    ps.setLong(13, -wht.localTaxKrw)
                    ps.setLong(14, -wht.netPayableKrw)
                    ps.setBoolean(15, wht.smallAmountExempt)
                    ps.setString(16, wht.exemptReason)
                    ps.setObject(17, reversalEventId)
                    ps.setObject(18, revActId)
                    ps.setObject(19, wht.withholdingId)
                    ps.setObject(20, revActId)
                    ps.executeUpdate()
                }
                reversedWithholdings.add(contraId)
            }

            // 3) l1_acct.counterparty_contract_spend_log
            data class ActiveSpendLog(
                val spendId: UUID,
                val counterpartyId: String,
                val contractId: String,
                val recordType: String,
                val amountMinor: Long,
                val currencyCode: String,
                val unitScale: Short,
                val recordedAtUtc: Instant,
                val stagedProposalId: UUID?,
            )
            val activeSpendLogs = mutableListOf<ActiveSpendLog>()
            conn.prepareStatement(
                """
                SELECT orig.spend_id, orig.counterparty_id, orig.contract_id, orig.record_type,
                       orig.amount_minor, orig.currency_code, orig.unit_scale,
                       orig.recorded_at_utc, orig.staged_proposal_id
                FROM l1_acct.counterparty_contract_spend_log orig
                WHERE orig.entity_id = ?
                  AND orig.event_id = ANY(?)
                  AND orig.is_reversal = FALSE
                  AND NOT EXISTS (
                      SELECT 1
                      FROM l1_acct.counterparty_contract_spend_log rev
                      WHERE rev.entity_id = orig.entity_id
                        AND rev.is_reversal = TRUE
                        AND rev.reversal_of_id = orig.spend_id
                  )
                ORDER BY orig.recorded_at_utc ASC, orig.spend_id ASC
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setArray(2, conn.createArrayOf("uuid", lineageEventIds))
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        activeSpendLogs.add(
                            ActiveSpendLog(
                                spendId = rs.getObject("spend_id") as UUID,
                                counterpartyId = rs.getString("counterparty_id"),
                                contractId = rs.getString("contract_id"),
                                recordType = rs.getString("record_type"),
                                amountMinor = rs.getLong("amount_minor"),
                                currencyCode = rs.getString("currency_code"),
                                unitScale = rs.getShort("unit_scale"),
                                recordedAtUtc = rs.getTimestamp("recorded_at_utc").toInstant(),
                                stagedProposalId = rs.getObject("staged_proposal_id") as? UUID,
                            ),
                        )
                    }
                }
            }
            for (sp in activeSpendLogs) {
                val contraId = UUID.randomUUID()
                val contraTs = if (nowUtc.isBefore(sp.recordedAtUtc)) sp.recordedAtUtc else nowUtc
                conn.prepareStatement(
                    """
                    INSERT INTO l1_acct.counterparty_contract_spend_log
                        (spend_id, entity_id, counterparty_id, contract_id, record_type,
                         amount_minor, currency_code, unit_scale, recorded_at_utc,
                         event_id, staged_proposal_id, actor_seat_id, authority_act_id,
                         is_reversal, reversal_of_id, reversal_act_id)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,TRUE,?,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, contraId)
                    ps.setString(2, entityId.value)
                    ps.setString(3, sp.counterpartyId)
                    ps.setString(4, sp.contractId)
                    ps.setString(5, "${sp.recordType}.contra_reversal")
                    ps.setLong(6, -sp.amountMinor)
                    ps.setString(7, sp.currencyCode)
                    ps.setShort(8, sp.unitScale)
                    ps.setTimestamp(9, Timestamp.from(contraTs))
                    ps.setObject(10, reversalEventId)
                    if (sp.stagedProposalId != null) ps.setObject(11, sp.stagedProposalId) else ps.setNull(11, java.sql.Types.OTHER)
                    ps.setString(12, actor.seatId)
                    ps.setObject(13, revActId)
                    ps.setObject(14, sp.spendId)
                    ps.setObject(15, revActId)
                    ps.executeUpdate()
                }
                reversedSpendLogs.add(contraId)
            }

            // 4) l1_acct.fx_regulatory_report_pack — mark un-exported >$5,000 FX packs CANCELLED on unwind.
            conn.prepareStatement(
                """
                UPDATE l1_acct.fx_regulatory_report_pack
                SET status = 'CANCELLED'
                WHERE entity_id = ?
                  AND linked_event_id = ANY(?)
                  AND status = 'UNSIGNED_EXPORT_READY'
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setArray(2, conn.createArrayOf("uuid", lineageEventIds))
                ps.executeUpdate()
            }

            // Atomic VAT invoice registry update keeping v_vat_quarter_summary tied ₩0 to GL VAT accounts.
            if (primaryInvoice != null) {
                when (etaxAction) {
                    EtaxUnwindAction.DRAFT_CANCELLED_LOCAL -> {
                        conn.prepareStatement(
                            "UPDATE l1_acct.vat_invoice_registry SET nts_state = 'DRAFT_CANCELLED' WHERE invoice_id = ?",
                        ).use { ps ->
                            ps.setObject(1, primaryInvoice.invoiceId)
                            ps.executeUpdate()
                        }
                    }
                    EtaxUnwindAction.CANCELLED_PRE_NTS -> {
                        conn.prepareStatement(
                            "UPDATE l1_acct.vat_invoice_registry SET nts_state = 'CANCELLED_PRE_NTS' WHERE invoice_id = ?",
                        ).use { ps ->
                            ps.setObject(1, primaryInvoice.invoiceId)
                            ps.executeUpdate()
                        }
                    }
                    EtaxUnwindAction.STAGED_AMENDMENT_INVOICE -> {
                        val ev = amendEval!!
                        conn.prepareStatement(
                            "UPDATE l1_acct.vat_invoice_registry SET nts_state = 'TRANSMITTED_NTS' WHERE invoice_id = ?",
                        ).use { ps ->
                            ps.setObject(1, primaryInvoice.invoiceId)
                            ps.executeUpdate()
                        }
                        val unwindQuarter = quarterFromPeriod(unwindPeriod)
                        for (line in ev.stagedLines) {
                            if (line.supplyAmountKrw == 0L && line.vatAmountKrw == 0L) continue
                            conn.prepareStatement(
                                """
                                INSERT INTO l1_acct.vat_invoice_registry
                                    (invoice_id, entity_id, attributed_period, vat_quarter, direction, tax_kind,
                                     counterparty_id, write_date, issue_date, supply_amount_krw, vat_amount_krw,
                                     org_nts_confirm_num, amendment_ground, nts_modify_code, zero_rate_doc_ref,
                                     nts_handoff_mode, nts_state, draft_mode, event_id, authority_act_id)
                                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'IMMEDIATE_SEND_TO_NTS','AMENDMENT_STAGED',?,?,?)
                                """.trimIndent(),
                            ).use { ps ->
                                ps.setObject(1, UUID.randomUUID())
                                ps.setString(2, entityId.value)
                                ps.setString(3, unwindPeriod.value)
                                ps.setString(4, unwindQuarter)
                                ps.setString(5, primaryInvoice.direction)
                                ps.setString(6, primaryInvoice.taxKind)
                                ps.setString(7, primaryInvoice.counterpartyId)
                                ps.setObject(8, line.writeDate)
                                ps.setObject(9, unwindOccurredDate)
                                ps.setLong(10, line.supplyAmountKrw)
                                ps.setLong(11, line.vatAmountKrw)
                                ps.setString(12, ev.orgNtsConfirmNum)
                                ps.setString(13, ev.ground.name)
                                ps.setString(14, ev.ntsModifyCode)
                                ps.setString(15, primaryInvoice.zeroRateDocRef)
                                ps.setString(16, primaryInvoice.draftMode)
                                ps.setObject(17, reversalEventId)
                                ps.setObject(18, revActId)
                                ps.executeUpdate()
                            }
                        }
                    }
                    EtaxUnwindAction.BLOCKED_POST_CLIFF_TAX_ACCOUNTANT_PACKET -> {
                        val unwindQuarter = quarterFromPeriod(unwindPeriod)
                        conn.prepareStatement(
                            """
                            INSERT INTO l1_acct.vat_invoice_registry
                                (invoice_id, entity_id, attributed_period, vat_quarter, direction, tax_kind,
                                 counterparty_id, write_date, issue_date, supply_amount_krw, vat_amount_krw,
                                 org_nts_confirm_num, amendment_ground, nts_modify_code, zero_rate_doc_ref,
                                 nts_handoff_mode, nts_state, draft_mode, event_id, authority_act_id)
                            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'IMMEDIATE_SEND_TO_NTS','AMENDMENT_STAGED',?,?,?)
                            """.trimIndent(),
                        ).use { ps ->
                            ps.setObject(1, UUID.randomUUID())
                            ps.setString(2, entityId.value)
                            ps.setString(3, unwindPeriod.value)
                            ps.setString(4, unwindQuarter)
                            ps.setString(5, primaryInvoice.direction)
                            ps.setString(6, primaryInvoice.taxKind)
                            ps.setString(7, primaryInvoice.counterpartyId)
                            ps.setObject(8, unwindOccurredDate)
                            ps.setObject(9, unwindOccurredDate)
                            ps.setLong(10, -primaryInvoice.supplyKrw)
                            ps.setLong(11, -primaryInvoice.vatKrw)
                            ps.setString(12, primaryInvoice.ntsConfirmNum ?: "NTS-${primaryInvoice.invoiceId.toString().take(12)}")
                            ps.setString(13, amendmentGroundIfPostNts.name)
                            ps.setString(14, amendmentGroundIfPostNts.ntsModifyCode)
                            ps.setString(15, primaryInvoice.zeroRateDocRef)
                            ps.setString(16, primaryInvoice.draftMode)
                            ps.setObject(17, reversalEventId)
                            ps.setObject(18, revActId)
                            ps.executeUpdate()
                        }
                    }
                    EtaxUnwindAction.NONE -> Unit
                }
            }

            if (inTxMemoryPurgeHook != null) {
                purgedMemoryDocsCount = inTxMemoryPurgeHook.invoke(conn, entityId, lineageEvents.map { it.eventId })
            }
        }

        return CascadeUnwindResult(
            rootEventId = rootEventId,
            reversalEventId = revSubmit.eventId!!,
            reversalActId = revSubmit.t3ActId,
            heldProposalIds = heldProposals,
            heldOutboxIds = heldOutboxes,
            etaxAction = etaxAction,
            amendmentEvaluation = amendEval,
            taxAccountantPacket = taxPacket,
            reversedInventoryLayerIds = reversedInventoryLayers,
            reversedWithholdingIds = reversedWithholdings,
            reversedSpendLogIds = reversedSpendLogs,
            purgedMemoryDocsCount = purgedMemoryDocsCount,
        )
    }

    /**
     * State (iii) Recovery Mode: when cash has already crossed the CMS/bank boundary, stages a
     * `STAGE_5D_CFO_2FA` overpayment receivable (`11400_ADVANCE_OVERPAYMENT_AR`) card + P0 recall alert.
     * Credits the erroneous expense/recovery offset account (NEVER `25100_AP_TRADE`, which is already netted to 0).
     */
    fun stagePostCashRecoveryProposal(
        entityId: EntityId,
        actor: ActorRef,
        counterpartyId: String,
        recoveryAmountKrw: Long,
        exportBatchKeysToRecall: List<String>,
        attributedPeriod: PeriodId,
        creditOffsetAccountId: String = KoreanAccounts.POST_CASH_RECOVERY_OFFSET,
        nowUtc: Instant = Instant.now(),
    ): PostCashRecoveryProposal {
        if (recoveryAmountKrw <= 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "Post-cash recovery amount must be > 0 KRW, got $recoveryAmountKrw")
        }
        if (creditOffsetAccountId == KoreanAccounts.AP_TRADE) {
            throw Layer0Error(
                "ERR_INVALID_RECOVERY_OFFSET_ACCOUNT",
                "Post-cash overpayment recovery cannot credit AP_TRADE (already netted by disbursement); credit recovery offset or erroneous expense account",
            )
        }
        val staged = writeGate.submit(
            SubmitBundle(
                entityId = entityId,
                actor = actor,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                recordType = "fin.r2d_post_cash_overpayment_recovery",
                occurredOn = nowUtc.atZone(kstZone).toLocalDate(),
                attributedPeriod = attributedPeriod,
                compartmentId = "FINANCE",
                stageAsProposal = true,
                uiLaneLabel = "5D",
                requires2fa = true,
                isUnwindCard = true,
                exposureMinor = recoveryAmountKrw,
                payload = mapOf(
                    "counterparty_id" to counterpartyId,
                    "recovery_amount_krw" to recoveryAmountKrw,
                    "recall_batch_count" to exportBatchKeysToRecall.size,
                    "alert_code" to "STOP_BANK_TRANSMISSION_RECALL_CMS",
                ),
                legs = listOf(
                    LedgerLegInput(
                        compartmentId = "FINANCE",
                        accountOrBinId = KoreanAccounts.ADVANCE_OVERPAYMENT_AR,
                        amount = MinorAmount(recoveryAmountKrw, "KRW", 0),
                        partyId = counterpartyId,
                    ),
                    LedgerLegInput(
                        compartmentId = "FINANCE",
                        accountOrBinId = creditOffsetAccountId,
                        amount = MinorAmount(-recoveryAmountKrw, "KRW", 0),
                        partyId = counterpartyId,
                    ),
                ),
                nowUtc = nowUtc,
            ),
        )
        return PostCashRecoveryProposal(
            stagedProposalId = staged.stagedProposalId!!,
            t3ActId = staged.t3ActId,
            alertCode = "STOP_BANK_TRANSMISSION_RECALL_CMS",
            exportBatchKeysToRecall = exportBatchKeysToRecall,
            recoveryAmountKrw = recoveryAmountKrw,
        )
    }

    private fun quarterFromPeriod(period: PeriodId): String {
        val year = period.value.substring(0, 4).toInt()
        val month = period.value.substring(5, 7).toInt()
        val q = ((month - 1) / 3) + 1
        return "$year-Q$q"
    }

    private fun lookupAuthorityActId(conn: Connection, entityId: EntityId, period: PeriodId, eventId: UUID): UUID {
        conn.prepareStatement(
            "SELECT authority_act_id FROM public.event WHERE entity_id = ? AND attributed_period = ? AND event_id = ?",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, period.value)
            ps.setObject(3, eventId)
            ps.executeQuery().use { rs -> rs.next(); return rs.getObject(1) as UUID }
        }
    }

    private fun lookupEventRecordedSeq(conn: Connection, entityId: EntityId, period: PeriodId, eventId: UUID): Long {
        conn.prepareStatement(
            "SELECT recorded_seq FROM public.event WHERE entity_id = ? AND attributed_period = ? AND event_id = ?",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, period.value)
            ps.setObject(3, eventId)
            ps.executeQuery().use { rs -> rs.next(); return rs.getLong(1) }
        }
    }
}
