package kr.ai.os.slice

import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.CardRenderSanitizer
import kr.ai.os.core.EntityId
import kr.ai.os.core.EvidenceInput
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PiiVault
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.TaintEnvelope
import kr.ai.os.core.WriteGate
import kr.ai.os.ingest.Cp949ApParser
import kr.ai.os.ingest.HwpxRoundTripReport
import kr.ai.os.ingest.HwpxSurgicalParser
import kr.ai.os.ingest.OoxmlRoundTripReport
import kr.ai.os.ingest.OoxmlSurgicalParser
import java.io.File
import java.security.MessageDigest
import java.sql.Connection
import java.util.UUID

data class ApPostingSummary(
    val voucherCount: Int,
    val committedCount: Int,
    val soleProprietorPiiVaulted: Int,
    val totalSupplyKrw: Long,
    val totalVatKrw: Long,
    val totalPayableKrw: Long,
    val mojibakeCount: Int,
    val maxBankMemoCp949Bytes: Int,
    val odd19ByteTruncations: Int,
    val even20ByteTruncations: Int,
    val ooxmlReport: OoxmlRoundTripReport?,
    val hwpxReport: HwpxRoundTripReport?,
    val firstEventId: UUID,
    val firstMemoKeyTokenId: String,
    val firstPiiTokenId: String,
    val evidenceBlobTokens: List<String>,
)

/**
 * End-to-end Korean AP vertical-slice service connecting `:adapter-kr-docs` ingestion
 * (`.xlsx`, `.hwpx`, CP949 CSV) with `:core-layer0` WriteGate, PiiVault, and CardRenderSanitizer.
 */
object KoreanApPostingService {
    private val krw = MinorAmount(0L, "KRW", 0)

    fun registerDomainPackSanitizerRules() {
        CardRenderSanitizer.registerDenialTemplate(
            "KR_STATUTORY_AMEND_BLOCK",
            "세금계산서 수정 사유는 담당 관리자 검토 후 처리할 수 있습니다. 증빙 자료를 확인해 주세요.",
        )
        CardRenderSanitizer.registerForbiddenPackPattern(
            "KR_TAX_RULE_KEYWORD",
            Regex("수정세금계산서"),
        )
        CardRenderSanitizer.registerForbiddenPackPattern(
            "DOMAIN_PACK_INTERNAL_ID",
            Regex("(?<![A-Za-z0-9_])kr_statutory\\.v[0-9]+(?![A-Za-z0-9_])"),
        )
    }

    private fun sha256File(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(8192)
            while (true) {
                val read = input.read(buf)
                if (read <= 0) break
                digest.update(buf, 0, read)
            }
        }
        return "sha256:" + digest.digest().joinToString("") { "%02x".format(it) }
    }

    fun prepareSurgicalDocumentEvidence(
        conn: Connection,
        entityId: EntityId,
        xlsxInput: File,
        hwpxInput: File,
        workDir: File,
    ): Triple<List<EvidenceInput>, OoxmlRoundTripReport, HwpxRoundTripReport> {
        val xlsxOut = File(workDir, "${xlsxInput.nameWithoutExtension}-verified.xlsx")
        val hwpxOut = File(workDir, "${hwpxInput.nameWithoutExtension}-verified.hwpx")

        val xlsxReport = OoxmlSurgicalParser.surgicalRoundTrip(
            inputFile = xlsxInput,
            outputFile = xlsxOut,
            docId = "SLICE-XLSX",
            marker = "LAYER0_VERIFIED_EVIDENCE_XLSX",
            runQuickLookCheck = false,
        )
        require(xlsxReport.passed) { "OOXML surgical round-trip failed: $xlsxReport" }

        val hwpxReport = HwpxSurgicalParser.surgicalRoundTrip(
            inputFile = hwpxInput,
            outputFile = hwpxOut,
            docId = "SLICE-HWPX",
            marker = "LAYER0_VERIFIED_EVIDENCE_HWPX",
        )
        require(hwpxReport.passed) { "HWPX surgical round-trip failed: $hwpxReport" }

        val xlsxBlobTok = PiiVault.registerBlobKey(conn, entityId).first
        val hwpxBlobTok = PiiVault.registerBlobKey(conn, entityId).first

        val evidence = listOf(
            EvidenceInput(
                compartmentId = "FINANCE",
                sourceChannel = "DOC_UPLOAD",
                claimedTaint = OriginTaint.EXTERNAL_UNTRUSTED,
                plaintextSha256 = sha256File(xlsxInput),
                ciphertextSha256 = sha256File(xlsxOut),
                storageUri = "s3://synthetic-evidence/${entityId.value}/${xlsxOut.name}",
                encryptionKeyTokenId = xlsxBlobTok,
            ),
            EvidenceInput(
                compartmentId = "FINANCE",
                sourceChannel = "DOC_UPLOAD",
                claimedTaint = OriginTaint.EXTERNAL_UNTRUSTED,
                plaintextSha256 = sha256File(hwpxInput),
                ciphertextSha256 = sha256File(hwpxOut),
                storageUri = "s3://synthetic-evidence/${entityId.value}/${hwpxOut.name}",
                encryptionKeyTokenId = hwpxBlobTok,
            ),
        )
        return Triple(evidence, xlsxReport, hwpxReport)
    }

    fun ingestAndPostApBatch(
        connForVault: Connection,
        writeGate: WriteGate,
        entityId: EntityId,
        actor: ActorRef,
        period: PeriodId,
        csvFile: File,
        xlsxInput: File?,
        hwpxInput: File?,
        workDir: File,
    ): ApPostingSummary {
        val parsed = Cp949ApParser.parseDirtyCsvStrict(csvFile)
        require(parsed.vouchers.isNotEmpty()) { "No AP vouchers parsed from ${csvFile.name}" }

        var evidenceList = emptyList<EvidenceInput>()
        var ooxmlReport: OoxmlRoundTripReport? = null
        var hwpxReport: HwpxRoundTripReport? = null
        if (xlsxInput != null && hwpxInput != null) {
            val (ev, xr, hr) = prepareSurgicalDocumentEvidence(connForVault, entityId, xlsxInput, hwpxInput, workDir)
            evidenceList = ev
            ooxmlReport = xr
            hwpxReport = hr
        }

        var committed = 0
        var piiCount = 0
        var supplySum = 0L
        var vatSum = 0L
        var payableSum = 0L
        var firstEventId: UUID? = null
        var firstMemoKeyTok: String? = null
        var firstPiiTok: String? = null

        for ((idx, v) in parsed.vouchers.withIndex()) {
            val piiTokens = mutableListOf<String>()
            if (v.vendorKind == "SOLE_PROP" &&
                (!v.extractedRrn.isNullOrBlank() || !v.extractedMobile.isNullOrBlank() || !v.extractedBankAcct.isNullOrBlank())
            ) {
                val piiTok = PiiVault.upsertPersonPii(
                    conn = connForVault,
                    entityId = entityId,
                    subjectKind = "SOLE_PROPRIETOR",
                    fullName = v.vendorName,
                    govIdNumber = v.extractedRrn,
                    phone = v.extractedMobile,
                    personalBankAcct = v.extractedBankAcct,
                )
                piiTokens.add(piiTok)
                piiCount++
                if (firstPiiTok == null) firstPiiTok = piiTok
            }

            val evForRow = if (idx == 0) evidenceList else emptyList()
            val bundleId = UUID.nameUUIDFromBytes("${entityId.value}:${v.voucherNo}".toByteArray())
            val recordId = UUID.nameUUIDFromBytes("rec:${entityId.value}:${v.voucherNo}".toByteArray())

            val result = writeGate.submit(
                SubmitBundle(
                    bundleId = bundleId,
                    entityId = entityId,
                    actor = actor,
                    packId = "vendor.finance.v1",
                    moduleId = "FIN-AP",
                    recordType = "fin.ap_voucher",
                    recordId = recordId,
                    occurredOn = v.occurredOn,
                    attributedPeriod = period,
                    compartmentId = "FINANCE",
                    payload = mapOf(
                        "voucher_no" to v.voucherNo,
                        "vendor_name" to v.vendorName,
                        "vendor_kind" to v.vendorKind,
                        "bank_memo_20b" to v.bankMemo20ByteSafe,
                        "supply_krw" to v.supplyAmountKrw,
                        "vat_krw" to v.vatAmountKrw,
                    ),
                    freeTextSlots = mapOf("memo" to CanonicalJson.normalizeNfc(v.rawFullMemo)),
                    piiSubjectTokens = piiTokens,
                    evidence = evForRow,
                    taint = TaintEnvelope(
                        origin = OriginTaint.INTERNAL_TRUSTED,
                        verified = true,
                        fenceTags = listOf("AP_CP949_INGEST"),
                    ),
                    legs = listOf(
                        LedgerLegInput(
                            compartmentId = "FINANCE",
                            accountOrBinId = "51100_COGS_PURCHASE",
                            amount = MinorAmount(v.supplyAmountKrw, krw.unitCode, krw.unitScale),
                        ),
                        LedgerLegInput(
                            compartmentId = "FINANCE",
                            accountOrBinId = "13500_VAT_INPUT",
                            amount = MinorAmount(v.vatAmountKrw, krw.unitCode, krw.unitScale),
                        ),
                        LedgerLegInput(
                            compartmentId = "FINANCE",
                            accountOrBinId = "25100_ACCOUNTS_PAYABLE",
                            amount = MinorAmount(-v.totalAmountKrw, krw.unitCode, krw.unitScale),
                        ),
                    ),
                ),
            )
            if (result.outcome == "COMMITTED" || result.outcome == "IDEMPOTENT_REPLAY") {
                committed++
            }
            if (firstEventId == null) {
                firstEventId = result.eventId
                firstMemoKeyTok = result.envelopes["memo"]?.keyTokenId
            }
            supplySum += v.supplyAmountKrw
            vatSum += v.vatAmountKrw
            payableSum -= v.totalAmountKrw
        }

        return ApPostingSummary(
            voucherCount = parsed.vouchers.size,
            committedCount = committed,
            soleProprietorPiiVaulted = piiCount,
            totalSupplyKrw = supplySum,
            totalVatKrw = vatSum,
            totalPayableKrw = payableSum,
            mojibakeCount = parsed.mojibakeCount,
            maxBankMemoCp949Bytes = parsed.maxBankMemoCp949Bytes,
            odd19ByteTruncations = parsed.odd19ByteTruncations,
            even20ByteTruncations = parsed.even20ByteTruncations,
            ooxmlReport = ooxmlReport,
            hwpxReport = hwpxReport,
            firstEventId = requireNotNull(firstEventId) { "Expected at least one committed event" },
            firstMemoKeyTokenId = requireNotNull(firstMemoKeyTok) { "Expected memo envelope DEK" },
            firstPiiTokenId = requireNotNull(firstPiiTok) { "Expected at least one sole proprietor PII token" },
            evidenceBlobTokens = evidenceList.map { it.encryptionKeyTokenId },
        )
    }
}
