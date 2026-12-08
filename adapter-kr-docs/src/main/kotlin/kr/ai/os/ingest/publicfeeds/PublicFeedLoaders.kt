package kr.ai.os.ingest.publicfeeds

import com.fasterxml.jackson.databind.JsonNode
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.ScaledDecimal
import kr.ai.os.ingest.ArchiveBudget
import kr.ai.os.ingest.ArchiveSecurityLimits
import kr.ai.os.ingest.ArchiveXmlSecurityGuard
import kr.ai.os.ingest.Bt02OcrIntakeGateway
import kr.ai.os.ingest.Cp949ApParser
import kr.ai.os.ingest.CsvSecuritySanitizer
import kr.ai.os.ingest.HwpV5BinaryParser
import kr.ai.os.ingest.HwpxSurgicalParser
import kr.ai.os.ingest.KoreanAmountParser
import kr.ai.os.ingest.OoxmlSurgicalParser
import kr.ai.os.ingest.TaintedPayload
import java.io.File
import java.nio.ByteBuffer
import java.nio.charset.Charset
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.util.zip.ZipFile

data class OpenLawStatuteRecord(
    val mstId: String,
    val statuteName: String,
    val effectiveDate: String,
    val articleKey: String,
    val summaryText: String,
    val attachedFormDocId: String?,
    val attachedFormParagraphs: Int,
)

data class AlioAgencyRuleRecord(
    val ruleId: String,
    val agencyName: String,
    val ruleTitle: String,
    val category: String,
    val hwpVersion: String,
    val hwpParagraphs: Int,
    val extractedPreview: String,
)

data class AlioCorpusBatch(
    val reportedTotalCorpusRules: Int,
    val loadedRules: List<AlioAgencyRuleRecord>,
)

data class OpenLawPrecedentRecord(
    val precedentId: String,
    val courtName: String,
    val caseNumber: String,
    val decisionDate: String,
    val title: String,
    val holdingSummary: String,
)

data class PrecedentLoadResult(
    val loadedPrecedents: List<OpenLawPrecedentRecord>,
    val skippedStubCount: Int,
    val skippedStubIds: List<String>,
)

data class FtcSubcontractTemplate(
    val industryCode: String,
    val industryName: String,
    val fileName: String,
    val hwpVersion: String,
    val paragraphs: Int,
    val tablesCount: Int,
)

data class FtcContractsBundle(
    val contractBoards: List<String>,
    val zipAttachmentNo: String,
    val subcontractTemplates: List<FtcSubcontractTemplate>,
)

data class NtsPublicInterestStatRow(
    val datasetId: String,
    val fiscalYear: Int,
    val categoryName: String,
    val orgCount: Long,
    val totalAssetsKrw: Long,
    val totalDonationsKrw: Long,
)

data class PermissiveOsiRepoSpec(
    val repoFullName: String,
    val spdxLicense: String,
    val schemaFamily: String,
    val usageScope: String,
    val runtimeLanguage: String,
    val pinnedSpecVersion: String,
)

data class NtsExpenseRatioRow(
    val datasetId: String,
    val fiscalYear: Int,
    val industryCode: String,
    val industryName: String,
    val basicExpenseRatePct: ScaledDecimal,
    val simpleExpenseRatePct: ScaledDecimal,
)

data class MoelMinimumWageRecord(
    val datasetId: String,
    val effectiveYear: Int,
    val hourlyWageKrw: Long,
    val monthly209hWageKrw: Long,
    val effectiveFrom: String,
    val effectiveTo: String,
    val noticeHwpxVerified: Boolean,
)

data class MsitRetentionRule(
    val guideDatasetId: String,
    val statuteMstId: String,
    val documentClass: String,
    val retentionYears: Int,
    val electronicOriginalValid: Boolean,
    val statutoryBasis: String,
)

data class LawHierarchyNode(
    val nodeId: String,
    val parentNodeId: String?,
    val level: String,
    val title: String,
    val municipalityOrMinistry: String,
    val sourceEndpoint: String,
)

data class OrdinanceHierarchyBundle(
    val ordinances: List<LawHierarchyNode>,
    val hierarchyNodes: List<LawHierarchyNode>,
)

/**
 * Clean, deterministic Kotlin/JVM loaders for all 13 dual-clean commercial-safe zero-key
 * Korean public corpus feeds verified in B4-Expanded Sweep 3.
 */
object PublicFeedLoaders {
    val C1_02_DATASET_IDS: Set<String> = setOf("15090703", "15112240", "15067879", "15110987", "15110985")
    val C5_03_DATASET_IDS: Set<String> = setOf("15121136", "15120892")
    val S2_08_DATASET_IDS: Set<String> = setOf("15119865", "15104633", "15137260", "15130255")
    val S3_01_ZERO_KEY_IDS: Set<String> = setOf("15050748", "15036323")
    const val S3_01_API_KEY_GATED_ID: String = "15081808"
    const val S3_03_DATASET_ID: String = "15068774"
    const val S3_05_GUIDE_DATASET_ID: String = "15105467"
    const val S3_05_LAWMCP_MST_ID: String = "236053"
    const val B4_07_CORPUS_COUNT: Int = 42_327
    const val S2_08_VERIFIED_CORPUS_ROWS: Int = 8_193

    private val WORKER_PII_FORBIDDEN_SUBSTRINGS = listOf(
        "근로자", "직원명", "성명", "이름", "주민", "RRN", "FRN",
        "연락처", "전화", "TEL", "PHONE", "MOBILE", "휴대폰",
        "계좌", "이메일", "EMAIL", "WORKER", "EMPLOYEE",
    )

    private fun decodeTextStrict(bytes: ByteArray, charset: Charset): String {
        val decoder = charset.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        return CanonicalJson.normalizeNfc(decoder.decode(ByteBuffer.wrap(bytes)).toString())
    }

    private fun jsonText(node: JsonNode, field: String): String =
        CanonicalJson.normalizeNfc(node.path(field).asText("")).trim()

    private fun parseBoundedJson(
        bytes: ByteArray,
        contextName: String,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): JsonNode {
        if (bytes.size.toLong() > limits.maxTotalUncompressedBytes) {
            throw Layer0Error(
                "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                "JSON payload '$contextName' size=${bytes.size} exceeds cap=${limits.maxTotalUncompressedBytes}",
            )
        }
        Bt02OcrIntakeGateway.assertFlatExportAllowed(contextName, bytes)
        return CanonicalJson.mapper.readTree(bytes)
    }

    /**
     * 1. `B4-03`: OPEN LAW MCP (`law.go.kr/lawmcp`) statutes XML/JSON + attached `.hwpx` forms.
     */
    fun loadB403OpenLawStatutes(
        statuteXmlBytes: ByteArray,
        attachedHwpxForms: Map<String, File> = emptyMap(),
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): TaintedPayload<List<OpenLawStatuteRecord>> {
        val doc = ArchiveXmlSecurityGuard.parseXmlStrict(statuteXmlBytes, "b403-openlaw.xml", limits)
        val statuteNodes = doc.getElementsByTagName("statute")
        val records = mutableListOf<OpenLawStatuteRecord>()
        for (i in 0 until statuteNodes.length) {
            val el = statuteNodes.item(i) as org.w3c.dom.Element
            val mstId = CanonicalJson.normalizeNfc(el.getAttribute("mst")).trim()
            val name = CanonicalJson.normalizeNfc(el.getAttribute("name")).trim()
            val eff = CanonicalJson.normalizeNfc(el.getAttribute("effectiveDate")).trim()
            val artKey = CanonicalJson.normalizeNfc(el.getAttribute("articleKey")).trim()
            val formId = el.getAttribute("attachedFormId").trim().ifEmpty { null }
            val summary = CanonicalJson.normalizeNfc(el.textContent.orEmpty()).trim()
            BlockedFeedSourceGuard.assertCommercialSafeSource("B4-03:$mstId", name)

            var formParagraphs = 0
            if (formId != null && attachedHwpxForms.containsKey(formId)) {
                val insp = HwpxSurgicalParser.inspect(attachedHwpxForms.getValue(formId), "B403-$formId", limits)
                require(insp.badXmlEntries.isEmpty()) { "Corrupt attached HWPX form '$formId'" }
                formParagraphs = insp.paragraphs
            }
            records.add(
                OpenLawStatuteRecord(
                    mstId = mstId,
                    statuteName = name,
                    effectiveDate = eff,
                    articleKey = artKey,
                    summaryText = summary,
                    attachedFormDocId = formId,
                    attachedFormParagraphs = formParagraphs,
                ),
            )
        }
        return PublicFeedCatalog.wrapAsStagedPublicFeed(PublicFeedSourceId.B4_03, records, records.map { it.mstId to it.articleKey })
    }

    /**
     * 2. `B4-07`: ALIO 42,327 agency internal rules (JSON metadata + `.hwp` v5 binary streams).
     */
    fun loadB407AlioAgencyRules(
        metadataJsonBytes: ByteArray,
        hwpFilesByRuleId: Map<String, File>,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): TaintedPayload<AlioCorpusBatch> {
        val root = parseBoundedJson(metadataJsonBytes, "b407-alio.json", limits)
        val totalCorpus = root.path("corpus_total_rules").asInt(B4_07_CORPUS_COUNT)
        val items = root.path("rules")
        val loaded = mutableListOf<AlioAgencyRuleRecord>()
        for (item in items) {
            val ruleId = jsonText(item, "rule_id")
            val agency = jsonText(item, "agency_name")
            val title = jsonText(item, "rule_title")
            val cat = jsonText(item, "category")
            BlockedFeedSourceGuard.assertCommercialSafeSource("B4-07:$ruleId", agency)
            val hwpFile = hwpFilesByRuleId[ruleId]
                ?: throw Layer0Error("ERR_B407_MISSING_HWP", "Missing .hwp file for ALIO rule '$ruleId'")
            val insp = HwpV5BinaryParser.inspect(hwpFile, "B407-$ruleId", limits)
            loaded.add(
                AlioAgencyRuleRecord(
                    ruleId = ruleId,
                    agencyName = agency,
                    ruleTitle = title,
                    category = cat,
                    hwpVersion = insp.header.versionString,
                    hwpParagraphs = insp.paragraphs,
                    extractedPreview = insp.extractedText.take(200),
                ),
            )
        }
        val batch = AlioCorpusBatch(reportedTotalCorpusRules = totalCorpus, loadedRules = loaded)
        return PublicFeedCatalog.wrapAsStagedPublicFeed(
            PublicFeedSourceId.B4_07,
            batch,
            mapOf("corpus_total" to totalCorpus, "loaded_ids" to loaded.map { it.ruleId }),
        )
    }

    /**
     * 3. `C1-01`: Seoul Open Data `업무추진비` (`OA-22156` / `odExpense`, zero-key `sample` JSON
     * or optional free `OA-22156` key for full dump).
     * MANDATORY SANITIZER: drops `WRITER`, `TARGET_NM`, `TELNO` and strips Korean officials' names
     * from `TITLE` and `EXEC_PURPOSE` pre-ingestion.
     */
    fun loadC101SeoulOdExpense(
        odExpenseJsonBytes: ByteArray,
        mode: String = "sample",
        seoulApiKey: String? = null,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): TaintedPayload<List<SanitizedExpenseRow>> {
        if (mode != "sample" && seoulApiKey.isNullOrBlank()) {
            throw Layer0Error(
                "ERR_FEED_API_KEY_REQUIRED",
                "Seoul OA-22156 full dump mode requires free OA-22156 key (use mode='sample' for zero-key)",
            )
        }
        val root = parseBoundedJson(odExpenseJsonBytes, "c101-odExpense.json", limits)
        val rowsNode = root.path("odExpense").path("row")
        if (!rowsNode.isArray) {
            throw Layer0Error("ERR_C101_INVALID_SCHEMA", "Expected odExpense.row array in Seoul OA-22156 payload")
        }
        val sanitizedRows = mutableListOf<SanitizedExpenseRow>()
        for (row in rowsNode) {
            val rawMap = linkedMapOf<String, String>()
            val fields = row.fields()
            while (fields.hasNext()) {
                val (k, v) = fields.next()
                rawMap[k] = v.asText("")
            }
            val (droppedKeys, explicitNames) = PublicFeedPiiSanitizer.extractDroppedKeysAndNameTokens(rawMap)
            val rawTitle = rawMap["TITLE"] ?: rawMap["EXEC_TITLE"] ?: ""
            val rawPurpose = rawMap["EXEC_PURPOSE"] ?: rawMap["USE_PURPOSE"] ?: ""
            val (cleanTitle, r1) = PublicFeedPiiSanitizer.sanitizeFreeText(rawTitle, explicitNames)
            val (cleanPurpose, r2) = PublicFeedPiiSanitizer.sanitizeFreeText(rawPurpose, explicitNames)
            val (agency, r3) = PublicFeedPiiSanitizer.sanitizeFreeText(rawMap["ORG_NM"] ?: "서울특별시", explicitNames)
            val (dept, r4) = PublicFeedPiiSanitizer.sanitizeFreeText(rawMap["DEPT_NM"] ?: "", explicitNames)
            val (execDate, r5) = PublicFeedPiiSanitizer.sanitizeFreeText(rawMap["EXEC_DT"] ?: "", explicitNames)
            val amountKrw = KoreanAmountParser.parseKoreanAmountMinor(rawMap["EXEC_AMOUNT"] ?: "0")
            val attendees = rawMap["ATTENDEE_CNT"]?.trim()?.toIntOrNull()

            val postCheckMap = linkedMapOf(
                "ORG_NM" to agency,
                "DEPT_NM" to dept,
                "EXEC_DT" to execDate,
                "TITLE" to cleanTitle,
                "EXEC_PURPOSE" to cleanPurpose,
            )
            PublicFeedPiiSanitizer.assertZeroPiiLeak(postCheckMap, explicitNames)

            sanitizedRows.add(
                SanitizedExpenseRow(
                    sourceId = PublicFeedSourceId.C1_01,
                    datasetId = "OA-22156",
                    agencyName = agency,
                    departmentName = dept,
                    executedOn = execDate,
                    sanitizedTitle = cleanTitle,
                    sanitizedExecPurpose = cleanPurpose,
                    amountKrw = amountKrw,
                    attendeeCount = attendees,
                    droppedFieldKeys = droppedKeys,
                    redactedPatternCount = r1 + r2 + r3 + r4 + r5,
                ),
            )
        }
        return PublicFeedCatalog.wrapAsStagedPublicFeed(
            PublicFeedSourceId.C1_01,
            sanitizedRows,
            sanitizedRows.map { mapOf("dt" to it.executedOn, "dept" to it.departmentName, "amt" to it.amountKrw) },
        )
    }

    /**
     * 4. `C1-02`: `data.go.kr` Institutional `업무추진비` (`15090703`, `15112240`, `15067879`, `15110987`, `15110985`).
     * MANDATORY pre-ingestion name/phone stripping and column drop.
     */
    fun loadC102DataGoKrInstitutionalExpense(
        datasetId: String,
        csvBytes: ByteArray,
        charset: Charset = StandardCharsets.UTF_8,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): TaintedPayload<List<SanitizedExpenseRow>> {
        if (datasetId !in C1_02_DATASET_IDS) {
            throw Layer0Error("ERR_FEED_UNAPPROVED_DATASET", "Dataset '$datasetId' not in C1-02 allowlist $C1_02_DATASET_IDS")
        }
        return loadExpenseCsvWithMandatorySanitizer(PublicFeedSourceId.C1_02, datasetId, csvBytes, charset, limits)
    }

    /**
     * 9. `S2-08`: Provincial `업무추진비` (`15119865`, `15104633`, `15137260`, `15130255` — 8,193-row corpus).
     * MANDATORY pre-ingestion name/phone stripping and column drop.
     */
    fun loadS208ProvincialExpense(
        datasetId: String,
        csvBytes: ByteArray,
        charset: Charset = Cp949ApParser.CP949,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): TaintedPayload<List<SanitizedExpenseRow>> {
        if (datasetId !in S2_08_DATASET_IDS) {
            throw Layer0Error("ERR_FEED_UNAPPROVED_DATASET", "Dataset '$datasetId' not in S2-08 allowlist $S2_08_DATASET_IDS")
        }
        return loadExpenseCsvWithMandatorySanitizer(PublicFeedSourceId.S2_08, datasetId, csvBytes, charset, limits)
    }

    private fun loadExpenseCsvWithMandatorySanitizer(
        sourceId: PublicFeedSourceId,
        datasetId: String,
        csvBytes: ByteArray,
        charset: Charset,
        limits: ArchiveSecurityLimits,
    ): TaintedPayload<List<SanitizedExpenseRow>> {
        if (csvBytes.size.toLong() > limits.maxCsvBytes) {
            throw Layer0Error("ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED", "Expense CSV exceeds maxCsvBytes")
        }
        Bt02OcrIntakeGateway.assertFlatExportAllowed("${sourceId.code}_$datasetId.csv", csvBytes)
        val decoded = decodeTextStrict(csvBytes, charset)
        val rows = CsvSecuritySanitizer.parseCsvRecordsStrict(decoded, limits)
        if (rows.size < 2) {
            throw Layer0Error("ERR_FEED_EMPTY_CSV", "Expense CSV for ${sourceId.code}:$datasetId has no data rows")
        }
        val headers = rows[0].map { CanonicalJson.normalizeNfc(it).trim() }
        val result = mutableListOf<SanitizedExpenseRow>()

        for (rIdx in 1 until rows.size) {
            val cols = rows[rIdx]
            require(cols.size == headers.size) { "Row #$rIdx col mismatch (${cols.size} != ${headers.size})" }
            val rawMap = linkedMapOf<String, String>()
            for (c in headers.indices) {
                rawMap[headers[c]] = cols[c]
            }
            val (droppedKeys, explicitNames) = PublicFeedPiiSanitizer.extractDroppedKeysAndNameTokens(rawMap)
            val agencyRaw = rawMap["기관명"] ?: rawMap["ORG_NM"] ?: "공공기관"
            val deptRaw = rawMap["부서명"] ?: rawMap["DEPT_NM"] ?: ""
            val rawExecDate = rawMap["집행일시"] ?: rawMap["집행일자"] ?: rawMap["EXEC_DT"] ?: ""
            val rawTitle = rawMap["제목"] ?: rawMap["집행제목"] ?: rawMap["TITLE"] ?: ""
            val rawPurpose = rawMap["집행목적"] ?: rawMap["사용목적"] ?: rawMap["EXEC_PURPOSE"] ?: ""
            val rawAmount = rawMap["집행금액"] ?: rawMap["EXEC_AMOUNT"] ?: "0"
            val attendees = (rawMap["대상인원"] ?: rawMap["ATTENDEE_CNT"])?.trim()?.toIntOrNull()

            val (cleanTitle, r1) = PublicFeedPiiSanitizer.sanitizeFreeText(rawTitle, explicitNames)
            val (cleanPurpose, r2) = PublicFeedPiiSanitizer.sanitizeFreeText(rawPurpose, explicitNames)
            val (cleanAgency, r3) = PublicFeedPiiSanitizer.sanitizeFreeText(agencyRaw, explicitNames)
            val (cleanDept, r4) = PublicFeedPiiSanitizer.sanitizeFreeText(deptRaw, explicitNames)
            val (execDate, r5) = PublicFeedPiiSanitizer.sanitizeFreeText(rawExecDate, explicitNames)
            val amountKrw = KoreanAmountParser.parseKoreanAmountMinor(rawAmount)

            val postCheckMap = linkedMapOf(
                "ORG_NM" to cleanAgency,
                "DEPT_NM" to cleanDept,
                "EXEC_DT" to execDate,
                "TITLE" to cleanTitle,
                "EXEC_PURPOSE" to cleanPurpose,
            )
            PublicFeedPiiSanitizer.assertZeroPiiLeak(postCheckMap, explicitNames)

            result.add(
                SanitizedExpenseRow(
                    sourceId = sourceId,
                    datasetId = datasetId,
                    agencyName = cleanAgency,
                    departmentName = cleanDept,
                    executedOn = execDate,
                    sanitizedTitle = cleanTitle,
                    sanitizedExecPurpose = cleanPurpose,
                    amountKrw = amountKrw,
                    attendeeCount = attendees,
                    droppedFieldKeys = droppedKeys,
                    redactedPatternCount = r1 + r2 + r3 + r4 + r5,
                ),
            )
        }
        return PublicFeedCatalog.wrapAsStagedPublicFeed(
            sourceId,
            result,
            result.map { mapOf("ds" to it.datasetId, "dt" to it.executedOn, "amt" to it.amountKrw) },
        )
    }

    /**
     * 5. `C2-02`: OPEN LAW MCP Supreme Court Precedents (`search_precedent` / `get_precedent`).
     * Explicitly skips NTS stubs where `본문조회: 불가`.
     */
    fun loadC202SupremeCourtPrecedents(
        precedentsJsonBytes: ByteArray,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): TaintedPayload<PrecedentLoadResult> {
        val root = parseBoundedJson(precedentsJsonBytes, "c202-precedents.json", limits)
        val arr = root.path("precedents")
        if (!arr.isArray) {
            throw Layer0Error("ERR_C202_INVALID_SCHEMA", "Expected 'precedents' array")
        }
        val loaded = mutableListOf<OpenLawPrecedentRecord>()
        val skippedIds = mutableListOf<String>()
        for (item in arr) {
            val id = jsonText(item, "precedent_id")
            val court = jsonText(item, "court_name")
            val caseNo = jsonText(item, "case_number")
            val date = jsonText(item, "decision_date")
            val title = jsonText(item, "title")
            val availability = jsonText(item, "body_availability")
            val body = jsonText(item, "holding_summary")

            val isUnavailableStub = availability.contains("본문조회: 불가") ||
                availability.contains("본문조회:불가") ||
                body.contains("본문조회: 불가") ||
                body.contains("본문조회:불가") ||
                body.isBlank()
            if (isUnavailableStub) {
                skippedIds.add(id)
                continue
            }
            BlockedFeedSourceGuard.assertCommercialSafeSource("C2-02:$id", court)
            loaded.add(
                OpenLawPrecedentRecord(
                    precedentId = id,
                    courtName = court,
                    caseNumber = caseNo,
                    decisionDate = date,
                    title = title,
                    holdingSummary = body,
                ),
            )
        }
        val res = PrecedentLoadResult(
            loadedPrecedents = loaded,
            skippedStubCount = skippedIds.size,
            skippedStubIds = skippedIds,
        )
        return PublicFeedCatalog.wrapAsStagedPublicFeed(
            PublicFeedSourceId.C2_02,
            res,
            mapOf("loaded" to loaded.map { it.precedentId }, "skipped" to skippedIds),
        )
    }

    /**
     * 6. `C4-01`: FTC (`공정거래위원회`) 6 Contract Boards + 28 industry `.hwp` subcontracts (`atchmnflNo=54645` ZIP).
     */
    fun loadC401FtcSubcontractsZip(
        contractBoards: List<String>,
        subcontractZipFile: File,
        zipAttachmentNo: String = "54645",
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): TaintedPayload<FtcContractsBundle> {
        require(contractBoards.size == 6) { "FTC C4-01 requires exactly 6 canonical contract boards, got ${contractBoards.size}" }
        ArchiveXmlSecurityGuard.validateZipArchive(subcontractZipFile, limits)
        val budget = ArchiveBudget(limits)
        val templates = mutableListOf<FtcSubcontractTemplate>()
        ZipFile(subcontractZipFile).use { zf ->
            val entries = zf.entries().toList().sortedBy { it.name }
            for (e in entries) {
                val safeName = ArchiveXmlSecurityGuard.validateZipEntryPath(e.name)
                if (e.isDirectory || !safeName.lowercase().endsWith(".hwp")) continue
                val bytes = ArchiveXmlSecurityGuard.readBoundedZipEntryBytes(zf, e, budget)
                val insp = HwpV5BinaryParser.inspectBytes(bytes, "C401-$safeName", limits)
                val baseName = safeName.substringAfterLast('/').removeSuffix(".hwp")
                val parts = baseName.split('_', limit = 2)
                val code = parts.firstOrNull().orEmpty()
                val name = parts.getOrNull(1) ?: baseName
                templates.add(
                    FtcSubcontractTemplate(
                        industryCode = CanonicalJson.normalizeNfc(code),
                        industryName = CanonicalJson.normalizeNfc(name),
                        fileName = safeName,
                        hwpVersion = insp.header.versionString,
                        paragraphs = insp.paragraphs,
                        tablesCount = insp.tablesCount,
                    ),
                )
            }
        }
        val bundle = FtcContractsBundle(
            contractBoards = contractBoards.map { CanonicalJson.normalizeNfc(it) },
            zipAttachmentNo = zipAttachmentNo,
            subcontractTemplates = templates,
        )
        return PublicFeedCatalog.wrapAsStagedPublicFeed(
            PublicFeedSourceId.C4_01,
            bundle,
            mapOf("boards" to bundle.contractBoards.size, "templates" to templates.map { it.industryCode }),
        )
    }

    /**
     * 7. `C5-03`: NTS Public-Interest Corporation Stats (`15121136`, `15120892` CSVs ONLY).
     */
    fun loadC503NtsPublicInterestStatsCsv(
        datasetId: String,
        fileName: String,
        csvBytes: ByteArray,
        charset: Charset = StandardCharsets.UTF_8,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): TaintedPayload<List<NtsPublicInterestStatRow>> {
        if (datasetId !in C5_03_DATASET_IDS) {
            throw Layer0Error("ERR_FEED_UNAPPROVED_DATASET", "Dataset '$datasetId' not in C5-03 allowlist $C5_03_DATASET_IDS")
        }
        if (!fileName.lowercase().endsWith(".csv")) {
            throw Layer0Error("ERR_C503_CSV_ONLY", "C5-03 accepts CSVs ONLY; rejected '$fileName'")
        }
        if (csvBytes.size.toLong() > limits.maxCsvBytes) {
            throw Layer0Error("ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED", "C5-03 CSV exceeds maxCsvBytes=${limits.maxCsvBytes}")
        }
        Bt02OcrIntakeGateway.assertFlatExportAllowed(fileName, csvBytes)
        val decoded = decodeTextStrict(csvBytes, charset)
        val rows = CsvSecuritySanitizer.parseCsvRecordsStrict(decoded, limits)
        require(rows.size >= 2) { "C5-03 CSV must include header + data rows" }
        val out = mutableListOf<NtsPublicInterestStatRow>()
        for (i in 1 until rows.size) {
            val cols = rows[i]
            require(cols.size == 5) { "C5-03 row #$i expected 5 cols, got ${cols.size}" }
            out.add(
                NtsPublicInterestStatRow(
                    datasetId = datasetId,
                    fiscalYear = cols[0].trim().toInt(),
                    categoryName = CsvSecuritySanitizer.neutralizeCell(cols[1].trim()).sanitized,
                    orgCount = KoreanAmountParser.parseKoreanAmountMinor(cols[2]),
                    totalAssetsKrw = KoreanAmountParser.parseKoreanAmountMinor(cols[3]),
                    totalDonationsKrw = KoreanAmountParser.parseKoreanAmountMinor(cols[4]),
                ),
            )
        }
        return PublicFeedCatalog.wrapAsStagedPublicFeed(
            PublicFeedSourceId.C5_03,
            out,
            out.map { mapOf("ds" to it.datasetId, "fy" to it.fiscalYear, "cat" to it.categoryName, "assets" to it.totalAssetsKrw) },
        )
    }

    /**
     * 8. `C6-03`: 9 Permissive OSI (`MIT`/`Apache-2.0`) GitHub Schema & MCP Reference Repos
     * (schema specs & test parity only; 100% Kotlin/JVM; zero `NOASSERTION`).
     */
    fun loadC603PermissiveOsiSchemaRepos(
        manifestJsonBytes: ByteArray,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): TaintedPayload<List<PermissiveOsiRepoSpec>> {
        val root = parseBoundedJson(manifestJsonBytes, "c603-osi-repos.json", limits)
        val arr = root.path("repositories")
        if (!arr.isArray) {
            throw Layer0Error("ERR_C603_INVALID_SCHEMA", "Expected 'repositories' array in C6-03 manifest")
        }
        val specs = mutableListOf<PermissiveOsiRepoSpec>()
        for (item in arr) {
            val repo = jsonText(item, "repo_full_name")
            val license = jsonText(item, "spdx_license")
            val family = jsonText(item, "schema_family")
            val scope = jsonText(item, "usage_scope")
            val lang = jsonText(item, "runtime_language")
            val version = jsonText(item, "pinned_spec_version")
            BlockedFeedSourceGuard.assertPermissiveOsiLicense(repo, license)
            if (scope != "SCHEMA_SPEC_AND_TEST_PARITY_ONLY") {
                throw Layer0Error("ERR_C603_INVALID_SCOPE", "C6-03 repo '$repo' must be schema/test parity only, got '$scope'")
            }
            if (lang != "KOTLIN_JVM_ONLY") {
                throw Layer0Error("ERR_C603_NON_KOTLIN_RUNTIME", "C6-03 runtime must stay KOTLIN_JVM_ONLY, got '$lang'")
            }
            specs.add(
                PermissiveOsiRepoSpec(
                    repoFullName = repo,
                    spdxLicense = license,
                    schemaFamily = family,
                    usageScope = scope,
                    runtimeLanguage = lang,
                    pinnedSpecVersion = version,
                ),
            )
        }
        return PublicFeedCatalog.wrapAsStagedPublicFeed(
            PublicFeedSourceId.C6_03,
            specs,
            specs.map { it.repoFullName to it.spdxLicense },
        )
    }

    /**
     * 10. `S3-01`: NTS `기준·단순경비율` (`15050748`, `15036323` zero-login `.xlsx`/`.hwpx`;
     * `15081808` live API stays gated behind minted `data.go.kr` key; `.pdf` refused by `BT-02`).
     */
    fun loadS301NtsExpenseRatios(
        datasetId: String,
        sourceFile: File,
        apiKeyForLive15081808: String? = null,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): TaintedPayload<List<NtsExpenseRatioRow>> {
        if (datasetId == S3_01_API_KEY_GATED_ID) {
            BlockedFeedSourceGuard.assertDataGoKrKeyMintedForLiveApi(datasetId, apiKeyForLive15081808)
        } else if (datasetId !in S3_01_ZERO_KEY_IDS) {
            throw Layer0Error("ERR_FEED_UNAPPROVED_DATASET", "Dataset '$datasetId' not in S3-01 allowlist")
        }
        val rawBytes = ArchiveXmlSecurityGuard.readBoundedFileBytes(sourceFile, limits.maxTotalUncompressedBytes)
        // BT-02 refusal wall blocks .pdf (or spoofed PDF magic) fail-closed while DISABLED_VERIFIED.
        Bt02OcrIntakeGateway.assertFlatExportAllowed(sourceFile.name, rawBytes)

        val lower = sourceFile.name.lowercase()
        val parsedRows = when {
            lower.endsWith(".xlsx") -> parseS301FromXlsx(datasetId, sourceFile, limits)
            lower.endsWith(".hwpx") -> parseS301FromHwpx(datasetId, sourceFile, limits)
            else -> throw Layer0Error("ERR_S301_UNSUPPORTED_FORMAT", "S3-01 zero-key loader supports .xlsx/.hwpx only: '${sourceFile.name}'")
        }
        return PublicFeedCatalog.wrapAsStagedPublicFeed(
            PublicFeedSourceId.S3_01,
            parsedRows,
            parsedRows.map {
                mapOf(
                    "ds" to it.datasetId,
                    "code" to it.industryCode,
                    "basic" to it.basicExpenseRatePct.toCanonicalMap(),
                    "simple" to it.simpleExpenseRatePct.toCanonicalMap(),
                )
            },
        )
    }

    private fun parseS301FromXlsx(
        datasetId: String,
        xlsxFile: File,
        limits: ArchiveSecurityLimits,
    ): List<NtsExpenseRatioRow> {
        val insp = OoxmlSurgicalParser.inspect(xlsxFile, "S301-$datasetId", limits)
        require(insp.badXmlEntries.isEmpty()) { "Corrupt S3-01 XLSX: ${insp.badXmlEntries}" }
        val budget = ArchiveBudget(limits)
        val out = mutableListOf<NtsExpenseRatioRow>()
        ZipFile(xlsxFile).use { zf ->
            val sharedStrings = mutableListOf<String>()
            val sstEntry = zf.getEntry("xl/sharedStrings.xml")
            if (sstEntry != null) {
                val sstDoc = ArchiveXmlSecurityGuard.parseXmlStrict(
                    ArchiveXmlSecurityGuard.readBoundedZipEntryBytes(zf, sstEntry, budget),
                    "xl/sharedStrings.xml",
                    limits,
                )
                val siNodes = sstDoc.getElementsByTagNameNS("*", "si")
                for (i in 0 until siNodes.length) {
                    val si = siNodes.item(i) as org.w3c.dom.Element
                    val tNodes = si.getElementsByTagNameNS("*", "t")
                    val sb = StringBuilder()
                    for (j in 0 until tNodes.length) sb.append(tNodes.item(j).textContent.orEmpty())
                    sharedStrings.add(CanonicalJson.normalizeNfc(sb.toString()).trim())
                }
            }

            // Resolve first worksheet path via workbook.xml.rels (falling back to xl/worksheets/sheet1.xml).
            var firstSheetPath = "xl/worksheets/sheet1.xml"
            val relsEntry = zf.getEntry("xl/_rels/workbook.xml.rels")
            val wbEntry = zf.getEntry("xl/workbook.xml")
            if (relsEntry != null && wbEntry != null) {
                val relsDoc = ArchiveXmlSecurityGuard.parseXmlStrict(
                    ArchiveXmlSecurityGuard.readBoundedZipEntryBytes(zf, relsEntry, budget),
                    "xl/_rels/workbook.xml.rels",
                    limits,
                )
                val wbDoc = ArchiveXmlSecurityGuard.parseXmlStrict(
                    ArchiveXmlSecurityGuard.readBoundedZipEntryBytes(zf, wbEntry, budget),
                    "xl/workbook.xml",
                    limits,
                )
                val relMap = linkedMapOf<String, String>()
                val rNodes = relsDoc.getElementsByTagNameNS("*", "Relationship")
                for (i in 0 until rNodes.length) {
                    val el = rNodes.item(i) as org.w3c.dom.Element
                    val rawTarget = el.getAttribute("Target")
                    if (el.getAttribute("TargetMode").trim().equals("External", ignoreCase = true)) {
                        ArchiveXmlSecurityGuard.validateExternalRelationshipTarget(rawTarget)
                        continue
                    }
                    relMap[el.getAttribute("Id")] = ArchiveXmlSecurityGuard.resolveContainedArchiveRelativeTarget("xl", rawTarget)
                }
                val sheets = wbDoc.getElementsByTagNameNS("*", "sheet")
                if (sheets.length > 0) {
                    val first = sheets.item(0) as org.w3c.dom.Element
                    val rId = first.getAttributeNS("http://schemas.openxmlformats.org/officeDocument/2006/relationships", "id")
                        .ifEmpty { first.getAttribute("r:id") }
                    relMap[rId]?.let { firstSheetPath = it }
                }
            }

            val sheetEntry = zf.getEntry(firstSheetPath)
                ?: throw Layer0Error("ERR_S301_MISSING_SHEET", "Missing worksheet '$firstSheetPath'")
            val doc = ArchiveXmlSecurityGuard.parseXmlStrict(
                ArchiveXmlSecurityGuard.readBoundedZipEntryBytes(zf, sheetEntry, budget),
                firstSheetPath,
                limits,
            )
            val rows = doc.getElementsByTagNameNS("*", "row")
            for (rIdx in 1 until rows.length) {
                val rEl = rows.item(rIdx) as org.w3c.dom.Element
                val cNodes = rEl.getElementsByTagNameNS("*", "c")
                val vals = mutableListOf<String>()
                for (cIdx in 0 until cNodes.length) {
                    val cEl = cNodes.item(cIdx) as org.w3c.dom.Element
                    val cType = cEl.getAttribute("t")
                    val rawVal = if (cType == "s") {
                        val sIdx = cEl.textContent.orEmpty().trim().toIntOrNull()
                        if (sIdx != null) sharedStrings.getOrElse(sIdx) { "" } else ""
                    } else {
                        CanonicalJson.normalizeNfc(cEl.textContent.orEmpty()).trim()
                    }
                    vals.add(rawVal)
                }
                if (vals.size >= 5) {
                    out.add(
                        NtsExpenseRatioRow(
                            datasetId = datasetId,
                            fiscalYear = vals[0].toInt(),
                            industryCode = CsvSecuritySanitizer.neutralizeCell(vals[1]).sanitized,
                            industryName = CsvSecuritySanitizer.neutralizeCell(vals[2]).sanitized,
                            basicExpenseRatePct = KoreanAmountParser.parseExactScaledDecimal(vals[3], 2),
                            simpleExpenseRatePct = KoreanAmountParser.parseExactScaledDecimal(vals[4], 2),
                        ),
                    )
                }
            }
        }
        return out
    }

    private fun parseS301FromHwpx(
        datasetId: String,
        hwpxFile: File,
        limits: ArchiveSecurityLimits,
    ): List<NtsExpenseRatioRow> {
        val insp = HwpxSurgicalParser.inspect(hwpxFile, "S301-$datasetId", limits)
        require(insp.badXmlEntries.isEmpty()) { "Corrupt S3-01 HWPX: ${insp.badXmlEntries}" }
        val bodyText = HwpxSurgicalParser.extractDirectOwpmlBodyText(hwpxFile, limits)
        val out = mutableListOf<NtsExpenseRatioRow>()
        for (line in bodyText.lines()) {
            val parts = line.split('|').map { it.trim() }
            if (parts.size == 5 && parts[0].all { it in '0'..'9' } && parts[0].length == 4) {
                out.add(
                    NtsExpenseRatioRow(
                        datasetId = datasetId,
                        fiscalYear = parts[0].toInt(),
                        industryCode = CsvSecuritySanitizer.neutralizeCell(parts[1]).sanitized,
                        industryName = CsvSecuritySanitizer.neutralizeCell(parts[2]).sanitized,
                        basicExpenseRatePct = KoreanAmountParser.parseExactScaledDecimal(parts[3], 2),
                        simpleExpenseRatePct = KoreanAmountParser.parseExactScaledDecimal(parts[4], 2),
                    ),
                )
            }
        }
        return out
    }

    /**
     * 11. `S3-03`: MOEL (`고용노동부`) Minimum Wage (`15068774` CSV + `.hwpx` `고시`, rates ONLY, `0` worker PII).
     */
    fun loadS303MoelMinimumWage(
        csvBytes: ByteArray,
        noticeHwpxFile: File?,
        charset: Charset = StandardCharsets.UTF_8,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): TaintedPayload<List<MoelMinimumWageRecord>> {
        if (csvBytes.size.toLong() > limits.maxCsvBytes) {
            throw Layer0Error("ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED", "S3-03 CSV exceeds maxCsvBytes=${limits.maxCsvBytes}")
        }
        Bt02OcrIntakeGateway.assertFlatExportAllowed("s303_$S3_03_DATASET_ID.csv", csvBytes)
        val decoded = decodeTextStrict(csvBytes, charset)
        val rows = CsvSecuritySanitizer.parseCsvRecordsStrict(decoded, limits)
        require(rows.size >= 2) { "S3-03 CSV must contain header and rate rows" }

        val headers = rows[0].map { CanonicalJson.normalizeNfc(it).trim() }
        for (h in headers) {
            val upper = h.uppercase()
            if (WORKER_PII_FORBIDDEN_SUBSTRINGS.any { tok -> h.contains(tok) || upper.contains(tok) }) {
                throw Layer0Error("ERR_S303_WORKER_PII_FORBIDDEN", "MOEL S3-03 rates-only feed forbids worker PII column '$h'")
            }
        }
        var hwpxVerified = false
        if (noticeHwpxFile != null) {
            val insp = HwpxSurgicalParser.inspect(noticeHwpxFile, "S303-NOTICE", limits)
            require(insp.badXmlEntries.isEmpty() && insp.mimetypeFirstStored) { "Corrupt S3-03 MOEL HWPX notice" }
            hwpxVerified = true
        }

        val out = mutableListOf<MoelMinimumWageRecord>()
        for (i in 1 until rows.size) {
            val cols = rows[i]
            require(cols.size == 5) { "S3-03 row #$i expected 5 cols, got ${cols.size}" }
            val rowMap = headers.indices.associate { idx -> headers[idx] to cols[idx] }
            PublicFeedPiiSanitizer.assertZeroPiiLeak(rowMap)
            val effFrom = java.time.LocalDate.parse(CanonicalJson.normalizeNfc(cols[3]).trim()).toString()
            val effTo = java.time.LocalDate.parse(CanonicalJson.normalizeNfc(cols[4]).trim()).toString()
            out.add(
                MoelMinimumWageRecord(
                    datasetId = S3_03_DATASET_ID,
                    effectiveYear = cols[0].trim().toInt(),
                    hourlyWageKrw = KoreanAmountParser.parseKoreanAmountMinor(cols[1]),
                    monthly209hWageKrw = KoreanAmountParser.parseKoreanAmountMinor(cols[2]),
                    effectiveFrom = effFrom,
                    effectiveTo = effTo,
                    noticeHwpxVerified = hwpxVerified,
                ),
            )
        }
        return PublicFeedCatalog.wrapAsStagedPublicFeed(
            PublicFeedSourceId.S3_03,
            out,
            out.map { mapOf("yr" to it.effectiveYear, "hourly" to it.hourlyWageKrw, "monthly" to it.monthly209hWageKrw) },
        )
    }

    /**
     * 12. `S3-05`: MSIT Electronic Document Act Guide (`15105467`) + `lawmcp MST 236053` retention rules.
     * Excludes unbadged KISA PDFs fail-closed.
     */
    fun loadS305MsitElectronicDocsRetention(
        rulesJsonBytes: ByteArray,
        candidateAttachmentNames: List<Pair<String, Boolean>> = emptyList(),
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): TaintedPayload<List<MsitRetentionRule>> {
        for ((attName, hasKogl1Badge) in candidateAttachmentNames) {
            BlockedFeedSourceGuard.assertNotUnbadgedKisaPdf(attName, hasKogl1Badge)
        }
        val root = parseBoundedJson(rulesJsonBytes, "s305-msit-retention.json", limits)
        val arr = root.path("retention_rules")
        if (!arr.isArray) {
            throw Layer0Error("ERR_S305_INVALID_SCHEMA", "Expected 'retention_rules' array in S3-05 payload")
        }
        val out = mutableListOf<MsitRetentionRule>()
        for (item in arr) {
            val guideId = jsonText(item, "guide_dataset_id").ifEmpty { S3_05_GUIDE_DATASET_ID }
            val mstId = jsonText(item, "statute_mst_id").ifEmpty { S3_05_LAWMCP_MST_ID }
            val docClass = jsonText(item, "document_class")
            val years = item.path("retention_years").asInt(-1)
            if (years <= 0) {
                throw Layer0Error("ERR_S305_INVALID_RETENTION", "retention_years must be positive for '$docClass'")
            }
            val valid = item.path("electronic_original_valid").asBoolean(false)
            val basis = jsonText(item, "statutory_basis")
            out.add(
                MsitRetentionRule(
                    guideDatasetId = guideId,
                    statuteMstId = mstId,
                    documentClass = docClass,
                    retentionYears = years,
                    electronicOriginalValid = valid,
                    statutoryBasis = basis,
                ),
            )
        }
        return PublicFeedCatalog.wrapAsStagedPublicFeed(
            PublicFeedSourceId.S3_05,
            out,
            out.map { mapOf("mst" to it.statuteMstId, "class" to it.documentClass, "yrs" to it.retentionYears) },
        )
    }

    /**
     * 13. `S3-10`: OPEN LAW MCP Municipal Tax Ordinances (`get_ordinance`) & `행정규칙` Hierarchy
     * (`get_law_hierarchy` + `LSW/admRulLsInfoP.do` XML).
     */
    fun loadS310OrdinancesAndAdminRuleHierarchy(
        ordinanceJsonBytes: ByteArray,
        admRuleHierarchyXmlBytes: ByteArray,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): TaintedPayload<OrdinanceHierarchyBundle> {
        val ordRoot = parseBoundedJson(ordinanceJsonBytes, "s310-ordinances.json", limits)
        val ordArr = ordRoot.path("ordinances")
        if (!ordArr.isArray) {
            throw Layer0Error("ERR_S310_INVALID_SCHEMA", "Expected 'ordinances' array")
        }
        val ordinances = mutableListOf<LawHierarchyNode>()
        for (item in ordArr) {
            ordinances.add(
                LawHierarchyNode(
                    nodeId = jsonText(item, "ordinance_id"),
                    parentNodeId = jsonText(item, "parent_statute_id").ifEmpty { null },
                    level = "MUNICIPAL_TAX_ORDINANCE",
                    title = jsonText(item, "title"),
                    municipalityOrMinistry = jsonText(item, "municipality"),
                    sourceEndpoint = "law.go.kr/lawmcp:get_ordinance",
                ),
            )
        }

        val doc = ArchiveXmlSecurityGuard.parseXmlStrict(admRuleHierarchyXmlBytes, "s310-admRulLsInfoP.xml", limits)
        val nodes = doc.getElementsByTagName("ruleNode")
        val hierarchy = mutableListOf<LawHierarchyNode>()
        for (i in 0 until nodes.length) {
            val el = nodes.item(i) as org.w3c.dom.Element
            hierarchy.add(
                LawHierarchyNode(
                    nodeId = CanonicalJson.normalizeNfc(el.getAttribute("id")).trim(),
                    parentNodeId = CanonicalJson.normalizeNfc(el.getAttribute("parentId")).trim().ifEmpty { null },
                    level = CanonicalJson.normalizeNfc(el.getAttribute("level")).trim(),
                    title = CanonicalJson.normalizeNfc(el.getAttribute("title")).trim(),
                    municipalityOrMinistry = CanonicalJson.normalizeNfc(el.getAttribute("authority")).trim(),
                    sourceEndpoint = CanonicalJson.normalizeNfc(el.getAttribute("endpoint")).trim(),
                ),
            )
        }

        val bundle = OrdinanceHierarchyBundle(ordinances = ordinances, hierarchyNodes = hierarchy)
        return PublicFeedCatalog.wrapAsStagedPublicFeed(
            PublicFeedSourceId.S3_10,
            bundle,
            mapOf("ordinances" to ordinances.map { it.nodeId }, "hierarchy" to hierarchy.map { it.nodeId }),
        )
    }
}
