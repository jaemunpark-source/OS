package kr.ai.os.onboarding

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import java.sql.Timestamp
import java.time.Instant
import java.util.UUID

/**
 * Validated, normalized `BT-17` unseen ERP profile identifier (e.g., `BT17_UNSEEN_CUSTOM_ERP_01`).
 * Matches the PostgreSQL CHECK regex enforced by migration V002.
 */
@JvmInline
value class ErpProfileId(val value: String) {
    init {
        if (!PROFILE_ID_REGEX.matches(value)) {
            throw OnboardingError(
                "ERR_BT17_INVALID_PROFILE_ID",
                "Invalid normalized ERP profile ID '$value' (must match ^[A-Z0-9][A-Z0-9_.-]{1,63}$)",
            )
        }
    }

    companion object {
        val PROFILE_ID_REGEX = Regex("""^[A-Z0-9][A-Z0-9_.-]{1,63}$""")
    }
}

enum class Bt17ColumnShape {
    DATE_LIKE,
    INT_AMOUNT,
    DC_FLAG_TOKEN,
    CODE_TOKEN,
    FREE_TEXT,
    EMPTY,
}

data class Bt17ColumnProbe(
    val columnIndex: Int,
    val headerText: String,
    val inferredShape: Bt17ColumnShape,
    val nonEmptyCount: Int,
)

/**
 * Zero-PII structural probe passed to the pluggable AI schema discovery interface (`BT-17`).
 * Contains ONLY column headers, inferred structural shapes, and column counts — zero raw customer rows.
 */
data class Bt17SchemaProbe(
    val entityId: EntityId,
    val inputFormat: Sw00InputFormat,
    val headerLineNo: Int,
    val headerFingerprintSha256: String,
    val columns: List<Bt17ColumnProbe>,
)

data class Bt17SchemaDiscoveryProposal(
    val providerId: String,
    val discoveredProfileId: ErpProfileId,
    val canonicalToColumnIndex: Map<String, Int>,
    val unmappableColumns: List<String> = emptyList(),
)

/**
 * Pluggable AI schema discovery contract (`BT-17`).
 * Implementations may invoke an approved Seoul Bedrock model in Room 1 or replay a recorded fixture in CI;
 * once validated, the mapping is frozen into a deterministic Kotlin mapper (`0` future AI calls on replay).
 */
interface UnseenSchemaDiscoveryProvider {
    val providerId: String
    fun discoverSchema(probe: Bt17SchemaProbe): Bt17SchemaDiscoveryProposal
}

/**
 * Deterministic recorded-fixture discovery provider keyed by `headerFingerprintSha256` (zero hardcoded vendor adapters).
 */
class RecordedFixtureSchemaDiscoveryProvider(
    override val providerId: String = "RECORDED_FIXTURE_DISCOVERY_V1",
    private val fixturesByHeaderFingerprint: Map<String, Bt17SchemaDiscoveryProposal>,
    private val onDiscoveryInvocation: ((Bt17SchemaProbe) -> Unit)? = null,
) : UnseenSchemaDiscoveryProvider {
    override fun discoverSchema(probe: Bt17SchemaProbe): Bt17SchemaDiscoveryProposal {
        onDiscoveryInvocation?.invoke(probe)
        return fixturesByHeaderFingerprint[probe.headerFingerprintSha256]
            ?: Bt17SchemaDiscoveryProposal(
                providerId = providerId,
                discoveredProfileId = ErpProfileId("BT17_UNMAPPED_UNKNOWN"),
                canonicalToColumnIndex = emptyMap(),
                unmappableColumns = probe.columns.map { it.headerText },
            )
    }
}

data class FrozenDeterministicErpMapper(
    val mapperId: UUID,
    val entityId: EntityId,
    val discoveredProfileId: ErpProfileId,
    val inputFormat: Sw00InputFormat,
    val headerFingerprintSha256: String,
    val discoveryProviderId: String,
    val canonicalToColumnIndex: Map<String, Int>,
    val mapperSha256: String,
    val frozenAtUtc: Instant,
)

data class Bt17QuarantineReceipt(
    val quarantineId: UUID,
    val entityId: EntityId,
    val discoveredProfileId: String,
    val headerFingerprintSha256: String,
    val reasonCode: String,
    val unmappedColumns: List<String>,
    val quarantinedAtUtc: Instant,
)

data class Bt17MappingExecutionResult(
    val mapper: FrozenDeterministicErpMapper,
    val ledger: Sw00NormalizedLedger,
    val usedCachedFrozenMapper: Boolean,
    val totalDebitKrw: Long,
    val totalCreditKrw: Long,
    val trialBalanceDriftKrw: Long,
)

/**
 * Vendor-agnostic Korean file hygiene + `BT-17` unseen-schema discovery -> frozen deterministic Kotlin mapper.
 * Zero hardcoded vendor adapters for unseen ERPs; fails closed into quarantine on unmappable columns or broken tie-out.
 */
object Bt17UnseenSchemaMapper {
    val ALLOWED_CANONICAL_FIELDS: Set<String> = setOf(
        "date", "voucher_no", "account_code", "account_name", "counterparty",
        "debit", "credit", "dc_flag", "amount", "memo", "cost_center",
        "evidence_type", "tax_invoice_ref", "bank_tx_ref",
        "supply_date", "due_date", "receipt_date", "paid_date",
        "supply_amount", "vat_amount", "amend_reason",
        "merchant_category", "card_time", "subcontract",
        "deemed_vat", "related_party", "board_approved",
    )

    private val DELIMITER_CANDIDATES = listOf(',', '\t', ';', '|')

    data class HygienicTabularData(
        val headerLineNo: Int,
        val headerRowIdx: Int,
        val headers: List<String>,
        val dataRows: List<Pair<Int, List<String>>>,
        val headerFingerprintSha256: String,
    )

    /**
     * Vendor-agnostic Korean flat-file hygiene: enforces Room-1 zero-PII air-lock, decodes UTF-8/BOM/CP949,
     * auto-sniffs delimiter (comma/tab/semicolon/pipe), strips preamble banners, and computes canonical header fingerprint.
     */
    fun extractHygienicTabularData(artifact: Sw00ScrubbedArtifact): HygienicTabularData {
        Sw00LocalPiiScrubber.assertAirLockZeroPii(artifact)
        val rawRows: List<Pair<Int, List<String>>> = when (artifact.inputFormat) {
            Sw00InputFormat.CSV, Sw00InputFormat.TSV -> {
                val (text, _, _) = Sw00LocalPiiScrubber.decodeFlatTextStrict(artifact.scrubbedBytes)
                val delimiter = if (artifact.inputFormat == Sw00InputFormat.TSV) {
                    '\t'
                } else {
                    sniffDelimiter(text)
                }
                Sw00LocalPiiScrubber.parseDelimitedRecords(text, delimiter).map { (lineNo, cols) ->
                    lineNo to cols.map { Sw00LocalPiiScrubber.foldFullWidthAscii(it).trim() }
                }
            }
            Sw00InputFormat.XLSX -> {
                Sw00ErpNormalizer.readXlsxAllRowsInternal(artifact.scrubbedBytes).map { (lineNo, cols) ->
                    lineNo to cols.map { Sw00LocalPiiScrubber.foldFullWidthAscii(it).trim() }
                }
            }
            Sw00InputFormat.XML -> throw OnboardingError(
                "ERR_BT17_XML_NOT_TABULAR",
                "BT-17 tabular unseen-schema discovery applies to CSV/TSV/XLSX exports; use XML normalizer for structured XML",
            )
        }

        // Vendor-agnostic header detection: first row with >= 4 non-empty text labels followed by tabular data rows of matching width.
        var headerIdx = -1
        for (i in rawRows.indices) {
            val cols = rawRows[i].second
            val nonEmpty = cols.count { it.isNotEmpty() }
            if (nonEmpty < 4) continue
            val mostlyTextLabels = cols.filter { it.isNotEmpty() }.count { !looksNumericOrDate(it) }
            val nextRow = rawRows.drop(i + 1).firstOrNull { (_, r) -> r.any { it.isNotEmpty() } }?.second
            if (mostlyTextLabels >= 4 && nextRow != null && nextRow.count { it.isNotEmpty() } >= 3) {
                headerIdx = i
                break
            }
        }
        if (headerIdx < 0) {
            throw OnboardingError(
                "ERR_BT17_HEADER_NOT_DETECTED",
                "Vendor-agnostic file hygiene could not locate a tabular header row with >= 4 labeled columns",
            )
        }

        val headerLineNo = rawRows[headerIdx].first
        val headers = rawRows[headerIdx].second.map { CanonicalJson.normalizeNfc(it).trim() }
        val dataRows = rawRows.drop(headerIdx + 1).filter { (_, cols) -> cols.any { it.isNotEmpty() } }
        val fingerprint = computeHeaderFingerprint(artifact.inputFormat, headers)
        return HygienicTabularData(
            headerLineNo = headerLineNo,
            headerRowIdx = headerIdx,
            headers = headers,
            dataRows = dataRows,
            headerFingerprintSha256 = fingerprint,
        )
    }

    fun computeHeaderFingerprint(format: Sw00InputFormat, headers: List<String>): String =
        CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                linkedMapOf(
                    "input_format" to format.name,
                    "headers_nfc" to headers.map { CanonicalJson.normalizeNfc(it).trim().lowercase() },
                ),
            ),
        )

    fun buildZeroPiiStructuralProbe(
        entityId: EntityId,
        inputFormat: Sw00InputFormat,
        hygienic: HygienicTabularData,
    ): Bt17SchemaProbe {
        val sampleRows = hygienic.dataRows.take(25)
        val probes = hygienic.headers.mapIndexed { colIdx, header ->
            val values = sampleRows.mapNotNull { (_, r) -> r.getOrNull(colIdx)?.takeIf { it.isNotBlank() } }
            Bt17ColumnProbe(
                columnIndex = colIdx,
                headerText = header,
                inferredShape = inferColumnShape(values),
                nonEmptyCount = values.size,
            )
        }
        return Bt17SchemaProbe(
            entityId = entityId,
            inputFormat = inputFormat,
            headerLineNo = hygienic.headerLineNo,
            headerFingerprintSha256 = hygienic.headerFingerprintSha256,
            columns = probes,
        )
    }

    fun validateAndFreezeProposal(
        entityId: EntityId,
        probe: Bt17SchemaProbe,
        proposal: Bt17SchemaDiscoveryProposal,
        nowUtc: Instant = Instant.now(),
    ): Pair<FrozenDeterministicErpMapper?, Pair<String, List<String>>?> {
        val map = proposal.canonicalToColumnIndex
        val maxIdx = probe.columns.size - 1
        val issues = mutableListOf<String>()

        if (proposal.unmappableColumns.isNotEmpty()) {
            issues.addAll(proposal.unmappableColumns.map { "UNMAPPABLE:$it" })
        }
        for ((field, idx) in map) {
            if (field !in ALLOWED_CANONICAL_FIELDS) {
                issues.add("UNKNOWN_CANONICAL_FIELD:$field")
            }
            if (idx !in 0..maxIdx) {
                issues.add("OUT_OF_BOUNDS_COL:$field=$idx")
            }
        }
        val duplicateColIndices = map.values.groupingBy { it }.eachCount().filterValues { it > 1 }.keys
        if (duplicateColIndices.isNotEmpty()) {
            issues.add("DUPLICATE_COLUMN_INDEX:$duplicateColIndices")
        }
        if ("date" !in map) issues.add("MISSING_REQUIRED:date")
        if ("account_code" !in map) issues.add("MISSING_REQUIRED:account_code")
        val hasSeparateDrCr = "debit" in map && "credit" in map
        val hasSingleDcAmt = "dc_flag" in map && "amount" in map
        if (!hasSeparateDrCr && !hasSingleDcAmt) {
            issues.add("MISSING_REQUIRED:debit+credit_or_dc_flag+amount")
        }
        if (issues.isNotEmpty()) {
            return null to ("ERR_BT17_UNMAPPABLE_SCHEMA_QUARANTINED" to issues)
        }

        val sortedMap = map.toSortedMap()
        val mapperSha = CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                linkedMapOf(
                    "entity_id" to entityId.value,
                    "erp_profile" to proposal.discoveredProfileId.value,
                    "input_format" to probe.inputFormat.name,
                    "header_fingerprint_sha256" to probe.headerFingerprintSha256,
                    "discovery_provider_id" to proposal.providerId,
                    "column_map" to sortedMap,
                ),
            ),
        )
        val frozen = FrozenDeterministicErpMapper(
            mapperId = UUID.randomUUID(),
            entityId = entityId,
            discoveredProfileId = proposal.discoveredProfileId,
            inputFormat = probe.inputFormat,
            headerFingerprintSha256 = probe.headerFingerprintSha256,
            discoveryProviderId = proposal.providerId,
            canonicalToColumnIndex = sortedMap,
            mapperSha256 = mapperSha,
            frozenAtUtc = nowUtc,
        )
        return frozen to null
    }

    /**
     * Executes a frozen deterministic mapper in pure Kotlin (`0` AI calls) with strict integer Won math.
     */
    fun applyFrozenMapper(
        artifact: Sw00ScrubbedArtifact,
        mapper: FrozenDeterministicErpMapper,
        hygienicOverride: HygienicTabularData? = null,
    ): Sw00NormalizedLedger {
        val hygienic = hygienicOverride ?: extractHygienicTabularData(artifact)
        if (hygienic.headerFingerprintSha256 != mapper.headerFingerprintSha256) {
            throw OnboardingError(
                "ERR_BT17_HEADER_FINGERPRINT_DRIFT",
                "Frozen mapper '${mapper.discoveredProfileId.value}' header fingerprint mismatch",
            )
        }
        val colMap = mapper.canonicalToColumnIndex
        val lines = mutableListOf<NormalizedJournalLine>()
        var skippedSubtotals = 0

        for ((lineNo, cols) in hygienic.dataRows) {
            if (cols.all { it.isEmpty() }) continue
            val dateIdx = colMap["date"]
            if (Sw00ErpNormalizer.isSubtotalOrPageBreakRowInternal(cols, dateIdx)) {
                skippedSubtotals++
                continue
            }

            fun get(key: String): String {
                val idx = colMap[key] ?: return ""
                return cols.getOrNull(idx)?.trim() ?: ""
            }

            val postingDate = Sw00ErpNormalizer.parseFlexibleDate(get("date"))
                ?: throw OnboardingError("ERR_SW00_INVALID_DATE", "Invalid or missing posting date at line $lineNo")
            val voucherNo = get("voucher_no").ifEmpty { "V-$lineNo" }
            val accountCode = get("account_code")
            val accountName = get("account_name").ifEmpty { accountCode }
            val counterpartyCode = get("counterparty")
            val memo = get("memo")
            val costCenter = get("cost_center")
            val evidenceType = get("evidence_type")
            val taxInvoiceRef = get("tax_invoice_ref")
            val bankTxRef = get("bank_tx_ref")

            val (debitKrw, creditKrw) = Sw00ErpNormalizer.resolveDebitCreditInternal(
                debitRaw = get("debit"),
                creditRaw = get("credit"),
                dcFlag = get("dc_flag"),
                singleAmountRaw = get("amount"),
                lineNo = lineNo,
            )

            val supplyDate = Sw00ErpNormalizer.parseFlexibleDate(get("supply_date"))
            val dueDate = Sw00ErpNormalizer.parseFlexibleDate(get("due_date"))
            val receiptDate = Sw00ErpNormalizer.parseFlexibleDate(get("receipt_date"))
            val paidDate = Sw00ErpNormalizer.parseFlexibleDate(get("paid_date"))
            val supplyAmount = get("supply_amount").takeIf { it.isNotEmpty() }?.let {
                Sw00ErpNormalizer.parseStrictIntegerKrw(it, "supply_amount@line:$lineNo")
            }
            val vatAmount = get("vat_amount").takeIf { it.isNotEmpty() }?.let {
                Sw00ErpNormalizer.parseStrictIntegerKrw(it, "vat_amount@line:$lineNo")
            }
            val isLumped = Sw00ErpNormalizer.detectLumpedSummaryInternal(memo, counterpartyCode, evidenceType)
            val isJoinable = !isLumped &&
                accountCode.isNotBlank() &&
                (counterpartyCode.isNotBlank() || Sw00ErpNormalizer.isInternalOrSystemAccountInternal(accountCode, accountName))

            lines.add(
                NormalizedJournalLine(
                    sourceLineNo = lineNo,
                    erpProfile = Sw00ErpProfile.DOUZONE,
                    voucherNo = voucherNo,
                    postingDate = postingDate,
                    accountCode = accountCode,
                    accountName = accountName,
                    counterpartyCode = counterpartyCode,
                    debitKrw = debitKrw,
                    creditKrw = creditKrw,
                    memo = memo,
                    costCenter = costCenter,
                    evidenceType = evidenceType,
                    taxInvoiceRef = taxInvoiceRef,
                    bankTxRef = bankTxRef,
                    supplyDate = supplyDate,
                    dueDate = dueDate,
                    receiptDate = receiptDate,
                    paidDate = paidDate,
                    supplyAmountKrw = supplyAmount,
                    vatAmountKrw = vatAmount,
                    amendReasonCode = get("amend_reason"),
                    cardMerchantCategory = get("merchant_category"),
                    cardTxTimeHhmm = get("card_time"),
                    isSubcontract = get("subcontract").equals("Y", ignoreCase = true) || memo.contains("하도급"),
                    isDeemedVatEligible = get("deemed_vat").equals("Y", ignoreCase = true) || memo.contains("의제매입"),
                    isRelatedParty = get("related_party").equals("Y", ignoreCase = true) || memo.contains("특수관계"),
                    boardApproved398 = !get("board_approved").equals("N", ignoreCase = true),
                    isLumpedSummary = isLumped,
                    isJoinable = isJoinable,
                ),
            )
        }
        return Sw00NormalizedLedger(
            erpProfile = Sw00ErpProfile.DOUZONE,
            inputFormat = artifact.inputFormat,
            lines = lines,
            skippedPreambleLines = hygienic.headerRowIdx,
            skippedSubtotalLines = skippedSubtotals,
            headerLineNo = hygienic.headerLineNo,
            discoveredProfileId = mapper.discoveredProfileId.value,
        )
    }

    private fun sniffDelimiter(text: String): Char {
        var bestDelim = ','
        var bestScore = -1
        for (d in DELIMITER_CANDIDATES) {
            val records = Sw00LocalPiiScrubber.parseDelimitedRecords(text, d)
                .filter { (_, cols) -> cols.any { it.isNotBlank() } }
                .take(15)
            val counts = records.map { it.second.size }.filter { it >= 4 }
            val score = counts.size * 10 + (counts.maxOrNull() ?: 0)
            if (score > bestScore) {
                bestScore = score
                bestDelim = d
            }
        }
        return bestDelim
    }

    private fun looksNumericOrDate(cell: String): Boolean {
        if (Sw00ErpNormalizer.parseFlexibleDate(cell) != null) return true
        val stripped = cell.removePrefix("'").replace(",", "").replace("₩", "").replace("￦", "").replace("원", "")
            .replace("△", "-").replace("▲", "-").trim()
        return stripped.isNotEmpty() && stripped.all { it.isDigit() || it == '-' || it == '+' || it == '.' }
    }

    private fun inferColumnShape(values: List<String>): Bt17ColumnShape {
        if (values.isEmpty()) return Bt17ColumnShape.EMPTY
        val dateHits = values.count { Sw00ErpNormalizer.parseFlexibleDate(it) != null }
        if (dateHits * 2 >= values.size) return Bt17ColumnShape.DATE_LIKE
        val dcTokens = setOf("차변", "대변", "차", "대", "3", "4", "D", "C", "DR", "CR", "DEBIT", "CREDIT")
        val dcHits = values.count { it.uppercase() in dcTokens }
        if (dcHits * 2 >= values.size) return Bt17ColumnShape.DC_FLAG_TOKEN
        val intHits = values.count { v ->
            val clean = v.removePrefix("'").replace(",", "").replace("₩", "").replace("￦", "").replace("원", "")
                .replace("△", "-").replace("▲", "-").trim()
            clean.matches(Regex("""^[+-]?\d+$"""))
        }
        if (intHits * 2 >= values.size) return Bt17ColumnShape.INT_AMOUNT
        val codeHits = values.count { it.matches(Regex("""^[A-Za-z0-9_.-]{2,24}$""")) }
        if (codeHits * 2 >= values.size) return Bt17ColumnShape.CODE_TOKEN
        return Bt17ColumnShape.FREE_TEXT
    }
}

/**
 * PG18-backed `BT-17` unseen-schema discovery, freeze, quarantine, and deterministic execution service.
 */
class Bt17UnseenSchemaService(private val writerPool: HikariDataSource) {
    fun discoverFreezeAndMap(
        entityId: EntityId,
        artifact: Sw00ScrubbedArtifact,
        discoveryProvider: UnseenSchemaDiscoveryProvider,
        requireZeroTieOut: Boolean = true,
        nowUtc: Instant = Instant.now(),
    ): Bt17MappingExecutionResult {
        val hygienic = Bt17UnseenSchemaMapper.extractHygienicTabularData(artifact)
        val cached = loadFrozenMapper(entityId, hygienic.headerFingerprintSha256)
        val (mapper, fromCache) = if (cached != null) {
            cached to true
        } else {
            val probe = Bt17UnseenSchemaMapper.buildZeroPiiStructuralProbe(entityId, artifact.inputFormat, hygienic)
            val proposal = discoveryProvider.discoverSchema(probe)
            val (frozen, quarantineIssue) = Bt17UnseenSchemaMapper.validateAndFreezeProposal(
                entityId = entityId,
                probe = probe,
                proposal = proposal,
                nowUtc = nowUtc,
            )
            if (frozen == null || quarantineIssue != null) {
                val (reasonCode, unmapped) = quarantineIssue ?: ("ERR_BT17_UNMAPPABLE_SCHEMA_QUARANTINED" to emptyList())
                val receipt = persistQuarantine(
                    entityId = entityId,
                    profileId = proposal.discoveredProfileId.value,
                    headerFingerprintSha256 = probe.headerFingerprintSha256,
                    reasonCode = reasonCode,
                    unmappedColumns = unmapped,
                    detail = mapOf("provider_id" to proposal.providerId, "header_line_no" to probe.headerLineNo),
                    nowUtc = nowUtc,
                )
                throw OnboardingError(
                    reasonCode,
                    "BT-17 quarantined unseen schema (quarantineId=${receipt.quarantineId}, issues=$unmapped)",
                )
            }
            frozen to false
        }

        val ledger = Bt17UnseenSchemaMapper.applyFrozenMapper(artifact, mapper, hygienic)
        val totalDebit = ledger.lines.fold(0L) { acc, l -> addExactKrw(acc, l.debitKrw, "bt17.totalDebit") }
        val totalCredit = ledger.lines.fold(0L) { acc, l -> addExactKrw(acc, l.creditKrw, "bt17.totalCredit") }
        val drift = Math.subtractExact(totalDebit, totalCredit)
        if (requireZeroTieOut && drift != 0L) {
            val receipt = persistQuarantine(
                entityId = entityId,
                profileId = mapper.discoveredProfileId.value,
                headerFingerprintSha256 = mapper.headerFingerprintSha256,
                reasonCode = "ERR_BT17_TIEOUT_BREAK_QUARANTINED",
                unmappedColumns = emptyList(),
                detail = mapOf(
                    "total_debit_krw" to totalDebit,
                    "total_credit_krw" to totalCredit,
                    "drift_krw" to drift,
                ),
                nowUtc = nowUtc,
            )
            throw OnboardingError(
                "ERR_BT17_TIEOUT_BREAK_QUARANTINED",
                "BT-17 unseen-schema tie-out failed (drift=$drift KRW, quarantineId=${receipt.quarantineId})",
            )
        }
        // MJ-02: Persist immutable frozen mapper ONLY AFTER applyFrozenMapper and ₩0 tie-out succeed.
        if (!fromCache) {
            persistFrozenMapper(mapper)
        }
        return Bt17MappingExecutionResult(
            mapper = mapper,
            ledger = ledger,
            usedCachedFrozenMapper = fromCache,
            totalDebitKrw = totalDebit,
            totalCreditKrw = totalCredit,
            trialBalanceDriftKrw = drift,
        )
    }

    fun loadFrozenMapper(entityId: EntityId, headerFingerprintSha256: String): FrozenDeterministicErpMapper? {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityId.value)
                val loaded = conn.prepareStatement(
                    """
                    SELECT mapper_id, erp_profile, input_format, discovery_provider_id,
                           column_map_json, mapper_sha256, frozen_at_utc
                    FROM onboarding.bt17_discovered_mapper
                    WHERE entity_id = ? AND header_fingerprint_sha256 = ?
                    ORDER BY frozen_at_utc DESC LIMIT 1
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, headerFingerprintSha256)
                    ps.executeQuery().use { rs ->
                        if (!rs.next()) {
                            null
                        } else {
                            val colJson = rs.getString("column_map_json")
                            val node = CanonicalJson.mapper.readTree(colJson)
                            val colMap = linkedMapOf<String, Int>()
                            val fields = node.fields()
                            while (fields.hasNext()) {
                                val (k, v) = fields.next()
                                colMap[k] = v.asInt()
                            }
                            FrozenDeterministicErpMapper(
                                mapperId = rs.getObject("mapper_id") as UUID,
                                entityId = entityId,
                                discoveredProfileId = ErpProfileId(rs.getString("erp_profile")),
                                inputFormat = Sw00InputFormat.valueOf(rs.getString("input_format")),
                                headerFingerprintSha256 = headerFingerprintSha256,
                                discoveryProviderId = rs.getString("discovery_provider_id"),
                                canonicalToColumnIndex = colMap,
                                mapperSha256 = rs.getString("mapper_sha256"),
                                frozenAtUtc = rs.getTimestamp("frozen_at_utc").toInstant(),
                            )
                        }
                    }
                }
                conn.commit()
                return loaded
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    private fun persistFrozenMapper(mapper: FrozenDeterministicErpMapper) {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                OnboardingDatabaseBootstrap.setLocalEntityContext(conn, mapper.entityId.value)
                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.bt17_discovered_mapper (
                        mapper_id, entity_id, erp_profile, input_format, header_fingerprint_sha256,
                        discovery_provider_id, column_map_json, mapper_sha256, frozen_at_utc
                    ) VALUES (?,?,?,?,?,?,?::jsonb,?,?)
                    ON CONFLICT (entity_id, erp_profile, header_fingerprint_sha256) DO NOTHING
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, mapper.mapperId)
                    ps.setString(2, mapper.entityId.value)
                    ps.setString(3, mapper.discoveredProfileId.value)
                    ps.setString(4, mapper.inputFormat.name)
                    ps.setString(5, mapper.headerFingerprintSha256)
                    ps.setString(6, mapper.discoveryProviderId)
                    ps.setString(7, CanonicalJson.serialize(mapper.canonicalToColumnIndex))
                    ps.setString(8, mapper.mapperSha256)
                    ps.setTimestamp(9, Timestamp.from(mapper.frozenAtUtc))
                    ps.executeUpdate()
                }
                conn.commit()
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    private fun persistQuarantine(
        entityId: EntityId,
        profileId: String,
        headerFingerprintSha256: String,
        reasonCode: String,
        unmappedColumns: List<String>,
        detail: Map<String, Any?>,
        nowUtc: Instant,
    ): Bt17QuarantineReceipt {
        val qid = UUID.randomUUID()
        val safeProfile = if (ErpProfileId.PROFILE_ID_REGEX.matches(profileId)) profileId else "BT17_QUARANTINED_UNKNOWN"
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityId.value)
                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.bt17_quarantine_log (
                        quarantine_id, entity_id, erp_profile, header_fingerprint_sha256,
                        reason_code, unmapped_columns, detail_json, quarantined_at_utc
                    ) VALUES (?,?,?,?,?,?,?::jsonb,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, qid)
                    ps.setString(2, entityId.value)
                    ps.setString(3, safeProfile)
                    ps.setString(4, headerFingerprintSha256)
                    ps.setString(5, reasonCode)
                    ps.setArray(6, conn.createArrayOf("text", unmappedColumns.toTypedArray()))
                    ps.setString(7, CanonicalJson.serialize(detail))
                    ps.setTimestamp(8, Timestamp.from(nowUtc))
                    ps.executeUpdate()
                }
                conn.commit()
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
        return Bt17QuarantineReceipt(
            quarantineId = qid,
            entityId = entityId,
            discoveredProfileId = safeProfile,
            headerFingerprintSha256 = headerFingerprintSha256,
            reasonCode = reasonCode,
            unmappedColumns = unmappedColumns,
            quarantinedAtUtc = nowUtc,
        )
    }
}
