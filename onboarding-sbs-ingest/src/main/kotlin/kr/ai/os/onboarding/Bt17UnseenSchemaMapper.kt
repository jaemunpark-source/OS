package kr.ai.os.onboarding

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import java.math.BigInteger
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

    data class HygienicTabularData(
        val headerLineNo: Int,
        val headerRowIdx: Int,
        val headers: List<String>,
        val dataRows: List<Pair<Int, List<String>>>,
        val headerFingerprintSha256: String,
        val use1904Epoch: Boolean = false,
    )

    /**
     * Vendor-agnostic Korean flat-file hygiene: enforces Room-1 zero-PII air-lock, decodes UTF-8/BOM/CP949,
     * auto-sniffs delimiter (comma/tab/semicolon/pipe), selects vendor-agnostic tabular XLSX sheets over cover
     * sheets (`DEF-02`), strips 4-cell metadata banners (`DEF-07`), and computes canonical header fingerprint.
     */
    fun extractHygienicTabularData(
        artifact: Sw00ScrubbedArtifact,
        verifierKey: ByteArray? = null,
    ): HygienicTabularData {
        Sw00LocalPiiScrubber.assertAirLockZeroPii(artifact, verifierKey = verifierKey)
        val (rawRows, use1904Epoch) = when (artifact.inputFormat) {
            Sw00InputFormat.CSV, Sw00InputFormat.TSV -> {
                val (text, _, _) = Sw00LocalPiiScrubber.decodeFlatTextStrict(artifact.scrubbedBytes)
                val delimiter = if (artifact.inputFormat == Sw00InputFormat.TSV) {
                    '\t'
                } else {
                    Sw00LocalPiiScrubber.sniffDelimiter(text)
                }
                Sw00LocalPiiScrubber.parseDelimitedRecords(text, delimiter).map { (lineNo, cols) ->
                    lineNo to cols.map { Sw00LocalPiiScrubber.foldFullWidthAscii(it).trim() }
                } to false
            }
            Sw00InputFormat.XLSX -> {
                val (rows, is1904) = Sw00ErpNormalizer.readXlsxAllRowsWithMetaInternal(artifact.scrubbedBytes, preferVendorAgnostic = true)
                rows.map { (lineNo, cols) ->
                    lineNo to cols.map {
                        if (it == Sw00ErpNormalizer.UNCACHED_XLSX_FORMULA_SENTINEL) it
                        else Sw00LocalPiiScrubber.foldFullWidthAscii(it).trim()
                    }
                } to is1904
            }
            Sw00InputFormat.XML -> throw OnboardingError(
                "ERR_BT17_XML_NOT_TABULAR",
                "BT-17 tabular unseen-schema discovery applies to CSV/TSV/XLSX exports; use XML normalizer for structured XML",
            )
        }

        // DEF-07: Strict vendor-agnostic header detection verifying following rows match width and contain numeric/date data
        // (rejects 4-cell metadata banners such as `회사명 | (주)한빛 | 출력일 | 관리자`).
        val headerIdx = Sw00LocalPiiScrubber.findTabularHeaderRowIndex(
            rows = rawRows.map { it.second },
            includeSmallLookup = false,
        )
        if (headerIdx < 0) {
            throw OnboardingError(
                "ERR_BT17_HEADER_NOT_DETECTED",
                "Vendor-agnostic file hygiene could not locate a tabular header row with >= 4 labeled columns backed by data rows",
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
            use1904Epoch = use1904Epoch,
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

    fun computeMapperSha256(
        entityId: EntityId,
        discoveredProfileId: ErpProfileId,
        inputFormat: Sw00InputFormat,
        headerFingerprintSha256: String,
        discoveryProviderId: String,
        canonicalToColumnIndex: Map<String, Int>,
    ): String = CanonicalJson.sha256Tagged(
        CanonicalJson.serialize(
            linkedMapOf(
                "entity_id" to entityId.value,
                "erp_profile" to discoveredProfileId.value,
                "input_format" to inputFormat.name,
                "header_fingerprint_sha256" to headerFingerprintSha256,
                "discovery_provider_id" to discoveryProviderId,
                "column_map" to canonicalToColumnIndex.toSortedMap(),
            ),
        ),
    )

    private val SAFE_ENGLISH_ACCOUNTING_HEADER_WORDS: Set<String> = setOf(
        "date", "posting", "posted", "entry", "doc", "document", "voucher", "journal", "ledger", "trans", "transaction",
        "ref", "reference", "key", "id", "no", "num", "number", "seq", "line", "row",
        "account", "acct", "code", "name", "title", "label", "desc", "description", "memo", "note", "notes",
        "remark", "remarks", "narrative", "comment", "text", "debit", "credit", "dr", "cr", "amount", "amt",
        "value", "val", "sum", "total", "net", "gross", "balance", "bal", "krw", "won", "currency", "ccy",
        "fx", "rate", "dc", "flag", "indicator", "side", "dir", "direction", "type", "kind", "class", "category", "group",
        "status", "state", "counterparty", "vendor", "supplier", "customer", "client", "partner", "bp", "party",
        "merchant", "company", "entity", "branch", "plant", "dept", "department", "cost", "center", "centre",
        "profit", "project", "unit", "item", "sku", "lot", "qty", "quantity", "price", "tax", "vat", "supply",
        "invoice", "etax", "evidence", "proof", "receipt", "bank", "cash", "card", "pan", "time", "timestamp",
        "due", "paid", "payment", "pay", "settle", "settlement", "clearing", "accrual", "prepaid", "deferred",
        "subcontract", "deemed", "related", "board", "approved", "approval", "amend", "reason", "period", "month",
        "year", "fiscal", "book", "erp", "profile", "source", "target", "origin", "destination", "external", "internal",
        "short", "long", "custom", "col", "column", "field", "header", "work", "order", "material", "labor",
        "overhead", "cogs", "scrap", "yield", "movement", "open", "close", "closing", "opening", "created", "updated",
        "audit", "log", "info", "data", "batch", "file", "sheet", "page", "summary", "detail", "misc", "other",
        "extra", "unknown", "unmapped", "owner", "manager", "staff", "user", "employee", "person", "contact",
        "full", "first", "last", "biz", "business", "corp", "corporate", "reg", "registration", "vatgroup",
        "warehouse", "location", "site", "store", "bin", "storage", "facility", "factory", "depot", "hub",
        "office", "channel", "market", "segment", "region", "country", "city", "zone", "area", "division",
        "freight", "shipping", "delivery", "customs", "duty", "discount", "fee", "charge", "interest",
        "commission", "rent", "lease", "service", "sales", "sale", "purchase", "procurement", "production",
        "shift", "machine", "equipment", "part", "component", "raw", "finished", "goods", "merchandise", "stock",
        "revenue", "expense", "inventory", "asset", "fixed", "payroll", "salary", "withholding", "product", "serial",
        "count", "percent", "ratio", "index", "exchange", "uom", "weight", "volume",
        // R41-M02: Core ERP accounting/finance modifiers (e.g. "Accounting Period", "Payable Amount", "Effective Date").
        "accounting", "payable", "receivable", "taxable", "deductible", "effective", "financial", "operating",
        "reporting", "billing", "trading", "subsidiary", "consolidated", "allocated", "applied", "reconciled",
        "entered", "reversed", "adjusted", "accrued", "unrealized", "realized", "withheld", "statutory",
        "regulatory", "local", "functional", "foreign", "domestic", "export", "import", "calendar",
        "monthly", "quarterly", "annual", "prior", "current", "ending", "beginning", "carryover", "carryforward",
        "amortized", "depreciated", "accumulated", "standard", "actual", "budget", "forecast", "variance",
        "margin", "loss", "income", "capital", "equity", "liability", "check", "wire", "transfer", "remittance",
        "output", "input", "tariff", "handling", "packaging", "direct", "indirect", "variable", "subtotal", "grand",
        "transid", "refdate", "bpcode", "linememo", "profitcode", "shortname", "baseref", "recordkey",
    )
    private val LATIN_HEADER_PERSON_NAME_REGEX = Regex("""^[\p{L}&&[^가-힣]][\p{L}'’.\-&&[^가-힣]]*(?:[\s\u00A0]*,[\s\u00A0]+|[\s\u00A0]+)[\p{L}&&[^가-힣]][\p{L}'’.\-&&[^가-힣]]*(?:[\s\u00A0]+[\p{L}&&[^가-힣]][\p{L}'’.\-&&[^가-힣]]*){0,3}$""")

    private fun looksLikeBareLatinPersonNameHeader(header: String): Boolean {
        val folded = Sw00LocalPiiScrubber.foldFullWidthAscii(header).trim()
        if (folded.isEmpty() || folded.startsWith("TOK_")) return false
        if (!LATIN_HEADER_PERSON_NAME_REGEX.matches(folded)) return false
        val tokens = folded.split(Regex("""[\s\u00A0,]+"""))
            .map { it.trim('.', '\'', '-').lowercase() }
            .filter { it.isNotEmpty() }
        if (tokens.size < 2) return false
        // D4-B04: Require ALL tokens of a multi-word Latin header to belong to the ERP/accounting vocabulary
        // so "Warehouse Location" passes cleanly while "Mark Price" ("mark" not in vocab) & "John Doe" fail closed!
        return !tokens.all { tok ->
            tok in SAFE_ENGLISH_ACCOUNTING_HEADER_WORDS ||
                (tok.length > 3 && tok.endsWith("s") && tok.dropLast(1) in SAFE_ENGLISH_ACCOUNTING_HEADER_WORDS)
        }
    }

    fun buildZeroPiiStructuralProbe(
        entityId: EntityId,
        inputFormat: Sw00InputFormat,
        hygienic: HygienicTabularData,
    ): Bt17SchemaProbe {
        // M-09 & G4-M05(b): Fail closed if any unredacted Class-0 PII (Korean OR bare Latin personal names like "John Doe") remains in headers.
        for ((colIdx, header) in hygienic.headers.withIndex()) {
            val leaks = Sw00LocalPiiScrubber.detectResidualPiiInText(
                location = "BT17_HEADER[$colIdx]",
                text = header,
                allowBareNameCheck = true,
                isHeaderRow = true,
            )
            if (leaks.isNotEmpty() || looksLikeBareLatinPersonNameHeader(header)) {
                val reasons = if (leaks.isNotEmpty()) leaks.take(3) else listOf("BT17_HEADER[$colIdx]:BARE_LATIN_PERSON_NAME")
                throw OnboardingError(
                    "ERR_SW00_UNREDACTED_PII_LEAK",
                    "BT-17 structural probe refused unredacted PII in column header #$colIdx: $reasons",
                )
            }
        }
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

    fun validateColumnMapStructure(
        columnMap: Map<String, Int>,
        maxColumnIndex: Int?,
    ): List<String> {
        val issues = mutableListOf<String>()
        for ((field, idx) in columnMap) {
            if (field !in ALLOWED_CANONICAL_FIELDS) {
                issues.add("UNKNOWN_CANONICAL_FIELD:$field")
            }
            if (idx < 0 || (maxColumnIndex != null && idx > maxColumnIndex)) {
                issues.add("OUT_OF_BOUNDS_COL:$field=$idx")
            }
        }
        val duplicateColIndices = columnMap.values.groupingBy { it }.eachCount().filterValues { it > 1 }.keys
        if (duplicateColIndices.isNotEmpty()) {
            issues.add("DUPLICATE_COLUMN_INDEX:$duplicateColIndices")
        }
        if ("date" !in columnMap) issues.add("MISSING_REQUIRED:date")
        // CG4 Major #5: Require voucher_no in every frozen schema so voucher-level grouping and tie-out are explicit.
        if ("voucher_no" !in columnMap) issues.add("MISSING_REQUIRED:voucher_no")
        if ("account_code" !in columnMap) issues.add("MISSING_REQUIRED:account_code")
        val hasSeparateDrCr = "debit" in columnMap && "credit" in columnMap
        val hasSingleDcAmt = "dc_flag" in columnMap && "amount" in columnMap
        if (!hasSeparateDrCr && !hasSingleDcAmt) {
            issues.add("MISSING_REQUIRED:debit+credit_or_dc_flag+amount")
        }
        return issues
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
        issues.addAll(validateColumnMapStructure(map, maxIdx))
        if (issues.isNotEmpty()) {
            return null to ("ERR_BT17_UNMAPPABLE_SCHEMA_QUARANTINED" to issues)
        }

        val sortedMap = map.toSortedMap()
        val mapperSha = computeMapperSha256(
            entityId = entityId,
            discoveredProfileId = proposal.discoveredProfileId,
            inputFormat = probe.inputFormat,
            headerFingerprintSha256 = probe.headerFingerprintSha256,
            discoveryProviderId = proposal.providerId,
            canonicalToColumnIndex = sortedMap,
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
     * Unconditionally enforces Room-1 zero-PII air-lock (`CG4` Major #5 — no public `hygienicOverride` bypass!).
     */
    fun applyFrozenMapper(
        artifact: Sw00ScrubbedArtifact,
        mapper: FrozenDeterministicErpMapper,
        verifierKey: ByteArray? = null,
    ): Sw00NormalizedLedger {
        val hygienic = extractHygienicTabularData(artifact, verifierKey = verifierKey)
        return applyFrozenMapperInternal(artifact, mapper, hygienic, verifierKey = verifierKey)
    }

    internal fun applyFrozenMapperInternal(
        artifact: Sw00ScrubbedArtifact,
        mapper: FrozenDeterministicErpMapper,
        hygienic: HygienicTabularData,
        verifierKey: ByteArray? = null,
    ): Sw00NormalizedLedger {
        // Always enforce Room-1 air-lock and tenant/format/digest bindings before applying any frozen mapper.
        Sw00LocalPiiScrubber.assertAirLockZeroPii(artifact, verifierKey = verifierKey)
        if (mapper.entityId != artifact.certificate.entityId) {
            throw OnboardingError(
                "ERR_TENANT_SCOPE_MISMATCH",
                "Frozen mapper entity '${mapper.entityId.value}' does not match artifact entity '${artifact.certificate.entityId.value}'",
            )
        }
        if (mapper.inputFormat != artifact.inputFormat) {
            throw OnboardingError(
                "ERR_BT17_FORMAT_MISMATCH",
                "Frozen mapper format '${mapper.inputFormat}' does not match artifact format '${artifact.inputFormat}'",
            )
        }
        if (hygienic.headerFingerprintSha256 != mapper.headerFingerprintSha256) {
            throw OnboardingError(
                "ERR_BT17_HEADER_FINGERPRINT_DRIFT",
                "Frozen mapper '${mapper.discoveredProfileId.value}' header fingerprint mismatch",
            )
        }
        // D4-m03: Snapshot canonicalToColumnIndex ONCE into an immutable Map before SHA-256 verification and execution!
        val colMap = mapper.canonicalToColumnIndex.toMap()
        val expectedMapperSha = computeMapperSha256(
            entityId = mapper.entityId,
            discoveredProfileId = mapper.discoveredProfileId,
            inputFormat = mapper.inputFormat,
            headerFingerprintSha256 = mapper.headerFingerprintSha256,
            discoveryProviderId = mapper.discoveryProviderId,
            canonicalToColumnIndex = colMap,
        )
        if (expectedMapperSha != mapper.mapperSha256) {
            throw OnboardingError(
                "ERR_BT17_CORRUPT_CACHED_MAPPER",
                "Frozen mapper '${mapper.discoveredProfileId.value}' SHA-256 verification failed",
            )
        }
        val mapIssues = validateColumnMapStructure(colMap, hygienic.headers.size - 1)
        if (mapIssues.isNotEmpty()) {
            throw OnboardingError(
                "ERR_BT17_CORRUPT_CACHED_MAPPER",
                "Frozen mapper '${mapper.discoveredProfileId.value}' column map failed structural validation: $mapIssues",
            )
        }

        val lines = mutableListOf<NormalizedJournalLine>()
        var skippedSubtotals = 0

        for ((lineNo, cols) in hygienic.dataRows) {
            if (cols.all { it.isEmpty() }) continue
            val dateIdx = colMap["date"]
            val accountIdx = colMap["account_code"]
            if (Sw00ErpNormalizer.isSubtotalOrPageBreakRowInternal(cols, dateIdx, hygienic.use1904Epoch, accountIdx)) {
                skippedSubtotals++
                continue
            }

            fun get(key: String): String {
                val idx = colMap[key] ?: return ""
                val v = cols.getOrNull(idx) ?: return ""
                return if (v == Sw00ErpNormalizer.UNCACHED_XLSX_FORMULA_SENTINEL) v else v.trim()
            }
            fun getText(key: String): String = get(key).let { if (it == Sw00ErpNormalizer.UNCACHED_XLSX_FORMULA_SENTINEL) "" else it }

            val postingDate = Sw00ErpNormalizer.parseFlexibleDate(get("date"), hygienic.use1904Epoch)
                ?: throw OnboardingError("ERR_SW00_INVALID_DATE", "Invalid or missing posting date at line $lineNo")
            // CG4 Major #5: Reject blank voucher_no and blank account_code explicitly instead of inventing synthetic IDs.
            val voucherNo = getText("voucher_no")
            if (voucherNo.isEmpty()) {
                throw OnboardingError("ERR_BT17_MISSING_VOUCHER_NO", "Missing voucher_no at line $lineNo")
            }
            val accountCode = getText("account_code")
            if (accountCode.isEmpty()) {
                throw OnboardingError("ERR_BT17_EMPTY_ACCOUNT_CODE", "Missing account_code at line $lineNo")
            }
            val accountName = getText("account_name").ifEmpty { accountCode }
            val counterpartyCode = getText("counterparty")
            val memo = getText("memo")
            val costCenter = getText("cost_center")
            val evidenceType = getText("evidence_type")
            val taxInvoiceRef = getText("tax_invoice_ref")
            val bankTxRef = getText("bank_tx_ref")

            val (debitKrw, creditKrw) = Sw00ErpNormalizer.resolveDebitCreditInternal(
                debitRaw = get("debit"),
                creditRaw = get("credit"),
                dcFlag = get("dc_flag"),
                singleAmountRaw = get("amount"),
                lineNo = lineNo,
            )

            val supplyDate = Sw00ErpNormalizer.parseOptionalDateStrict(get("supply_date"), "bt17.supply_date@line:$lineNo", hygienic.use1904Epoch)
            val dueDate = Sw00ErpNormalizer.parseOptionalDateStrict(get("due_date"), "bt17.due_date@line:$lineNo", hygienic.use1904Epoch)
            val receiptDate = Sw00ErpNormalizer.parseOptionalDateStrict(get("receipt_date"), "bt17.receipt_date@line:$lineNo", hygienic.use1904Epoch)
            val paidDate = Sw00ErpNormalizer.parseOptionalDateStrict(get("paid_date"), "bt17.paid_date@line:$lineNo", hygienic.use1904Epoch)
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

            val subRaw = get("subcontract").trim()
            val deemedRaw = get("deemed_vat").trim()
            val relRaw = get("related_party").trim()
            // CG4-OB-B02: Fail-closed Commercial Act §398 board approval — require explicit affirmative "Y"/"TRUE".
            val boardRaw = get("board_approved").trim()
            val boardApproved = boardRaw.equals("Y", ignoreCase = true) || boardRaw.equals("TRUE", ignoreCase = true)

            lines.add(
                NormalizedJournalLine(
                    sourceLineNo = lineNo,
                    // DEF-08: Label unseen BT-17 ledgers as UNSEEN_DISCOVERED (NEVER mislabeled as DOUZONE).
                    erpProfile = Sw00ErpProfile.UNSEEN_DISCOVERED,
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
                    isSubcontract = subRaw.equals("Y", ignoreCase = true) || subRaw.equals("TRUE", ignoreCase = true) || memo.contains("하도급"),
                    isDeemedVatEligible = deemedRaw.equals("Y", ignoreCase = true) || deemedRaw.equals("TRUE", ignoreCase = true) || memo.contains("의제매입"),
                    isRelatedParty = relRaw.equals("Y", ignoreCase = true) || relRaw.equals("TRUE", ignoreCase = true) || memo.contains("특수관계") || memo.contains("상법398"),
                    boardApproved398 = boardApproved,
                    isLumpedSummary = isLumped,
                    isJoinable = isJoinable,
                ),
            )
        }
        if (lines.isEmpty()) {
            throw OnboardingError(
                "ERR_BT17_EMPTY_LEDGER",
                "Frozen mapper '${mapper.discoveredProfileId.value}' produced 0 journal lines after stripping subtotals",
            )
        }
        // G4-B07 & G4-M05(a): Fail closed if gross debit/credit turnover is identically zero (blocks spoofing
        // imbalanced ledgers via all-zero column mappings even outside discoverFreezeAndMap, while allowing
        // balanced +100k/-100k reversal-only ledgers whose net sum is 0 but gross magnitude > 0!).
        var grossMagDr = BigInteger.ZERO
        var grossMagCr = BigInteger.ZERO
        for (l in lines) {
            grossMagDr = grossMagDr.add(BigInteger.valueOf(l.debitKrw).abs())
            grossMagCr = grossMagCr.add(BigInteger.valueOf(l.creditKrw).abs())
        }
        if (grossMagDr == BigInteger.ZERO && grossMagCr == BigInteger.ZERO) {
            throw OnboardingError(
                "ERR_BT17_ZERO_LEDGER_OR_UNMAPPED_AMOUNT_QUARANTINED",
                "Frozen mapper '${mapper.discoveredProfileId.value}' produced zero gross debit/credit turnover across ${lines.size} lines",
            )
        }
        return Sw00NormalizedLedger(
            erpProfile = Sw00ErpProfile.UNSEEN_DISCOVERED,
            inputFormat = artifact.inputFormat,
            lines = lines,
            skippedPreambleLines = hygienic.headerRowIdx,
            skippedSubtotalLines = skippedSubtotals,
            headerLineNo = hygienic.headerLineNo,
            discoveredProfileId = mapper.discoveredProfileId.value,
        )
    }

    private fun inferColumnShape(values: List<String>): Bt17ColumnShape {
        if (values.isEmpty()) return Bt17ColumnShape.EMPTY
        val dateHits = values.count { Sw00ErpNormalizer.parseFlexibleDate(it) != null }
        if (dateHits * 2 >= values.size) return Bt17ColumnShape.DATE_LIKE
        val dcTokens = setOf("차변", "대변", "차", "대", "3", "4", "D", "C", "DR", "CR", "DEBIT", "CREDIT")
        val dcHits = values.count { it.uppercase() in dcTokens }
        if (dcHits * 2 >= values.size) return Bt17ColumnShape.DC_FLAG_TOKEN
        val intHits = values.count { v ->
            runCatching { Sw00ErpNormalizer.parseStrictIntegerKrw(v) }.isSuccess &&
                v.any { it.isDigit() }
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
class Bt17UnseenSchemaService(
    private val writerPool: HikariDataSource,
    verifierKey: ByteArray? = null,
) {
    // G2-M05: Single constructor-injected verifierKey authority (defensively copied; no method-level override).
    private val serviceVerifierKey: ByteArray? = verifierKey?.copyOf()

    /**
     * Unconditionally enforces Room-1 zero-PII air-lock, tenant isolation, strict schema validation,
     * and ₩0 aggregate + per-voucher tie-out (`CG4-OB-B03` — no public `requireZeroTieOut = false` override!).
     * Any unparseable workbook, unmappable schema, parse failure, or tie-out break writes a quarantine row into
     * `onboarding.bt17_quarantine_log` (`DEF-02`, 0 unhandled crashes).
     */
    fun discoverFreezeAndMap(
        entityId: EntityId,
        artifact: Sw00ScrubbedArtifact,
        discoveryProvider: UnseenSchemaDiscoveryProvider,
        nowUtc: Instant = Instant.now(),
    ): Bt17MappingExecutionResult {
        // Air-lock and tenant checks run BEFORE any DB write so forged/PII artifacts never touch PG18.
        Sw00LocalPiiScrubber.assertAirLockZeroPii(artifact, verifierKey = serviceVerifierKey)
        if (artifact.certificate.entityId != entityId) {
            throw OnboardingError(
                "ERR_TENANT_SCOPE_MISMATCH",
                "Artifact entity '${artifact.certificate.entityId.value}' does not match target entity '${entityId.value}'",
            )
        }

        val hygienic = try {
            Bt17UnseenSchemaMapper.extractHygienicTabularData(artifact, verifierKey = serviceVerifierKey)
        } catch (ex: OnboardingError) {
            val receipt = persistQuarantine(
                entityId = entityId,
                profileId = artifact.certificate.discoveredProfileId ?: "BT17_UNPARSEABLE_WORKBOOK",
                headerFingerprintSha256 = artifact.certificate.scrubbedOutputSha256,
                reasonCode = ex.code,
                unmappedColumns = emptyList(),
                detail = mapOf(
                    "stage" to "hygiene_extract",
                    "input_format" to artifact.inputFormat.name,
                    "error_message" to (ex.message ?: ex.code),
                ),
                nowUtc = nowUtc,
            )
            throw OnboardingError(
                ex.code,
                "BT-17 quarantined unparseable workbook during hygiene extraction (quarantineId=${receipt.quarantineId}): ${ex.message}",
            )
        } catch (ex: Exception) {
            val receipt = persistQuarantine(
                entityId = entityId,
                profileId = artifact.certificate.discoveredProfileId ?: "BT17_UNPARSEABLE_WORKBOOK",
                headerFingerprintSha256 = artifact.certificate.scrubbedOutputSha256,
                reasonCode = "ERR_BT17_UNPARSEABLE_WORKBOOK_QUARANTINED",
                unmappedColumns = emptyList(),
                detail = mapOf(
                    "stage" to "hygiene_extract",
                    "input_format" to artifact.inputFormat.name,
                    "exception_type" to ex::class.simpleName,
                ),
                nowUtc = nowUtc,
            )
            throw OnboardingError(
                "ERR_BT17_UNPARSEABLE_WORKBOOK_QUARANTINED",
                "BT-17 quarantined unparseable workbook (quarantineId=${receipt.quarantineId}): ${ex.message}",
            )
        }

        val cached = loadFrozenMapper(entityId, hygienic.headerFingerprintSha256)
        val (candidateMapper, fromCache) = if (cached != null) {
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

        fun executeAndVerifyTieOut(activeMapper: FrozenDeterministicErpMapper): Triple<Sw00NormalizedLedger, Long, Long> {
            // m-03: Wrap BOTH deterministic mapping AND aggregate/voucher tie-out arithmetic inside quarantine try/catch.
            val (ledger, totalDebit, totalCredit, drift, brokenVouchers) = try {
                val mappedLedger = Bt17UnseenSchemaMapper.applyFrozenMapperInternal(
                    artifact = artifact,
                    mapper = activeMapper,
                    hygienic = hygienic,
                    verifierKey = serviceVerifierKey,
                )
                val tDr = mappedLedger.lines.fold(0L) { acc, l -> addExactKrw(acc, l.debitKrw, "bt17.totalDebit") }
                val tCr = mappedLedger.lines.fold(0L) { acc, l -> addExactKrw(acc, l.creditKrw, "bt17.totalCredit") }
                val dft = subtractExactKrw(tDr, tCr, "bt17.drift")
                // CG4-OB-B03: Unconditionally enforce ₩0 aggregate AND per-voucher (postingDate, voucherNo) tie-out.
                val broken = mappedLedger.lines
                    .groupBy { it.postingDate to it.voucherNo }
                    .mapNotNull { (key, vLines) ->
                        val vDr = vLines.fold(0L) { acc, l -> addExactKrw(acc, l.debitKrw, "bt17.voucherDebit") }
                        val vCr = vLines.fold(0L) { acc, l -> addExactKrw(acc, l.creditKrw, "bt17.voucherCredit") }
                        val vDrift = subtractExactKrw(vDr, vCr, "bt17.voucherDrift")
                        if (vDrift != 0L) "${key.first}:${key.second}($vDrift)" else null
                    }
                Tuple5(mappedLedger, tDr, tCr, dft, broken)
            } catch (ex: OnboardingError) {
                val receipt = persistQuarantine(
                    entityId = entityId,
                    profileId = activeMapper.discoveredProfileId.value,
                    headerFingerprintSha256 = activeMapper.headerFingerprintSha256,
                    reasonCode = ex.code,
                    unmappedColumns = emptyList(),
                    detail = mapOf(
                        "stage" to "apply_frozen_mapper_and_tieout",
                        "error_message" to (ex.message ?: ex.code),
                    ),
                    nowUtc = nowUtc,
                )
                throw OnboardingError(
                    ex.code,
                    "BT-17 quarantined unseen workbook during deterministic mapping/tie-out (quarantineId=${receipt.quarantineId}): ${ex.message}",
                )
            } catch (ex: Exception) {
                val receipt = persistQuarantine(
                    entityId = entityId,
                    profileId = activeMapper.discoveredProfileId.value,
                    headerFingerprintSha256 = activeMapper.headerFingerprintSha256,
                    reasonCode = "ERR_BT17_UNPARSEABLE_WORKBOOK_QUARANTINED",
                    unmappedColumns = emptyList(),
                    detail = mapOf(
                        "stage" to "apply_frozen_mapper_and_tieout",
                        "exception_type" to ex::class.simpleName,
                    ),
                    nowUtc = nowUtc,
                )
                throw OnboardingError(
                    "ERR_BT17_UNPARSEABLE_WORKBOOK_QUARANTINED",
                    "BT-17 quarantined unseen workbook during mapping/tie-out (quarantineId=${receipt.quarantineId}): ${ex.message}",
                )
            }

            if (drift != 0L || brokenVouchers.isNotEmpty()) {
                val receipt = persistQuarantine(
                    entityId = entityId,
                    profileId = activeMapper.discoveredProfileId.value,
                    headerFingerprintSha256 = activeMapper.headerFingerprintSha256,
                    reasonCode = "ERR_BT17_TIEOUT_BREAK_QUARANTINED",
                    unmappedColumns = emptyList(),
                    detail = mapOf(
                        "total_debit_krw" to totalDebit,
                        "total_credit_krw" to totalCredit,
                        "drift_krw" to drift,
                        "broken_voucher_count" to brokenVouchers.size,
                        "broken_vouchers_sample" to brokenVouchers.take(5),
                    ),
                    nowUtc = nowUtc,
                )
                throw OnboardingError(
                    "ERR_BT17_TIEOUT_BREAK_QUARANTINED",
                    "BT-17 unseen-schema tie-out failed (drift=$drift KRW, brokenVouchers=${brokenVouchers.size}, quarantineId=${receipt.quarantineId})",
                )
            }
            // G3-B07, G4-B07 & G4-M05(a): Zero-gross-turnover guard is already enforced inside applyFrozenMapperInternal
            // (inside the quarantine try/catch above!), so all-zero column mappings quarantine cleanly while valid
            // balanced +₩100k/-₩100k reversal-only ledgers (net=0, gross>0) succeed!
            return Triple(ledger, totalDebit, totalCredit)
        }

        val (initialLedger, initialDebit, _) = executeAndVerifyTieOut(candidateMapper)

        // MJ-02 & CG4 Major #5: Persist immutable frozen mapper ONLY AFTER ₩0 tie-out succeeds;
        // on concurrent freeze race (`uq_bt17_mapper_entity_header_fp`), reload and apply the winning persisted mapper.
        val effectiveMapper: FrozenDeterministicErpMapper
        val effectiveLedger: Sw00NormalizedLedger
        val effectiveDebit: Long
        val effectiveUsedCache: Boolean
        if (!fromCache) {
            val (winner, inserted) = persistFrozenMapperOrLoadWinner(candidateMapper)
            if (inserted || winner.mapperSha256 == candidateMapper.mapperSha256) {
                effectiveMapper = winner
                effectiveLedger = initialLedger
                effectiveDebit = initialDebit
                effectiveUsedCache = !inserted
            } else {
                val (winnerLedger, winnerDebit, _) = executeAndVerifyTieOut(winner)
                effectiveMapper = winner
                effectiveLedger = winnerLedger
                effectiveDebit = winnerDebit
                effectiveUsedCache = true
            }
        } else {
            effectiveMapper = candidateMapper
            effectiveLedger = initialLedger
            effectiveDebit = initialDebit
            effectiveUsedCache = true
        }

        return Bt17MappingExecutionResult(
            mapper = effectiveMapper,
            ledger = effectiveLedger,
            usedCachedFrozenMapper = effectiveUsedCache,
            totalDebitKrw = effectiveDebit,
            totalCreditKrw = effectiveDebit,
            trialBalanceDriftKrw = 0L,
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
                    ORDER BY v005_unique_enforced DESC, frozen_at_utc DESC, mapper_id ASC LIMIT 1
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, headerFingerprintSha256)
                    ps.executeQuery().use { rs ->
                        if (!rs.next()) {
                            null
                        } else {
                            // CG4 Major #5: Strict JSONB re-validation + SHA-256 verification on loaded cached mappers.
                            val colJson = rs.getString("column_map_json")
                            val node = try {
                                CanonicalJson.mapper.readTree(colJson)
                            } catch (ex: Exception) {
                                throw OnboardingError("ERR_BT17_CORRUPT_CACHED_MAPPER", "Malformed column_map_json: ${ex.message}")
                            }
                            if (node == null || !node.isObject) {
                                throw OnboardingError("ERR_BT17_CORRUPT_CACHED_MAPPER", "Cached column_map_json must be a JSON object")
                            }
                            val colMap = linkedMapOf<String, Int>()
                            val fields = node.fields()
                            while (fields.hasNext()) {
                                val (k, v) = fields.next()
                                if (!v.isIntegralNumber || !v.canConvertToInt()) {
                                    throw OnboardingError(
                                        "ERR_BT17_CORRUPT_CACHED_MAPPER",
                                        "Cached column index for '$k' is not a strict integer: $v",
                                    )
                                }
                                colMap[k] = v.intValue()
                            }
                            val issues = Bt17UnseenSchemaMapper.validateColumnMapStructure(colMap, maxColumnIndex = null)
                            if (issues.isNotEmpty()) {
                                throw OnboardingError(
                                    "ERR_BT17_CORRUPT_CACHED_MAPPER",
                                    "Cached column_map_json failed structural validation: $issues",
                                )
                            }
                            val profileId = ErpProfileId(rs.getString("erp_profile"))
                            val inputFormat = try {
                                Sw00InputFormat.valueOf(rs.getString("input_format"))
                            } catch (ex: Exception) {
                                throw OnboardingError("ERR_BT17_CORRUPT_CACHED_MAPPER", "Invalid cached input_format: ${ex.message}")
                            }
                            val providerId = rs.getString("discovery_provider_id")
                            val storedSha = rs.getString("mapper_sha256")
                            val expectedSha = Bt17UnseenSchemaMapper.computeMapperSha256(
                                entityId = entityId,
                                discoveredProfileId = profileId,
                                inputFormat = inputFormat,
                                headerFingerprintSha256 = headerFingerprintSha256,
                                discoveryProviderId = providerId,
                                canonicalToColumnIndex = colMap,
                            )
                            if (storedSha != expectedSha) {
                                throw OnboardingError(
                                    "ERR_BT17_CORRUPT_CACHED_MAPPER",
                                    "Cached BT-17 mapper SHA-256 mismatch (stored=$storedSha expected=$expectedSha)",
                                )
                            }
                            FrozenDeterministicErpMapper(
                                mapperId = rs.getObject("mapper_id") as UUID,
                                entityId = entityId,
                                discoveredProfileId = profileId,
                                inputFormat = inputFormat,
                                headerFingerprintSha256 = headerFingerprintSha256,
                                discoveryProviderId = providerId,
                                canonicalToColumnIndex = colMap.toSortedMap(),
                                mapperSha256 = storedSha,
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

    private data class Tuple5<A, B, C, D, E>(val first: A, val second: B, val third: C, val fourth: D, val fifth: E)

    private fun persistFrozenMapperOrLoadWinner(
        mapper: FrozenDeterministicErpMapper,
    ): Pair<FrozenDeterministicErpMapper, Boolean> {
        var insertedRows = 0
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                OnboardingDatabaseBootstrap.setLocalEntityContext(conn, mapper.entityId.value)
                // B-01: Forward-only uniqueness is enforced by V005 advisory-locked trigger trg_bt17_mapper_unique_header_fp
                // (raising SQLSTATE 23505 on concurrent freeze conflict while tolerating immutable V004 legacy rows).
                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.bt17_discovered_mapper (
                        mapper_id, entity_id, erp_profile, input_format, header_fingerprint_sha256,
                        discovery_provider_id, column_map_json, mapper_sha256, frozen_at_utc
                    ) VALUES (?,?,?,?,?,?,?::jsonb,?,?)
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
                    insertedRows = ps.executeUpdate()
                }
                conn.commit()
            } catch (e: java.sql.SQLException) {
                runCatching { conn.rollback() }
                if (e.sqlState == "23505") {
                    insertedRows = 0
                } else {
                    throw e
                }
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
        if (insertedRows > 0) {
            return mapper to true
        }
        val winner = loadFrozenMapper(mapper.entityId, mapper.headerFingerprintSha256)
            ?: throw OnboardingError(
                "ERR_BT17_CONCURRENT_FREEZE_CONFLICT",
                "BT-17 freeze conflicted on (entity_id, header_fingerprint_sha256) but winning mapper was unreadable",
            )
        return winner to false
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
