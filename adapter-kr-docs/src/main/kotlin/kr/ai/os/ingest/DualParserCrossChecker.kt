package kr.ai.os.ingest

import kr.ai.os.core.CanonicalJson
import org.apache.poi.openxml4j.util.ZipSecureFile
import org.apache.poi.ss.usermodel.CellType
import org.apache.poi.ss.usermodel.FormulaError
import org.apache.poi.ss.util.NumberToTextConverter
import org.apache.poi.xssf.usermodel.XSSFCell
import org.apache.poi.xssf.usermodel.XSSFWorkbook
import java.io.File
import java.io.FileInputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.TreeMap

data class DualParseCrossCheckReport(
    val docId: String,
    val format: String,
    val primaryParser: String,
    val secondaryParser: String,
    val passed: Boolean,
    val metrics: Map<String, Any>,
    val mismatches: List<String>,
)

/**
 * Dual-parser cross-verification engine defending against parser differential attacks and
 * silent extraction drift across all deterministic Korean document formats:
 * - `.xlsx`: `OoxmlSurgicalParser` (direct DOM) vs Apache POI `XSSFWorkbook`
 * - `.hwpx`: Direct hardened OWPML DOM XML vs `kr.dogfoot.hwpxlib`
 * - `.xls`: Apache POI `HSSFWorkbook` vs independent raw BIFF8 binary record walker
 * - `.hwp`: `HwpV5BinaryParser` `BodyText` tagged records vs `PrvText` preview stream
 * - CP949 `.csv`: `Cp949ApParser` vs independent zero-shared-code CSV & exact-integer validator
 */
object DualParserCrossChecker {
    private val ZIP_SECURE_LOCK = Any()

    private fun extractPoiNormalizedCellValue(cell: XSSFCell): String {
        val raw = when (cell.cellType) {
            CellType.STRING -> CanonicalJson.normalizeNfc(cell.stringCellValue)
            CellType.NUMERIC -> OoxmlSurgicalParser.normalizeXlsxNumericText(NumberToTextConverter.toText(cell.numericCellValue))
            CellType.BOOLEAN -> cell.booleanCellValue.toString()
            CellType.ERROR -> FormulaError.forInt(cell.errorCellValue).string
            CellType.FORMULA -> {
                if (!cell.ctCell.isSetV()) {
                    ""
                } else {
                    when (cell.cachedFormulaResultType) {
                        CellType.NUMERIC -> OoxmlSurgicalParser.normalizeXlsxNumericText(NumberToTextConverter.toText(cell.numericCellValue))
                        CellType.STRING -> CanonicalJson.normalizeNfc(cell.stringCellValue)
                        CellType.BOOLEAN -> cell.booleanCellValue.toString()
                        CellType.ERROR -> FormulaError.forInt(cell.errorCellValue).string
                        else -> ""
                    }
                }
            }
            CellType.BLANK, CellType._NONE -> ""
        }
        return raw.trim()
    }

    /**
     * Cross-checks `.xlsx` structural and cell-value/cached-value invariants between
     * `OoxmlSurgicalParser` and Apache POI `XSSFWorkbook`.
     * Pre-flights ZIP entries via `ArchiveXmlSecurityGuard` before POI opens the archive and
     * restores `ZipSecureFile` global static settings cleanly under a monitor lock.
     */
    fun verifyXlsxDualParse(
        file: File,
        docId: String,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): DualParseCrossCheckReport {
        val surgical = OoxmlSurgicalParser.inspect(file, docId, limits)
        val mismatches = mutableListOf<String>()

        val poiSheets = mutableListOf<String>()
        val poiNonEmptyBySheet = linkedMapOf<String, Int>()
        val poiDigestBySheet = linkedMapOf<String, String>()
        var poiFormulas = 0
        var poiMerged = 0
        synchronized(ZIP_SECURE_LOCK) {
            val prevMaxEntry = ZipSecureFile.getMaxEntrySize()
            val prevMaxCount = ZipSecureFile.getMaxFileCount()
            try {
                ZipSecureFile.setMaxEntrySize(limits.maxEntryUncompressedBytes)
                ZipSecureFile.setMaxFileCount(limits.maxEntries.toLong())
                FileInputStream(file).use { fis ->
                    XSSFWorkbook(fis).use { wb ->
                        for (i in 0 until wb.numberOfSheets) {
                            val sheet = wb.getSheetAt(i)
                            val sheetName = CanonicalJson.normalizeNfc(sheet.sheetName)
                            poiSheets.add(sheetName)
                            poiMerged += sheet.numMergedRegions
                            val sheetValues = TreeMap<String, String>()
                            for (row in sheet) {
                                for (cell in row) {
                                    val xCell = cell as XSSFCell
                                    if (xCell.cellType == CellType.FORMULA) {
                                        poiFormulas++
                                    }
                                    val coord = xCell.address.formatAsString().uppercase()
                                    val normVal = try {
                                        extractPoiNormalizedCellValue(xCell)
                                    } catch (ex: Exception) {
                                        mismatches.add("POI_CELL_READ_ERROR[$sheetName:$coord]: ${ex.javaClass.simpleName}")
                                        ""
                                    }
                                    if (normVal.isNotEmpty()) {
                                        sheetValues[coord] = normVal
                                    }
                                }
                            }
                            poiNonEmptyBySheet[sheetName] = sheetValues.size
                            poiDigestBySheet[sheetName] = OoxmlSurgicalParser.sha256CellMapDigest(sheetValues)
                        }
                    }
                }
            } finally {
                ZipSecureFile.setMaxEntrySize(prevMaxEntry)
                ZipSecureFile.setMaxFileCount(prevMaxCount)
            }
        }

        val surgicalNormalizedSheets = surgical.sheetNames.map { CanonicalJson.normalizeNfc(it) }
        if (surgicalNormalizedSheets != poiSheets) {
            mismatches.add("SHEET_NAMES_MISMATCH: surgical=$surgicalNormalizedSheets vs poi=$poiSheets")
        }
        if (surgical.formulaCount != poiFormulas) {
            mismatches.add("FORMULA_COUNT_MISMATCH: surgical=${surgical.formulaCount} vs poi=$poiFormulas")
        }
        if (surgical.mergedRangeCount != poiMerged) {
            mismatches.add("MERGED_RANGE_MISMATCH: surgical=${surgical.mergedRangeCount} vs poi=$poiMerged")
        }
        if (surgical.badXmlEntries.isNotEmpty()) {
            mismatches.add("BAD_XML_ENTRIES: ${surgical.badXmlEntries}")
        }
        var matchedDigests = 0
        val allSheetNames = (surgicalNormalizedSheets + poiSheets).distinct()
        for (sName in allSheetNames) {
            val sCnt = surgical.nonEmptyCellCountBySheet[sName] ?: 0
            val pCnt = poiNonEmptyBySheet[sName] ?: 0
            if (sCnt != pCnt) {
                mismatches.add("CELL_COUNT_MISMATCH[$sName]: surgical=$sCnt vs poi=$pCnt")
            }
            val sDig = surgical.cellValueDigestBySheet[sName].orEmpty()
            val pDig = poiDigestBySheet[sName].orEmpty()
            if (sDig != pDig) {
                mismatches.add("CELL_VALUE_DIGEST_MISMATCH[$sName]: surgical=$sDig vs poi=$pDig")
            } else {
                matchedDigests++
            }
        }

        return DualParseCrossCheckReport(
            docId = docId,
            format = "XLSX",
            primaryParser = "OoxmlSurgicalParser",
            secondaryParser = "ApachePoiXSSFWorkbook",
            passed = mismatches.isEmpty(),
            metrics = mapOf(
                "sheet_count" to surgical.sheetCount,
                "formula_count" to surgical.formulaCount,
                "merged_ranges" to surgical.mergedRangeCount,
                "poi_formulas" to poiFormulas,
                "poi_merged" to poiMerged,
                "non_empty_cells_surgical" to surgical.nonEmptyCellCountBySheet.values.sum(),
                "non_empty_cells_poi" to poiNonEmptyBySheet.values.sum(),
                "cell_value_digests_matched" to matchedDigests,
            ),
            mismatches = mismatches,
        )
    }

    private fun isComparableHwpxToken(tok: String): Boolean =
        tok.length >= 2 || (tok.length == 1 && tok[0] in '0'..'9')

    /**
     * Cross-checks `.hwpx` section counts, symmetric body-text & numeric token parity, and OCF
     * integrity between direct hardened OWPML DOM XML and `kr.dogfoot.hwpxlib`.
     */
    fun verifyHwpxDualParse(
        file: File,
        docId: String,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): DualParseCrossCheckReport {
        val surgical = HwpxSurgicalParser.inspect(file, docId, limits)
        val directBodyText = HwpxSurgicalParser.extractDirectOwpmlBodyText(file, limits)
        val (_, hwpxlibText) = HwpxSurgicalParser.extractHwpxlibText(file, limits)
        val hwpxObj = HwpxSurgicalParser.openValidatedHwpx(file, limits)
        val hwpxlibSections = hwpxObj.sectionXMLFileList().count()

        val mismatches = mutableListOf<String>()
        if (surgical.sections != hwpxlibSections) {
            mismatches.add("SECTION_COUNT_MISMATCH: directXml=${surgical.sections} vs hwpxlib=$hwpxlibSections")
        }
        if (!surgical.mimetypeFirstStored) {
            mismatches.add("MIMETYPE_NOT_ENTRY0_STORED")
        }
        if (surgical.badXmlEntries.isNotEmpty()) {
            mismatches.add("BAD_XML_ENTRIES: ${surgical.badXmlEntries}")
        }
        val directCompact = directBodyText.replace(Regex("\\s+"), "")
        val libCompact = hwpxlibText.replace(Regex("\\s+"), "")
        if (directCompact.isNotEmpty() && libCompact.isEmpty()) {
            mismatches.add("BODY_TEXT_MISSING_IN_HWPXLIB: directLen=${directCompact.length} vs libLen=0")
        }
        if (libCompact.isNotEmpty() && directCompact.isEmpty()) {
            mismatches.add("BODY_TEXT_MISSING_IN_DIRECT_XML: libLen=${libCompact.length} vs directLen=0")
        }
        val directTokens = directBodyText.split(Regex("\\s+")).filter(::isComparableHwpxToken)
        val libTokens = hwpxlibText.split(Regex("\\s+")).filter(::isComparableHwpxToken)
        val directTokenSet = directTokens.toSet()
        val libTokenSet = libTokens.toSet()

        val mismatchCountBeforeTokens = mismatches.size
        for (tok in directTokens) {
            val missing = if (tok.length == 1) {
                tok !in libTokenSet && directCompact != libCompact
            } else {
                !hwpxlibText.contains(tok) && !libCompact.contains(tok)
            }
            if (missing) {
                mismatches.add("BODY_TOKEN_MISSING_IN_HWPXLIB:'$tok'")
            }
        }
        for (tok in libTokens) {
            val missing = if (tok.length == 1) {
                tok !in directTokenSet && directCompact != libCompact
            } else {
                !directBodyText.contains(tok) && !directCompact.contains(tok)
            }
            if (missing) {
                mismatches.add("BODY_TOKEN_MISSING_IN_DIRECT_XML:'$tok'")
            }
        }
        if (directCompact != libCompact && mismatches.size == mismatchCountBeforeTokens) {
            mismatches.add("BODY_COMPACT_TEXT_MISMATCH: directLen=${directCompact.length} vs libLen=${libCompact.length}")
        }

        return DualParseCrossCheckReport(
            docId = docId,
            format = "HWPX",
            primaryParser = "DirectOwpmlDomXml",
            secondaryParser = "KrDogfootHwpxlib",
            passed = mismatches.isEmpty(),
            metrics = mapOf(
                "sections_xml" to surgical.sections,
                "sections_hwpxlib" to hwpxlibSections,
                "direct_body_len" to directBodyText.length,
                "hwpxlib_text_len" to hwpxlibText.length,
                "tables_count" to surgical.tablesCount,
            ),
            mismatches = mismatches,
        )
    }

    /**
     * Cross-checks `.xls` (BIFF8) sheet names, formula count, and merged ranges between
     * Apache POI `HSSFWorkbook` and our independent raw BIFF8 record scanner.
     */
    fun verifyXlsBiff8DualParse(
        file: File,
        docId: String,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): DualParseCrossCheckReport {
        val inspected = XlsBiff8Parser.inspect(file, docId, limits)
        val raw = inspected.rawBiff8Scan
        val mismatches = mutableListOf<String>()
        if (inspected.sheetNames != raw.boundSheetNames) {
            mismatches.add("SHEET_NAMES_MISMATCH: hssf=${inspected.sheetNames} vs rawBiff8=${raw.boundSheetNames}")
        }
        if (inspected.formulaCount != raw.formulaRecordCount) {
            mismatches.add("FORMULA_COUNT_MISMATCH: hssf=${inspected.formulaCount} vs rawBiff8=${raw.formulaRecordCount}")
        }
        if (inspected.mergedRangeCount != raw.mergedRangeCount) {
            mismatches.add("MERGED_COUNT_MISMATCH: hssf=${inspected.mergedRangeCount} vs rawBiff8=${raw.mergedRangeCount}")
        }
        if (raw.hasFilePassEncryption) {
            mismatches.add("FILEPASS_ENCRYPTION_DETECTED")
        }

        return DualParseCrossCheckReport(
            docId = docId,
            format = "XLS_BIFF8",
            primaryParser = "ApachePoiHSSFWorkbook",
            secondaryParser = "RawBiff8RecordWalker",
            passed = mismatches.isEmpty(),
            metrics = mapOf(
                "sheet_count" to inspected.sheetCount,
                "formula_count" to inspected.formulaCount,
                "merged_ranges" to inspected.mergedRangeCount,
                "biff8_records" to raw.recordCount,
            ),
            mismatches = mismatches,
        )
    }

    /**
     * Cross-checks `.hwp` (OLE2/CFB v5) `BodyText/Section*` extracted text against `PrvText`
     * preview text and structural header/record invariants.
     */
    fun verifyHwpV5DualParse(
        file: File,
        docId: String,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): DualParseCrossCheckReport {
        val inspected = HwpV5BinaryParser.inspect(file, docId, limits)
        val mismatches = mutableListOf<String>()
        if (inspected.sections <= 0) {
            mismatches.add("ZERO_SECTIONS_PARSED")
        }
        if (inspected.recordCount <= 0) {
            mismatches.add("ZERO_TAGGED_RECORDS_PARSED")
        }
        if (inspected.previewText.isNotBlank()) {
            val previewPrefix = inspected.previewText.trim().take(24)
            if (!inspected.extractedText.contains(previewPrefix)) {
                mismatches.add("BODY_VS_PRVTEXT_MISMATCH: previewPrefix='$previewPrefix' not found in BodyText")
            }
        }
        return DualParseCrossCheckReport(
            docId = docId,
            format = "HWP_V5",
            primaryParser = "HwpV5BodyRecordDecoder",
            secondaryParser = "HwpV5PrvTextAndHeaderVerifier",
            passed = mismatches.isEmpty(),
            metrics = mapOf(
                "version" to inspected.header.versionString,
                "sections" to inspected.sections,
                "paragraphs" to inspected.paragraphs,
                "tables" to inspected.tablesCount,
                "records" to inspected.recordCount,
            ),
            mismatches = mismatches,
        )
    }

    /**
     * Truly independent second implementation of CSV tokenization (zero shared code with
     * `CsvSecuritySanitizer` or `KoreanAmountParser`) for dual-parser cross-verification.
     */
    private fun independentTokenizeCsv(decoded: String): List<List<String>> {
        val clean = decoded.removePrefix("\uFEFF")
        val out = mutableListOf<List<String>>()
        val row = mutableListOf<String>()
        val sb = StringBuilder()
        var quoted = false
        var idx = 0
        while (idx < clean.length) {
            val ch = clean[idx]
            if (quoted) {
                if (ch == '"' && idx + 1 < clean.length && clean[idx + 1] == '"') {
                    sb.append('"')
                    idx += 2
                } else if (ch == '"') {
                    quoted = false
                    idx++
                } else {
                    sb.append(ch)
                    idx++
                }
            } else {
                when (ch) {
                    '"' -> {
                        if (sb.isEmpty()) quoted = true else sb.append(ch)
                        idx++
                    }
                    ',' -> {
                        row.add(sb.toString())
                        sb.setLength(0)
                        idx++
                    }
                    '\r', '\n' -> {
                        row.add(sb.toString())
                        sb.setLength(0)
                        if (row.size > 1 || row[0].isNotBlank()) out.add(row.toList())
                        row.clear()
                        if (ch == '\r' && idx + 1 < clean.length && clean[idx + 1] == '\n') idx += 2 else idx++
                    }
                    else -> {
                        sb.append(ch)
                        idx++
                    }
                }
            }
        }
        if (sb.isNotEmpty() || row.isNotEmpty()) {
            row.add(sb.toString())
            if (row.size > 1 || row[0].isNotBlank()) out.add(row.toList())
        }
        return out
    }

    private fun independentParseKoreanLong(raw: String): Long {
        fun trimEdgeCurrency(input: String): String {
            var cur = input.trim()
            while (cur.startsWith("KRW", ignoreCase = true) || cur.startsWith("₩")) {
                cur = (if (cur.startsWith("KRW", ignoreCase = true)) cur.substring(3) else cur.substring(1)).trim()
            }
            while (cur.endsWith("KRW", ignoreCase = true) || cur.endsWith("원") || cur.endsWith("₩")) {
                cur = (if (cur.endsWith("KRW", ignoreCase = true)) cur.substring(0, cur.length - 3) else cur.substring(0, cur.length - 1)).trim()
            }
            return cur
        }
        var s = trimEdgeCurrency(CanonicalJson.normalizeNfc(raw))
        var neg = false
        if (s.startsWith("(") && s.endsWith(")")) {
            neg = true
            s = s.substring(1, s.length - 1).trim()
        } else if (s.startsWith("△") || s.startsWith("▲") || s.startsWith("▽") || s.startsWith("▼") ||
            s.startsWith("-") || s.startsWith("\u2212") || s.startsWith("\uFF0D")
        ) {
            neg = true
            s = s.substring(1).trim()
        } else if (s.startsWith("+")) {
            s = s.substring(1).trim()
        }
        s = trimEdgeCurrency(s)
        val digits = if (s.contains(',')) {
            require(Regex("""^\d{1,3}(?:,\d{3})+$""").matches(s)) { "Independent amount validator rejected '$raw'" }
            s.replace(",", "")
        } else {
            require(s.isNotEmpty() && s.all { it in '0'..'9' }) { "Independent amount validator rejected '$raw'" }
            s
        }
        val v = digits.toLong()
        return if (neg) Math.negateExact(v) else v
    }

    /**
     * Independent CP949 + RFC-4180 + exact integer-sum CSV validator cross-checked against `Cp949ApParser`.
     * Uses zero shared parsing or amount code so bugs cannot cancel out across parsers.
     */
    fun verifyCp949CsvDualParse(
        csvFile: File,
        docId: String,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): DualParseCrossCheckReport {
        val primary = Cp949ApParser.parseDirtyCsvStrict(csvFile, limits)
        val rawBytes = ArchiveXmlSecurityGuard.readBoundedFileBytes(csvFile, limits.maxCsvBytes)
        val decoded = CanonicalJson.normalizeNfc(
            Cp949ApParser.CP949.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(rawBytes))
                .toString(),
        )
        val records = independentTokenizeCsv(decoded)
        val mismatches = mutableListOf<String>()

        val expectedRows = maxOf(0, records.size - 1)
        if (primary.vouchers.size != expectedRows) {
            mismatches.add("ROW_COUNT_MISMATCH: primary=${primary.vouchers.size} vs independent=$expectedRows")
        }

        var indepSupplySum = 0L
        var indepVatSum = 0L
        var indepTotalSum = 0L
        for (i in 1 until records.size) {
            val cols = records[i]
            if (cols.size != 8) {
                mismatches.add("COL_COUNT_INVALID_ROW_$i:${cols.size}")
                continue
            }
            val s = independentParseKoreanLong(cols[4])
            val v = independentParseKoreanLong(cols[5])
            indepSupplySum = Math.addExact(indepSupplySum, s)
            indepVatSum = Math.addExact(indepVatSum, v)
            indepTotalSum = Math.addExact(indepTotalSum, Math.addExact(s, v))
        }

        val primarySupplySum = primary.vouchers.fold(0L) { acc, v -> Math.addExact(acc, v.supplyAmountKrw) }
        val primaryVatSum = primary.vouchers.fold(0L) { acc, v -> Math.addExact(acc, v.vatAmountKrw) }
        val primaryTotalSum = primary.vouchers.fold(0L) { acc, v -> Math.addExact(acc, v.totalAmountKrw) }

        if (primarySupplySum != indepSupplySum) {
            mismatches.add("SUPPLY_SUM_MISMATCH: primary=$primarySupplySum vs independent=$indepSupplySum")
        }
        if (primaryVatSum != indepVatSum) {
            mismatches.add("VAT_SUM_MISMATCH: primary=$primaryVatSum vs independent=$indepVatSum")
        }
        if (primaryTotalSum != indepTotalSum) {
            mismatches.add("TOTAL_SUM_MISMATCH: primary=$primaryTotalSum vs independent=$indepTotalSum")
        }
        if (primary.mojibakeCount != 0) {
            mismatches.add("MOJIBAKE_NONZERO:${primary.mojibakeCount}")
        }
        for ((idx, v) in primary.vouchers.withIndex()) {
            for (field in listOf(v.voucherNo, v.vendorName, v.vendorKind, v.rawMemoField)) {
                val leak = CsvSecuritySanitizer.detectFormulaTrigger(field)
                if (leak != null) {
                    mismatches.add("UNNEUTRALIZED_FORMULA_ROW_${idx + 1}:$leak")
                }
            }
        }

        return DualParseCrossCheckReport(
            docId = docId,
            format = "CSV_CP949",
            primaryParser = "Cp949ApParser",
            secondaryParser = "IndependentZeroSharedCodeCsvAndExactSumValidator",
            passed = mismatches.isEmpty(),
            metrics = mapOf(
                "row_count" to primary.vouchers.size,
                "supply_sum_krw" to primarySupplySum,
                "vat_sum_krw" to primaryVatSum,
                "total_sum_krw" to primaryTotalSum,
                "formula_neutralized" to primary.formulaInjectionNeutralizedCount,
            ),
            mismatches = mismatches,
        )
    }
}
