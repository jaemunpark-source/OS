package kr.ai.os.ingest

import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.Layer0Error
import org.apache.poi.hssf.usermodel.HSSFWorkbook
import org.apache.poi.poifs.filesystem.DirectoryEntry
import org.apache.poi.poifs.filesystem.DocumentEntry
import org.apache.poi.poifs.filesystem.DocumentInputStream
import org.apache.poi.poifs.filesystem.POIFSFileSystem
import org.apache.poi.ss.usermodel.Cell
import org.apache.poi.ss.usermodel.CellType
import org.apache.poi.ss.usermodel.DataFormatter
import org.apache.poi.ss.util.CellRangeAddress
import org.apache.poi.ss.util.NumberToTextConverter
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.util.Locale

data class Biff8RawScanSummary(
    val recordCount: Int,
    val bofCount: Int,
    val boundSheetNames: List<String>,
    val formulaRecordCount: Int,
    val mergedRangeCount: Int,
    val hasFilePassEncryption: Boolean,
    val hasXlmMacroSheet: Boolean = false,
)

data class XlsBiff8Inspection(
    val docId: String,
    val sheetNames: List<String>,
    val sheetCount: Int,
    val rowCountTotal: Int,
    val formulaCount: Int,
    val mergedRangeCount: Int,
    val trailingSpaceSheetNames: List<String>,
    val hasMacros: Boolean,
    val formulaInjectionNeutralizedCount: Int,
    val extractedKoreanAmountsKrw: List<Long>,
    val sanitizedRowsBySheet: Map<String, List<List<String>>>,
    val rawBiff8Scan: Biff8RawScanSummary,
)

/**
 * Deterministic in-process legacy binary `.xls` (BIFF8 OLE2) parser.
 * Combines pre-flight OLE2 caps, raw BIFF8 record scanning (`FILEPASS`, `BOUNDSHEET` incl. Excel 4.0
 * XLM macro sheet detection, `FORMULA`, `MERGEDCELLS`), VBA/XLM macro refusal, Apache POI HSSFWorkbook
 * extraction, CSV formula neutralization on ALL text/formula-result cells, and exact `Long` Korean
 * `△`/`▲` negative parsing with ZERO floating-point tokens in Kotlin source.
 */
object XlsBiff8Parser {
    private const val BIFF8_BOF = 0x0809
    private const val BIFF8_EOF = 0x000A
    private const val BIFF8_FILEPASS = 0x002F
    private const val BIFF8_CONTINUE = 0x003C
    private const val BIFF8_BOUNDSHEET = 0x0085
    private const val BIFF8_FORMULA = 0x0006
    private const val BIFF8_MERGEDCELLS = 0x00E5
    private const val BIFF8_SST = 0x00FC
    private const val BIFF8_SHEET_TYPE_XLM_MACRO = 0x01
    private const val BIFF8_SHEET_TYPE_VB_MODULE = 0x06
    // MS-XLS 2.1.4: BIFF8 record payload cap is strictly 8224 bytes (larger payloads split into CONTINUE).
    private const val MAX_BIFF8_RECORD_DATA_BYTES = 8_224
    private const val MAX_BIFF8_RECORDS = 500_000

    /**
     * Independent low-level BIFF8 record header walker over the raw OLE2 `Workbook` stream.
     * Enforces MS-XLS 8224-byte record cap, BOF/EOF framing, SST header & unique-count bounds,
     * `FILEPASS` encryption (`0x002F`), Excel 4.0 XLM macro sheets (`BOUNDSHEET` dt=`0x01`)
     * and BIFF8 Visual Basic module sheets (`dt=0x06`), sheet names, formula count, and merged ranges
     * independently of HSSFWorkbook.
     */
    fun scanBiff8RecordHeaders(workbookStreamBytes: ByteArray): Biff8RawScanSummary {
        if (workbookStreamBytes.isEmpty()) {
            throw Layer0Error("ERR_XLS_MALFORMED_BIFF8", "Empty BIFF8 Workbook stream")
        }
        val buf = ByteBuffer.wrap(workbookStreamBytes).order(ByteOrder.LITTLE_ENDIAN)
        val n = workbookStreamBytes.size
        var offset = 0
        var recordCount = 0
        var bofCount = 0
        var eofCount = 0
        val boundSheets = mutableListOf<String>()
        var formulaCount = 0
        var mergedCount = 0
        var hasFilePass = false
        var hasXlmMacro = false

        while (offset + 4 <= n) {
            if (recordCount >= MAX_BIFF8_RECORDS) {
                throw Layer0Error(
                    "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                    "BIFF8 stream exceeded maxRecords=$MAX_BIFF8_RECORDS",
                )
            }
            val opcode = buf.getShort(offset).toInt() and 0xFFFF
            val length = buf.getShort(offset + 2).toInt() and 0xFFFF
            offset += 4
            if (length > MAX_BIFF8_RECORD_DATA_BYTES) {
                throw Layer0Error(
                    "ERR_XLS_MALFORMED_BIFF8",
                    "Oversized BIFF8 record opcode=0x${opcode.toString(16)} len=$length exceeds cap=$MAX_BIFF8_RECORD_DATA_BYTES",
                )
            }
            if (length > n - offset) {
                throw Layer0Error(
                    "ERR_XLS_MALFORMED_BIFF8",
                    "Truncated BIFF8 record opcode=0x${opcode.toString(16)} len=$length at offset=$offset (streamLen=$n)",
                )
            }
            recordCount++
            when (opcode) {
                BIFF8_BOF -> {
                    if (length < 4) {
                        throw Layer0Error("ERR_XLS_MALFORMED_BIFF8", "Truncated BIFF8 BOF record len=$length")
                    }
                    bofCount++
                }
                BIFF8_EOF -> {
                    if (length != 0) {
                        throw Layer0Error("ERR_XLS_MALFORMED_BIFF8", "Malformed BIFF8 EOF record with non-zero len=$length")
                    }
                    eofCount++
                }
                BIFF8_FILEPASS -> hasFilePass = true
                BIFF8_FORMULA -> formulaCount++
                BIFF8_MERGEDCELLS -> {
                    if (length >= 2) {
                        mergedCount += buf.getShort(offset).toInt() and 0xFFFF
                    }
                }
                BIFF8_SST -> {
                    if (length < 8) {
                        throw Layer0Error("ERR_XLS_MALFORMED_BIFF8", "Truncated BIFF8 SST header len=$length")
                    }
                    val cstTotal = buf.getInt(offset)
                    val cstUnique = buf.getInt(offset + 4)
                    if (cstTotal < 0 || cstUnique < 0) {
                        throw Layer0Error(
                            "ERR_XLS_MALFORMED_BIFF8",
                            "Negative BIFF8 SST counts total=$cstTotal unique=$cstUnique",
                        )
                    }
                    val remainingAfterHeader = (n - offset - 8).toLong()
                    // MS-XLS 2.5.293: each unique XLUnicodeRichExtendedString occupies >= 3 bytes (cch:2 + flags:1).
                    if (cstUnique.toLong() * 3L > remainingAfterHeader) {
                        throw Layer0Error(
                            "ERR_XLS_MALFORMED_BIFF8",
                            "Malformed BIFF8 SST cstUnique=$cstUnique exceeds remaining stream bytes=$remainingAfterHeader",
                        )
                    }
                    if (cstUnique > 0 && length == 8) {
                        val nextOffset = offset + length
                        val nextOpcode = if (nextOffset + 4 <= n) buf.getShort(nextOffset).toInt() and 0xFFFF else -1
                        if (nextOpcode != BIFF8_CONTINUE) {
                            throw Layer0Error(
                                "ERR_XLS_MALFORMED_BIFF8",
                                "Truncated BIFF8 SST with cstUnique=$cstUnique and no string payload or CONTINUE record",
                            )
                        }
                    }
                }
                BIFF8_BOUNDSHEET -> {
                    if (length < 8) {
                        throw Layer0Error("ERR_XLS_MALFORMED_BIFF8", "Truncated BIFF8 BOUNDSHEET header len=$length")
                    }
                    val sheetTypeByte = workbookStreamBytes[offset + 5].toInt() and 0xFF
                    if (sheetTypeByte == BIFF8_SHEET_TYPE_XLM_MACRO || sheetTypeByte == BIFF8_SHEET_TYPE_VB_MODULE) {
                        hasXlmMacro = true
                    }
                    val charLen = workbookStreamBytes[offset + 6].toInt() and 0xFF
                    val flags = workbookStreamBytes[offset + 7].toInt() and 0xFF
                    val isUtf16 = (flags and 0x01) != 0
                    val byteLen = if (isUtf16) charLen * 2 else charLen
                    val strStart = offset + 8
                    if (strStart + byteLen > offset + length) {
                        throw Layer0Error(
                            "ERR_XLS_MALFORMED_BIFF8",
                            "Truncated BIFF8 BOUNDSHEET sheet name byteLen=$byteLen in record len=$length",
                        )
                    }
                    val sheetName = if (isUtf16) {
                        String(workbookStreamBytes, strStart, byteLen, StandardCharsets.UTF_16LE)
                    } else {
                        String(workbookStreamBytes, strStart, byteLen, StandardCharsets.ISO_8859_1)
                    }
                    boundSheets.add(CanonicalJson.normalizeNfc(sheetName))
                }
            }
            offset += length
        }
        if (offset != n) {
            throw Layer0Error(
                "ERR_XLS_MALFORMED_BIFF8",
                "Trailing incomplete BIFF8 bytes at EOF: offset=$offset streamLen=$n (${n - offset} trailing bytes)",
            )
        }
        if (bofCount == 0) {
            throw Layer0Error("ERR_XLS_MALFORMED_BIFF8", "Missing BIFF8 BOF record in Workbook stream")
        }
        if (eofCount == 0 || eofCount < bofCount) {
            throw Layer0Error(
                "ERR_XLS_MALFORMED_BIFF8",
                "Missing or unbalanced BIFF8 EOF record (bof=$bofCount, eof=$eofCount)",
            )
        }
        return Biff8RawScanSummary(
            recordCount = recordCount,
            bofCount = bofCount,
            boundSheetNames = boundSheets,
            formulaRecordCount = formulaCount,
            mergedRangeCount = mergedCount,
            hasFilePassEncryption = hasFilePass,
            hasXlmMacroSheet = hasXlmMacro,
        )
    }

    private fun scanOle2EntriesAndMacros(
        dir: DirectoryEntry,
        limits: ArchiveSecurityLimits,
        counter: IntArray,
        macroDetected: BooleanArray,
    ) {
        val iter = dir.entries
        while (iter.hasNext()) {
            val e = iter.next()
            counter[0]++
            if (counter[0] > limits.maxOle2Entries) {
                throw Layer0Error("ERR_ARCHIVE_ENTRY_COUNT_EXCEEDED", "OLE2 .xls exceeded maxOle2Entries=${limits.maxOle2Entries}")
            }
            val upper = e.name.uppercase()
            if (upper == "_VBA_PROJECT_CUR" || upper == "MACROS" || upper == "VBA" || upper == "_VBA_PROJECT") {
                macroDetected[0] = true
            }
            if (e is DirectoryEntry) {
                scanOle2EntriesAndMacros(e, limits, counter, macroDetected)
            }
        }
    }

    private fun formatCellToExactString(cell: Cell, formatter: DataFormatter): String {
        return when (cell.cellType) {
            CellType.STRING -> CanonicalJson.normalizeNfc(cell.stringCellValue)
            CellType.NUMERIC -> NumberToTextConverter.toText(cell.numericCellValue)
            CellType.BOOLEAN -> cell.booleanCellValue.toString()
            CellType.FORMULA -> when (cell.cachedFormulaResultType) {
                CellType.NUMERIC -> NumberToTextConverter.toText(cell.numericCellValue)
                CellType.STRING -> CanonicalJson.normalizeNfc(cell.stringCellValue)
                CellType.BOOLEAN -> cell.booleanCellValue.toString()
                else -> formatter.formatCellValue(cell)
            }
            CellType.BLANK, CellType._NONE -> ""
            CellType.ERROR -> "#ERR:${cell.errorCellValue}"
        }
    }

    fun inspect(
        file: File,
        docId: String,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
        rejectMacros: Boolean = true,
    ): XlsBiff8Inspection {
        val effectiveTotalCap = minOf(limits.maxOle2TotalBytes, limits.maxTotalUncompressedBytes)
        val rawBytes = ArchiveXmlSecurityGuard.readBoundedFileBytes(file, effectiveTotalCap)
        return inspectBytes(rawBytes, docId, limits, rejectMacros)
    }

    fun inspectBytes(
        rawBytes: ByteArray,
        docId: String,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
        rejectMacros: Boolean = true,
    ): XlsBiff8Inspection {
        val effectiveStreamCap = minOf(limits.maxOle2StreamBytes, limits.maxEntryUncompressedBytes)
        val effectiveTotalCap = minOf(limits.maxOle2TotalBytes, limits.maxTotalUncompressedBytes)
        if (rawBytes.size.toLong() > effectiveTotalCap) {
            throw Layer0Error("ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED", "XLS input size exceeds cap")
        }
        if (!HwpV5BinaryParser.hasOle2Magic(rawBytes)) {
            throw Layer0Error("ERR_XLS_INVALID_CONTAINER", "Input does not start with OLE2/CFB magic bytes")
        }

        val effectiveLimits = limits.copy(
            maxOle2StreamBytes = effectiveStreamCap,
            maxOle2TotalBytes = effectiveTotalCap,
            maxEntryUncompressedBytes = effectiveStreamCap,
            maxTotalUncompressedBytes = effectiveTotalCap,
        )
        val budget = ArchiveBudget(effectiveLimits)

        val fs = try {
            POIFSFileSystem(ByteArrayInputStream(rawBytes))
        } catch (ex: Exception) {
            throw Layer0Error("ERR_XLS_INVALID_CONTAINER", "Invalid OLE2/CFB container for '$docId': ${ex.message}")
        }

        val rawScan: Biff8RawScanSummary
        val hasVbaMacros: Boolean
        fs.use { poifs ->
            val root = poifs.root
            val macroFlag = booleanArrayOf(false)
            try {
                scanOle2EntriesAndMacros(root, limits, intArrayOf(0), macroFlag)
            } catch (ex: Layer0Error) {
                throw ex
            } catch (ex: Exception) {
                throw Layer0Error("ERR_XLS_CORRUPT_OLE2_STREAM", "Corrupted OLE2 directory in '$docId': ${ex.message}")
            }
            hasVbaMacros = macroFlag[0]
            if (hasVbaMacros && rejectMacros) {
                throw Layer0Error("ERR_XLS_MACROS_FORBIDDEN", "VBA macros rejected fail-closed in '$docId'")
            }
            val wbEntryName = when {
                root.hasEntryCaseInsensitive("Workbook") -> "Workbook"
                root.hasEntryCaseInsensitive("Book") -> "Book"
                else -> throw Layer0Error("ERR_XLS_MISSING_WORKBOOK", "Missing Workbook/Book BIFF8 stream in '$docId'")
            }
            val wbEntry = root.getEntryCaseInsensitive(wbEntryName) as? DocumentEntry
                ?: throw Layer0Error("ERR_XLS_MISSING_WORKBOOK", "$wbEntryName is not a document stream")
            val wbDeclared = wbEntry.size.toLong()
            if (wbDeclared < 0L || wbDeclared > effectiveStreamCap) {
                throw Layer0Error("ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED", "Workbook stream size exceeds cap")
            }
            val wbBytes = try {
                DocumentInputStream(wbEntry).use { din ->
                    ArchiveXmlSecurityGuard.readBoundedStreamBytes(
                        input = din,
                        maxBytes = effectiveStreamCap,
                        context = wbEntryName,
                        budget = budget,
                        limits = effectiveLimits,
                    )
                }
            } catch (ex: Layer0Error) {
                throw ex
            } catch (ex: Exception) {
                throw Layer0Error("ERR_XLS_CORRUPT_OLE2_STREAM", "Corrupted OLE2 Workbook stream in '$docId': ${ex.message}")
            }
            rawScan = scanBiff8RecordHeaders(wbBytes)
            if (rawScan.hasFilePassEncryption) {
                throw Layer0Error("ERR_XLS_ENCRYPTED_UNSUPPORTED", "Encrypted BIFF8 .xls (FILEPASS) rejected fail-closed")
            }
            if (rawScan.hasXlmMacroSheet && rejectMacros) {
                throw Layer0Error("ERR_XLS_MACROS_FORBIDDEN", "Excel 4.0 XLM macro sheet rejected fail-closed in '$docId'")
            }
        }

        val hasMacros = hasVbaMacros || rawScan.hasXlmMacroSheet
        val workbook = try {
            HSSFWorkbook(ByteArrayInputStream(rawBytes))
        } catch (ex: Exception) {
            throw Layer0Error("ERR_XLS_PARSE_FAILED", "HSSFWorkbook parse failed for '$docId': ${ex.message}")
        }

        return try {
            workbook.use { wb ->
                if (wb.numberOfSheets > limits.maxOle2Entries) {
                    throw Layer0Error(
                        "ERR_ARCHIVE_ENTRY_COUNT_EXCEEDED",
                        "XLS sheet count=${wb.numberOfSheets} exceeded maxOle2Entries=${limits.maxOle2Entries}",
                    )
                }
                val formatter = DataFormatter(Locale.US)
                val sheetNames = mutableListOf<String>()
                val sanitizedRowsBySheet = linkedMapOf<String, List<List<String>>>()
                val extractedAmounts = mutableListOf<Long>()
                var totalRows = 0
                var totalFormulas = 0
                var totalMerged = 0
                var neutralizedCount = 0

                for (sIdx in 0 until wb.numberOfSheets) {
                    val sheet = wb.getSheetAt(sIdx)
                    val name = CanonicalJson.normalizeNfc(sheet.sheetName)
                    sheetNames.add(name)
                    totalMerged += sheet.numMergedRegions
                    val sheetRows = mutableListOf<List<String>>()
                    for (row in sheet) {
                        totalRows++
                        if (totalRows > limits.maxCsvRows) {
                            throw Layer0Error("ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED", "XLS row count exceeded maxCsvRows=${limits.maxCsvRows}")
                        }
                        val lastCol = row.lastCellNum.toInt().coerceAtLeast(0)
                        if (lastCol > limits.maxCsvColumns) {
                            throw Layer0Error(
                                "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                                "XLS column count=$lastCol exceeded maxCsvColumns=${limits.maxCsvColumns}",
                            )
                        }
                        val rowCells = ArrayList<String>(lastCol)
                        for (cIdx in 0 until lastCol) {
                            val cell = row.getCell(cIdx)
                            if (cell == null) {
                                rowCells.add("")
                                continue
                            }
                            if (cell.cellType == CellType.FORMULA) {
                                totalFormulas++
                            }
                            val rawText = formatCellToExactString(cell, formatter)
                            val maybeAmount = tryParseStandaloneKoreanAmount(rawText)
                            if (maybeAmount != null) {
                                extractedAmounts.add(maybeAmount)
                            }
                            val isPureNumericOrBool = cell.cellType == CellType.NUMERIC ||
                                cell.cellType == CellType.BOOLEAN ||
                                (cell.cellType == CellType.FORMULA &&
                                    (cell.cachedFormulaResultType == CellType.NUMERIC || cell.cachedFormulaResultType == CellType.BOOLEAN))
                            if (isPureNumericOrBool) {
                                rowCells.add(rawText)
                            } else {
                                val sanitized = CsvSecuritySanitizer.neutralizeCell(rawText, limits.maxCellChars)
                                if (sanitized.wasNeutralized) neutralizedCount++
                                rowCells.add(sanitized.sanitized)
                            }
                        }
                        sheetRows.add(rowCells)
                    }
                    sanitizedRowsBySheet[name] = sheetRows
                }

                XlsBiff8Inspection(
                    docId = docId,
                    sheetNames = sheetNames,
                    sheetCount = sheetNames.size,
                    rowCountTotal = totalRows,
                    formulaCount = totalFormulas,
                    mergedRangeCount = totalMerged,
                    trailingSpaceSheetNames = sheetNames.filter { it != it.trim() },
                    hasMacros = hasMacros,
                    formulaInjectionNeutralizedCount = neutralizedCount,
                    extractedKoreanAmountsKrw = extractedAmounts,
                    sanitizedRowsBySheet = sanitizedRowsBySheet,
                    rawBiff8Scan = rawScan,
                )
            }
        } catch (ex: Layer0Error) {
            throw ex
        } catch (ex: Exception) {
            throw Layer0Error(
                "ERR_XLS_PARSE_FAILED",
                "Corrupted BIFF8 workbook structure in '$docId': ${ex.javaClass.simpleName}: ${ex.message}",
            )
        }
    }

    private fun tryParseStandaloneKoreanAmount(raw: String): Long? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        val hasKoreanAmountMarker = trimmed.contains('△') || trimmed.contains('▲') ||
            trimmed.contains('▽') || trimmed.contains('▼') ||
            trimmed.contains('₩') || trimmed.endsWith("원")
        if (!hasKoreanAmountMarker) return null
        return runCatching { KoreanAmountParser.parseKoreanAmountMinor(trimmed) }.getOrElse { null }
    }

    /**
     * Deterministic builder creating a real BIFF8 `.xls` workbook with Korean Hangul,
     * trailing-space sheet names, `△`/`▲` negative cells, formulas, merged ranges, and optional
     * hostile CSV-formula strings or cached formula string results.
     */
    fun buildSyntheticBiff8Xls(
        outFile: File,
        sheetName: String = "매입전표 ",
        rows: List<List<String>>,
        includeFormula: Boolean = true,
        includeMerge: Boolean = true,
        formulaExpression: String = "LEN(A1)",
        cachedFormulaStringValue: String? = null,
    ): File {
        outFile.parentFile?.mkdirs()
        HSSFWorkbook().use { wb ->
            val sheet = wb.createSheet(sheetName)
            for ((rIdx, rVals) in rows.withIndex()) {
                val row = sheet.createRow(rIdx)
                for ((cIdx, v) in rVals.withIndex()) {
                    row.createCell(cIdx).setCellValue(v)
                }
            }
            if (includeFormula) {
                val fRow = sheet.createRow(rows.size + 1)
                fRow.createCell(0).setCellValue("합계검증")
                val fCell = fRow.createCell(1)
                fCell.cellFormula = formulaExpression
                if (cachedFormulaStringValue != null) {
                    fCell.setCellValue(cachedFormulaStringValue)
                }
            }
            if (includeMerge) {
                sheet.addMergedRegion(CellRangeAddress(rows.size + 2, rows.size + 2, 0, 2))
            }
            FileOutputStream(outFile).use { fos -> wb.write(fos) }
        }
        return outFile
    }
}
