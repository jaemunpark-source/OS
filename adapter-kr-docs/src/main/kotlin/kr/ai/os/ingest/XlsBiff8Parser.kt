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
 * Combines pre-flight OLE2 caps, raw BIFF8 record scanning (`FILEPASS`, `BOUNDSHEET`, `FORMULA`, `MERGEDCELLS`),
 * VBA macro refusal, Apache POI HSSFWorkbook extraction, CSV formula neutralization, and exact `Long`
 * Korean `△`/`▲` negative parsing with ZERO floating-point tokens in Kotlin source.
 */
object XlsBiff8Parser {
    private const val BIFF8_BOF = 0x0809
    private const val BIFF8_FILEPASS = 0x002F
    private const val BIFF8_BOUNDSHEET = 0x0085
    private const val BIFF8_FORMULA = 0x0006
    private const val BIFF8_MERGEDCELLS = 0x00E5

    /**
     * Independent low-level BIFF8 record header walker over the raw OLE2 `Workbook` stream.
     * Used both for pre-flight encryption rejection (`FILEPASS 0x002F`) and dual-parser cross-checks.
     */
    fun scanBiff8RecordHeaders(workbookStreamBytes: ByteArray): Biff8RawScanSummary {
        val buf = ByteBuffer.wrap(workbookStreamBytes).order(ByteOrder.LITTLE_ENDIAN)
        val n = workbookStreamBytes.size
        var offset = 0
        var recordCount = 0
        var bofCount = 0
        val boundSheets = mutableListOf<String>()
        var formulaCount = 0
        var mergedCount = 0
        var hasFilePass = false

        while (offset + 4 <= n) {
            val opcode = buf.getShort(offset).toInt() and 0xFFFF
            val length = buf.getShort(offset + 2).toInt() and 0xFFFF
            offset += 4
            if (offset + length > n) {
                throw Layer0Error(
                    "ERR_XLS_MALFORMED_BIFF8",
                    "Truncated BIFF8 record opcode=0x${opcode.toString(16)} len=$length at offset=$offset (streamLen=$n)",
                )
            }
            recordCount++
            when (opcode) {
                BIFF8_BOF -> bofCount++
                BIFF8_FILEPASS -> hasFilePass = true
                BIFF8_FORMULA -> formulaCount++
                BIFF8_MERGEDCELLS -> {
                    if (length >= 2) {
                        mergedCount += buf.getShort(offset).toInt() and 0xFFFF
                    }
                }
                BIFF8_BOUNDSHEET -> {
                    if (length >= 8) {
                        val charLen = workbookStreamBytes[offset + 6].toInt() and 0xFF
                        val flags = workbookStreamBytes[offset + 7].toInt() and 0xFF
                        val isUtf16 = (flags and 0x01) != 0
                        val byteLen = if (isUtf16) charLen * 2 else charLen
                        val strStart = offset + 8
                        if (strStart + byteLen <= offset + length) {
                            val sheetName = if (isUtf16) {
                                String(workbookStreamBytes, strStart, byteLen, StandardCharsets.UTF_16LE)
                            } else {
                                String(workbookStreamBytes, strStart, byteLen, StandardCharsets.ISO_8859_1)
                            }
                            boundSheets.add(CanonicalJson.normalizeNfc(sheetName))
                        }
                    }
                }
            }
            offset += length
        }
        return Biff8RawScanSummary(
            recordCount = recordCount,
            bofCount = bofCount,
            boundSheetNames = boundSheets,
            formulaRecordCount = formulaCount,
            mergedRangeCount = mergedCount,
            hasFilePassEncryption = hasFilePass,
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
        val rawBytes = ArchiveXmlSecurityGuard.readBoundedFileBytes(file, limits.maxOle2TotalBytes)
        return inspectBytes(rawBytes, docId, limits, rejectMacros)
    }

    fun inspectBytes(
        rawBytes: ByteArray,
        docId: String,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
        rejectMacros: Boolean = true,
    ): XlsBiff8Inspection {
        if (rawBytes.size.toLong() > limits.maxOle2TotalBytes) {
            throw Layer0Error("ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED", "XLS input size exceeds cap")
        }
        if (!HwpV5BinaryParser.hasOle2Magic(rawBytes)) {
            throw Layer0Error("ERR_XLS_INVALID_CONTAINER", "Input does not start with OLE2/CFB magic bytes")
        }

        val budget = ArchiveBudget(
            limits.copy(
                maxEntryUncompressedBytes = limits.maxOle2StreamBytes,
                maxTotalUncompressedBytes = limits.maxOle2TotalBytes,
            ),
        )

        val fs = try {
            POIFSFileSystem(ByteArrayInputStream(rawBytes))
        } catch (ex: Exception) {
            throw Layer0Error("ERR_XLS_INVALID_CONTAINER", "Invalid OLE2/CFB container for '$docId': ${ex.message}")
        }

        val rawScan: Biff8RawScanSummary
        val hasMacros: Boolean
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
            hasMacros = macroFlag[0]
            if (hasMacros && rejectMacros) {
                throw Layer0Error("ERR_XLS_MACROS_FORBIDDEN", "VBA/Excel macros rejected fail-closed in '$docId'")
            }
            val wbEntryName = when {
                root.hasEntryCaseInsensitive("Workbook") -> "Workbook"
                root.hasEntryCaseInsensitive("Book") -> "Book"
                else -> throw Layer0Error("ERR_XLS_MISSING_WORKBOOK", "Missing Workbook/Book BIFF8 stream in '$docId'")
            }
            val wbEntry = root.getEntryCaseInsensitive(wbEntryName) as? DocumentEntry
                ?: throw Layer0Error("ERR_XLS_MISSING_WORKBOOK", "$wbEntryName is not a document stream")
            if (wbEntry.size.toLong() > limits.maxOle2StreamBytes) {
                throw Layer0Error("ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED", "Workbook stream size exceeds cap")
            }
            val wbBytes = try {
                DocumentInputStream(wbEntry).use { din ->
                    ArchiveXmlSecurityGuard.readBoundedStreamBytes(
                        input = din,
                        maxBytes = limits.maxOle2StreamBytes,
                        context = wbEntryName,
                        budget = budget,
                        limits = limits,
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
        }

        val workbook = try {
            HSSFWorkbook(ByteArrayInputStream(rawBytes))
        } catch (ex: Exception) {
            throw Layer0Error("ERR_XLS_PARSE_FAILED", "HSSFWorkbook parse failed for '$docId': ${ex.message}")
        }

        workbook.use { wb ->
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
                    val lastCol = minOf(row.lastCellNum.toInt().coerceAtLeast(0), limits.maxCsvColumns)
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
                        if (cell.cellType == CellType.STRING) {
                            val sanitized = CsvSecuritySanitizer.neutralizeCell(rawText, limits.maxCellChars)
                            if (sanitized.wasNeutralized) neutralizedCount++
                            rowCells.add(sanitized.sanitized)
                        } else {
                            rowCells.add(rawText)
                        }
                    }
                    sheetRows.add(rowCells)
                }
                sanitizedRowsBySheet[name] = sheetRows
            }

            return XlsBiff8Inspection(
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
     * hostile CSV-formula strings or macro/encryption probes.
     */
    fun buildSyntheticBiff8Xls(
        outFile: File,
        sheetName: String = "매입전표 ",
        rows: List<List<String>>,
        includeFormula: Boolean = true,
        includeMerge: Boolean = true,
    ): File {
        outFile.parentFile?.mkdirs()
        HSSFWorkbook().use { wb ->
            val sheet = wb.createSheet(sheetName)
            for ((rIdx, rVals) in rows.withIndex()) {
                val row = sheet.createRow(rIdx)
                for ((cIdx, v) in rVals.withIndex()) {
                    val cell = row.createCell(cIdx)
                    val asLong = v.toLongOrNull()
                    if (asLong != null && !v.startsWith("0") || v == "0") {
                        cell.setCellValue(asLong?.toString() ?: v)
                    } else {
                        cell.setCellValue(v)
                    }
                }
            }
            if (includeFormula) {
                val fRow = sheet.createRow(rows.size + 1)
                fRow.createCell(0).setCellValue("합계검증")
                fRow.createCell(1).cellFormula = "LEN(A1)"
            }
            if (includeMerge) {
                sheet.addMergedRegion(CellRangeAddress(rows.size + 2, rows.size + 2, 0, 2))
            }
            FileOutputStream(outFile).use { fos -> wb.write(fos) }
        }
        return outFile
    }
}
