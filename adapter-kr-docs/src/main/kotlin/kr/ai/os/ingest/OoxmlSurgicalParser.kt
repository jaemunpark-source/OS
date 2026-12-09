package kr.ai.os.ingest

import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.Layer0Error
import org.w3c.dom.Document
import org.w3c.dom.Element
import org.w3c.dom.Node
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.security.MessageDigest
import java.util.TreeMap
import java.util.concurrent.TimeUnit
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import org.xml.sax.SAXException

data class OoxmlInspection(
    val docId: String,
    val sheetNames: List<String>,
    val sheetCount: Int,
    val formulaCount: Int,
    val cachedFormulaValueCount: Int,
    val formulasBySheet: Map<String, Map<String, String>>,
    val mergedRangeCount: Int,
    val hasNumberStringFormula: Boolean,
    val trailingSpaceSheetNames: List<String>,
    val drawingEntryCrcs: Map<String, Long>,
    val relsTargets: Map<String, List<String>>,
    val xmlEntriesChecked: Int,
    val badXmlEntries: List<String>,
    val containsTextSample: String,
    val nonEmptyCellCountBySheet: Map<String, Int> = emptyMap(),
    val cellValueDigestBySheet: Map<String, String> = emptyMap(),
)

data class OoxmlRoundTripReport(
    val docId: String,
    val outputPath: String,
    val editedSheetName: String,
    val editedCellCoord: String,
    val markerFoundAfterReload: Boolean,
    val sheetsIntact: Boolean,
    val formulasBefore: Int,
    val formulasAfter: Int,
    val brokenFormulasCount: Int,
    val cachedValuesBefore: Int,
    val cachedValuesAfter: Int,
    val mergedBefore: Int,
    val mergedAfter: Int,
    val drawingsAndRelsByteIdentical: Boolean,
    val relativeDrawingRelsPreserved: Boolean,
    val zipXmlOk: Boolean,
    val quickLookOk: Boolean?,
    val quickLookDetail: String,
    val passed: Boolean,
)

data class DocxInspection(
    val docId: String,
    val documentPath: String,
    val paragraphs: List<String>,
    val tables: List<List<List<String>>>,
    val sanitizedTables: List<List<List<String>>>,
    val formulaInjectionNeutralizedCount: Int,
    val extractedText: String,
    val extractedAmountsKrw: List<Long>,
    val xmlEntriesChecked: Int,
    val relsTargets: Map<String, List<String>>,
    val contentSha256: String,
)

object OoxmlSurgicalParser {
    private const val SPREADSHEET_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    private const val WORDPROCESSING_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    private const val REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    private val DECIMAL_TEXT_RX = Regex("""^([+-]?)(\d+)(?:\.(\d+))?$""")
    private val DOCX_KOREAN_AMOUNT_RX = Regex(
        """(?:[△▲▽▼+\-−－][ \t]*+(?:₩[ \t]*+)?|₩[ \t]*+)?\d{1,3}(?:,\d{3})+(?:[ \t]*+원)?""",
    )
    private val DOCX_SKIPPED_SUBTREES = setOf("del", "instrText", "moveFrom", "pPr", "rPr", "tblPr", "tblGrid", "tcPr", "trPr")

    /**
     * Pure integer/string numeric canonicalizer (zero floating-point types) aligning raw OOXML
     * `<v>` decimal strings (`100.00`, `14.80`, `-0.0`) with POI `NumberToTextConverter` output.
     */
    internal fun normalizeXlsxNumericText(raw: String): String {
        val s = CanonicalJson.normalizeNfc(raw).trim()
        val m = DECIMAL_TEXT_RX.matchEntire(s) ?: return s
        val sign = if (m.groupValues[1] == "-") "-" else ""
        val intPart = m.groupValues[2].trimStart('0').ifEmpty { "0" }
        val fracPart = m.groupValues[3].trimEnd('0')
        val combined = if (fracPart.isEmpty()) intPart else "$intPart.$fracPart"
        return if (combined == "0") "0" else "$sign$combined"
    }

    internal fun sha256CellMapDigest(cellsByCoord: Map<String, String>): String {
        val sorted = TreeMap(cellsByCoord)
        val canonical = sorted.entries.joinToString("\n") { (k, v) -> "$k=$v" }
        val digest = MessageDigest.getInstance("SHA-256").digest(canonical.toByteArray(StandardCharsets.UTF_8))
        return digest.joinToString("") { b -> "%02x".format(b.toInt() and 0xFF) }
    }

    private fun extractInlineStringText(isEl: Element): String {
        val sb = StringBuilder()
        var ch = isEl.firstChild
        while (ch != null) {
            if (ch.nodeType == Node.ELEMENT_NODE) {
                when (ch.localName) {
                    "t" -> sb.append(ch.textContent.orEmpty())
                    "r" -> {
                        var rch = ch.firstChild
                        while (rch != null) {
                            if (rch.nodeType == Node.ELEMENT_NODE && rch.localName == "t") {
                                sb.append(rch.textContent.orEmpty())
                            }
                            rch = rch.nextSibling
                        }
                    }
                }
            }
            ch = ch.nextSibling
        }
        return CanonicalJson.normalizeNfc(sb.toString())
    }

    private fun parseXml(
        bytes: ByteArray,
        entryName: String,
        limits: ArchiveSecurityLimits,
    ): Document = ArchiveXmlSecurityGuard.parseXmlStrict(bytes, entryName, limits)

    private fun serializeXml(doc: Document): ByteArray =
        ArchiveXmlSecurityGuard.serializeXmlHardened(doc)

    private fun readEntryBytes(zf: ZipFile, name: String, budget: ArchiveBudget): ByteArray {
        val entry = zf.getEntry(name)
            ?: throw Layer0Error("ERR_OOXML_MISSING_ENTRY", "Missing required OOXML entry '$name'")
        return ArchiveXmlSecurityGuard.readBoundedZipEntryBytes(zf, entry, budget)
    }

    private fun resolveWorkbookSheets(zf: ZipFile, budget: ArchiveBudget): List<Pair<String, String>> {
        val wbDoc = parseXml(readEntryBytes(zf, "xl/workbook.xml", budget), "xl/workbook.xml", budget.limits)
        val relsDoc = parseXml(readEntryBytes(zf, "xl/_rels/workbook.xml.rels", budget), "xl/_rels/workbook.xml.rels", budget.limits)
        val relMap = linkedMapOf<String, String>()
        val relNodes = relsDoc.getElementsByTagNameNS("*", "Relationship")
        for (i in 0 until relNodes.length) {
            val el = relNodes.item(i) as Element
            val id = el.getAttribute("Id")
            val rawTarget = el.getAttribute("Target")
            if (el.getAttribute("TargetMode").trim().equals("External", ignoreCase = true)) {
                ArchiveXmlSecurityGuard.validateExternalRelationshipTarget(rawTarget)
                continue
            }
            relMap[id] = ArchiveXmlSecurityGuard.resolveContainedArchiveRelativeTarget("xl", rawTarget)
        }
        val sheets = mutableListOf<Pair<String, String>>()
        val sheetNodes = wbDoc.getElementsByTagNameNS("*", "sheet")
        for (i in 0 until sheetNodes.length) {
            val el = sheetNodes.item(i) as Element
            val name = el.getAttribute("name")
            val rId = el.getAttributeNS(REL_NS, "id").ifEmpty { el.getAttribute("r:id") }
            val path = relMap[rId] ?: continue
            sheets.add(name to path)
        }
        return sheets
    }

    private fun readSharedStrings(zf: ZipFile, budget: ArchiveBudget): List<String> {
        val entry = zf.getEntry("xl/sharedStrings.xml") ?: return emptyList()
        val doc = parseXml(
            ArchiveXmlSecurityGuard.readBoundedZipEntryBytes(zf, entry, budget),
            "xl/sharedStrings.xml",
            budget.limits,
        )
        val siNodes = doc.getElementsByTagNameNS("*", "si")
        val out = ArrayList<String>(siNodes.length)
        for (i in 0 until siNodes.length) {
            val si = siNodes.item(i) as Element
            val tNodes = si.getElementsByTagNameNS("*", "t")
            val sb = StringBuilder()
            for (j in 0 until tNodes.length) {
                sb.append(tNodes.item(j).textContent ?: "")
            }
            out.add(CanonicalJson.normalizeNfc(sb.toString()))
        }
        return out
    }

    fun inspect(
        file: File,
        docId: String,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): OoxmlInspection {
        ArchiveXmlSecurityGuard.validateZipArchive(file, limits)
        val budget = ArchiveBudget(limits)
        ZipFile(file).use { zf ->
            val badXml = mutableListOf<String>()
            var xmlChecked = 0
            val drawingCrcs = linkedMapOf<String, Long>()
            val relsTargets = linkedMapOf<String, List<String>>()

            val entries = zf.entries()
            while (entries.hasMoreElements()) {
                val e = entries.nextElement()
                val name = ArchiveXmlSecurityGuard.validateZipEntryPath(e.name)
                val lower = name.lowercase()
                if (name.startsWith("xl/drawings/") || name.startsWith("xl/media/") || name.endsWith(".rels")) {
                    drawingCrcs[name] = e.crc
                }
                if (!e.isDirectory && (lower.endsWith(".xml") || lower.endsWith(".rels") || lower.endsWith(".vml"))) {
                    xmlChecked++
                    try {
                        val xmlBytes = ArchiveXmlSecurityGuard.readBoundedZipEntryBytes(zf, e, budget)
                        val doc = parseXml(xmlBytes, name, limits)
                        if (lower.endsWith(".rels")) {
                            val rNodes = doc.getElementsByTagNameNS("*", "Relationship")
                            val targets = mutableListOf<String>()
                            val relBaseDir = name.substringBefore("/_rels/", missingDelimiterValue = "")
                            for (i in 0 until rNodes.length) {
                                val el = rNodes.item(i) as Element
                                val target = el.getAttribute("Target")
                                val targetMode = el.getAttribute("TargetMode").trim()
                                if (targetMode.equals("External", ignoreCase = true)) {
                                    ArchiveXmlSecurityGuard.validateExternalRelationshipTarget(target)
                                } else if (target.isNotBlank()) {
                                    ArchiveXmlSecurityGuard.resolveContainedArchiveRelativeTarget(relBaseDir, target)
                                }
                                targets.add(target)
                            }
                            relsTargets[name] = targets
                        }
                    } catch (ex: Layer0Error) {
                        throw ex
                    } catch (ex: Exception) {
                        badXml.add("$name: ${ex.message}")
                    }
                }
            }

            val parseBudget = ArchiveBudget(limits)
            val sharedStrings = readSharedStrings(zf, parseBudget)
            val sheets = resolveWorkbookSheets(zf, parseBudget)
            val sheetNames = sheets.map { it.first }
            val formulasBySheet = linkedMapOf<String, Map<String, String>>()
            val nonEmptyCellCountBySheet = linkedMapOf<String, Int>()
            val cellValueDigestBySheet = linkedMapOf<String, String>()
            var totalFormulas = 0
            var cachedValues = 0
            var totalMerged = 0
            var hasNumberString = false
            val textSample = StringBuilder()

            for ((sheetName, sheetPath) in sheets) {
                val normSheetName = CanonicalJson.normalizeNfc(sheetName)
                val entry = zf.getEntry(sheetPath) ?: continue
                val doc = parseXml(
                    ArchiveXmlSecurityGuard.readBoundedZipEntryBytes(zf, entry, parseBudget),
                    sheetPath,
                    limits,
                )
                val sheetFormulas = linkedMapOf<String, String>()
                val sheetCellValues = TreeMap<String, String>()
                val cells = doc.getElementsByTagNameNS("*", "c")
                for (i in 0 until cells.length) {
                    val c = cells.item(i) as Element
                    val coord = c.getAttribute("r")
                    val type = c.getAttribute("t")
                    var fEl: Element? = null
                    var vEl: Element? = null
                    var isEl: Element? = null
                    var child = c.firstChild
                    while (child != null) {
                        if (child.nodeType == Node.ELEMENT_NODE) {
                            when (child.localName) {
                                "f" -> fEl = child as Element
                                "v" -> vEl = child as Element
                                "is" -> isEl = child as Element
                            }
                        }
                        child = child.nextSibling
                    }
                    if (fEl != null) {
                        val fText = fEl.textContent?.trim() ?: ""
                        val sharedIdx = fEl.getAttribute("si")
                        val sig = if (fText.isNotEmpty()) fText else "SHARED:$sharedIdx"
                        sheetFormulas[coord] = sig
                        totalFormulas++
                        if (fText.uppercase().contains("NUMBERSTRING")) hasNumberString = true
                        if (vEl != null && !vEl.textContent.isNullOrBlank()) cachedValues++
                    }
                    val normalizedVal = when {
                        type == "s" && vEl != null -> vEl.textContent?.trim()?.toIntOrNull()?.let { sharedStrings.getOrNull(it) }.orEmpty()
                        type == "inlineStr" && isEl != null -> extractInlineStringText(isEl)
                        type == "str" && vEl != null -> CanonicalJson.normalizeNfc(vEl.textContent.orEmpty())
                        type == "b" && vEl != null -> when (vEl.textContent?.trim()) {
                            "1", "true", "TRUE" -> "true"
                            "0", "false", "FALSE" -> "false"
                            else -> CanonicalJson.normalizeNfc(vEl.textContent.orEmpty())
                        }
                        type == "e" && vEl != null -> CanonicalJson.normalizeNfc(vEl.textContent.orEmpty())
                        vEl != null -> normalizeXlsxNumericText(vEl.textContent.orEmpty())
                        else -> ""
                    }.trim()
                    if (normalizedVal.isNotEmpty()) {
                        val coordKey = coord.ifBlank { "IDX_$i" }.uppercase()
                        sheetCellValues[coordKey] = normalizedVal
                    }
                    if (textSample.length < 600 && normalizedVal.isNotEmpty()) {
                        if (textSample.isNotEmpty()) textSample.append(" | ")
                        textSample.append(normalizedVal)
                    }
                }
                formulasBySheet[sheetName] = sheetFormulas
                nonEmptyCellCountBySheet[normSheetName] = sheetCellValues.size
                cellValueDigestBySheet[normSheetName] = sha256CellMapDigest(sheetCellValues)
                totalMerged += doc.getElementsByTagNameNS("*", "mergeCell").length
            }

            return OoxmlInspection(
                docId = docId,
                sheetNames = sheetNames,
                sheetCount = sheetNames.size,
                formulaCount = totalFormulas,
                cachedFormulaValueCount = cachedValues,
                formulasBySheet = formulasBySheet,
                mergedRangeCount = totalMerged,
                hasNumberStringFormula = hasNumberString,
                trailingSpaceSheetNames = sheetNames.filter { it != it.trim() },
                drawingEntryCrcs = drawingCrcs,
                relsTargets = relsTargets,
                xmlEntriesChecked = xmlChecked,
                badXmlEntries = badXml,
                containsTextSample = textSample.toString().take(400),
                nonEmptyCellCountBySheet = nonEmptyCellCountBySheet,
                cellValueDigestBySheet = cellValueDigestBySheet,
            )
        }
    }

    /**
     * Surgical OOXML edit modifying one inlineStr cell in the target worksheet XML while copying
     * drawings, embedded media, `.rels`, and untouched formula/cached-value XML byte-for-byte
     * under bounded streaming caps.
     */
    fun surgicalRoundTrip(
        inputFile: File,
        outputFile: File,
        docId: String,
        marker: String,
        runQuickLookCheck: Boolean = false,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): OoxmlRoundTripReport {
        val before = inspect(inputFile, docId, limits)
        outputFile.parentFile?.mkdirs()

        var targetSheetName = ""
        var targetSheetPath = ""
        var targetCoord = ""

        ZipFile(inputFile).use { zin ->
            val editBudget = ArchiveBudget(limits)
            val sheets = resolveWorkbookSheets(zin, editBudget)
            require(sheets.isNotEmpty()) { "No worksheets resolved in ${inputFile.name}" }
            val chosen = sheets.first()
            targetSheetName = chosen.first
            targetSheetPath = chosen.second

            val wsDoc = parseXml(readEntryBytes(zin, targetSheetPath, editBudget), targetSheetPath, limits)
            val sheetData = wsDoc.getElementsByTagNameNS("*", "sheetData").item(0) as Element
            val rows = sheetData.getElementsByTagNameNS("*", "row")
            var maxRowNum = 0
            for (i in 0 until rows.length) {
                val rNum = (rows.item(i) as Element).getAttribute("r").toIntOrNull() ?: 0
                if (rNum > maxRowNum) maxRowNum = rNum
            }
            val newRowNum = maxRowNum + 2
            targetCoord = "A$newRowNum"
            val nsUri = sheetData.namespaceURI ?: SPREADSHEET_NS
            val rowEl = wsDoc.createElementNS(nsUri, "row").apply {
                setAttribute("r", newRowNum.toString())
            }
            val cellEl = wsDoc.createElementNS(nsUri, "c").apply {
                setAttribute("r", targetCoord)
                setAttribute("t", "inlineStr")
            }
            val isEl = wsDoc.createElementNS(nsUri, "is")
            val tEl = wsDoc.createElementNS(nsUri, "t").apply {
                textContent = CanonicalJson.normalizeNfc(marker)
            }
            isEl.appendChild(tEl)
            cellEl.appendChild(isEl)
            rowEl.appendChild(cellEl)
            sheetData.appendChild(rowEl)

            val modifiedSheetBytes = serializeXml(wsDoc)
            val copyBudget = ArchiveBudget(limits)

            ZipOutputStream(FileOutputStream(outputFile)).use { zout ->
                val entries = zin.entries()
                while (entries.hasMoreElements()) {
                    val e = entries.nextElement()
                    val safeName = ArchiveXmlSecurityGuard.validateZipEntryPath(e.name)
                    copyBudget.recordEntry(safeName)
                    val outEntry = ZipEntry(safeName)
                    outEntry.time = e.time
                    zout.putNextEntry(outEntry)
                    if (safeName == targetSheetPath) {
                        copyBudget.recordBytes(modifiedSheetBytes.size.toLong(), safeName)
                        zout.write(modifiedSheetBytes)
                    } else if (!e.isDirectory) {
                        ArchiveXmlSecurityGuard.copyBoundedZipEntry(zin, e, zout, copyBudget)
                    }
                    zout.closeEntry()
                }
            }
        }

        val after = inspect(outputFile, docId, limits)
        val markerFound = ZipFile(outputFile).use { zf ->
            val verifyBudget = ArchiveBudget(limits)
            String(readEntryBytes(zf, targetSheetPath, verifyBudget), StandardCharsets.UTF_8)
                .contains(CanonicalJson.normalizeNfc(marker))
        }

        var brokenFormulas = 0
        for ((sName, beforeMap) in before.formulasBySheet) {
            val afterMap = after.formulasBySheet[sName] ?: emptyMap()
            for ((coord, fSig) in beforeMap) {
                if (afterMap[coord] != fSig) brokenFormulas++
            }
        }

        val drawingsIdentical = before.drawingEntryCrcs == after.drawingEntryCrcs
        val hasRelativeDrawingRels = if (before.relsTargets.values.flatten().any { it.contains("drawings/") }) {
            after.relsTargets.values.flatten().any { it.startsWith("../drawings/") } &&
                after.relsTargets.values.flatten().none { it.startsWith("/xl/drawings/") }
        } else {
            true
        }

        var qlOk: Boolean? = null
        var qlDetail = "skipped"
        if (runQuickLookCheck && System.getProperty("os.name").lowercase().contains("mac")) {
            val tmpDir = File(outputFile.parentFile, "ql_$docId").apply { mkdirs() }
            val pb = ProcessBuilder("qlmanage", "-t", "-s", "800", "-o", tmpDir.absolutePath, outputFile.absolutePath)
            pb.redirectErrorStream(true)
            val proc = pb.start()
            val finished = proc.waitFor(10, TimeUnit.SECONDS)
            if (!finished) {
                proc.destroyForcibly()
                qlOk = false
                qlDetail = "qlmanage timed out (>10s)"
            } else {
                val png = File(tmpDir, "${outputFile.name}.png")
                qlOk = proc.exitValue() == 0 && png.exists() && png.length() > 1000
                qlDetail = "exit=${proc.exitValue()} png_bytes=${if (png.exists()) png.length() else 0}"
            }
        }

        val sheetsIntact = before.sheetNames == after.sheetNames
        val zipXmlOk = after.badXmlEntries.isEmpty()
        val passed = markerFound &&
            sheetsIntact &&
            brokenFormulas == 0 &&
            before.formulaCount == after.formulaCount &&
            before.cachedFormulaValueCount == after.cachedFormulaValueCount &&
            before.mergedRangeCount == after.mergedRangeCount &&
            drawingsIdentical &&
            hasRelativeDrawingRels &&
            zipXmlOk &&
            (qlOk != false)

        return OoxmlRoundTripReport(
            docId = docId,
            outputPath = outputFile.absolutePath,
            editedSheetName = targetSheetName,
            editedCellCoord = targetCoord,
            markerFoundAfterReload = markerFound,
            sheetsIntact = sheetsIntact,
            formulasBefore = before.formulaCount,
            formulasAfter = after.formulaCount,
            brokenFormulasCount = brokenFormulas,
            cachedValuesBefore = before.cachedFormulaValueCount,
            cachedValuesAfter = after.cachedFormulaValueCount,
            mergedBefore = before.mergedRangeCount,
            mergedAfter = after.mergedRangeCount,
            drawingsAndRelsByteIdentical = drawingsIdentical,
            relativeDrawingRelsPreserved = hasRelativeDrawingRels,
            zipXmlOk = zipXmlOk,
            quickLookOk = qlOk,
            quickLookDetail = qlDetail,
            passed = passed,
        )
    }

    private fun extractWordParagraphText(pEl: Element, maxChars: Int): String {
        val sb = StringBuilder()
        fun walk(node: Node) {
            var ch = node.firstChild
            while (ch != null) {
                if (ch.nodeType == Node.ELEMENT_NODE) {
                    val local = ch.localName
                    if (local !in DOCX_SKIPPED_SUBTREES) {
                        when (local) {
                            "t" -> {
                                val text = ch.textContent.orEmpty()
                                if (sb.length + text.length > maxChars) {
                                    throw Layer0Error(
                                        "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                                        "DOCX paragraph length exceeded maxCellChars=$maxChars",
                                    )
                                }
                                sb.append(text)
                            }
                            "tab" -> {
                                if (sb.length + 1 > maxChars) {
                                    throw Layer0Error(
                                        "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                                        "DOCX paragraph length exceeded maxCellChars=$maxChars",
                                    )
                                }
                                sb.append('\t')
                            }
                            "br", "cr" -> {
                                if (sb.length + 1 > maxChars) {
                                    throw Layer0Error(
                                        "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                                        "DOCX paragraph length exceeded maxCellChars=$maxChars",
                                    )
                                }
                                sb.append('\n')
                            }
                            else -> walk(ch)
                        }
                    }
                }
                ch = ch.nextSibling
            }
        }
        walk(pEl)
        return CanonicalJson.normalizeNfc(sb.toString()).trim()
    }

    private fun extractWordTable(
        tblEl: Element,
        limits: ArchiveSecurityLimits,
        runningRowCount: IntArray,
    ): List<List<String>> {
        val rows = mutableListOf<List<String>>()
        fun collectRows(parent: Node) {
            var ch = parent.firstChild
            while (ch != null) {
                if (ch.nodeType == Node.ELEMENT_NODE) {
                    when (ch.localName) {
                        "tr" -> {
                            runningRowCount[0]++
                            if (runningRowCount[0] > limits.maxCsvRows) {
                                throw Layer0Error(
                                    "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                                    "DOCX table row count exceeded maxCsvRows=${limits.maxCsvRows}",
                                )
                            }
                            val rowCells = mutableListOf<String>()
                            var tcNode = ch.firstChild
                            while (tcNode != null) {
                                if (tcNode.nodeType == Node.ELEMENT_NODE && tcNode.localName == "tc") {
                                    if (rowCells.size >= limits.maxCsvColumns) {
                                        throw Layer0Error(
                                            "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                                            "DOCX table column count exceeded maxCsvColumns=${limits.maxCsvColumns}",
                                        )
                                    }
                                    val cellLines = mutableListOf<String>()
                                    var tcChild = tcNode.firstChild
                                    while (tcChild != null) {
                                        if (tcChild.nodeType == Node.ELEMENT_NODE && tcChild.localName == "p") {
                                            val line = extractWordParagraphText(tcChild as Element, limits.maxCellChars)
                                            if (line.isNotEmpty()) cellLines.add(line)
                                        }
                                        tcChild = tcChild.nextSibling
                                    }
                                    rowCells.add(CanonicalJson.normalizeNfc(cellLines.joinToString("\n")))
                                }
                                tcNode = tcNode.nextSibling
                            }
                            rows.add(rowCells)
                        }
                        "sdt", "sdtContent" -> collectRows(ch)
                    }
                }
                ch = ch.nextSibling
            }
        }
        collectRows(tblEl)
        return rows
    }

    private fun sha256Text(text: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(text.toByteArray(StandardCharsets.UTF_8))
        return digest.joinToString("") { b -> "%02x".format(b.toInt() and 0xFF) }
    }

    /**
     * Deterministic fail-closed OOXML WordprocessingML (`.docx`) parser sharing the
     * `ArchiveXmlSecurityGuard` firewall (Zip-Slip, symlinks, zip bombs, XXE/DOCTYPE, XML depth,
     * `.rels` external allowlist, macro refusal) with NFC Korean paragraph/table extraction and zero floats.
     */
    fun inspectDocx(
        file: File,
        docId: String,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): DocxInspection {
        try {
            ArchiveXmlSecurityGuard.validateZipArchive(file, limits)
        } catch (ex: Layer0Error) {
            throw ex
        } catch (ex: Exception) {
            throw Layer0Error("ERR_DOCX_INVALID_CONTAINER", "Invalid ZIP/DOCX container for '$docId': ${ex.message}")
        }

        val budget = ArchiveBudget(limits)
        val zf = try {
            ZipFile(file)
        } catch (ex: IOException) {
            throw Layer0Error("ERR_DOCX_INVALID_CONTAINER", "Unable to open DOCX ZIP '$docId': ${ex.message}")
        }

        zf.use { zip ->
            var xmlChecked = 0
            val relsTargets = linkedMapOf<String, List<String>>()
            var resolvedDocumentPath: String? = null

            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val e = entries.nextElement()
                val name = ArchiveXmlSecurityGuard.validateZipEntryPath(e.name)
                val lower = name.lowercase()
                if (lower == "word/vbaproject.bin" || lower.endsWith("/vbaproject.bin") ||
                    lower == "word/vbadata.xml" || lower.endsWith("/vbadata.xml")
                ) {
                    throw Layer0Error("ERR_DOCX_MACROS_FORBIDDEN", "Macro-enabled DOCX part rejected fail-closed: '$name'")
                }
                if (e.isDirectory) continue
                val bytes = ArchiveXmlSecurityGuard.readBoundedZipEntryBytes(zip, e, budget)
                val isXml = lower.endsWith(".xml") || lower.endsWith(".rels") ||
                    lower.endsWith(".vml") || lower.endsWith(".svg") ||
                    ArchiveXmlSecurityGuard.looksLikeXmlPayload(bytes)
                if (isXml) {
                    xmlChecked++
                    val doc = try {
                        parseXml(bytes, name, limits)
                    } catch (ex: Layer0Error) {
                        throw ex
                    } catch (ex: SAXException) {
                        throw Layer0Error("ERR_DOCX_MALFORMED_XML", "Malformed XML in '$name': ${ex.message}")
                    } catch (ex: Exception) {
                        throw Layer0Error("ERR_DOCX_MALFORMED_XML", "Failed to parse XML in '$name': ${ex.message}")
                    }
                    if (lower.endsWith(".rels")) {
                        val rNodes = doc.getElementsByTagNameNS("*", "Relationship")
                        val targets = mutableListOf<String>()
                        val relBaseDir = name.substringBefore("/_rels/", missingDelimiterValue = "")
                        for (i in 0 until rNodes.length) {
                            val el = rNodes.item(i) as Element
                            val target = el.getAttribute("Target")
                            val targetMode = el.getAttribute("TargetMode").trim()
                            val relType = el.getAttribute("Type").trim()
                            if (targetMode.equals("External", ignoreCase = true)) {
                                ArchiveXmlSecurityGuard.validateExternalRelationshipTarget(target)
                            } else if (target.isNotBlank()) {
                                val resolved = ArchiveXmlSecurityGuard.resolveContainedArchiveRelativeTarget(relBaseDir, target)
                                if (name == "_rels/.rels" &&
                                    relType.endsWith("/officeDocument", ignoreCase = true) &&
                                    resolvedDocumentPath == null
                                ) {
                                    resolvedDocumentPath = resolved
                                }
                            }
                            targets.add(target)
                        }
                        relsTargets[name] = targets
                    }
                }
            }

            val mainDocPath = resolvedDocumentPath ?: "word/document.xml"
            val docEntry = zip.getEntry(mainDocPath)
                ?: throw Layer0Error("ERR_DOCX_MISSING_DOCUMENT", "Missing WordprocessingML main part '$mainDocPath' in '$docId'")
            val parseBudget = ArchiveBudget(limits)
            val mainBytes = ArchiveXmlSecurityGuard.readBoundedZipEntryBytes(zip, docEntry, parseBudget)
            val mainDoc = try {
                parseXml(mainBytes, mainDocPath, limits)
            } catch (ex: Layer0Error) {
                throw ex
            } catch (ex: Exception) {
                throw Layer0Error("ERR_DOCX_MALFORMED_XML", "Malformed WordprocessingML document '$mainDocPath': ${ex.message}")
            }

            val rootEl = mainDoc.documentElement
            if (rootEl == null || rootEl.localName != "document") {
                throw Layer0Error("ERR_DOCX_MALFORMED_XML", "Expected <document> root in '$mainDocPath', got '${rootEl?.localName}'")
            }
            var bodyEl: Element? = null
            var rootChild = rootEl.firstChild
            while (rootChild != null) {
                if (rootChild.nodeType == Node.ELEMENT_NODE && rootChild.localName == "body") {
                    bodyEl = rootChild as Element
                    break
                }
                rootChild = rootChild.nextSibling
            }
            if (bodyEl == null) {
                throw Layer0Error("ERR_DOCX_MALFORMED_XML", "Missing <body> element in '$mainDocPath'")
            }

            val paragraphs = mutableListOf<String>()
            val tables = mutableListOf<List<List<String>>>()
            val sanitizedTables = mutableListOf<List<List<String>>>()
            val orderedLines = mutableListOf<String>()
            val runningTableRows = intArrayOf(0)
            var neutralizedCount = 0

            fun walkBody(container: Node) {
                var ch = container.firstChild
                while (ch != null) {
                    if (ch.nodeType == Node.ELEMENT_NODE) {
                        when (ch.localName) {
                            "p" -> {
                                val text = extractWordParagraphText(ch as Element, limits.maxCellChars)
                                if (text.isNotEmpty()) {
                                    paragraphs.add(text)
                                    orderedLines.add(text)
                                }
                            }
                            "tbl" -> {
                                val tableRows = extractWordTable(ch as Element, limits, runningTableRows)
                                tables.add(tableRows)
                                val safeTable = tableRows.map { row ->
                                    row.map { cellText ->
                                        val s = CsvSecuritySanitizer.neutralizeCell(cellText, limits.maxCellChars)
                                        if (s.wasNeutralized) neutralizedCount++
                                        s.sanitized
                                    }
                                }
                                sanitizedTables.add(safeTable)
                                for (row in tableRows) {
                                    val joined = row.filter { it.isNotEmpty() }.joinToString(" | ")
                                    if (joined.isNotEmpty()) orderedLines.add(joined)
                                }
                            }
                            "sdt", "sdtContent" -> walkBody(ch)
                        }
                    }
                    ch = ch.nextSibling
                }
            }
            walkBody(bodyEl)

            val fullText = CanonicalJson.normalizeNfc(orderedLines.joinToString("\n"))
            val amounts = DOCX_KOREAN_AMOUNT_RX.findAll(fullText).mapNotNull { m ->
                runCatching { KoreanAmountParser.parseKoreanAmountMinor(m.value) }.getOrElse { null }
            }.toList()

            val digestPayload = buildString {
                append("DOC=").append(mainDocPath).append('\n')
                for (p in paragraphs) append("P:").append(p).append('\n')
                for ((tIdx, tbl) in tables.withIndex()) {
                    for ((rIdx, row) in tbl.withIndex()) {
                        append("T").append(tIdx).append('R').append(rIdx).append(':')
                            .append(row.joinToString("\u001F")).append('\n')
                    }
                }
            }

            return DocxInspection(
                docId = docId,
                documentPath = mainDocPath,
                paragraphs = paragraphs,
                tables = tables,
                sanitizedTables = sanitizedTables,
                formulaInjectionNeutralizedCount = neutralizedCount,
                extractedText = fullText,
                extractedAmountsKrw = amounts,
                xmlEntriesChecked = xmlChecked,
                relsTargets = relsTargets,
                contentSha256 = sha256Text(digestPayload),
            )
        }
    }

    fun inspectDocxBytes(
        rawBytes: ByteArray,
        docId: String,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): DocxInspection {
        if (rawBytes.size.toLong() > limits.maxTotalUncompressedBytes) {
            throw Layer0Error("ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED", "DOCX input exceeds maxTotalUncompressedBytes")
        }
        val tmp = Files.createTempFile("os-docx-", ".docx").toFile()
        return try {
            tmp.writeBytes(rawBytes)
            inspectDocx(tmp, docId, limits)
        } finally {
            tmp.delete()
        }
    }

    private fun escapeXmlText(raw: String): String =
        CanonicalJson.normalizeNfc(raw)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\"", "&quot;")
            .replace("'", "&apos;")

    /**
     * Deterministic builder creating a spec-compliant OOXML `.docx` document with Korean Hangul
     * paragraphs, tables, and optional extra entries for adversarial corpus probes.
     */
    fun buildSyntheticDocx(
        outFile: File,
        paragraphs: List<String>,
        tables: List<List<List<String>>> = emptyList(),
        extraEntries: List<Pair<String, ByteArray>> = emptyList(),
    ): File {
        outFile.parentFile?.mkdirs()
        val contentTypes = """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
              <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
              <Default Extension="xml" ContentType="application/xml"/>
              <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
            </Types>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val rootRels = """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
              <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
            </Relationships>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val docRels = """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val bodyXml = buildString {
            append("""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>""")
            append("""<w:document xmlns:w="$WORDPROCESSING_NS"><w:body>""")
            for (p in paragraphs) {
                append("""<w:p><w:r><w:t xml:space="preserve">""").append(escapeXmlText(p)).append("</w:t></w:r></w:p>")
            }
            for (tbl in tables) {
                append("<w:tbl>")
                for (row in tbl) {
                    append("<w:tr>")
                    for (cell in row) {
                        append("""<w:tc><w:p><w:r><w:t xml:space="preserve">""")
                            .append(escapeXmlText(cell))
                            .append("</w:t></w:r></w:p></w:tc>")
                    }
                    append("</w:tr>")
                }
                append("</w:tbl>")
            }
            append("<w:sectPr/></w:body></w:document>")
        }.toByteArray(StandardCharsets.UTF_8)

        val entries = linkedMapOf(
            "[Content_Types].xml" to contentTypes,
            "_rels/.rels" to rootRels,
            "word/_rels/document.xml.rels" to docRels,
            "word/document.xml" to bodyXml,
        )
        for ((k, v) in extraEntries) {
            entries[k] = v
        }
        ZipOutputStream(FileOutputStream(outFile)).use { zout ->
            for ((name, data) in entries) {
                val entry = ZipEntry(name).apply { time = 0L }
                zout.putNextEntry(entry)
                zout.write(data)
                zout.closeEntry()
            }
        }
        return outFile
    }
}
