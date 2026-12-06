package kr.ai.os.ingest

import kr.ai.os.core.CanonicalJson
import org.w3c.dom.Document
import org.w3c.dom.Element
import org.w3c.dom.Node
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets
import java.util.concurrent.TimeUnit
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import javax.xml.parsers.DocumentBuilderFactory
import javax.xml.transform.OutputKeys
import javax.xml.transform.TransformerFactory
import javax.xml.transform.dom.DOMSource
import javax.xml.transform.stream.StreamResult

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

object OoxmlSurgicalParser {
    private const val SPREADSHEET_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    private const val REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"

    private fun newDocumentBuilder(): javax.xml.parsers.DocumentBuilder {
        val dbf = DocumentBuilderFactory.newInstance()
        dbf.isNamespaceAware = true
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        dbf.setFeature("http://xml.org/sax/features/external-general-entities", false)
        dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false)
        return dbf.newDocumentBuilder()
    }

    private fun parseXml(bytes: ByteArray): Document =
        newDocumentBuilder().parse(ByteArrayInputStream(bytes))

    private fun serializeXml(doc: Document): ByteArray {
        val tf = TransformerFactory.newInstance()
        val transformer = tf.newTransformer()
        transformer.setOutputProperty(OutputKeys.ENCODING, "UTF-8")
        transformer.setOutputProperty(OutputKeys.STANDALONE, "yes")
        transformer.setOutputProperty(OutputKeys.OMIT_XML_DECLARATION, "no")
        val baos = ByteArrayOutputStream()
        transformer.transform(DOMSource(doc), StreamResult(baos))
        return baos.toByteArray()
    }

    private fun readEntryBytes(zf: ZipFile, name: String): ByteArray =
        zf.getInputStream(zf.getEntry(name)).use { it.readBytes() }

    private fun resolveWorkbookSheets(zf: ZipFile): List<Pair<String, String>> {
        val wbDoc = parseXml(readEntryBytes(zf, "xl/workbook.xml"))
        val relsDoc = parseXml(readEntryBytes(zf, "xl/_rels/workbook.xml.rels"))
        val relMap = linkedMapOf<String, String>()
        val relNodes = relsDoc.getElementsByTagName("Relationship")
        for (i in 0 until relNodes.length) {
            val el = relNodes.item(i) as Element
            val id = el.getAttribute("Id")
            val target = el.getAttribute("Target").removePrefix("/")
            relMap[id] = if (target.startsWith("xl/")) target else "xl/$target"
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

    private fun readSharedStrings(zf: ZipFile): List<String> {
        val entry = zf.getEntry("xl/sharedStrings.xml") ?: return emptyList()
        val doc = parseXml(zf.getInputStream(entry).use { it.readBytes() })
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

    fun inspect(file: File, docId: String): OoxmlInspection {
        ZipFile(file).use { zf ->
            val badXml = mutableListOf<String>()
            var xmlChecked = 0
            val drawingCrcs = linkedMapOf<String, Long>()
            val relsTargets = linkedMapOf<String, List<String>>()

            val entries = zf.entries()
            while (entries.hasMoreElements()) {
                val e = entries.nextElement()
                val name = e.name
                val lower = name.lowercase()
                if (name.startsWith("xl/drawings/") || name.startsWith("xl/media/") || name.endsWith(".rels")) {
                    drawingCrcs[name] = e.crc
                }
                if (lower.endsWith(".xml") || lower.endsWith(".rels")) {
                    xmlChecked++
                    try {
                        val doc = parseXml(zf.getInputStream(e).use { it.readBytes() })
                        if (lower.endsWith(".rels")) {
                            val rNodes = doc.getElementsByTagName("Relationship")
                            val targets = mutableListOf<String>()
                            for (i in 0 until rNodes.length) {
                                targets.add((rNodes.item(i) as Element).getAttribute("Target"))
                            }
                            relsTargets[name] = targets
                        }
                    } catch (ex: Exception) {
                        badXml.add("$name: ${ex.message}")
                    }
                }
            }

            val sharedStrings = readSharedStrings(zf)
            val sheets = resolveWorkbookSheets(zf)
            val sheetNames = sheets.map { it.first }
            val formulasBySheet = linkedMapOf<String, Map<String, String>>()
            var totalFormulas = 0
            var cachedValues = 0
            var totalMerged = 0
            var hasNumberString = false
            val textSample = StringBuilder()

            for ((sheetName, sheetPath) in sheets) {
                val entry = zf.getEntry(sheetPath) ?: continue
                val doc = parseXml(zf.getInputStream(entry).use { it.readBytes() })
                val sheetFormulas = linkedMapOf<String, String>()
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
                    if (textSample.length < 600) {
                        val txt = when {
                            type == "s" && vEl != null -> vEl.textContent?.toIntOrNull()?.let { sharedStrings.getOrNull(it) }
                            type == "inlineStr" && isEl != null -> isEl.textContent
                            vEl != null -> vEl.textContent
                            else -> null
                        }
                        if (!txt.isNullOrBlank()) {
                            if (textSample.isNotEmpty()) textSample.append(" | ")
                            textSample.append(CanonicalJson.normalizeNfc(txt.trim()))
                        }
                    }
                }
                formulasBySheet[sheetName] = sheetFormulas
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
            )
        }
    }

    /**
     * Surgical OOXML edit modifying one inlineStr cell in the target worksheet XML while copying
     * drawings, embedded media, `.rels`, and untouched formula/cached-value XML byte-for-byte.
     */
    fun surgicalRoundTrip(
        inputFile: File,
        outputFile: File,
        docId: String,
        marker: String,
        runQuickLookCheck: Boolean = false,
    ): OoxmlRoundTripReport {
        val before = inspect(inputFile, docId)
        outputFile.parentFile?.mkdirs()

        var targetSheetName = ""
        var targetSheetPath = ""
        var targetCoord = ""

        ZipFile(inputFile).use { zin ->
            val sheets = resolveWorkbookSheets(zin)
            require(sheets.isNotEmpty()) { "No worksheets resolved in ${inputFile.name}" }
            val chosen = sheets.first()
            targetSheetName = chosen.first
            targetSheetPath = chosen.second

            val wsDoc = parseXml(readEntryBytes(zin, targetSheetPath))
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

            ZipOutputStream(FileOutputStream(outputFile)).use { zout ->
                val entries = zin.entries()
                while (entries.hasMoreElements()) {
                    val e = entries.nextElement()
                    val outEntry = ZipEntry(e.name)
                    outEntry.time = e.time
                    zout.putNextEntry(outEntry)
                    if (e.name == targetSheetPath) {
                        zout.write(modifiedSheetBytes)
                    } else {
                        zin.getInputStream(e).use { it.copyTo(zout) }
                    }
                    zout.closeEntry()
                }
            }
        }

        val after = inspect(outputFile, docId)
        val markerFound = ZipFile(outputFile).use { zf ->
            String(readEntryBytes(zf, targetSheetPath), StandardCharsets.UTF_8).contains(CanonicalJson.normalizeNfc(marker))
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
}
