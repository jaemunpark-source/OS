package kr.ai.os.ingest

import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.Layer0Error
import kr.dogfoot.hwpxlib.reader.HWPXReader
import kr.dogfoot.hwpxlib.tool.textextractor.TextExtractMethod
import kr.dogfoot.hwpxlib.tool.textextractor.TextExtractor
import kr.dogfoot.hwpxlib.tool.textextractor.TextMarks
import org.w3c.dom.Document
import org.w3c.dom.Element
import org.w3c.dom.Node
import java.io.File
import java.io.FileOutputStream
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

data class HwpxTableGeom(val rowCnt: Int, val colCnt: Int, val cells: Int, val merged: Int)

data class HwpxInspection(
    val docId: String,
    val sections: Int,
    val paragraphs: Int,
    val tablesCount: Int,
    val headerFooterTablesSkipped: Int,
    val totalCells: Int,
    val mergedCells: Int,
    val nestedTables: Int,
    val tablesGeom: List<HwpxTableGeom>,
    val binDataCrcs: Map<String, Long>,
    val mimetypeFirstStored: Boolean,
    val badXmlEntries: List<String>,
    val hwpxlibParsed: Boolean,
    val hwpxlibTextLen: Int,
    val xmlTextLen: Int,
)

data class HwpxRoundTripReport(
    val docId: String,
    val outputPath: String,
    val editLocation: String,
    val headerTablesBypassed: Int,
    val mimetypeFirstStored: Boolean,
    val zipXmlOk: Boolean,
    val geometryIntact: Boolean,
    val binDataIntact: Boolean,
    val markerFoundInXml: Boolean,
    val markerFoundInHwpxlib: Boolean,
    val tablesBefore: Int,
    val tablesAfter: Int,
    val mergedBefore: Int,
    val mergedAfter: Int,
    val passed: Boolean,
)

object HwpxSurgicalParser {
    private val SECTION_REGEX = Regex("^Contents/section\\d+\\.xml$")

    private fun parseXml(
        bytes: ByteArray,
        entryName: String,
        limits: ArchiveSecurityLimits,
    ): Document = ArchiveXmlSecurityGuard.parseXmlStrict(bytes, entryName, limits)

    private fun serializeXml(doc: Document): ByteArray =
        ArchiveXmlSecurityGuard.serializeXmlHardened(doc)

    private fun hasAncestorLocalName(node: Node, names: Set<String>): Boolean {
        var cur = node.parentNode
        while (cur != null) {
            if (cur.nodeType == Node.ELEMENT_NODE && cur.localName in names) return true
            cur = cur.parentNode
        }
        return false
    }

    internal fun extractHwpxlibText(
        file: File,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): Pair<Boolean, String> {
        ArchiveXmlSecurityGuard.validateZipArchive(file, limits)
        val hwpx = HWPXReader.fromFile(file)
        val txt = TextExtractor.extract(
            hwpx,
            TextExtractMethod.InsertControlTextBetweenParagraphText,
            false,
            TextMarks(),
        ) ?: ""
        return true to CanonicalJson.normalizeNfc(txt)
    }

    internal fun extractDirectOwpmlBodyText(
        file: File,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): String {
        ArchiveXmlSecurityGuard.validateZipArchive(file, limits)
        val budget = ArchiveBudget(limits)
        val sb = StringBuilder()
        ZipFile(file).use { zf ->
            val sectionNames = zf.entries().toList()
                .map { ArchiveXmlSecurityGuard.validateZipEntryPath(it.name) }
                .filter { SECTION_REGEX.matches(it) }
                .sorted()
            for (sn in sectionNames) {
                val entry = zf.getEntry(sn) ?: continue
                val doc = parseXml(ArchiveXmlSecurityGuard.readBoundedZipEntryBytes(zf, entry, budget), sn, limits)
                val tNodes = doc.getElementsByTagNameNS("*", "t")
                for (i in 0 until tNodes.length) {
                    val node = tNodes.item(i)
                    if (hasAncestorLocalName(node, setOf("header", "footer"))) continue
                    val txt = node.textContent
                    if (!txt.isNullOrBlank()) {
                        if (sb.isNotEmpty()) sb.append('\n')
                        sb.append(CanonicalJson.normalizeNfc(txt))
                    }
                }
            }
        }
        return CanonicalJson.normalizeNfc(sb.toString())
    }

    fun inspect(
        file: File,
        docId: String,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): HwpxInspection {
        ArchiveXmlSecurityGuard.validateZipArchive(file, limits)
        val badXml = mutableListOf<String>()
        val binDataCrcs = linkedMapOf<String, Long>()
        val tablesGeom = mutableListOf<HwpxTableGeom>()
        var paragraphs = 0
        var nestedTables = 0
        var headerFooterTables = 0
        var mimetypeFirstStored = false
        val sectionNames = mutableListOf<String>()
        val xmlText = StringBuilder()

        val scanBudget = ArchiveBudget(limits)
        ZipFile(file).use { zf ->
            val allEntries = zf.entries().toList()
            if (allEntries.isNotEmpty() && allEntries[0].name == "mimetype") {
                mimetypeFirstStored = allEntries[0].method == ZipEntry.STORED
            }
            for (e in allEntries) {
                val n = ArchiveXmlSecurityGuard.validateZipEntryPath(e.name)
                if (n.startsWith("BinData/")) binDataCrcs[n] = e.crc
                if (SECTION_REGEX.matches(n)) sectionNames.add(n)
                val lower = n.lowercase()
                if (!e.isDirectory && (lower.endsWith(".xml") || lower.endsWith(".hpf") || lower.endsWith(".rdf"))) {
                    try {
                        val bytes = ArchiveXmlSecurityGuard.readBoundedZipEntryBytes(zf, e, scanBudget)
                        parseXml(bytes, n, limits)
                    } catch (ex: Layer0Error) {
                        throw ex
                    } catch (ex: Exception) {
                        badXml.add("$n: ${ex.message}")
                    }
                }
            }
            sectionNames.sort()
            val sectionBudget = ArchiveBudget(limits)
            for (sn in sectionNames) {
                val secEntry = zf.getEntry(sn)
                    ?: throw Layer0Error("ERR_HWPX_MISSING_SECTION", "Missing HWPX section '$sn'")
                val doc = parseXml(ArchiveXmlSecurityGuard.readBoundedZipEntryBytes(zf, secEntry, sectionBudget), sn, limits)
                val pNodes = doc.getElementsByTagNameNS("*", "p")
                paragraphs += pNodes.length
                val tNodes = doc.getElementsByTagNameNS("*", "t")
                for (i in 0 until tNodes.length) {
                    val txt = tNodes.item(i).textContent
                    if (!txt.isNullOrBlank()) xmlText.append(txt)
                }
                val tblNodes = doc.getElementsByTagNameNS("*", "tbl")
                for (i in 0 until tblNodes.length) {
                    val tbl = tblNodes.item(i) as Element
                    if (hasAncestorLocalName(tbl, setOf("header", "footer"))) headerFooterTables++
                    if (hasAncestorLocalName(tbl, setOf("tbl"))) nestedTables++
                    val rowCnt = tbl.getAttribute("rowCnt").toIntOrNull() ?: 0
                    val colCnt = tbl.getAttribute("colCnt").toIntOrNull() ?: 0
                    var cells = 0
                    var merged = 0
                    var tr = tbl.firstChild
                    while (tr != null) {
                        if (tr.nodeType == Node.ELEMENT_NODE && tr.localName == "tr") {
                            var tc = tr.firstChild
                            while (tc != null) {
                                if (tc.nodeType == Node.ELEMENT_NODE && tc.localName == "tc") {
                                    cells++
                                    var ch = tc.firstChild
                                    while (ch != null) {
                                        if (ch.nodeType == Node.ELEMENT_NODE && ch.localName == "cellSpan") {
                                            val el = ch as Element
                                            val cs = el.getAttribute("colSpan").toIntOrNull() ?: 1
                                            val rs = el.getAttribute("rowSpan").toIntOrNull() ?: 1
                                            if (cs > 1 || rs > 1) merged++
                                        }
                                        ch = ch.nextSibling
                                    }
                                }
                                tc = tc.nextSibling
                            }
                        }
                        tr = tr.nextSibling
                    }
                    tablesGeom.add(HwpxTableGeom(rowCnt, colCnt, cells, merged))
                }
            }
        }

        val (hwpxOk, hwpxTxt) = extractHwpxlibText(file, limits)
        return HwpxInspection(
            docId = docId,
            sections = sectionNames.size,
            paragraphs = paragraphs,
            tablesCount = tablesGeom.size,
            headerFooterTablesSkipped = headerFooterTables,
            totalCells = tablesGeom.sumOf { it.cells },
            mergedCells = tablesGeom.sumOf { it.merged },
            nestedTables = nestedTables,
            tablesGeom = tablesGeom,
            binDataCrcs = binDataCrcs,
            mimetypeFirstStored = mimetypeFirstStored,
            badXmlEntries = badXml,
            hwpxlibParsed = hwpxOk,
            hwpxlibTextLen = hwpxTxt.length,
            xmlTextLen = xmlText.length,
        )
    }

    /**
     * Surgical OWPML edit explicitly excluding `<hp:header>` and `<hp:footer>` ancestors
     * (because `hwpxlib.TextExtractor` ignores page-header tables), preserving OCF `mimetype`
     * entry-0 STORED ordering under strict Zip-Slip, XXE, and bounded streaming caps.
     */
    fun surgicalRoundTrip(
        inputFile: File,
        outputFile: File,
        docId: String,
        marker: String,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): HwpxRoundTripReport {
        val normMarker = CanonicalJson.normalizeNfc(marker)
        val before = inspect(inputFile, docId, limits)
        outputFile.parentFile?.mkdirs()

        var editLocation = "none"
        var bypassedHeaderTables = 0
        lateinit var targetSection: String
        lateinit var editedSectionBytes: ByteArray

        ZipFile(inputFile).use { zin ->
            val editBudget = ArchiveBudget(limits)
            val secNames = zin.entries().toList()
                .map { ArchiveXmlSecurityGuard.validateZipEntryPath(it.name) }
                .filter { SECTION_REGEX.matches(it) }
                .sorted()
            require(secNames.isNotEmpty()) { "No Contents/section*.xml found in ${inputFile.name}" }
            targetSection = secNames.first()

            val targetEntry = zin.getEntry(targetSection)
                ?: throw Layer0Error("ERR_HWPX_MISSING_SECTION", "Missing target section '$targetSection'")
            val doc = parseXml(
                ArchiveXmlSecurityGuard.readBoundedZipEntryBytes(zin, targetEntry, editBudget),
                targetSection,
                limits,
            )
            val pNodes = doc.getElementsByTagNameNS("*", "p")
            val hpNs = (if (pNodes.length > 0) pNodes.item(0).namespaceURI else null)
                ?: "http://www.hancom.co.kr/hwpml/2011/paragraph"

            fun editParagraph(pEl: Element, prefixSpace: Boolean): Boolean {
                var targetRun: Element? = null
                var ch = pEl.firstChild
                while (ch != null) {
                    if (ch.nodeType == Node.ELEMENT_NODE && ch.localName == "run") {
                        val runEl = ch as Element
                        var hasComplexChild = false
                        var rch = runEl.firstChild
                        while (rch != null) {
                            if (rch.nodeType == Node.ELEMENT_NODE &&
                                rch.localName in setOf("tbl", "pic", "container", "ole", "equation", "ctrl")
                            ) {
                                hasComplexChild = true
                                break
                            }
                            rch = rch.nextSibling
                        }
                        if (!hasComplexChild) {
                            targetRun = runEl
                            break
                        }
                    }
                    ch = ch.nextSibling
                }
                if (targetRun == null) return false

                var tEl: Element? = null
                var rch = targetRun.firstChild
                while (rch != null) {
                    if (rch.nodeType == Node.ELEMENT_NODE && rch.localName == "t") {
                        tEl = rch as Element
                        break
                    }
                    rch = rch.nextSibling
                }
                if (tEl == null) {
                    val prefix = targetRun.prefix
                    val qName = if (prefix.isNullOrEmpty()) "t" else "$prefix:t"
                    tEl = doc.createElementNS(hpNs, qName)
                    tEl.textContent = normMarker
                    targetRun.appendChild(tEl)
                } else {
                    val existing = tEl.textContent ?: ""
                    val sep = if (prefixSpace && existing.isNotBlank()) " " else ""
                    tEl.textContent = "$existing$sep$normMarker"
                }

                val toRemove = mutableListOf<Node>()
                var pCh = pEl.firstChild
                while (pCh != null) {
                    if (pCh.nodeType == Node.ELEMENT_NODE && pCh.localName == "linesegarray") {
                        toRemove.add(pCh)
                    }
                    pCh = pCh.nextSibling
                }
                toRemove.forEach { pEl.removeChild(it) }
                return true
            }

            var fallbackBodyCellP: Element? = null
            val tblNodes = doc.getElementsByTagNameNS("*", "tbl")
            outer@ for (i in 0 until tblNodes.length) {
                val tbl = tblNodes.item(i) as Element
                if (hasAncestorLocalName(tbl, setOf("header", "footer"))) {
                    bypassedHeaderTables++
                    continue
                }
                val tcNodes = tbl.getElementsByTagNameNS("*", "tc")
                for (j in 0 until tcNodes.length) {
                    val tc = tcNodes.item(j) as Element
                    if (hasAncestorLocalName(tc, setOf("header", "footer"))) continue
                    val cellPs = tc.getElementsByTagNameNS("*", "p")
                    for (k in 0 until cellPs.length) {
                        val cp = cellPs.item(k) as Element
                        val txt = cp.textContent?.trim() ?: ""
                        if (txt.isEmpty()) {
                            if (editParagraph(cp, prefixSpace = false)) {
                                editLocation = "body_empty_table_cell(tbl#$i)"
                                break@outer
                            }
                        } else if (fallbackBodyCellP == null) {
                            fallbackBodyCellP = cp
                        }
                    }
                }
            }
            if (editLocation == "none" && fallbackBodyCellP != null) {
                if (editParagraph(fallbackBodyCellP, prefixSpace = true)) {
                    editLocation = "body_populated_table_cell"
                }
            }
            require(editLocation != "none") { "No editable body table cell found in $docId" }
            editedSectionBytes = serializeXml(doc)

            val allEntries = zin.entries().toList()
            val ordered = allEntries.filter { it.name == "mimetype" } + allEntries.filter { it.name != "mimetype" }
            val copyBudget = ArchiveBudget(limits)
            ZipOutputStream(FileOutputStream(outputFile)).use { zout ->
                for (e in ordered) {
                    val safeName = ArchiveXmlSecurityGuard.validateZipEntryPath(e.name)
                    copyBudget.recordEntry(safeName)
                    val data = if (safeName == targetSection) {
                        copyBudget.recordBytes(editedSectionBytes.size.toLong(), safeName)
                        editedSectionBytes
                    } else if (e.isDirectory) {
                        ByteArray(0)
                    } else {
                        ArchiveXmlSecurityGuard.readBoundedZipEntryBytes(zin, e, copyBudget)
                    }
                    val outEntry = ZipEntry(safeName)
                    outEntry.time = e.time
                    if (safeName == "mimetype") {
                        outEntry.method = ZipEntry.STORED
                        outEntry.size = data.size.toLong()
                        outEntry.compressedSize = data.size.toLong()
                        val crc = CRC32().apply { update(data) }
                        outEntry.crc = crc.value
                    } else {
                        outEntry.method = ZipEntry.DEFLATED
                    }
                    zout.putNextEntry(outEntry)
                    if (!e.isDirectory) {
                        zout.write(data)
                    }
                    zout.closeEntry()
                }
            }
        }

        val after = inspect(outputFile, docId, limits)
        val xmlContainsMarker = ZipFile(outputFile).use { zf ->
            val verifyBudget = ArchiveBudget(limits)
            val secEntry = zf.getEntry(targetSection)
                ?: throw Layer0Error("ERR_HWPX_MISSING_SECTION", "Missing output section '$targetSection'")
            String(ArchiveXmlSecurityGuard.readBoundedZipEntryBytes(zf, secEntry, verifyBudget), Charsets.UTF_8)
                .contains(normMarker)
        }
        val (_, hwpxTextAfter) = extractHwpxlibText(outputFile, limits)
        val hwpxContainsMarker = hwpxTextAfter.contains(normMarker)
        val geomIntact = before.tablesGeom == after.tablesGeom && before.nestedTables == after.nestedTables
        val binIntact = before.binDataCrcs == after.binDataCrcs
        val zipXmlOk = after.badXmlEntries.isEmpty()

        val passed = zipXmlOk &&
            after.mimetypeFirstStored &&
            geomIntact &&
            binIntact &&
            xmlContainsMarker &&
            hwpxContainsMarker &&
            bypassedHeaderTables >= 1

        return HwpxRoundTripReport(
            docId = docId,
            outputPath = outputFile.absolutePath,
            editLocation = editLocation,
            headerTablesBypassed = bypassedHeaderTables,
            mimetypeFirstStored = after.mimetypeFirstStored,
            zipXmlOk = zipXmlOk,
            geometryIntact = geomIntact,
            binDataIntact = binIntact,
            markerFoundInXml = xmlContainsMarker,
            markerFoundInHwpxlib = hwpxContainsMarker,
            tablesBefore = before.tablesCount,
            tablesAfter = after.tablesCount,
            mergedBefore = before.mergedCells,
            mergedAfter = after.mergedCells,
            passed = passed,
        )
    }
}
