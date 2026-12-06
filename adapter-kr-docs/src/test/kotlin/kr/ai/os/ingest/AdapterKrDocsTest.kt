package kr.ai.os.ingest

import kr.dogfoot.hwpxlib.tool.blankfilemaker.BlankFileMaker
import kr.dogfoot.hwpxlib.writer.HWPXWriter
import org.testng.annotations.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.util.Base64
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class AdapterKrDocsTest {
    private val sample1x1PngBytes: ByteArray = Base64.getDecoder().decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
    )

    private fun writeZipEntries(dest: File, entries: List<Pair<String, ByteArray>>) {
        ZipOutputStream(FileOutputStream(dest)).use { zout ->
            for ((name, bytes) in entries) {
                val e = ZipEntry(name)
                zout.putNextEntry(e)
                zout.write(bytes)
                zout.closeEntry()
            }
        }
    }

    private fun buildSyntheticFormulaXlsx(dest: File) {
        val contentTypes = """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
              <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
              <Default Extension="xml" ContentType="application/xml"/>
              <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
              <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
              <Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
              <Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>
            </Types>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val rootRels = """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
              <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
            </Relationships>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val workbookXml = """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
              <sheets>
                <sheet name="원가계산서 " sheetId="1" r:id="rId1"/>
                <sheet name=" 공사설정 " sheetId="2" r:id="rId2"/>
              </sheets>
            </workbook>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val workbookRels = """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
              <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
              <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>
              <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>
            </Relationships>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val sharedStrings = """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2" uniqueCount="2">
              <si><t>자재비합계</t></si>
              <si><t>합계금액한글표기</t></si>
            </sst>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val sheet1Xml = """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
              <sheetData>
                <row r="1">
                  <c r="A1" t="s"><v>0</v></c>
                  <c r="B1"><v>100000</v></c>
                </row>
                <row r="2">
                  <c r="A2" t="inlineStr"><is><t>노무비</t></is></c>
                  <c r="B2"><v>50000</v></c>
                </row>
                <row r="3">
                  <c r="A3" t="s"><v>1</v></c>
                  <c r="B3"><f>SUM(B1:B2)</f><v>150000</v></c>
                  <c r="C3" t="str"><f>NUMBERSTRING(B3,1)</f><v>일십오만</v></c>
                </row>
              </sheetData>
              <mergeCells count="1">
                <mergeCell ref="A4:C4"/>
              </mergeCells>
            </worksheet>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val sheet2Xml = """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
              <sheetData>
                <row r="1">
                  <c r="A1" t="inlineStr"><is><t>VAT율</t></is></c>
                  <c r="B1"><v>10</v></c>
                </row>
              </sheetData>
            </worksheet>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        writeZipEntries(
            dest,
            listOf(
                "[Content_Types].xml" to contentTypes,
                "_rels/.rels" to rootRels,
                "xl/workbook.xml" to workbookXml,
                "xl/_rels/workbook.xml.rels" to workbookRels,
                "xl/sharedStrings.xml" to sharedStrings,
                "xl/worksheets/sheet1.xml" to sheet1Xml,
                "xl/worksheets/sheet2.xml" to sheet2Xml,
            ),
        )
    }

    private fun buildSyntheticDrawingXlsx(dest: File) {
        val contentTypes = """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
              <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
              <Default Extension="xml" ContentType="application/xml"/>
              <Default Extension="png" ContentType="image/png"/>
              <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
              <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
              <Override PartName="/xl/drawings/drawing1.xml" ContentType="application/vnd.openxmlformats-officedocument.drawing+xml"/>
            </Types>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val rootRels = """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
              <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
            </Relationships>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val workbookXml = """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
              <sheets>
                <sheet name="첨부인감" sheetId="1" r:id="rId1"/>
              </sheets>
            </workbook>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val workbookRels = """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
              <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
            </Relationships>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val sheet1Rels = """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
              <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/drawing" Target="../drawings/drawing1.xml"/>
            </Relationships>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val drawing1Rels = """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
              <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="../media/seal.png"/>
            </Relationships>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val drawing1Xml = """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <xdr:wsDr xmlns:xdr="http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"/>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val sheet1Xml = """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
              <sheetData>
                <row r="1">
                  <c r="A1" t="inlineStr"><is><t>합성인감시트</t></is></c>
                  <c r="B1"><f>100+200</f><v>300</v></c>
                </row>
              </sheetData>
              <drawing r:id="rId1"/>
            </worksheet>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        writeZipEntries(
            dest,
            listOf(
                "[Content_Types].xml" to contentTypes,
                "_rels/.rels" to rootRels,
                "xl/workbook.xml" to workbookXml,
                "xl/_rels/workbook.xml.rels" to workbookRels,
                "xl/worksheets/sheet1.xml" to sheet1Xml,
                "xl/worksheets/_rels/sheet1.xml.rels" to sheet1Rels,
                "xl/drawings/drawing1.xml" to drawing1Xml,
                "xl/drawings/_rels/drawing1.xml.rels" to drawing1Rels,
                "xl/media/seal.png" to sample1x1PngBytes,
            ),
        )
    }

    private fun buildSyntheticHwpx(dest: File) {
        val blankBytes = HWPXWriter.toBytes(BlankFileMaker.make())
        val rawEntries = linkedMapOf<String, ByteArray>()
        ZipInputStream(ByteArrayInputStream(blankBytes)).use { zin ->
            var e = zin.nextEntry
            while (e != null) {
                rawEntries[e.name] = zin.readBytes()
                e = zin.nextEntry
            }
        }

        val secXml = String(rawEntries.getValue("Contents/section0.xml"), StandardCharsets.UTF_8)
        val closingTag = "</hs:sec>"
        val insertIdx = secXml.lastIndexOf(closingTag)
        require(insertIdx > 0) { "Expected </hs:sec> in BlankFileMaker output" }

        val syntheticBlocks = """
            <hp:p id="1001" paraPrIDRef="0" styleIDRef="0" pageBreak="0" columnBreak="0" merged="0">
              <hp:run charPrIDRef="0">
                <hp:ctrl>
                  <hp:header id="901" applyPageType="BOTH">
                    <hp:subList id="" textDirection="HORIZONTAL" lineWrap="BREAK" vertAlign="CENTER" linkListIDRef="0" linkListNextIDRef="0" textWidth="42520" textHeight="4252" hasTextRef="0" hasNumRef="0">
                      <hp:p id="1002" paraPrIDRef="0" styleIDRef="0" pageBreak="0" columnBreak="0" merged="0">
                        <hp:run charPrIDRef="0">
                          <hp:tbl id="3001" zOrder="0" numberingType="TABLE" textWrap="TOP_AND_BOTTOM" textFlow="BOTH_SIDES" lock="0" dropcapstyle="None" pageBreak="CELL" repeatHeader="1" rowCnt="1" colCnt="1" cellSpacing="0" borderFillIDRef="3" noAdjust="0">
                            <hp:sz width="40000" widthRelTo="ABSOLUTE" height="2000" heightRelTo="ABSOLUTE" protect="0"/>
                            <hp:pos treatAsChar="0" affectLSpacing="0" flowWithText="1" allowOverlap="0" holdAnchorAndSO="0" vertRelTo="PARA" horzRelTo="COLUMN" vertAlign="TOP" horzAlign="LEFT" vertOffset="0" horzOffset="0"/>
                            <hp:outMargin left="283" right="283" top="283" bottom="283"/>
                            <hp:inMargin left="510" right="510" top="141" bottom="141"/>
                            <hp:tr>
                              <hp:tc name="" header="0" hasMargin="0" protect="0" editable="0" dirty="0" borderFillIDRef="3">
                                <hp:subList id="" textDirection="HORIZONTAL" lineWrap="BREAK" vertAlign="CENTER" linkListIDRef="0" linkListNextIDRef="0" textWidth="0" textHeight="0" hasTextRef="0" hasNumRef="0">
                                  <hp:p id="1003" paraPrIDRef="0" styleIDRef="0" pageBreak="0" columnBreak="0" merged="0">
                                    <hp:run charPrIDRef="0"><hp:t>머리글트랩표</hp:t></hp:run>
                                  </hp:p>
                                </hp:subList>
                                <hp:cellAddr colAddr="0" rowAddr="0"/>
                                <hp:cellSpan colSpan="1" rowSpan="1"/>
                                <hp:cellSz width="40000" height="2000"/>
                                <hp:cellMargin left="510" right="510" top="141" bottom="141"/>
                              </hp:tc>
                            </hp:tr>
                          </hp:tbl>
                          <hp:t/>
                        </hp:run>
                      </hp:p>
                    </hp:subList>
                  </hp:header>
                </hp:ctrl>
                <hp:t>합성지급품의서본문</hp:t>
              </hp:run>
            </hp:p>
            <hp:p id="2001" paraPrIDRef="0" styleIDRef="0" pageBreak="0" columnBreak="0" merged="0">
              <hp:run charPrIDRef="0">
                <hp:tbl id="4001" zOrder="0" numberingType="TABLE" textWrap="TOP_AND_BOTTOM" textFlow="BOTH_SIDES" lock="0" dropcapstyle="None" pageBreak="CELL" repeatHeader="1" rowCnt="2" colCnt="2" cellSpacing="0" borderFillIDRef="3" noAdjust="0">
                  <hp:sz width="40000" widthRelTo="ABSOLUTE" height="6000" heightRelTo="ABSOLUTE" protect="0"/>
                  <hp:pos treatAsChar="0" affectLSpacing="0" flowWithText="1" allowOverlap="0" holdAnchorAndSO="0" vertRelTo="PARA" horzRelTo="COLUMN" vertAlign="TOP" horzAlign="LEFT" vertOffset="0" horzOffset="0"/>
                  <hp:outMargin left="283" right="283" top="283" bottom="283"/>
                  <hp:inMargin left="510" right="510" top="141" bottom="141"/>
                  <hp:tr>
                    <hp:tc name="" header="1" hasMargin="0" protect="0" editable="0" dirty="0" borderFillIDRef="3">
                      <hp:subList id="" textDirection="HORIZONTAL" lineWrap="BREAK" vertAlign="CENTER" linkListIDRef="0" linkListNextIDRef="0" textWidth="0" textHeight="0" hasTextRef="0" hasNumRef="0">
                        <hp:p id="2002" paraPrIDRef="0" styleIDRef="0" pageBreak="0" columnBreak="0" merged="0">
                          <hp:run charPrIDRef="0"><hp:t>병합제목셀</hp:t></hp:run>
                        </hp:p>
                      </hp:subList>
                      <hp:cellAddr colAddr="0" rowAddr="0"/>
                      <hp:cellSpan colSpan="2" rowSpan="1"/>
                      <hp:cellSz width="40000" height="2000"/>
                      <hp:cellMargin left="510" right="510" top="141" bottom="141"/>
                    </hp:tc>
                  </hp:tr>
                  <hp:tr>
                    <hp:tc name="" header="0" hasMargin="0" protect="0" editable="0" dirty="0" borderFillIDRef="3">
                      <hp:subList id="" textDirection="HORIZONTAL" lineWrap="BREAK" vertAlign="CENTER" linkListIDRef="0" linkListNextIDRef="0" textWidth="0" textHeight="0" hasTextRef="0" hasNumRef="0">
                        <hp:p id="2003" paraPrIDRef="0" styleIDRef="0" pageBreak="0" columnBreak="0" merged="0">
                          <hp:run charPrIDRef="0">
                            <hp:tbl id="4002" zOrder="0" numberingType="TABLE" textWrap="TOP_AND_BOTTOM" textFlow="BOTH_SIDES" lock="0" dropcapstyle="None" pageBreak="CELL" repeatHeader="1" rowCnt="1" colCnt="1" cellSpacing="0" borderFillIDRef="3" noAdjust="0">
                              <hp:sz width="18000" widthRelTo="ABSOLUTE" height="2000" heightRelTo="ABSOLUTE" protect="0"/>
                              <hp:pos treatAsChar="0" affectLSpacing="0" flowWithText="1" allowOverlap="0" holdAnchorAndSO="0" vertRelTo="PARA" horzRelTo="COLUMN" vertAlign="TOP" horzAlign="LEFT" vertOffset="0" horzOffset="0"/>
                              <hp:outMargin left="283" right="283" top="283" bottom="283"/>
                              <hp:inMargin left="510" right="510" top="141" bottom="141"/>
                              <hp:tr>
                                <hp:tc name="" header="0" hasMargin="0" protect="0" editable="0" dirty="0" borderFillIDRef="3">
                                  <hp:subList id="" textDirection="HORIZONTAL" lineWrap="BREAK" vertAlign="CENTER" linkListIDRef="0" linkListNextIDRef="0" textWidth="0" textHeight="0" hasTextRef="0" hasNumRef="0">
                                    <hp:p id="2004" paraPrIDRef="0" styleIDRef="0" pageBreak="0" columnBreak="0" merged="0">
                                      <hp:run charPrIDRef="0"><hp:t>중첩표내용</hp:t></hp:run>
                                    </hp:p>
                                  </hp:subList>
                                  <hp:cellAddr colAddr="0" rowAddr="0"/>
                                  <hp:cellSpan colSpan="1" rowSpan="1"/>
                                  <hp:cellSz width="18000" height="2000"/>
                                  <hp:cellMargin left="510" right="510" top="141" bottom="141"/>
                                </hp:tc>
                              </hp:tr>
                            </hp:tbl>
                            <hp:t/>
                          </hp:run>
                        </hp:p>
                      </hp:subList>
                      <hp:cellAddr colAddr="0" rowAddr="1"/>
                      <hp:cellSpan colSpan="1" rowSpan="1"/>
                      <hp:cellSz width="20000" height="4000"/>
                      <hp:cellMargin left="510" right="510" top="141" bottom="141"/>
                    </hp:tc>
                    <hp:tc name="" header="0" hasMargin="0" protect="0" editable="0" dirty="0" borderFillIDRef="3">
                      <hp:subList id="" textDirection="HORIZONTAL" lineWrap="BREAK" vertAlign="CENTER" linkListIDRef="0" linkListNextIDRef="0" textWidth="0" textHeight="0" hasTextRef="0" hasNumRef="0">
                        <hp:p id="2005" paraPrIDRef="0" styleIDRef="0" pageBreak="0" columnBreak="0" merged="0">
                          <hp:run charPrIDRef="0"><hp:t/></hp:run>
                        </hp:p>
                      </hp:subList>
                      <hp:cellAddr colAddr="1" rowAddr="1"/>
                      <hp:cellSpan colSpan="1" rowSpan="1"/>
                      <hp:cellSz width="20000" height="4000"/>
                      <hp:cellMargin left="510" right="510" top="141" bottom="141"/>
                    </hp:tc>
                  </hp:tr>
                </hp:tbl>
                <hp:t/>
              </hp:run>
            </hp:p>
        """.trimIndent()

        val modifiedSecXml = secXml.substring(0, insertIdx) + syntheticBlocks + "\n" + secXml.substring(insertIdx)
        rawEntries["Contents/section0.xml"] = modifiedSecXml.toByteArray(StandardCharsets.UTF_8)
        rawEntries["BinData/seal.png"] = sample1x1PngBytes

        val mimetypeBytes = rawEntries.remove("mimetype")
            ?: "application/hwp+zip".toByteArray(StandardCharsets.US_ASCII)

        ZipOutputStream(FileOutputStream(dest)).use { zout ->
            val mimeEntry = ZipEntry("mimetype").apply {
                method = ZipEntry.STORED
                size = mimetypeBytes.size.toLong()
                compressedSize = mimetypeBytes.size.toLong()
                crc = CRC32().apply { update(mimetypeBytes) }.value
            }
            zout.putNextEntry(mimeEntry)
            zout.write(mimetypeBytes)
            zout.closeEntry()

            for ((name, data) in rawEntries) {
                val entry = ZipEntry(name).apply { method = ZipEntry.DEFLATED }
                zout.putNextEntry(entry)
                zout.write(data)
                zout.closeEntry()
            }
        }
    }

    @Test
    fun `test01 ooxml surgical round trip preserves formulas caches merges and trailing-space sheet names`() {
        val dir = Files.createTempDirectory("os-ooxml-formula-test").toFile()
        try {
            val input = File(dir, "synthetic-cost.xlsx")
            val output = File(dir, "synthetic-cost-edited.xlsx")
            buildSyntheticFormulaXlsx(input)

            val inspected = OoxmlSurgicalParser.inspect(input, "SYNTH-XLSX-01")
            assertEquals(2, inspected.sheetCount)
            assertEquals(listOf("원가계산서 ", " 공사설정 "), inspected.trailingSpaceSheetNames)
            assertTrue(inspected.hasNumberStringFormula)
            assertEquals(2, inspected.formulaCount)
            assertEquals(2, inspected.cachedFormulaValueCount)
            assertEquals(1, inspected.mergedRangeCount)
            assertTrue(inspected.badXmlEntries.isEmpty())

            val report = OoxmlSurgicalParser.surgicalRoundTrip(
                inputFile = input,
                outputFile = output,
                docId = "SYNTH-XLSX-01",
                marker = "SYNTH_OOXML_MARKER_01",
                runQuickLookCheck = false,
            )
            assertTrue(report.passed, "Expected OOXML formula round-trip pass: $report")
            assertEquals("원가계산서 ", report.editedSheetName)
            assertEquals(0, report.brokenFormulasCount)
            assertEquals(report.formulasBefore, report.formulasAfter)
            assertEquals(report.cachedValuesBefore, report.cachedValuesAfter)
            assertEquals(report.mergedBefore, report.mergedAfter)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `test02 ooxml surgical round trip preserves drawing media bytes and relative rels`() {
        val dir = Files.createTempDirectory("os-ooxml-drawing-test").toFile()
        try {
            val input = File(dir, "synthetic-seal.xlsx")
            val output = File(dir, "synthetic-seal-edited.xlsx")
            buildSyntheticDrawingXlsx(input)

            val report = OoxmlSurgicalParser.surgicalRoundTrip(
                inputFile = input,
                outputFile = output,
                docId = "SYNTH-XLSX-02",
                marker = "SYNTH_DRAWING_MARKER_02",
                runQuickLookCheck = false,
            )
            assertTrue(report.passed, "Expected OOXML drawing round-trip pass: $report")
            assertTrue(report.drawingsAndRelsByteIdentical)
            assertTrue(report.relativeDrawingRelsPreserved)
            assertTrue(report.markerFoundAfterReload)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `test03 hwpx surgical round trip bypasses header table preserves geometry bindata and mimetype`() {
        val dir = Files.createTempDirectory("os-hwpx-test").toFile()
        try {
            val input = File(dir, "synthetic-approval.hwpx")
            val output = File(dir, "synthetic-approval-edited.hwpx")
            buildSyntheticHwpx(input)

            val inspected = HwpxSurgicalParser.inspect(input, "SYNTH-HWPX-01")
            assertTrue(inspected.mimetypeFirstStored, "mimetype must be entry 0 STORED")
            assertTrue(inspected.badXmlEntries.isEmpty(), "badXml=${inspected.badXmlEntries}")
            assertTrue(inspected.hwpxlibParsed)
            assertEquals(1, inspected.headerFooterTablesSkipped)
            assertEquals(1, inspected.nestedTables)
            assertEquals(3, inspected.tablesCount)
            assertTrue(inspected.mergedCells >= 1)
            assertTrue(inspected.binDataCrcs.containsKey("BinData/seal.png"))

            val report = HwpxSurgicalParser.surgicalRoundTrip(
                inputFile = input,
                outputFile = output,
                docId = "SYNTH-HWPX-01",
                marker = "SYNTH_HWPX_BODY_EDIT_01",
            )
            assertTrue(report.passed, "Expected HWPX surgical round-trip pass: $report")
            assertTrue(report.headerTablesBypassed >= 1)
            assertTrue(report.mimetypeFirstStored)
            assertTrue(report.geometryIntact)
            assertTrue(report.binDataIntact)
            assertTrue(report.markerFoundInXml)
            assertTrue(report.markerFoundInHwpxlib)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `test04 cp949 dirty csv parser prevents mojibake and enforces 20-byte character-boundary truncation`() {
        val dir = Files.createTempDirectory("os-cp949-test").toFile()
        try {
            val csv = File(dir, "synthetic-ap-cp949.csv")
            Cp949ApParser.generateSyntheticDirtyCsv(csv, rowCount = 500)
            val parsed = Cp949ApParser.parseDirtyCsvStrict(csv)

            assertEquals(500, parsed.vouchers.size)
            assertEquals(0, parsed.mojibakeCount)
            assertTrue(parsed.maxBankMemoCp949Bytes <= 20)
            assertTrue(parsed.odd19ByteTruncations > 0, "Expected 19-byte character-boundary Hangul truncations")
            assertTrue(parsed.even20ByteTruncations > 0, "Expected 20-byte Hangul truncations")

            val soleProps = parsed.vouchers.filter { it.vendorKind == "SOLE_PROP" }
            assertEquals(250, soleProps.size)
            assertTrue(soleProps.all { !it.extractedRrn.isNullOrBlank() && !it.extractedMobile.isNullOrBlank() })

            val extendedSamples = listOf("㈜가온정밀_똠방공구_샾용접_뷁운송_테스트적요")
            for (sample in extendedSamples) {
                val truncated = Cp949ApParser.truncateCp949BytesSafe(sample, 20)
                val roundTrip = String(truncated.toByteArray(Cp949ApParser.CP949), Cp949ApParser.CP949)
                assertEquals(truncated, roundTrip)
                assertTrue(truncated.toByteArray(Cp949ApParser.CP949).size <= 20)
            }
        } finally {
            dir.deleteRecursively()
        }
    }
}
