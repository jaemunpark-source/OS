package kr.ai.os.ingest.publicfeeds

import kr.ai.os.ingest.Cp949ApParser
import kr.ai.os.ingest.HwpV5BinaryParser
import kr.dogfoot.hwpxlib.tool.blankfilemaker.BlankFileMaker
import kr.dogfoot.hwpxlib.writer.HWPXWriter
import java.io.File
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

data class PublicCorpusLoadSummary(
    val loadedFeedCount: Int,
    val feedItemCounts: Map<PublicFeedSourceId, Int>,
    val seoulSanitizedRedactions: Int,
    val institutionalSanitizedRedactions: Int,
    val provincialSanitizedRedactions: Int,
    val precedentsSkippedNtsStubs: Int,
    val ftcSubcontractIndustriesLoaded: Int,
    val osiSchemaReposLoaded: Int,
    val allFeedsTaggedStagedUnverified: Boolean,
)

/**
 * Deterministic synthetic/recorded zero-key sample bundle builders and end-to-end corpus runner
 * covering ALL 13 commercial-safe Korean public feeds from B4-Expanded Sweep 3.
 * Zero real customer rows, zero real personal emails, zero host paths, zero non-commercial feeds.
 */
object PublicFeedSampleBundles {
    val FTC_6_CONTRACT_BOARDS: List<String> = listOf(
        "표준하도급계약서",
        "표준가맹계약서",
        "표준유통거래계약서",
        "표준대리점거래계약서",
        "표준약관",
        "표준비밀유지계약서",
    )

    val FTC_28_SUBCONTRACT_INDUSTRIES: List<Pair<String, String>> = listOf(
        "01" to "건설업",
        "02" to "기계업종",
        "03" to "전기전자업종",
        "04" to "자동차업종",
        "05" to "조선업종",
        "06" to "금형업종",
        "07" to "화학업종",
        "08" to "섬유업종",
        "09" to "음식료업종",
        "10" to "제약업종",
        "11" to "소프트웨어업종",
        "12" to "정보통신공사업",
        "13" to "엔지니어링업종",
        "14" to "광고업종",
        "15" to "방송업종",
        "16" to "화물운송업종",
        "17" to "해외건설업종",
        "18" to "철강업종",
        "19" to "가구조립업종",
        "20" to "경비업종",
        "21" to "전시행사업종",
        "22" to "의료기기업종",
        "23" to "바이오업종",
        "24" to "태양광발전업종",
        "25" to "승강기설치업종",
        "26" to "소방시설공사업",
        "27" to "디자인업종",
        "28" to "물류창고업종",
    )

    fun buildMinimalHwpxWithBodyLines(outFile: File, bodyLines: List<String>): File {
        outFile.parentFile?.mkdirs()
        val blankBytes = HWPXWriter.toBytes(BlankFileMaker.make())
        val rawEntries = kr.ai.os.ingest.ArchiveXmlSecurityGuard.readBoundedZipStream(blankBytes)
        val secXml = String(rawEntries.getValue("Contents/section0.xml"), StandardCharsets.UTF_8)
        val closingTag = "</hs:sec>"
        val insertIdx = secXml.lastIndexOf(closingTag)
        val pBlocks = bodyLines.mapIndexed { idx, line ->
            val escaped = line
                .replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
            """<hp:p id="${5000 + idx}" paraPrIDRef="0" styleIDRef="0" pageBreak="0" columnBreak="0" merged="0"><hp:run charPrIDRef="0"><hp:t>$escaped</hp:t></hp:run></hp:p>"""
        }.joinToString("\n")
        val updatedSec = secXml.substring(0, insertIdx) + pBlocks + "\n" + secXml.substring(insertIdx)
        rawEntries["Contents/section0.xml"] = updatedSec.toByteArray(StandardCharsets.UTF_8)
        val mimeBytes = rawEntries.remove("mimetype") ?: "application/hwp+zip".toByteArray(StandardCharsets.US_ASCII)

        ZipOutputStream(FileOutputStream(outFile)).use { zout ->
            val mimeEntry = ZipEntry("mimetype").apply {
                method = ZipEntry.STORED
                size = mimeBytes.size.toLong()
                compressedSize = mimeBytes.size.toLong()
                crc = CRC32().apply { update(mimeBytes) }.value
            }
            zout.putNextEntry(mimeEntry)
            zout.write(mimeBytes)
            zout.closeEntry()
            for ((name, data) in rawEntries) {
                zout.putNextEntry(ZipEntry(name).apply { method = ZipEntry.DEFLATED })
                zout.write(data)
                zout.closeEntry()
            }
        }
        return outFile
    }

    fun buildMinimalS301Xlsx(outFile: File): File {
        outFile.parentFile?.mkdirs()
        val contentTypes = """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
              <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
              <Default Extension="xml" ContentType="application/xml"/>
              <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
              <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
            </Types>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val rootRels = """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
              <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
            </Relationships>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val wbXml = """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
              <sheets><sheet name="기준단순경비율" sheetId="1" r:id="rId1"/></sheets>
            </workbook>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val wbRels = """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
              <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
            </Relationships>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val sheet1Xml = """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
              <sheetData>
                <row r="1">
                  <c r="A1" t="inlineStr"><is><t>귀속연도</t></is></c>
                  <c r="B1" t="inlineStr"><is><t>업종코드</t></is></c>
                  <c r="C1" t="inlineStr"><is><t>업종명</t></is></c>
                  <c r="D1" t="inlineStr"><is><t>기준경비율</t></is></c>
                  <c r="E1" t="inlineStr"><is><t>단순경비율</t></is></c>
                </row>
                <row r="2">
                  <c r="A2"><v>2025</v></c>
                  <c r="B2" t="inlineStr"><is><t>292900</t></is></c>
                  <c r="C2" t="inlineStr"><is><t>정밀기계제조업</t></is></c>
                  <c r="D2" t="inlineStr"><is><t>14.80</t></is></c>
                  <c r="E2" t="inlineStr"><is><t>88.20</t></is></c>
                </row>
                <row r="3">
                  <c r="A3"><v>2025</v></c>
                  <c r="B3" t="inlineStr"><is><t>722000</t></is></c>
                  <c r="C3" t="inlineStr"><is><t>소프트웨어개발공급업</t></is></c>
                  <c r="D3" t="inlineStr"><is><t>19.40</t></is></c>
                  <c r="E3" t="inlineStr"><is><t>64.10</t></is></c>
                </row>
              </sheetData>
            </worksheet>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        ZipOutputStream(FileOutputStream(outFile)).use { zout ->
            for ((name, bytes) in listOf(
                "[Content_Types].xml" to contentTypes,
                "_rels/.rels" to rootRels,
                "xl/workbook.xml" to wbXml,
                "xl/_rels/workbook.xml.rels" to wbRels,
                "xl/worksheets/sheet1.xml" to sheet1Xml,
            )) {
                zout.putNextEntry(ZipEntry(name))
                zout.write(bytes)
                zout.closeEntry()
            }
        }
        return outFile
    }

    fun sampleB403Xml(): ByteArray = """
        <?xml version="1.0" encoding="UTF-8"?>
        <openLawStatutes source="law.go.kr/lawmcp">
          <statute mst="265001" name="법인세법" effectiveDate="2026-01-01" articleKey="제19조" attachedFormId="FORM-CTAX-01">손금의 범위 및 증빙수취 의무</statute>
          <statute mst="265002" name="부가가치세법" effectiveDate="2026-01-01" articleKey="제32조" attachedFormId="FORM-VAT-01">세금계산서 발급 및 수정세금계산서 사유</statute>
          <statute mst="265003" name="상법" effectiveDate="2026-01-01" articleKey="제398조" attachedFormId="">이사 등과 회사 간의 거래 이사회 승인</statute>
        </openLawStatutes>
    """.trimIndent().toByteArray(StandardCharsets.UTF_8)

    fun sampleB407MetadataJson(): ByteArray = """
        {
          "source": "alio.go.kr",
          "corpus_total_rules": 42327,
          "rules": [
            {"rule_id": "ALIO-00001", "agency_name": "한국합성공단", "rule_title": "회계규정", "category": "재무회계"},
            {"rule_id": "ALIO-00002", "agency_name": "한국합성진흥원", "rule_title": "여비지급규칙", "category": "경비집행"}
          ]
        }
    """.trimIndent().toByteArray(StandardCharsets.UTF_8)

    fun sampleC101SeoulOdExpenseJson(): ByteArray = """
        {
          "odExpense": {
            "list_total_count": 2,
            "row": [
              {
                "ORG_NM": "서울특별시",
                "DEPT_NM": "재무국 세무과",
                "EXEC_DT": "2026-10-15 12:30",
                "TITLE": "세무과장 김가온 외 5명 시책추진 간담회 (연락처 02-2133-0101)",
                "EXEC_PURPOSE": "홍길동 주무관 및 유관기관 업무협의 오찬",
                "EXEC_AMOUNT": "240,000",
                "ATTENDEE_CNT": "6",
                "WRITER": "홍길동",
                "TARGET_NM": "김가온, 박서준",
                "TELNO": "02-2133-0101"
              },
              {
                "ORG_NM": "서울특별시",
                "DEPT_NM": "기획조정실",
                "EXEC_DT": "2026-10-18 18:10",
                "TITLE": "예산조정 간담회 오기 정정 환입 (담당: 이도현)",
                "EXEC_PURPOSE": "기획조정실장 최동욱 참석자: 정수진, 박민지 오찬 취소 환입",
                "EXEC_AMOUNT": "△120,000",
                "ATTENDEE_CNT": "4",
                "WRITER": "이도현",
                "TARGET_NM": "최동욱",
                "TELNO": "010-2222-3333"
              }
            ]
          }
        }
    """.trimIndent().toByteArray(StandardCharsets.UTF_8)

    fun sampleC102InstitutionalCsv(datasetId: String): ByteArray = """
        기관명,부서명,집행일자,제목,집행목적,집행금액,대상인원,작성자,대상자명,전화번호
        공공기관_$datasetId,경영지원팀,2026-10-20,팀장 김서연 유관기관 협의,주무관 한지훈 등 4명 업무추진 오찬 (010-4444-5555),"185,000",5,한지훈,김서연,02-3456-7890
        공공기관_$datasetId,재무회계팀,2026-10-21,예산정산 환입,"과장 윤재호 협의 취소 환입","▲45,000",3,박하준,윤재호,02-3456-7891
    """.trimIndent().toByteArray(StandardCharsets.UTF_8)

    fun sampleC202PrecedentsJson(): ByteArray = """
        {
          "source": "law.go.kr/lawmcp",
          "precedents": [
            {
              "precedent_id": "PREC-2023DU41234",
              "court_name": "대법원",
              "case_number": "2023두41234",
              "decision_date": "2024-06-13",
              "title": "법인세부과처분취소",
              "body_availability": "본문조회: 가능",
              "holding_summary": "사실과 다른 세금계산서 수취 시 매입세액 불공제 및 선의·무과실 입증책임 기준"
            },
            {
              "precedent_id": "NTS-STUB-9901",
              "court_name": "국세청예규스텁",
              "case_number": "서면-2025-법규법인-0011",
              "decision_date": "2025-02-10",
              "title": "국세청 본문 미제공 스텁",
              "body_availability": "본문조회: 불가",
              "holding_summary": "본문조회: 불가"
            }
          ]
        }
    """.trimIndent().toByteArray(StandardCharsets.UTF_8)

    fun buildSampleC401FtcSubcontractZip(workDir: File): File {
        val zipFile = File(workDir, "ftc_subcontracts_54645.zip")
        val tmpHwpDir = File(workDir, "ftc_hwps").apply { mkdirs() }
        ZipOutputStream(FileOutputStream(zipFile)).use { zout ->
            for ((code, indName) in FTC_28_SUBCONTRACT_INDUSTRIES) {
                val hwp = File(tmpHwpDir, "${code}_${indName}.hwp")
                HwpV5BinaryParser.buildSyntheticHwpV5(
                    outFile = hwp,
                    paragraphs = listOf(
                        "공정거래위원회 표준하도급계약서 ($indName)",
                        "제1조(목적) 원사업자와 수급사업자 간 공정한 하도급거래 질서 확립",
                        "지연이자 및 대금지급 기준금액 10,000,000원",
                    ),
                    tableRows = 2,
                    tableCols = 3,
                    compressed = true,
                )
                val bytes = kr.ai.os.ingest.ArchiveXmlSecurityGuard.readBoundedFileBytes(
                    hwp,
                    kr.ai.os.ingest.ArchiveSecurityLimits.DEFAULT.maxOle2TotalBytes,
                )
                zout.putNextEntry(ZipEntry("subcontracts/${code}_${indName}.hwp"))
                zout.write(bytes)
                zout.closeEntry()
            }
        }
        return zipFile
    }

    fun sampleC503NtsStatsCsv(datasetId: String): ByteArray = """
        귀속연도,공익유형,법인수,총자산가액,기부금수입
        2025,학술장학,"1,240","4,520,000,000,000","310,500,000,000"
        2025,사회복지,"3,810","8,150,000,000,000","920,000,000,000"
    """.trimIndent().toByteArray(StandardCharsets.UTF_8)

    fun sampleC603NinePermissiveOsiReposJson(): ByteArray = """
        {
          "repositories": [
            {"repo_full_name": "modelcontextprotocol/specification", "spdx_license": "MIT", "schema_family": "MCP_PROTOCOL_SCHEMA", "usage_scope": "SCHEMA_SPEC_AND_TEST_PARITY_ONLY", "runtime_language": "KOTLIN_JVM_ONLY", "pinned_spec_version": "2025-11-25"},
            {"repo_full_name": "modelcontextprotocol/kotlin-sdk", "spdx_license": "MIT", "schema_family": "MCP_KOTLIN_SDK_SCHEMA", "usage_scope": "SCHEMA_SPEC_AND_TEST_PARITY_ONLY", "runtime_language": "KOTLIN_JVM_ONLY", "pinned_spec_version": "0.5.0"},
            {"repo_full_name": "json-schema-org/json-schema-spec", "spdx_license": "MIT", "schema_family": "JSON_SCHEMA_2020_12", "usage_scope": "SCHEMA_SPEC_AND_TEST_PARITY_ONLY", "runtime_language": "KOTLIN_JVM_ONLY", "pinned_spec_version": "2020-12"},
            {"repo_full_name": "OAI/OpenAPI-Specification", "spdx_license": "Apache-2.0", "schema_family": "OPENAPI_3_1", "usage_scope": "SCHEMA_SPEC_AND_TEST_PARITY_ONLY", "runtime_language": "KOTLIN_JVM_ONLY", "pinned_spec_version": "3.1.1"},
            {"repo_full_name": "FasterXML/jackson-databind", "spdx_license": "Apache-2.0", "schema_family": "CANONICAL_JSON_PARITY", "usage_scope": "SCHEMA_SPEC_AND_TEST_PARITY_ONLY", "runtime_language": "KOTLIN_JVM_ONLY", "pinned_spec_version": "2.18.2"},
            {"repo_full_name": "apache/poi", "spdx_license": "Apache-2.0", "schema_family": "OOXML_OLE2_SCHEMA", "usage_scope": "SCHEMA_SPEC_AND_TEST_PARITY_ONLY", "runtime_language": "KOTLIN_JVM_ONLY", "pinned_spec_version": "5.3.0"},
            {"repo_full_name": "neolord0/hwpxlib", "spdx_license": "Apache-2.0", "schema_family": "OWPML_HWPX_SCHEMA", "usage_scope": "SCHEMA_SPEC_AND_TEST_PARITY_ONLY", "runtime_language": "KOTLIN_JVM_ONLY", "pinned_spec_version": "1.0.9"},
            {"repo_full_name": "cloudevents/spec", "spdx_license": "Apache-2.0", "schema_family": "CLOUDEVENTS_ENVELOPE", "usage_scope": "SCHEMA_SPEC_AND_TEST_PARITY_ONLY", "runtime_language": "KOTLIN_JVM_ONLY", "pinned_spec_version": "1.0.2"},
            {"repo_full_name": "google/cel-spec", "spdx_license": "Apache-2.0", "schema_family": "DETERMINISTIC_RULE_AST", "usage_scope": "SCHEMA_SPEC_AND_TEST_PARITY_ONLY", "runtime_language": "KOTLIN_JVM_ONLY", "pinned_spec_version": "0.22.0"}
          ]
        }
    """.trimIndent().toByteArray(StandardCharsets.UTF_8)

    fun sampleS208ProvincialCp949Csv(datasetId: String): ByteArray = """
        기관명,부서명,집행일자,제목,집행목적,집행금액,대상인원,WRITER,TARGET_NM,TELNO
        광역도청_$datasetId,경제정책과,2026-09-12,과장 정민호 중소기업 간담회,도지사 강태우 외 6명 현장점검 오찬 (031-8008-1234),"320,000",7,정민호,강태우,031-8008-1234
        광역도청_$datasetId,세정과,2026-09-15,지방세 협의 환입,사무관 송지아 간담회 부분취소,"△60,000",4,송지아,임도윤,010-7777-8888
    """.trimIndent().toByteArray(Cp949ApParser.CP949)

    fun sampleS303MoelMinWageCsv(): ByteArray = """
        적용연도,시간급_원,월환산액_209시간_원,적용시작일,적용종료일
        2025,"10,030","2,096,270",2025-01-01,2025-12-31
        2026,"10,320","2,156,880",2026-01-01,2026-12-31
    """.trimIndent().toByteArray(StandardCharsets.UTF_8)

    fun sampleS305RetentionJson(): ByteArray = """
        {
          "retention_rules": [
            {"guide_dataset_id": "15105467", "statute_mst_id": "236053", "document_class": "전자화문서_회계장부", "retention_years": 10, "electronic_original_valid": true, "statutory_basis": "전자문서 및 전자거래 기본법 제4조의2 / 상법 제33조"},
            {"guide_dataset_id": "15105467", "statute_mst_id": "236053", "document_class": "전자세금계산서_및_전표", "retention_years": 5, "electronic_original_valid": true, "statutory_basis": "국세기본법 제85조의3 / 전자문서법 제5조"}
          ]
        }
    """.trimIndent().toByteArray(StandardCharsets.UTF_8)

    fun sampleS310OrdinanceJson(): ByteArray = """
        {
          "ordinances": [
            {"ordinance_id": "ORD-SEOUL-LTAX-01", "parent_statute_id": "STAT-LOCAL-TAX", "title": "서울특별시 시세 조례", "municipality": "서울특별시"},
            {"ordinance_id": "ORD-GYEONGGI-LTAX-01", "parent_statute_id": "STAT-LOCAL-TAX", "title": "경기도 도세 조례", "municipality": "경기도"}
          ]
        }
    """.trimIndent().toByteArray(StandardCharsets.UTF_8)

    fun sampleS310AdminRuleXml(): ByteArray = """
        <?xml version="1.0" encoding="UTF-8"?>
        <lawHierarchy>
          <ruleNode id="STAT-LOCAL-TAX" parentId="" level="STATUTE" title="지방세법" authority="행정안전부" endpoint="law.go.kr/lawmcp:get_law_hierarchy"/>
          <ruleNode id="DECREE-LOCAL-TAX" parentId="STAT-LOCAL-TAX" level="ENFORCEMENT_DECREE" title="지방세법 시행령" authority="행정안전부" endpoint="law.go.kr/lawmcp:get_law_hierarchy"/>
          <ruleNode id="ADMRUL-NTS-2026-01" parentId="DECREE-LOCAL-TAX" level="ADMIN_RULE" title="전자세금계산서 발급 고시" authority="국세청" endpoint="law.go.kr/LSW/admRulLsInfoP.do"/>
        </lawHierarchy>
    """.trimIndent().toByteArray(StandardCharsets.UTF_8)

    /**
     * Executes deterministic loading and sanitization of ALL 13 zero-key commercial-safe
     * Korean public feeds into a temporary working directory.
     */
    fun loadAll13ZeroKeyFeeds(workDir: File): PublicCorpusLoadSummary {
        workDir.mkdirs()
        val counts = linkedMapOf<PublicFeedSourceId, Int>()
        var allStaged = true

        // 1. B4-03
        val form1 = buildMinimalHwpxWithBodyLines(File(workDir, "b403_form1.hwpx"), listOf("법인세법 별지 제1호 서식"))
        val form2 = buildMinimalHwpxWithBodyLines(File(workDir, "b403_form2.hwpx"), listOf("부가가치세법 별지 제11호 서식"))
        val b403 = PublicFeedLoaders.loadB403OpenLawStatutes(
            sampleB403Xml(),
            mapOf("FORM-CTAX-01" to form1, "FORM-VAT-01" to form2),
        )
        counts[PublicFeedSourceId.B4_03] = b403.value.size
        allStaged = allStaged && b403.lifecycleState == "STAGED_UNVERIFIED"

        // 2. B4-07
        val alio1 = HwpV5BinaryParser.buildSyntheticHwpV5(File(workDir, "alio_00001.hwp"), listOf("제1장 총칙", "회계처리기준 1,000,000원"))
        val alio2 = HwpV5BinaryParser.buildSyntheticHwpV5(File(workDir, "alio_00002.hwp"), listOf("여비지급기준", "출장비 정산 환입 △50,000원"))
        val b407 = PublicFeedLoaders.loadB407AlioAgencyRules(
            sampleB407MetadataJson(),
            mapOf("ALIO-00001" to alio1, "ALIO-00002" to alio2),
        )
        counts[PublicFeedSourceId.B4_07] = b407.value.loadedRules.size
        allStaged = allStaged && b407.lifecycleState == "STAGED_UNVERIFIED"

        // 3. C1-01
        val c101 = PublicFeedLoaders.loadC101SeoulOdExpense(sampleC101SeoulOdExpenseJson(), mode = "sample")
        counts[PublicFeedSourceId.C1_01] = c101.value.size
        allStaged = allStaged && c101.lifecycleState == "STAGED_UNVERIFIED"

        // 4. C1-02 (all 5 verified datasets)
        var c102Count = 0
        var c102Redactions = 0
        for (ds in PublicFeedLoaders.C1_02_DATASET_IDS) {
            val loaded = PublicFeedLoaders.loadC102DataGoKrInstitutionalExpense(ds, sampleC102InstitutionalCsv(ds))
            c102Count += loaded.value.size
            c102Redactions += loaded.value.sumOf { it.redactedPatternCount }
            allStaged = allStaged && loaded.lifecycleState == "STAGED_UNVERIFIED"
        }
        counts[PublicFeedSourceId.C1_02] = c102Count

        // 5. C2-02
        val c202 = PublicFeedLoaders.loadC202SupremeCourtPrecedents(sampleC202PrecedentsJson())
        counts[PublicFeedSourceId.C2_02] = c202.value.loadedPrecedents.size
        allStaged = allStaged && c202.lifecycleState == "STAGED_UNVERIFIED"

        // 6. C4-01
        val ftcZip = buildSampleC401FtcSubcontractZip(workDir)
        val c401 = PublicFeedLoaders.loadC401FtcSubcontractsZip(FTC_6_CONTRACT_BOARDS, ftcZip)
        counts[PublicFeedSourceId.C4_01] = c401.value.subcontractTemplates.size
        allStaged = allStaged && c401.lifecycleState == "STAGED_UNVERIFIED"

        // 7. C5-03 (both CSV datasets)
        var c503Count = 0
        for (ds in PublicFeedLoaders.C5_03_DATASET_IDS) {
            val loaded = PublicFeedLoaders.loadC503NtsPublicInterestStatsCsv(ds, "nts_$ds.csv", sampleC503NtsStatsCsv(ds))
            c503Count += loaded.value.size
            allStaged = allStaged && loaded.lifecycleState == "STAGED_UNVERIFIED"
        }
        counts[PublicFeedSourceId.C5_03] = c503Count

        // 8. C6-03
        val c603 = PublicFeedLoaders.loadC603PermissiveOsiSchemaRepos(sampleC603NinePermissiveOsiReposJson())
        counts[PublicFeedSourceId.C6_03] = c603.value.size
        allStaged = allStaged && c603.lifecycleState == "STAGED_UNVERIFIED"

        // 9. S2-08 (all 4 provincial datasets)
        var s208Count = 0
        var s208Redactions = 0
        for (ds in PublicFeedLoaders.S2_08_DATASET_IDS) {
            val loaded = PublicFeedLoaders.loadS208ProvincialExpense(ds, sampleS208ProvincialCp949Csv(ds))
            s208Count += loaded.value.size
            s208Redactions += loaded.value.sumOf { it.redactedPatternCount }
            allStaged = allStaged && loaded.lifecycleState == "STAGED_UNVERIFIED"
        }
        counts[PublicFeedSourceId.S2_08] = s208Count

        // 10. S3-01 (both 15050748 .xlsx and 15036323 .hwpx)
        val s301Xlsx = buildMinimalS301Xlsx(File(workDir, "nts_15050748.xlsx"))
        val s301Hwpx = buildMinimalHwpxWithBodyLines(
            File(workDir, "nts_15036323.hwpx"),
            listOf("2025|519111|도매및상품중개업|11.20|86.00"),
        )
        val s301a = PublicFeedLoaders.loadS301NtsExpenseRatios("15050748", s301Xlsx)
        val s301b = PublicFeedLoaders.loadS301NtsExpenseRatios("15036323", s301Hwpx)
        counts[PublicFeedSourceId.S3_01] = s301a.value.size + s301b.value.size
        allStaged = allStaged && s301a.lifecycleState == "STAGED_UNVERIFIED" && s301b.lifecycleState == "STAGED_UNVERIFIED"

        // 11. S3-03
        val moelHwpx = buildMinimalHwpxWithBodyLines(
            File(workDir, "moel_2026_min_wage_notice.hwpx"),
            listOf("고용노동부 고시 제2025-48호 2026년 적용 최저임금 시간급 10,320원"),
        )
        val s303 = PublicFeedLoaders.loadS303MoelMinimumWage(sampleS303MoelMinWageCsv(), moelHwpx)
        counts[PublicFeedSourceId.S3_03] = s303.value.size
        allStaged = allStaged && s303.lifecycleState == "STAGED_UNVERIFIED"

        // 12. S3-05
        val s305 = PublicFeedLoaders.loadS305MsitElectronicDocsRetention(sampleS305RetentionJson())
        counts[PublicFeedSourceId.S3_05] = s305.value.size
        allStaged = allStaged && s305.lifecycleState == "STAGED_UNVERIFIED"

        // 13. S3-10
        val s310 = PublicFeedLoaders.loadS310OrdinancesAndAdminRuleHierarchy(
            sampleS310OrdinanceJson(),
            sampleS310AdminRuleXml(),
        )
        counts[PublicFeedSourceId.S3_10] = s310.value.ordinances.size + s310.value.hierarchyNodes.size
        allStaged = allStaged && s310.lifecycleState == "STAGED_UNVERIFIED"

        return PublicCorpusLoadSummary(
            loadedFeedCount = counts.size,
            feedItemCounts = counts,
            seoulSanitizedRedactions = c101.value.sumOf { it.redactedPatternCount },
            institutionalSanitizedRedactions = c102Redactions,
            provincialSanitizedRedactions = s208Redactions,
            precedentsSkippedNtsStubs = c202.value.skippedStubCount,
            ftcSubcontractIndustriesLoaded = c401.value.subcontractTemplates.size,
            osiSchemaReposLoaded = c603.value.size,
            allFeedsTaggedStagedUnverified = allStaged,
        )
    }
}
