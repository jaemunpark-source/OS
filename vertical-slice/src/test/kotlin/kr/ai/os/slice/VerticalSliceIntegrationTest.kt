package kr.ai.os.slice

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.BatchItemDecision
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.CardRenderSanitizer
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.PiiVault
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.TaintEnvelope
import kr.ai.os.core.WriteGate
import kr.ai.os.ingest.Cp949ApParser
import kr.dogfoot.hwpxlib.tool.blankfilemaker.BlankFileMaker
import kr.dogfoot.hwpxlib.writer.HWPXWriter
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileOutputStream
import java.net.URLClassLoader
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.sql.DriverManager
import java.sql.SQLException
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class VerticalSliceIntegrationTest {
    private lateinit var cfg: PgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var readerPool: HikariDataSource
    private lateinit var writeGate: WriteGate

    private val mainEntity = EntityId("ENT_VS_MAIN")
    private val peerEntity = EntityId("ENT_VS_PEER")
    private val periodNov = PeriodId("2026-11")

    private val staffActor = ActorRef(ActorKind.HUMAN, "human:fin_staff_1", "SEAT_FIN_STAFF", "pers_fin_staff_1", "pkey_fin_staff_1")
    private val mgrActor = ActorRef(ActorKind.HUMAN, "human:fin_mgr_1", "SEAT_FIN_MGR", "pers_fin_mgr_1", "pkey_fin_mgr_1")
    private val cfoActor = ActorRef(ActorKind.HUMAN, "human:cfo_1", "SEAT_CFO", "pers_cfo_1", "pkey_cfo_1", hw2faVerified = true)

    private lateinit var postingSummary: ApPostingSummary

    private val sample1x1PngBytes: ByteArray = Base64.getDecoder().decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
    )

    @BeforeClass
    fun setUp() {
        cfg = PgConfig()
        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = true)
        DatabasePool.preProvisionPeriods(
            cfg,
            (1..12).map { PeriodId(String.format("2026-%02d", it)) } + PeriodId("2026-12-ADJ1"),
        )
        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "vs-writer-test", maxPoolSize = 28)
        readerPool = DatabasePool.createPool(cfg, cfg.readerRole, cfg.readerPassword, "vs-reader-test", maxPoolSize = 4, autoCommit = true)
        writeGate = WriteGate(writerPool)
        seedVerticalSliceTenant(mainEntity)
        seedVerticalSliceTenant(peerEntity)
        KoreanApPostingService.registerDomainPackSanitizerRules()
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::readerPool.isInitialized) readerPool.close()
        if (::writerPool.isInitialized) writerPool.close()
    }

    private fun seedVerticalSliceTenant(entityId: EntityId) {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,'default') ON CONFLICT DO NOTHING",
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['vendor.finance.v1'],0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            val seats = listOf(
                Triple("SEAT_FIN_STAFF", "FIN_STAFF", arrayOf("FINANCE", "PLANT", "PRIVACY")),
                Triple("SEAT_FIN_MGR", "FIN_MGR", arrayOf("FINANCE", "PRIVACY")),
                Triple("SEAT_CFO", "CFO", arrayOf("FINANCE", "PRIVACY", "GOV")),
                Triple("SEAT_HANDOVER_TEST", "AP_CLERK", arrayOf("FINANCE")),
            )
            for ((sid, code, comps) in seats) {
                conn.prepareStatement(
                    "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, status, valid_from_seq) VALUES (?,?,?,?,'INDIVIDUAL_SEAT',?,'ACTIVE',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, sid)
                    ps.setString(3, entityId.value)
                    ps.setString(4, code)
                    ps.setArray(5, conn.createArrayOf("text", comps))
                    ps.executeUpdate()
                }
            }
            val holdings = listOf(
                Triple("SEAT_FIN_STAFF", "pers_fin_staff_1", "pkey_fin_staff_1"),
                Triple("SEAT_FIN_MGR", "pers_fin_mgr_1", "pkey_fin_mgr_1"),
                Triple("SEAT_CFO", "pers_cfo_1", "pkey_cfo_1"),
                Triple("SEAT_HANDOVER_TEST", "pers_handover_a", "pkey_handover_a"),
            )
            for ((sid, ptok, pkey) in holdings) {
                conn.prepareStatement(
                    "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?,?,?,?,?,?,'PRIMARY',now(),0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, "hold_${entityId.value}_$sid")
                    ps.setString(3, entityId.value)
                    ps.setString(4, sid)
                    ps.setString(5, ptok)
                    ps.setString(6, pkey)
                    ps.executeUpdate()
                }
            }
            conn.prepareStatement(
                """
                INSERT INTO b3a_authority_matrix
                  (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale, valid_from_seq)
                VALUES (?,?,'SEAT_FIN_MGR','vendor.finance.v1','fin.ap_voucher',500000000,2000000000,'KRW',0,0),
                       (?,?,'SEAT_CFO','vendor.finance.v1','fin.ap_voucher',2000000000,10000000000,'KRW',0,0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.setObject(3, UUID.randomUUID())
                ps.setString(4, entityId.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                """
                INSERT INTO entitlement_module
                  (row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id, activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq)
                VALUES (?,?,'FIN-AP','vendor.finance.v1','gl','SEAT_CFO','LIVE','EXTERNAL_ORACLE','RUNG_3_AUTO_STATUTORY','ORACLE_ELIGIBLE',TRUE,0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            conn.commit()
        }
    }

    private fun buildMinimalSyntheticXlsx(dest: File) {
        val entries = listOf(
            "[Content_Types].xml" to """
                <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
                <Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
                  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
                  <Default Extension="xml" ContentType="application/xml"/>
                  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
                  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
                </Types>
            """.trimIndent().toByteArray(StandardCharsets.UTF_8),
            "_rels/.rels" to """
                <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
                <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
                  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
                </Relationships>
            """.trimIndent().toByteArray(StandardCharsets.UTF_8),
            "xl/workbook.xml" to """
                <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
                <workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
                  <sheets><sheet name="매입집계 " sheetId="1" r:id="rId1"/></sheets>
                </workbook>
            """.trimIndent().toByteArray(StandardCharsets.UTF_8),
            "xl/_rels/workbook.xml.rels" to """
                <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
                <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
                  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
                </Relationships>
            """.trimIndent().toByteArray(StandardCharsets.UTF_8),
            "xl/worksheets/sheet1.xml" to """
                <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
                <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
                  <sheetData>
                    <row r="1"><c r="A1"><v>1000</v></c><c r="B1"><f>A1*2</f><v>2000</v></c></row>
                  </sheetData>
                </worksheet>
            """.trimIndent().toByteArray(StandardCharsets.UTF_8),
        )
        ZipOutputStream(FileOutputStream(dest)).use { zout ->
            for ((name, bytes) in entries) {
                zout.putNextEntry(ZipEntry(name))
                zout.write(bytes)
                zout.closeEntry()
            }
        }
    }

    private fun buildMinimalSyntheticHwpx(dest: File) {
        val blankBytes = HWPXWriter.toBytes(BlankFileMaker.make())
        val entries = linkedMapOf<String, ByteArray>()
        ZipInputStream(ByteArrayInputStream(blankBytes)).use { zin ->
            var e = zin.nextEntry
            while (e != null) {
                entries[e.name] = zin.readBytes()
                e = zin.nextEntry
            }
        }
        val secXml = String(entries.getValue("Contents/section0.xml"), StandardCharsets.UTF_8)
        val idx = secXml.lastIndexOf("</hs:sec>")
        val extra = """
            <hp:p id="101" paraPrIDRef="0" styleIDRef="0" pageBreak="0" columnBreak="0" merged="0">
              <hp:run charPrIDRef="0">
                <hp:ctrl>
                  <hp:header id="1" applyPageType="BOTH">
                    <hp:subList id="" textDirection="HORIZONTAL" lineWrap="BREAK" vertAlign="CENTER" linkListIDRef="0" linkListNextIDRef="0" textWidth="42520" textHeight="4252" hasTextRef="0" hasNumRef="0">
                      <hp:p id="102" paraPrIDRef="0" styleIDRef="0" pageBreak="0" columnBreak="0" merged="0">
                        <hp:run charPrIDRef="0">
                          <hp:tbl id="1" zOrder="0" numberingType="TABLE" textWrap="TOP_AND_BOTTOM" textFlow="BOTH_SIDES" lock="0" dropcapstyle="None" pageBreak="CELL" repeatHeader="1" rowCnt="1" colCnt="1" cellSpacing="0" borderFillIDRef="3" noAdjust="0">
                            <hp:sz width="40000" widthRelTo="ABSOLUTE" height="2000" heightRelTo="ABSOLUTE" protect="0"/>
                            <hp:pos treatAsChar="0" affectLSpacing="0" flowWithText="1" allowOverlap="0" holdAnchorAndSO="0" vertRelTo="PARA" horzRelTo="COLUMN" vertAlign="TOP" horzAlign="LEFT" vertOffset="0" horzOffset="0"/>
                            <hp:outMargin left="0" right="0" top="0" bottom="0"/>
                            <hp:inMargin left="0" right="0" top="0" bottom="0"/>
                            <hp:tr><hp:tc name="" header="0" hasMargin="0" protect="0" editable="0" dirty="0" borderFillIDRef="3">
                              <hp:subList id="" textDirection="HORIZONTAL" lineWrap="BREAK" vertAlign="CENTER" linkListIDRef="0" linkListNextIDRef="0" textWidth="0" textHeight="0" hasTextRef="0" hasNumRef="0">
                                <hp:p id="103" paraPrIDRef="0" styleIDRef="0" pageBreak="0" columnBreak="0" merged="0"><hp:run charPrIDRef="0"><hp:t>머리글표</hp:t></hp:run></hp:p>
                              </hp:subList>
                              <hp:cellAddr colAddr="0" rowAddr="0"/><hp:cellSpan colSpan="1" rowSpan="1"/><hp:cellSz width="40000" height="2000"/><hp:cellMargin left="0" right="0" top="0" bottom="0"/>
                            </hp:tc></hp:tr>
                          </hp:tbl><hp:t/>
                        </hp:run>
                      </hp:p>
                    </hp:subList>
                  </hp:header>
                </hp:ctrl><hp:t>지출결의증빙</hp:t>
              </hp:run>
            </hp:p>
            <hp:p id="201" paraPrIDRef="0" styleIDRef="0" pageBreak="0" columnBreak="0" merged="0">
              <hp:run charPrIDRef="0">
                <hp:tbl id="2" zOrder="0" numberingType="TABLE" textWrap="TOP_AND_BOTTOM" textFlow="BOTH_SIDES" lock="0" dropcapstyle="None" pageBreak="CELL" repeatHeader="1" rowCnt="1" colCnt="1" cellSpacing="0" borderFillIDRef="3" noAdjust="0">
                  <hp:sz width="40000" widthRelTo="ABSOLUTE" height="2000" heightRelTo="ABSOLUTE" protect="0"/>
                  <hp:pos treatAsChar="0" affectLSpacing="0" flowWithText="1" allowOverlap="0" holdAnchorAndSO="0" vertRelTo="PARA" horzRelTo="COLUMN" vertAlign="TOP" horzAlign="LEFT" vertOffset="0" horzOffset="0"/>
                  <hp:outMargin left="0" right="0" top="0" bottom="0"/><hp:inMargin left="0" right="0" top="0" bottom="0"/>
                  <hp:tr><hp:tc name="" header="0" hasMargin="0" protect="0" editable="0" dirty="0" borderFillIDRef="3">
                    <hp:subList id="" textDirection="HORIZONTAL" lineWrap="BREAK" vertAlign="CENTER" linkListIDRef="0" linkListNextIDRef="0" textWidth="0" textHeight="0" hasTextRef="0" hasNumRef="0">
                      <hp:p id="202" paraPrIDRef="0" styleIDRef="0" pageBreak="0" columnBreak="0" merged="0"><hp:run charPrIDRef="0"><hp:t/></hp:run></hp:p>
                    </hp:subList>
                    <hp:cellAddr colAddr="0" rowAddr="0"/><hp:cellSpan colSpan="1" rowSpan="1"/><hp:cellSz width="40000" height="2000"/><hp:cellMargin left="0" right="0" top="0" bottom="0"/>
                  </hp:tc></hp:tr>
                </hp:tbl><hp:t/>
              </hp:run>
            </hp:p>
        """.trimIndent()
        entries["Contents/section0.xml"] = (secXml.substring(0, idx) + extra + secXml.substring(idx)).toByteArray(StandardCharsets.UTF_8)
        entries["BinData/seal.png"] = sample1x1PngBytes

        val mimetype = entries.remove("mimetype") ?: "application/hwp+zip".toByteArray(StandardCharsets.US_ASCII)
        ZipOutputStream(FileOutputStream(dest)).use { zout ->
            val mEntry = ZipEntry("mimetype").apply {
                method = ZipEntry.STORED
                size = mimetype.size.toLong()
                compressedSize = mimetype.size.toLong()
                crc = CRC32().apply { update(mimetype) }.value
            }
            zout.putNextEntry(mEntry)
            zout.write(mimetype)
            zout.closeEntry()
            for ((name, bytes) in entries) {
                zout.putNextEntry(ZipEntry(name).apply { method = ZipEntry.DEFLATED })
                zout.write(bytes)
                zout.closeEntry()
            }
        }
    }

    private fun resolveWorkerClasspath(): String {
        val urls = linkedSetOf<String>()
        var cl: ClassLoader? = VerticalSliceIntegrationTest::class.java.classLoader
        while (cl != null) {
            if (cl is URLClassLoader) {
                for (u in cl.urLs) {
                    runCatching { File(u.toURI()).absolutePath }.getOrNull()?.let { urls.add(it) }
                }
            }
            cl = cl.parent
        }
        val sysCp = System.getProperty("java.class.path") ?: ""
        return if (urls.isNotEmpty()) urls.joinToString(File.pathSeparator) else sysCp
    }

    @Test
    fun test01EndToEndCp949AndSurgicalDocPostingZeroPiiLeakAndZeroTbDrift() {
        val dir = Files.createTempDirectory("os-vs-day1").toFile()
        try {
            val csv = File(dir, "ap-cp949.csv")
            val xlsx = File(dir, "evidence-ap.xlsx")
            val hwpx = File(dir, "evidence-ap.hwpx")
            Cp949ApParser.generateSyntheticDirtyCsv(csv, rowCount = 500)
            buildMinimalSyntheticXlsx(xlsx)
            buildMinimalSyntheticHwpx(hwpx)

            postingSummary = writerPool.connection.use { conn ->
                conn.autoCommit = true
                KoreanApPostingService.ingestAndPostApBatch(
                    connForVault = conn,
                    writeGate = writeGate,
                    entityId = mainEntity,
                    actor = staffActor,
                    period = periodNov,
                    csvFile = csv,
                    xlsxInput = xlsx,
                    hwpxInput = hwpx,
                    workDir = dir,
                )
            }

            assertEquals(500, postingSummary.voucherCount)
            assertEquals(500, postingSummary.committedCount)
            assertEquals(250, postingSummary.soleProprietorPiiVaulted)
            assertEquals(0, postingSummary.mojibakeCount)
            assertTrue(postingSummary.maxBankMemoCp949Bytes <= 20)
            assertTrue(postingSummary.ooxmlReport?.passed == true)
            assertTrue(postingSummary.hwpxReport?.passed == true)
            assertEquals(2, postingSummary.evidenceBlobTokens.size)
            assertEquals(0L, postingSummary.totalSupplyKrw + postingSummary.totalVatKrw + postingSummary.totalPayableKrw)

            writerPool.connection.use { conn ->
                conn.autoCommit = true
                val tbDrift = conn.prepareStatement(
                    "SELECT COALESCE(SUM(functional_amount), 0) FROM ledger_leg WHERE entity_id = ? AND resource_class = 'CURRENCY'",
                ).use { ps ->
                    ps.setString(1, mainEntity.value)
                    ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
                }
                assertEquals(0L, tbDrift)

                val plainRrnLeaks = conn.prepareStatement(
                    "SELECT COUNT(*) FROM event WHERE entity_id = ? AND payload_json::text ~ '[0-9]{6}-[1-4][0-9]{6}'",
                ).use { ps ->
                    ps.setString(1, mainEntity.value)
                    ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                }
                assertEquals(0, plainRrnLeaks)

                val t3PhoneLeaks = conn.prepareStatement(
                    "SELECT COUNT(*) FROM t3.sealed_act WHERE entity_id = ? AND act_metadata_json::text ~ '010-[0-9]{4}-[0-9]{4}'",
                ).use { ps ->
                    ps.setString(1, mainEntity.value)
                    ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                }
                assertEquals(0, t3PhoneLeaks)
            }

            // Pack-registered Korean statutory sanitizer rules block domain leaks while clean cards pass.
            assertEquals(
                "ERR_UI_LEAK_BLOCKED",
                assertFailsWith<Layer0Error> {
                    CardRenderSanitizer.sanitizeCard(
                        mapOf("card_type" to "CARD_1_STANDARD", "rationale_ko" to "수정세금계산서 발행 요청 (DT-FIN-02에 해당)"),
                    )
                }.code,
            )
            CardRenderSanitizer.sanitizeCard(
                mapOf("card_type" to "CARD_1_STANDARD", "title_ko" to "매입전표 500건 검토 요청 (PR2026-0042)"),
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test(dependsOnMethods = ["test01EndToEndCp949AndSurgicalDocPostingZeroPiiLeakAndZeroTbDrift"])
    fun test02SignBatchCasSplitTaintPreservationAndErasure() {
        val recMutate = UUID.randomUUID()
        // Commit v1 baseline for recMutate before staging pMutated (expectedVersion = 1).
        writeGate.submit(
            SubmitBundle(
                entityId = mainEntity,
                actor = staffActor,
                packId = "vendor.finance.v1",
                moduleId = "FIN-AP",
                recordType = "fin.ap_voucher",
                recordId = recMutate,
                compartmentId = "FINANCE",
                occurredOn = LocalDate.of(2026, 11, 10),
                attributedPeriod = periodNov,
                payload = mapOf("voucher_no" to "BASE-V1"),
            ),
        )
        val pClean = writeGate.submit(
            SubmitBundle(
                entityId = mainEntity,
                actor = staffActor,
                packId = "vendor.finance.v1",
                moduleId = "FIN-AP",
                recordType = "fin.ap_voucher",
                compartmentId = "FINANCE",
                occurredOn = LocalDate.of(2026, 11, 12),
                attributedPeriod = periodNov,
                stageAsProposal = true,
                uiLaneLabel = "5C",
                batchGroupKey = "CAS_BATCH",
                exposureMinor = 250_000L,
                payload = mapOf("voucher_no" to "BATCH-CLEAN-1"),
                freeTextSlots = mapOf("memo" to "일괄결재 정상 전표"),
                taint = TaintEnvelope(origin = OriginTaint.EXTERNAL_ORACLE_VERIFIED, verified = true, fenceTags = listOf("COMMERCIAL_STD")),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "51100_COGS_PURCHASE", amount = MinorAmount(250_000L, "KRW", 0)),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "25100_ACCOUNTS_PAYABLE", amount = MinorAmount(-250_000L, "KRW", 0)),
                ),
            ),
        )
        val pMutated = writeGate.submit(
            SubmitBundle(
                entityId = mainEntity,
                actor = staffActor,
                packId = "vendor.finance.v1",
                moduleId = "FIN-AP",
                recordType = "fin.ap_voucher",
                recordId = recMutate,
                expectedVersion = 1,
                compartmentId = "FINANCE",
                occurredOn = LocalDate.of(2026, 11, 12),
                attributedPeriod = periodNov,
                stageAsProposal = true,
                uiLaneLabel = "5C",
                batchGroupKey = "CAS_BATCH",
                exposureMinor = 300_000L,
                payload = mapOf("voucher_no" to "BATCH-MUT-2"),
                freeTextSlots = mapOf("memo" to "무효화 시 삭제될 스테이징 키"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "51100_COGS_PURCHASE", amount = MinorAmount(300_000L, "KRW", 0)),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "25100_ACCOUNTS_PAYABLE", amount = MinorAmount(-300_000L, "KRW", 0)),
                ),
            ),
        )
        val pStaleUi = writeGate.submit(
            SubmitBundle(
                entityId = mainEntity,
                actor = staffActor,
                packId = "vendor.finance.v1",
                moduleId = "FIN-AP",
                recordType = "fin.ap_voucher",
                compartmentId = "FINANCE",
                occurredOn = LocalDate.of(2026, 11, 12),
                attributedPeriod = periodNov,
                stageAsProposal = true,
                uiLaneLabel = "5C",
                batchGroupKey = "CAS_BATCH",
                exposureMinor = 150_000L,
                payload = mapOf("voucher_no" to "BATCH-STALE-3"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "51100_COGS_PURCHASE", amount = MinorAmount(150_000L, "KRW", 0)),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "25100_ACCOUNTS_PAYABLE", amount = MinorAmount(-150_000L, "KRW", 0)),
                ),
            ),
        )
        // Mutate recMutate to v2 so pMutated triggers Two-Way CAS-Drift invalidation.
        writeGate.submit(
            SubmitBundle(
                entityId = mainEntity,
                actor = staffActor,
                packId = "vendor.finance.v1",
                moduleId = "FIN-AP",
                recordType = "fin.ap_voucher",
                recordId = recMutate,
                expectedVersion = 1,
                compartmentId = "FINANCE",
                occurredOn = LocalDate.of(2026, 11, 12),
                attributedPeriod = periodNov,
                payload = mapOf("voucher_no" to "BASE-V2"),
            ),
        )

        // Maker cannot self-approve a staged batch item proposed by the same seat/person.
        val pSelf = writeGate.submit(
            SubmitBundle(
                entityId = mainEntity,
                actor = mgrActor,
                packId = "vendor.finance.v1",
                moduleId = "FIN-AP",
                recordType = "fin.ap_voucher",
                compartmentId = "FINANCE",
                occurredOn = LocalDate.of(2026, 11, 12),
                attributedPeriod = periodNov,
                stageAsProposal = true,
                uiLaneLabel = "5C",
                batchGroupKey = "SELF_BATCH",
                exposureMinor = 10_000L,
                payload = mapOf("voucher_no" to "SELF-PROPOSAL"),
            ),
        )
        val selfBatchRes = writeGate.signBatch(
            mainEntity,
            listOf(BatchItemDecision(pSelf.stagedProposalId!!, "APPROVE", pSelf.contentSha256!!)),
            mgrActor,
        )
        assertEquals("BLOCKED", selfBatchRes.outcomes.single().outcome)
        assertEquals("ERR_MAKER_CHECKER_VIOLATION", selfBatchRes.outcomes.single().errorCode)

        // Untrusted taint cannot enter bounded batch approval.
        val pUntrusted = writeGate.submit(
            SubmitBundle(
                entityId = mainEntity,
                actor = staffActor,
                packId = "vendor.finance.v1",
                moduleId = "FIN-AP",
                recordType = "fin.ap_voucher",
                compartmentId = "FINANCE",
                occurredOn = LocalDate.of(2026, 11, 12),
                attributedPeriod = periodNov,
                stageAsProposal = true,
                uiLaneLabel = "5C",
                batchGroupKey = "UNTRUSTED_BATCH",
                exposureMinor = 10_000L,
                taint = TaintEnvelope(origin = OriginTaint.EXTERNAL_UNTRUSTED, verified = false),
            ),
        )
        assertEquals(
            "ERR_BATCH_FORBIDDEN_ITEM",
            assertFailsWith<Layer0Error> {
                writeGate.signBatch(
                    mainEntity,
                    listOf(BatchItemDecision(pUntrusted.stagedProposalId!!, "APPROVE", pUntrusted.contentSha256!!)),
                    mgrActor,
                )
            }.code,
        )

        val batchRes = writeGate.signBatch(
            entityId = mainEntity,
            itemDecisions = listOf(
                BatchItemDecision(pClean.stagedProposalId!!, "APPROVE", pClean.contentSha256!!),
                BatchItemDecision(pMutated.stagedProposalId!!, "APPROVE", pMutated.contentSha256!!),
                BatchItemDecision(pStaleUi.stagedProposalId!!, "APPROVE", "sha256:stale_ui_hash"),
            ),
            actor = mgrActor,
        )
        val byId = batchRes.outcomes.associateBy { it.proposalId }
        assertEquals("APPROVED_COMMITTED", byId.getValue(pClean.stagedProposalId!!).finalStatus)
        assertEquals("SUPERSEDED_INVALIDATED", byId.getValue(pMutated.stagedProposalId!!).finalStatus)
        assertEquals("PENDING_APPROVAL", byId.getValue(pStaleUi.stagedProposalId!!).finalStatus)

        val cleanEventId = byId.getValue(pClean.stagedProposalId!!).eventId!!
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            val origin = conn.prepareStatement("SELECT taint_envelope->>'origin' FROM event WHERE entity_id = ? AND event_id = ?").use { ps ->
                ps.setString(1, mainEntity.value)
                ps.setObject(2, cleanEventId)
                ps.executeQuery().use { rs -> rs.next(); rs.getString(1) }
            }
            assertEquals("EXTERNAL_ORACLE_VERIFIED", origin)

            val leakedStagingDeks = conn.prepareStatement("SELECT COUNT(*) FROM pii_vault.dek WHERE entity_id = ? AND target_id = ?").use { ps ->
                ps.setString(1, mainEntity.value)
                ps.setObject(2, pMutated.stagedProposalId!!)
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            assertEquals(0, leakedStagingDeks)
        }

        // Shred batch-committed DEK via eventId and prove unreadable.
        writeGate.redactFieldSlot(mainEntity, cleanEventId, "memo", "ERASURE_21", cfoActor, periodNov)
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            assertEquals(
                "ERR_FIELD_KEY_SHREDDED",
                assertFailsWith<Layer0Error> {
                    PiiVault.decryptTextSlot(conn, mainEntity, pClean.envelopes.getValue("memo"), cfoActor)
                }.code,
            )
        }

        // Erase first sole-proprietor PII and shred first evidence BLOB_KEY.
        writeGate.erasePersonPii(mainEntity, postingSummary.firstPiiTokenId, "ERASURE_21", cfoActor, periodNov)
        val blobTok = postingSummary.evidenceBlobTokens.first()
        val (_, certId) = writeGate.shredBlobKey(mainEntity, blobTok, "ERASURE_21", cfoActor, periodNov)
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            val certJson = conn.prepareStatement("SELECT smt_proof_json::text FROM pii_vault.deletion_certificate WHERE cert_id = ?").use { ps ->
                ps.setObject(1, certId)
                ps.executeQuery().use { rs -> rs.next(); rs.getString(1) }
            }
            val parsedProof = CanonicalJson.mapper.readValue(certJson, Map::class.java)
            assertEquals("DeletionProofV1", parsedProof["schema_version"])
            assertEquals(blobTok, parsedProof["token_id"])
        }
    }

    @Test(dependsOnMethods = ["test02SignBatchCasSplitTaintPreservationAndErasure"])
    fun test03TwentyThreadConcurrencyStormAndMonthlyTbIndexOnlyScan() {
        // Seed multi-book / multi-period legs so EXPLAIN ANALYZE exercises partition pruning and idx_leg_tb.
        val invLegsNov = buildList {
            for (i in 0 until 3_000) {
                val item = "ITEM_${i % 25}"
                val lot = "LOT_${i % 10}"
                add(
                    LedgerLegInput(
                        bookId = "PHYSICAL",
                        compartmentId = "PLANT",
                        resourceClass = "INVENTORY_LOT",
                        itemId = item,
                        lotId = lot,
                        accountOrBinId = "V_OPEN_CLEARING",
                        stockStatus = "AVAILABLE",
                        amount = MinorAmount(-10L, "EA", 0),
                        functionalAmount = -10L,
                        allowNegativeBin = true,
                    ),
                )
                add(
                    LedgerLegInput(
                        bookId = "PHYSICAL",
                        compartmentId = "PLANT",
                        resourceClass = "INVENTORY_LOT",
                        itemId = item,
                        lotId = lot,
                        accountOrBinId = "WH_MAIN",
                        stockStatus = "AVAILABLE",
                        amount = MinorAmount(10L, "EA", 0),
                        functionalAmount = 10L,
                    ),
                )
            }
        }
        writeGate.submit(
            SubmitBundle(
                entityId = mainEntity,
                actor = staffActor,
                packId = "vendor.finance.v1",
                moduleId = "FIN-AP",
                recordType = "plant.lot_receipt_batch",
                occurredOn = LocalDate.of(2026, 11, 5),
                attributedPeriod = periodNov,
                bookId = "PHYSICAL",
                compartmentId = "PLANT",
                payload = mapOf("batch" to "nov_physical_stock_6k"),
                legs = invLegsNov,
            ),
        )
        val octLegs = buildList {
            for (i in 0 until 1_000) {
                add(LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "51100_COGS_PURCHASE", amount = MinorAmount(25_000L, "KRW", 0)))
                add(LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "25100_ACCOUNTS_PAYABLE", amount = MinorAmount(-25_000L, "KRW", 0)))
            }
        }
        writeGate.submit(
            SubmitBundle(
                entityId = mainEntity,
                actor = staffActor,
                packId = "vendor.finance.v1",
                moduleId = "FIN-AP",
                recordType = "fin.oct_close_batch",
                occurredOn = LocalDate.of(2026, 10, 25),
                attributedPeriod = PeriodId("2026-10"),
                compartmentId = "FINANCE",
                payload = mapOf("batch" to "oct_statutory_2k"),
                legs = octLegs,
            ),
        )

        val stagedForStorm = (1..40).map { idx ->
            val r = writeGate.submit(
                SubmitBundle(
                    entityId = mainEntity,
                    actor = staffActor,
                    packId = "vendor.finance.v1",
                    moduleId = "FIN-AP",
                    recordType = "fin.ap_voucher",
                    compartmentId = "FINANCE",
                    occurredOn = LocalDate.of(2026, 11, 18),
                    attributedPeriod = periodNov,
                    stageAsProposal = true,
                    uiLaneLabel = "5C",
                    batchGroupKey = "STORM_BATCH_$idx",
                    exposureMinor = 50_000L,
                    payload = mapOf("voucher_no" to "STORM-STAGE-$idx"),
                    legs = listOf(
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "51100_COGS_PURCHASE", amount = MinorAmount(50_000L, "KRW", 0)),
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "25100_ACCOUNTS_PAYABLE", amount = MinorAmount(-50_000L, "KRW", 0)),
                    ),
                ),
            )
            r.stagedProposalId!! to r.contentSha256!!
        }

        val sharedMemoSubmit = writeGate.submit(
            SubmitBundle(
                entityId = mainEntity,
                actor = staffActor,
                packId = "vendor.finance.v1",
                moduleId = "FIN-AP",
                recordType = "fin.ap_voucher",
                compartmentId = "FINANCE",
                occurredOn = LocalDate.of(2026, 11, 18),
                attributedPeriod = periodNov,
                payload = mapOf("voucher_no" to "SHARED-PII-READ"),
                freeTextSlots = mapOf("memo" to "동시 복호화 부하 테스트 기밀 메모"),
            ),
        )
        val sharedEnvelope = sharedMemoSubmit.envelopes.getValue("memo")

        val deadlocksBefore = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()").use { ps ->
                ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
            }
        }

        val stormRunning = AtomicBoolean(true)
        val accessExclusiveCommitLocks = AtomicLong(0)
        val piiReadBlockedSamples = AtomicLong(0)
        val monitorThread = Thread {
            DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { monConn ->
                monConn.autoCommit = true
                val lockSql = """
                    SELECT c.relname, l.mode
                    FROM pg_locks l
                    JOIN pg_class c ON c.oid = l.relation
                    WHERE c.relname LIKE 'event%' OR c.relname LIKE 'ledger_leg%' OR c.relname LIKE 'lot_genealogy%'
                """.trimIndent()
                val piiWaitSql = """
                    SELECT COUNT(*) FROM pg_stat_activity
                    WHERE datname = current_database()
                      AND state = 'active'
                      AND wait_event_type = 'Lock'
                      AND query ILIKE '%read_access_log%'
                """.trimIndent()
                while (stormRunning.get()) {
                    monConn.prepareStatement(lockSql).use { ps ->
                        ps.executeQuery().use { rs ->
                            while (rs.next()) {
                                if (rs.getString("mode") == "AccessExclusiveLock") {
                                    accessExclusiveCommitLocks.incrementAndGet()
                                }
                            }
                        }
                    }
                    monConn.prepareStatement(piiWaitSql).use { ps ->
                        ps.executeQuery().use { rs ->
                            rs.next()
                            if (rs.getInt(1) > 0) piiReadBlockedSamples.incrementAndGet()
                        }
                    }
                    Thread.sleep(2)
                }
            }
        }.apply {
            isDaemon = true
            start()
        }

        val ops = mutableListOf<Pair<String, Int>>()
        repeat(300) { ops.add("COMMIT" to it) }
        repeat(40) { ops.add("SIGN_BATCH" to it) }
        repeat(20) { ops.add("HANDOVER" to it) }
        repeat(280) { ops.add("PII_READ" to it) }
        repeat(160) { ops.add("TB_SELECT" to it) }
        ops.shuffle(java.util.Random(20261206L))

        val executor = Executors.newFixedThreadPool(20)
        val startLatch = CountDownLatch(1)
        val doneLatch = CountDownLatch(20)
        val unexpectedErrors = CopyOnWriteArrayList<String>()
        val handoverToggle = AtomicInteger(0)

        for (tIdx in 0 until 20) {
            val slice = ops.subList(tIdx * 40, (tIdx + 1) * 40)
            executor.submit {
                try {
                    startLatch.await()
                    for ((kind, arg) in slice) {
                        try {
                            when (kind) {
                                "COMMIT" -> writeGate.submit(
                                    SubmitBundle(
                                        entityId = mainEntity,
                                        actor = staffActor,
                                        packId = "vendor.finance.v1",
                                        moduleId = "FIN-AP",
                                        recordType = "fin.ap_voucher",
                                        compartmentId = "FINANCE",
                                        occurredOn = LocalDate.of(2026, 11, 20),
                                        attributedPeriod = periodNov,
                                        payload = mapOf("storm_seq" to arg),
                                        legs = listOf(
                                            LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "51100_COGS_PURCHASE", amount = MinorAmount(20_000L, "KRW", 0)),
                                            LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "25100_ACCOUNTS_PAYABLE", amount = MinorAmount(-20_000L, "KRW", 0)),
                                        ),
                                    ),
                                )
                                "SIGN_BATCH" -> {
                                    val (pId, pSha) = stagedForStorm[arg]
                                    writeGate.signBatch(mainEntity, listOf(BatchItemDecision(pId, "APPROVE", pSha)), mgrActor)
                                }
                                "HANDOVER" -> {
                                    val turn = handoverToggle.incrementAndGet()
                                    writeGate.handoverSeat(
                                        entityId = mainEntity,
                                        seatId = "SEAT_HANDOVER_TEST",
                                        newPersonTokenId = if (turn % 2 == 0) "pers_handover_a" else "pers_handover_b",
                                        newPrincipalKeyId = if (turn % 2 == 0) "pkey_handover_a" else "pkey_handover_b",
                                        effectiveFromUtc = Instant.now(),
                                        actor = cfoActor,
                                        attributedPeriod = periodNov,
                                    )
                                }
                                "PII_READ" -> writerPool.connection.use { wConn ->
                                    wConn.autoCommit = true
                                    PiiVault.decryptTextSlot(wConn, mainEntity, sharedEnvelope, cfoActor, "CONCURRENT_STORM")
                                }
                                "TB_SELECT" -> writerPool.connection.use { wConn ->
                                    wConn.autoCommit = true
                                    wConn.prepareStatement(
                                        """
                                        SELECT COALESCE(SUM(functional_amount), 0)
                                        FROM ledger_leg
                                        WHERE entity_id = ? AND book_id = 'STATUTORY' AND resource_class = 'CURRENCY'
                                          AND attributed_period = ? AND functional_currency = 'KRW'
                                        """.trimIndent(),
                                    ).use { ps ->
                                        ps.setString(1, mainEntity.value)
                                        ps.setString(2, periodNov.value)
                                        ps.executeQuery().use { rs ->
                                            rs.next()
                                            if (rs.getLong(1) != 0L) unexpectedErrors.add("NONZERO_TB_DURING_STORM")
                                        }
                                    }
                                }
                            }
                        } catch (ex: Throwable) {
                            unexpectedErrors.add("$kind#$arg: ${ex.javaClass.simpleName}:${ex.message}")
                        }
                    }
                } finally {
                    doneLatch.countDown()
                }
            }
        }
        startLatch.countDown()
        assertTrue(doneLatch.await(120, TimeUnit.SECONDS), "Concurrency storm timed out")
        stormRunning.set(false)
        monitorThread.join(2_000)
        executor.shutdownNow()

        assertTrue(unexpectedErrors.isEmpty(), "Unexpected storm errors: $unexpectedErrors")
        assertEquals(0L, accessExclusiveCommitLocks.get(), "Detected ACCESS EXCLUSIVE commit lock")
        assertEquals(0L, piiReadBlockedSamples.get(), "Detected read_access_log lock wait")

        val deadlocksAfter = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()").use { ps ->
                ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
            }
        }
        assertEquals(0L, deadlocksAfter - deadlocksBefore)

        // Update visibility map as superuser so Monthly TB uses Index Only Scan with 0 Heap Fetches.
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { suConn ->
            suConn.autoCommit = true
            suConn.createStatement().use { st -> st.execute("VACUUM ANALYZE ledger_leg") }
        }
        val tbExplain = writeGate.explainMonthlyTrialBalance(mainEntity, periodNov)
        assertTrue(tbExplain.usesIndexOnlyScan, "Expected Index Only Scan in plan:\n${tbExplain.planLines.joinToString("\n")}")
        assertEquals(0L, tbExplain.heapFetches)
        assertEquals(0L, tbExplain.netDriftMinor)

        val peerEvents = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT COUNT(*) FROM event WHERE entity_id = ?").use { ps ->
                ps.setString(1, peerEntity.value)
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
        }
        assertEquals(0, peerEvents)
    }

    @Test(dependsOnMethods = ["test03TwentyThreadConcurrencyStormAndMonthlyTbIndexOnlyScan"])
    fun test04SigkillMidCommitCrashRecoveryAndOutboxLeaseReclaim() {
        val dir = Files.createTempDirectory("os-vs-sigkill").toFile()
        try {
            val javaBin = File(System.getProperty("java.home"), "bin/java").absolutePath
            val cp = resolveWorkerClasspath()

            fun configurePgEnv(pb: ProcessBuilder) {
                pb.environment()["OS_PG_HOST"] = cfg.host
                pb.environment()["OS_PG_PORT"] = cfg.port.toString()
                pb.environment()["OS_PG_DB"] = cfg.database
                pb.environment()["OS_PG_ADMIN_USER"] = cfg.superUser
                pb.environment()["OS_PG_ADMIN_PASSWORD"] = cfg.superPassword
            }

            // 1. Mid-commit kill -9 drills
            for (i in 1..3) {
                val bundleId = UUID.randomUUID()
                val sigFile = File(dir, "sigkill_ready_$i.flag").apply { delete() }
                val pb = ProcessBuilder(
                    javaBin, "-Xmx256m", "-cp", cp,
                    "kr.ai.os.slice.SigkillWorkerMainKt",
                    "MID_COMMIT", mainEntity.value, bundleId.toString(), periodNov.value, sigFile.absolutePath, "sigkill_w$i",
                )
                configurePgEnv(pb)
                pb.redirectErrorStream(true)
                val proc = pb.start()
                val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(20)
                while (!sigFile.exists() && System.nanoTime() < deadline) {
                    Thread.sleep(15)
                }
                if (!sigFile.exists()) {
                    ProcessBuilder("/bin/kill", "-9", proc.pid().toString()).start().waitFor(2, TimeUnit.SECONDS)
                    kotlin.test.fail("SIGKILL child #$i failed to signal readiness; output=${proc.inputStream.bufferedReader().readText()}")
                }

                val kp = ProcessBuilder("/bin/kill", "-9", proc.pid().toString()).apply { redirectErrorStream(true) }.start()
                val killOut = kp.inputStream.bufferedReader().readText().trim()
                val killRc = kp.waitFor()
                val finished = proc.waitFor(5, TimeUnit.SECONDS)
                assertEquals(0, killRc, "kill -9 failed: $killOut")
                assertTrue(finished, "Killed child #$i did not exit within 5s")
                assertEquals(137, proc.exitValue())
                sigFile.delete()

                Thread.sleep(120)
                val tornRows = writerPool.connection.use { conn ->
                    conn.autoCommit = true
                    val a = conn.prepareStatement("SELECT COUNT(*) FROM t3.sealed_act WHERE entity_id = ? AND bundle_id = ?").use { ps ->
                        ps.setString(1, mainEntity.value)
                        ps.setObject(2, bundleId)
                        ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                    }
                    val b = conn.prepareStatement("SELECT COUNT(*) FROM event WHERE entity_id = ? AND payload_json->>'worker' = ?").use { ps ->
                        ps.setString(1, mainEntity.value)
                        ps.setString(2, "sigkill_w$i")
                        ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                    }
                    a + b
                }
                assertEquals(0, tornRows)

                val retryBundle = SubmitBundle(
                    bundleId = bundleId,
                    entityId = mainEntity,
                    actor = staffActor,
                    packId = "vendor.finance.v1",
                    moduleId = "FIN-AP",
                    recordType = "fin.sigkill_voucher",
                    occurredOn = LocalDate.of(2026, 11, 15),
                    attributedPeriod = periodNov,
                    compartmentId = "FINANCE",
                    payload = mapOf("tag" to "sigkill_probe", "worker" to "sigkill_w$i"),
                    freeTextSlots = mapOf("memo" to "중단 테스트 전표 sigkill_w$i"),
                    legs = listOf(
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "51100_COGS_PURCHASE", amount = MinorAmount(100_000L, "KRW", 0)),
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "25100_ACCOUNTS_PAYABLE", amount = MinorAmount(-100_000L, "KRW", 0)),
                    ),
                )
                val retry1 = writeGate.submit(retryBundle)
                val retry2 = writeGate.submit(retryBundle)
                assertEquals("COMMITTED", retry1.outcome)
                assertEquals("IDEMPOTENT_REPLAY", retry2.outcome)
                assertEquals(retry1.t3ActId, retry2.t3ActId)
            }

            // 2. Outbox crash-lease kill -9 + reclaim + stale lease fencing + HOLD_UNWIND
            val outboxSubmit = writeGate.submit(
                SubmitBundle(
                    entityId = mainEntity,
                    actor = staffActor,
                    packId = "vendor.finance.v1",
                    moduleId = "FIN-AP",
                    recordType = "fin.etax_export",
                    occurredOn = LocalDate.of(2026, 11, 20),
                    attributedPeriod = periodNov,
                    compartmentId = "FINANCE",
                    payload = mapOf("doc_no" to "ETAX-SIGKILL-001"),
                    queueOutboxExportKey = "export:sigkill:${UUID.randomUUID()}",
                    queueOutboxChannel = "SANDBOX_ETAX",
                ),
            )
            val obSig = File(dir, "sigkill_outbox.flag").apply { delete() }
            val obPb = ProcessBuilder(
                javaBin, "-Xmx256m", "-cp", cp,
                "kr.ai.os.slice.SigkillWorkerMainKt",
                "MID_OUTBOX_LEASE", mainEntity.value, UUID.randomUUID().toString(), periodNov.value, obSig.absolutePath, "dead_outbox_worker",
            )
            configurePgEnv(obPb)
            obPb.redirectErrorStream(true)
            val obProc = obPb.start()
            val obDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(20)
            while (!obSig.exists() && System.nanoTime() < obDeadline) Thread.sleep(15)
            assertTrue(obSig.exists(), "Outbox child failed to claim lease")
            ProcessBuilder("/bin/kill", "-9", obProc.pid().toString()).start().waitFor(5, TimeUnit.SECONDS)
            obProc.waitFor(5, TimeUnit.SECONDS)
            obSig.delete()

            Thread.sleep(1_300)
            val reclaimed = writeGate.outboxClaim(mainEntity, "survivor_worker", leaseTtlSeconds = 30L)
            assertNotNull(reclaimed)
            assertEquals(2, reclaimed.dispatchAttempts)
            assertEquals(
                "ERR_OUTBOX_LEASE_FENCE_LOST",
                assertFailsWith<Layer0Error> {
                    writeGate.outboxFinalize(outboxSubmit.outboxId!!, "dead_outbox_worker", 1, "SENT", mapOf("receipt" to "stale"))
                }.code,
            )
            assertTrue(writeGate.outboxHoldUnwind(outboxSubmit.outboxId!!))
            assertEquals(
                "ERR_OUTBOX_HOLD_UNWIND_FROZEN",
                assertFailsWith<Layer0Error> {
                    writeGate.outboxFinalize(reclaimed.outboxId, "survivor_worker", reclaimed.dispatchAttempts, "SENT", mapOf("receipt" to "frozen"))
                }.code,
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test(dependsOnMethods = ["test04SigkillMidCommitCrashRecoveryAndOutboxLeaseReclaim"])
    fun test05FullEntityAuditIntegrityAndHostileRoleWall() {
        assertEquals(
            "ERR_INVALID_HOUR_BUCKET",
            assertFailsWith<Layer0Error> { writeGate.sealReadAccessHour(mainEntity, "2026-12-06 21") }.code,
        )
        val hourBuckets = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT DISTINCT sealed_hour_bucket FROM pii_vault.read_access_log WHERE entity_id = ?").use { ps ->
                ps.setString(1, mainEntity.value)
                ps.executeQuery().use { rs ->
                    buildList { while (rs.next()) add(rs.getString(1)) }
                }
            }
        }
        val currentBucket = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH").withZone(ZoneOffset.UTC).format(Instant.now())
        val toSeal = (hourBuckets + currentBucket).distinct()
        val totalSealedLogs = toSeal.sumOf { b -> writeGate.sealReadAccessHour(mainEntity, b).logCount }
        assertTrue(totalSealedLogs >= 280, "Expected >=280 sealed PII read logs, got $totalSealedLogs")

        val audit = writeGate.verifyEntityAudit(mainEntity)
        assertTrue(audit.t3ActCount > 500)
        assertTrue(audit.merkleBatchesChecked >= 1)
        assertEquals(0, audit.t3ChainBreaks)
        assertEquals(0, audit.missingB1EventRefs)
        assertEquals(0, audit.wysiwysViolations)
        assertEquals(0, audit.merkleBreaks)
        assertEquals(0, audit.zkLeafBreaks)
        assertEquals(0L, audit.trialBalanceDriftMinor)

        readerPool.connection.use { conn ->
            for (sql in listOf(
                "CREATE TABLE evil_sidecar(id int)",
                "DELETE FROM record_head",
                "SELECT * FROM ledger_leg LIMIT 1",
                "SELECT * FROM pii_vault.dek LIMIT 1",
                "SELECT * FROM t3.sealed_act LIMIT 1",
                "SET ROLE l0_core_writer",
            )) {
                val ex = assertFailsWith<SQLException>("Expected 42501 for $sql") {
                    conn.createStatement().use { st -> st.execute(sql) }
                }
                assertEquals("42501", ex.sqlState)
            }
            val headCount = conn.prepareStatement("SELECT COUNT(*) FROM record_head WHERE entity_id = ?").use { ps ->
                ps.setString(1, mainEntity.value)
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            assertTrue(headCount > 800)
        }
    }
}
