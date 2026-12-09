package kr.ai.os.onboarding

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.EvidenceInput
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.SourceChannel
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.WriteGate
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.nio.charset.StandardCharsets
import java.sql.DriverManager
import java.sql.SQLException
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * Live PostgreSQL 18.7 release-profile verification tests for `:onboarding-sbs-ingest` (`T19`, `T24`).
 */
class OnboardingReleaseProfileTests {
    private lateinit var baseCfg: PgConfig
    private lateinit var testCfg: PgConfig
    private lateinit var dbName: String
    private lateinit var writerPool: HikariDataSource
    private lateinit var writeGate: WriteGate
    private lateinit var sbsService: SbsErpTransferService
    private lateinit var plantService: PlantIngestService

    private val entityT19 = EntityId("ENT_ONB_RP_T19")
    private val entityT24 = EntityId("ENT_ONB_RP_T24")
    private val periodNov = PeriodId("2026-11")
    private val periodDec = PeriodId("2026-12")
    private val cfoActor = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:cfo_onb_rp",
        seatId = "SEAT_CFO",
        personTokenId = "pers_cfo_onb_rp",
        principalKeyId = "pkey_cfo_onb_rp",
        hw2faVerified = true,
    )

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        dbName = "os_g4_onb_rp_${UUID.randomUUID().toString().replace("-", "").take(10)}"
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("CREATE DATABASE $dbName")
            }
        }
        testCfg = baseCfg.copy(database = dbName)
        DatabasePool.bootstrapSchemaAndRoles(testCfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(testCfg, listOf(periodNov, periodDec))
        OnboardingDatabaseBootstrap.applyForwardMigrations(testCfg)
        writerPool = DatabasePool.createPool(testCfg, testCfg.writerRole, testCfg.writerPassword, "g4-onb-rp-writer", maxPoolSize = 6)
        writeGate = WriteGate(writerPool)
        sbsService = SbsErpTransferService(writerPool, writeGate)
        plantService = PlantIngestService(writerPool, writeGate = writeGate)
        seedTenant(entityT19)
        seedTenant(entityT24)
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::writerPool.isInitialized) writerPool.close()
        if (::baseCfg.isInitialized && ::dbName.isInitialized) {
            runCatching {
                DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { st ->
                        st.execute("DROP DATABASE IF EXISTS $dbName WITH (FORCE)")
                    }
                }
            }
        }
    }

    private fun seedTenant(entityId: EntityId) {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,'default') ON CONFLICT DO NOTHING",
            ).use { ps -> ps.setString(1, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['vendor.onboarding.v1'],0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, status, valid_from_seq) VALUES (?,'SEAT_CFO',?,'CFO','INDIVIDUAL_SEAT',ARRAY['FINANCE'],'ACTIVE',0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, valid_from_seq) VALUES (?,'hold_cfo',?,'SEAT_CFO','pers_cfo_onb_rp','pkey_cfo_onb_rp',0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,'pers_cfo_onb_rp','pkey_cfo_onb_rp','hw_cfo_onb_rp','ACTIVE',0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                """
                INSERT INTO entitlement_module (
                    row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id,
                    activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq
                ) VALUES (?, ?, 'SBS_TRANSFER', 'vendor.onboarding.v1', 'SBS_ERP_GL', 'SEAT_CFO',
                          'LIVE', 'INTERNAL_STATE', 'RUNG_2_DRAFT', 'ORACLE_ELIGIBLE', TRUE, 0)
                """.trimIndent(),
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO public.period (row_id, entity_id, book_id, period_id, start_on, end_on, state, valid_from_seq) VALUES (?, ?, 'STATUTORY', '2026-11', DATE '2026-11-01', DATE '2026-11-30', 'OPEN', 0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            conn.commit()
        }
    }

    @Test
    fun test01T19Sbs15ByteFbAndFrTagCp949ExportAndTruncationRoundtripLivePg18() {
        val bizDate = LocalDate.of(2026, 12, 8)
        val master = SbsMasterSnapshot(
            entityId = entityT19,
            erpProfile = SbsErpProfile.DOUZONE,
            capturedAtUtc = Instant.parse("2026-12-08T00:00:00Z"),
            accountCodes = setOf("50100", "13500", "25100"),
            partnerCodes = setOf("V-CP949-01", "V-CP949-02"),
        )
        val initialVouchers = listOf(
            SbsVoucherInput(
                sourceEventId = UUID.randomUUID(),
                postingDate = bizDate,
                headerMemo = "원자재 정밀가공품 입고 매입정산",
                lines = listOf(
                    SbsVoucherLine(1, "50100", "V-CP949-01", 2_000_000L, 0L, "정밀부품 원재료 매입"),
                    SbsVoucherLine(2, "13500", "V-CP949-01", 200_000L, 0L, "부가세대급금 정산"),
                    SbsVoucherLine(3, "25100", "V-CP949-01", 0L, 2_200_000L, "외상매입금 계상"),
                ),
            ),
            SbsVoucherInput(
                sourceEventId = UUID.randomUUID(),
                postingDate = bizDate,
                headerMemo = "포장자재 및 소모품 일괄매입",
                lines = listOf(
                    SbsVoucherLine(1, "50100", "V-CP949-02", 800_000L, 0L, "포장자재 입고"),
                    SbsVoucherLine(2, "25100", "V-CP949-02", 0L, 800_000L, "외상매입금 계상"),
                ),
            ),
        )

        // 1. Export INITIAL batch in CP949_STRICT with 15-byte [FB261208-NNNN] tags and persist to live PG 18.7.
        val initBundle = SbsTransferProtocol.exportDailyBatch(
            batchId = "SBS-T19-CP949-INIT",
            entityId = entityT19,
            businessDate = bizDate,
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.CP949_STRICT,
            vouchers = initialVouchers,
            masterSnapshot = master,
            nowUtc = Instant.parse("2026-12-08T01:00:00Z"),
        )
        SbsTransferProtocol.verifyBatchSeal(initBundle.manifest, initBundle.files)
        sbsService.persistExportBundle(initBundle)

        val decodedInitCsv = String(initBundle.files.single().bytes, SbsTransferProtocol.CP949)
        for (v in initBundle.manifest.vouchers) {
            assertEquals(15, v.shortRefTag.toByteArray(StandardCharsets.US_ASCII).size)
            assertTrue(v.shortRefTag.startsWith("[FB261208-"))
            assertTrue(decodedInitCsv.contains(v.shortRefTag), "CP949_STRICT CSV must embed 15-byte FB tag ${v.shortRefTag}")
            val cp949Bytes = v.taggedMemo20ByteSafe.toByteArray(SbsTransferProtocol.CP949)
            assertTrue(cp949Bytes.size in 15..20)
            val roundtripped = String(cp949Bytes, SbsTransferProtocol.CP949)
            assertEquals(v.shortRefTag, SbsTransferProtocol.extractShortRefTag(roundtripped))
        }

        // 2. Simulate hostile double-upload of voucher #1 and emit CP949_STRICT CONTRA_REVERSAL with 15-byte [FR261208-NNNN] tag!
        val v0 = initBundle.manifest.vouchers[0]
        val v1 = initBundle.manifest.vouchers[1]
        val dupErpLog = listOf(
            ErpPostingLogRow("DZ-1001", v0.postingDate, ErpVoucherStatus.POSTED, v0.debitKrw, v0.creditKrw, v0.lineCount, v0.taggedMemo20ByteSafe),
            ErpPostingLogRow("DZ-1002", v0.postingDate, ErpVoucherStatus.POSTED, v0.debitKrw, v0.creditKrw, v0.lineCount, v0.taggedMemo20ByteSafe),
            ErpPostingLogRow("DZ-1003", v1.postingDate, ErpVoucherStatus.POSTED, v1.debitKrw, v1.creditKrw, v1.lineCount, v1.taggedMemo20ByteSafe),
        )
        val reconDup = sbsService.reconcileAndStampWatermark(
            originalManifest = initBundle.manifest,
            erpPostingLog = dupErpLog,
            nowUtc = Instant.parse("2026-12-08T02:00:00Z"),
        )
        assertEquals(SbsReconcileStatus.ACTION_REQUIRED, reconDup.status)
        assertEquals(listOf(v0.shortRefTag), reconDup.unresolvedDuplicateTags)

        val revBundle = SbsTransferProtocol.generateContraReversalBatch(
            reversalBatchId = "SBS-T19-CP949-REV",
            originalBundle = initBundle,
            duplicateDetails = reconDup.duplicateDetails,
            masterSnapshot = master,
            nowUtc = Instant.parse("2026-12-08T02:10:00Z"),
        )
        assertEquals(SbsFileEncoding.CP949_STRICT, revBundle.manifest.encoding)
        assertEquals(SbsFileEncoding.CP949_STRICT, revBundle.files.single().encoding)
        SbsTransferProtocol.verifyBatchSeal(revBundle.manifest, revBundle.files)
        sbsService.persistExportBundle(revBundle)

        val revEntry = revBundle.manifest.vouchers.single()
        assertEquals(15, revEntry.shortRefTag.toByteArray(StandardCharsets.US_ASCII).size)
        assertTrue(revEntry.shortRefTag.startsWith("[FR261208-"))
        assertTrue(revEntry.isReversal)
        assertEquals(v0.shortRefTag, revEntry.reversalOfTag)
        val decodedRevCsv = String(revBundle.files.single().bytes, SbsTransferProtocol.CP949)
        assertTrue(decodedRevCsv.contains(revEntry.shortRefTag), "CP949_STRICT reversal CSV must embed 15-byte FR tag")
        val revTruncBytes = revEntry.taggedMemo20ByteSafe.toByteArray(SbsTransferProtocol.CP949)
        assertTrue(revTruncBytes.size in 15..20)
        assertEquals(revEntry.shortRefTag, SbsTransferProtocol.extractShortRefTag(String(revTruncBytes, SbsTransferProtocol.CP949)))

        // 3. Complete roundtrip reconciliation using 20-byte CP949-truncated memos for BOTH [FB...] and [FR...] vouchers!
        val fullLog = dupErpLog + ErpPostingLogRow(
            erpVoucherNo = "DZ-REV-2001",
            postingDate = revEntry.postingDate,
            status = ErpVoucherStatus.POSTED,
            debitKrw = revEntry.debitKrw,
            creditKrw = revEntry.creditKrw,
            lineCount = revEntry.lineCount,
            memo = String(revTruncBytes, SbsTransferProtocol.CP949),
        )
        val cleanTb = initBundle.manifest.trialBalanceVector.map { (acct, net) -> ErpTrialBalanceEntry(acct, net) }
        val reconClean = sbsService.reconcileAndStampWatermark(
            originalManifest = initBundle.manifest,
            erpPostingLog = fullLog,
            reversalManifests = listOf(revBundle.manifest),
            erpTrialBalance = cleanTb,
            nowUtc = Instant.parse("2026-12-08T03:00:00Z"),
        )
        assertEquals(SbsReconcileStatus.RECONCILED_CLEAN, reconClean.status)
        assertEquals(2, reconClean.matchedCount)
        assertEquals(1, reconClean.resolvedDuplicateCount)
        assertEquals(0L, reconClean.netDebitDriftKrw)
        assertTrue(reconClean.tbVerified)

        // 4. Verify persisted PG 18.7 tags (both FB and FR) & strict CP949 unmappable rejection.
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityT19.value)
            val storedTags = conn.prepareStatement(
                "SELECT short_ref_tag, octet_length(short_ref_tag), is_reversal FROM onboarding.sbs_export_voucher WHERE entity_id = ? ORDER BY short_ref_tag",
            ).use { ps ->
                ps.setString(1, entityT19.value)
                ps.executeQuery().use { rs ->
                    buildList {
                        while (rs.next()) add(Triple(rs.getString(1), rs.getInt(2), rs.getBoolean(3)))
                    }
                }
            }
            assertEquals(3, storedTags.size)
            assertTrue(storedTags.all { it.second == 15 })
            assertEquals(2, storedTags.count { !it.third && it.first.startsWith("[FB261208-") })
            assertEquals(1, storedTags.count { it.third && it.first.startsWith("[FR261208-") })
            conn.commit()
        }

        assertEquals(
            "ERR_CP949_ENCODING_LOSS",
            assertFailsWith<OnboardingError> {
                SbsTransferProtocol.buildTaggedMemoAnd20ByteSafe("[FB261208-0001]", "이모지 \uD83D\uDE80 금지", strictCp949 = true)
            }.code,
        )
    }

    @Test
    fun test02T24In07bExternalUntrustedTaintEnforcementAndDowngradeBlockLivePg18() {
        val csvBytes = """
            work_order_no,plant_code,line_code,occurred_on,attributed_period,item_id,lot_id,movement_kind,qty_minor,unit_code,unit_scale,material_cost_krw,labor_cost_krw,overhead_cost_krw
            WO-T24-CSV,P1,L1,2026-11-15,2026-11,SKU-T24,LOT-T24-1,MATERIAL_ISSUE,50,EA,0,250000,50000,25000
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val restBytes = """
            {"records":[{"work_order_no":"WO-T24-REST","plant_code":"P1","line_code":"L2","occurred_on":"2026-11-15","attributed_period":"2026-11","item_id":"SKU-T24","lot_id":"LOT-T24-2","movement_kind":"FINISHED_GOODS_RECEIPT","qty_minor":50,"material_cost_krw":250000,"labor_cost_krw":50000,"overhead_cost_krw":25000}]}
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val opcBytes = """
            {"messageType":"ReadResponse","plantCode":"P1","messages":[{"work_order_no":"WO-T24-OPC","occurred_on":"2026-11-15","item_id":"SKU-T24","lot_id":"LOT-T24-3","movement_kind":"WIP_CONSUME","qty_minor":25,"material_cost_krw":100000}]}
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val requests = listOf(
            PlantIngestRequest(entityT24, "T24-CSV", PlantInputFormat.CSV, "READ_ONLY_FILE", "plant/t24.csv", csvBytes),
            PlantIngestRequest(entityT24, "T24-SFTP", PlantInputFormat.SFTP_BATCH, "SFTP_PULL_READONLY", "sftp://plant/t24.csv", csvBytes),
            PlantIngestRequest(entityT24, "T24-REST", PlantInputFormat.REST_JSON, "GET", "https://mes.internal/ro/t24", restBytes),
            PlantIngestRequest(entityT24, "T24-OPC", PlantInputFormat.OPC_UA_JSON, "OPCUA_READ_ONLY", "opc.tcp://mes.internal/ro", opcBytes),
        )
        val results = requests.map { plantService.ingestReadOnlyBatch(it) }
        for (res in results) {
            assertEquals(PlantIngestStatus.STAGED, res.status)
            assertEquals(SourceChannel.EXTERNAL_SYSTEM_SNAPSHOT_READ, res.sourceChannel)
            assertEquals(OriginTaint.EXTERNAL_UNTRUSTED, res.sourceChannel.originTaint)
        }

        // 1. Verify persisted PG 18.7 rows carry strictly EXTERNAL_SYSTEM_SNAPSHOT_READ + EXTERNAL_UNTRUSTED,
        //    and direct SQL attempt to insert INTERNAL_TRUSTED or EXTERNAL_ORACLE_VERIFIED fails PostgreSQL CHECK (23514).
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityT24.value)
            val persisted = conn.prepareStatement(
                "SELECT batch_id, source_channel, origin_taint FROM onboarding.plant_ingest_batch WHERE entity_id = ? ORDER BY batch_id",
            ).use { ps ->
                ps.setString(1, entityT24.value)
                ps.executeQuery().use { rs ->
                    buildList {
                        while (rs.next()) add(Triple(rs.getString(1), rs.getString(2), rs.getString(3)))
                    }
                }
            }
            assertEquals(4, persisted.size)
            assertTrue(persisted.all { it.second == "EXTERNAL_SYSTEM_SNAPSHOT_READ" && it.third == "EXTERNAL_UNTRUSTED" })
            conn.commit()

            for (forgedTaint in listOf("INTERNAL_TRUSTED", "EXTERNAL_ORACLE_VERIFIED")) {
                val ex = assertFailsWith<SQLException>("PG18 CHECK must reject forged origin_taint='$forgedTaint'") {
                    OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityT24.value)
                    conn.prepareStatement(
                        """
                        INSERT INTO onboarding.plant_ingest_batch (
                            ingest_uuid, entity_id, batch_id, input_format, transport_mode,
                            source_channel, origin_taint, source_uri, payload_sha256, row_count, total_cogs_krw
                        ) VALUES (?, ?, ?, 'CSV', 'READ_ONLY_FILE', 'EXTERNAL_SYSTEM_SNAPSHOT_READ', ?, 'plant/bad.csv', 'sha256:0', 1, 100)
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setObject(1, UUID.randomUUID())
                        ps.setString(2, entityT24.value)
                        ps.setString(3, "T24-FORGED-$forgedTaint")
                        ps.setString(4, forgedTaint)
                        ps.executeUpdate()
                    }
                }
                assertEquals("23514", ex.sqlState)
                conn.rollback()
            }
        }

        // 2. Compiled SourceChannel allow-list and Layer-0 WriteGate both hard-block downgrading EXTERNAL_SYSTEM_SNAPSHOT_READ taint!
        assertEquals(
            "ERR_TAINT_DOWNGRADE_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                SourceChannel.parseStrict("EXTERNAL_SYSTEM_SNAPSHOT_READ", OriginTaint.INTERNAL_TRUSTED)
            }.code,
        )
        assertEquals(
            "ERR_TAINT_DOWNGRADE_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                SourceChannel.parseStrict("EXTERNAL_SYSTEM_SNAPSHOT_READ", OriginTaint.EXTERNAL_ORACLE_VERIFIED)
            }.code,
        )
        assertEquals(
            "ERR_TAINT_DOWNGRADE_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                writeGate.submit(
                    SubmitBundle(
                        entityId = entityT24,
                        actor = cfoActor,
                        packId = OnboardingSbsIngestModule.PACK_ID_ONBOARDING,
                        moduleId = "SBS_TRANSFER",
                        recordType = "plant.cogs_stage_ref",
                        occurredOn = LocalDate.of(2026, 11, 15),
                        attributedPeriod = periodNov,
                        compartmentId = "FINANCE",
                        payload = mapOf("batch_id" to "T24-CSV"),
                        evidence = listOf(
                            EvidenceInput(
                                compartmentId = "FINANCE",
                                sourceChannel = SourceChannel.EXTERNAL_SYSTEM_SNAPSHOT_READ.name,
                                claimedTaint = OriginTaint.INTERNAL_TRUSTED,
                                plaintextSha256 = results.first().payloadSha256,
                                ciphertextSha256 = CanonicalJson.sha256Tagged("enc-t24"),
                                storageUri = "s3://os-seoul/plant/t24.enc",
                                encryptionKeyTokenId = "bkey_t24_downgrade_probe",
                            ),
                        ),
                    ),
                )
            }.code,
        )
    }
}
