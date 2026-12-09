package kr.ai.os.onboarding

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.nio.charset.StandardCharsets
import java.sql.DriverManager
import java.sql.SQLException
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class Acc004UnseenMessyErpAcceptanceLockedTest {
    private lateinit var baseCfg: PgConfig
    private lateinit var cfg: PgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var bt17Service: Bt17UnseenSchemaService

    private val dbName = "os_acc004_locked_${UUID.randomUUID().toString().replace("-", "").take(16)}"
    private var dbCreated = false
    private val entity = EntityId("ENT_ACC004_LOCKED")
    private val localSalt = "acc004-locked-local-salt-2026"

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("CREATE DATABASE $dbName")
            }
        }
        dbCreated = true
        cfg = baseCfg.copy(database = dbName)
        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfg, listOf(PeriodId("2026-11"), PeriodId("2026-12")))
        OnboardingDatabaseBootstrap.applyForwardMigrations(cfg)

        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "acc004-writer", maxPoolSize = 4)
        bt17Service = Bt17UnseenSchemaService(writerPool)
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::writerPool.isInitialized) writerPool.close()
        if (dbCreated && ::baseCfg.isInitialized) {
            try {
                DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { it.execute("DROP DATABASE IF EXISTS $dbName WITH (FORCE)") }
                }
            } catch (ex: SQLException) {
                System.err.println("ACC-004 teardown warning for $dbName: ${ex.message}")
            }
        }
    }

    @Test
    fun test01_acc004UnseenMessyErpParsesExactTriangleNegativesTiesOutZeroAndQuarantinesUnmappableOrImbalanced() {
        assertEquals(-150_000L, Sw00ErpNormalizer.parseStrictIntegerKrw("△150,000"))
        assertEquals(-250_000L, Sw00ErpNormalizer.parseStrictIntegerKrw("▲250,000"))
        assertEquals(-150_000L, Sw00ErpNormalizer.parseStrictIntegerKrw("(150,000)"))
        val floatErr = assertFailsWith<OnboardingError>("Floating-point money must fail closed") {
            Sw00ErpNormalizer.parseStrictIntegerKrw("150000.50")
        }
        assertEquals("ERR_FLOAT_FORBIDDEN", floatErr.code)

        val unseenMessyCsv = """
            일자코드,문서번호,계정코드,계정명칭,거래처코드,차변금액,대변금액,적요내용
            2026-11-10,U-1001,50100,상품매입,V-KR-01,1000000,0,원자재 매입 정산
            2026-11-10,U-1001,50100,상품매입,V-KR-01,"△150,000",0,반품 차감 조정
            2026-11-10,U-1001,25100,외상매입금,V-KR-01,0,"850,000",외상매입 순액
            2026-11-11,U-1002,82500,소모품비,V-KR-02,"(20,000)",0,소모품 환입
            2026-11-11,U-1002,25300,미지급금,V-KR-02,0,"▲20,000",미지급금 차감
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val profileId = "BT17_ACC004_UNSEEN_V1"
        val scrubbed = Sw00LocalPiiScrubber.scrubOffline(
            descriptor = Sw00IntakeDescriptor(fileName = "acc004_unseen_messy.csv", contentBytes = unseenMessyCsv),
            localSalt = localSalt,
            entityId = entity,
            discoveredProfileId = profileId,
        )
        val hygienic = Bt17UnseenSchemaMapper.extractHygienicTabularData(scrubbed)
        val probe = Bt17UnseenSchemaMapper.buildZeroPiiStructuralProbe(entity, Sw00InputFormat.CSV, hygienic)
        assertEquals(8, probe.columns.size)

        val discoveryCalls = AtomicInteger(0)
        val provider = RecordedFixtureSchemaDiscoveryProvider(
            fixturesByHeaderFingerprint = mapOf(
                probe.headerFingerprintSha256 to Bt17SchemaDiscoveryProposal(
                    providerId = "ACC004_RECORDED_DISCOVERY",
                    discoveredProfileId = ErpProfileId(profileId),
                    canonicalToColumnIndex = mapOf(
                        "date" to 0,
                        "voucher_no" to 1,
                        "account_code" to 2,
                        "account_name" to 3,
                        "counterparty" to 4,
                        "debit" to 5,
                        "credit" to 6,
                        "memo" to 7,
                    ),
                ),
            ),
            onDiscoveryInvocation = { discoveryCalls.incrementAndGet() },
        )

        val first = bt17Service.discoverFreezeAndMap(entity, scrubbed, provider)
        assertFalse(first.usedCachedFrozenMapper)
        assertEquals(1, discoveryCalls.get())
        assertEquals(0L, first.trialBalanceDriftKrw, "Messy triangle/paren unseen ledger must tie out at exact ₩0")
        assertEquals(830_000L, first.totalDebitKrw)
        assertEquals(830_000L, first.totalCreditKrw)
        assertEquals(-150_000L, first.ledger.lines[1].debitKrw, "Triangle negative △150,000 must parse to exact -150000L")
        assertEquals(-20_000L, first.ledger.lines[3].debitKrw, "Paren negative (20,000) must parse to exact -20000L")
        assertEquals(-20_000L, first.ledger.lines[4].creditKrw, "Filled triangle ▲20,000 must parse to exact -20000L")

        val replay = bt17Service.discoverFreezeAndMap(entity, scrubbed, provider)
        assertTrue(replay.usedCachedFrozenMapper)
        assertEquals(1, discoveryCalls.get(), "Frozen deterministic mapper replay must invoke 0 AI calls")

        // Unknown abbreviated headers must fail closed in Sw00ErpNormalizer (never silently guess DOUZONE).
        val unseenAbbrevCsv = """
            전일,결번,과목CD,과목NM,상대CD,차대CD,발생KRW,적요란
            2026-11-10,D-1,50100,상품매입,V-DC-01,D,"△150,000",반품조정차변
            2026-11-10,D-1,25100,외상매입금,V-DC-01,C,"△150,000",반품조정대변
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val abbrevEntity = EntityId("ENT_ACC004_DCFLAG")
        val abbrevScrubbed = Sw00LocalPiiScrubber.scrubOffline(
            descriptor = Sw00IntakeDescriptor(fileName = "acc004_dcflag.csv", contentBytes = unseenAbbrevCsv),
            localSalt = localSalt,
            entityId = abbrevEntity,
            discoveredProfileId = "BT17_ACC004_DCFLAG_V1",
        )
        val detectErr = assertFailsWith<OnboardingError>("Unseen abbreviated headers must never silently fall back to DOUZONE") {
            Sw00ErpNormalizer.detectProfileFromScrubbed(abbrevScrubbed.scrubbedBytes, Sw00InputFormat.CSV)
        }
        assertEquals("ERR_SW00_UNRECOGNIZED_SCHEMA", detectErr.code)
        val dcProbe = Bt17UnseenSchemaMapper.buildZeroPiiStructuralProbe(
            abbrevEntity,
            Sw00InputFormat.CSV,
            Bt17UnseenSchemaMapper.extractHygienicTabularData(abbrevScrubbed),
        )
        val dcProvider = RecordedFixtureSchemaDiscoveryProvider(
            fixturesByHeaderFingerprint = mapOf(
                dcProbe.headerFingerprintSha256 to Bt17SchemaDiscoveryProposal(
                    providerId = "ACC004_DCFLAG_DISCOVERY",
                    discoveredProfileId = ErpProfileId("BT17_ACC004_DCFLAG_V1"),
                    canonicalToColumnIndex = mapOf(
                        "date" to 0,
                        "voucher_no" to 1,
                        "account_code" to 2,
                        "account_name" to 3,
                        "counterparty" to 4,
                        "dc_flag" to 5,
                        "amount" to 6,
                        "memo" to 7,
                    ),
                ),
            ),
        )
        val dcRun = bt17Service.discoverFreezeAndMap(abbrevEntity, abbrevScrubbed, dcProvider)
        assertEquals(0L, dcRun.trialBalanceDriftKrw)
        assertEquals(-150_000L, dcRun.ledger.lines[0].debitKrw)
        assertEquals(-150_000L, dcRun.ledger.lines[1].creditKrw)

        // Invalid dc_flag ('X') must fail closed rather than guessing debit/credit side.
        val badDcCsv = """
            전일,결번,과목CD,과목NM,상대CD,차대CD,발생KRW,적요란
            2026-11-10,D-BAD,50100,상품매입,V-DC-01,X,150000,불명확방향
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val badDcScrubbed = Sw00LocalPiiScrubber.scrubOffline(
            descriptor = Sw00IntakeDescriptor(fileName = "acc004_bad_dc.csv", contentBytes = badDcCsv),
            localSalt = localSalt,
            entityId = abbrevEntity,
            discoveredProfileId = "BT17_ACC004_DCFLAG_V1",
        )
        val badDcErr = assertFailsWith<OnboardingError>("Invalid dc_flag 'X' must fail closed without guessing debit/credit") {
            bt17Service.discoverFreezeAndMap(abbrevEntity, badDcScrubbed, dcProvider)
        }
        assertEquals("ERR_SW00_INVALID_DC_FLAG", badDcErr.code)

        // All required columns mapped PLUS 1 explicit unmappable column must quarantine without silently dropping it.
        val partialUnmapEntity = EntityId("ENT_ACC004_PARTIAL_UNMAP")
        val partialUnmapCsv = """
            일자코드,문서번호,계정코드,계정명칭,거래처코드,차변금액,대변금액,적요내용,미상컬럼_XYZ
            2026-11-10,U-2001,50100,상품매입,V-KR-01,500000,0,정산,MYSTERY_VAL
            2026-11-10,U-2001,25100,외상매입금,V-KR-01,0,500000,정산,MYSTERY_VAL
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val partialScrubbed = Sw00LocalPiiScrubber.scrubOffline(
            descriptor = Sw00IntakeDescriptor(fileName = "acc004_partial_unmap.csv", contentBytes = partialUnmapCsv),
            localSalt = localSalt,
            entityId = partialUnmapEntity,
            discoveredProfileId = "BT17_ACC004_PARTIAL_V1",
        )
        val partialProbe = Bt17UnseenSchemaMapper.buildZeroPiiStructuralProbe(
            partialUnmapEntity,
            Sw00InputFormat.CSV,
            Bt17UnseenSchemaMapper.extractHygienicTabularData(partialScrubbed),
        )
        val partialProvider = RecordedFixtureSchemaDiscoveryProvider(
            fixturesByHeaderFingerprint = mapOf(
                partialProbe.headerFingerprintSha256 to Bt17SchemaDiscoveryProposal(
                    providerId = "ACC004_PARTIAL_UNMAP",
                    discoveredProfileId = ErpProfileId("BT17_ACC004_PARTIAL_V1"),
                    canonicalToColumnIndex = mapOf(
                        "date" to 0,
                        "voucher_no" to 1,
                        "account_code" to 2,
                        "account_name" to 3,
                        "counterparty" to 4,
                        "debit" to 5,
                        "credit" to 6,
                        "memo" to 7,
                    ),
                    unmappableColumns = listOf("미상컬럼_XYZ"),
                ),
            ),
        )
        val unmapErr = assertFailsWith<OnboardingError>("Explicit unmappable column must quarantine even when required cols map") {
            bt17Service.discoverFreezeAndMap(partialUnmapEntity, partialScrubbed, partialProvider)
        }
        assertEquals("ERR_BT17_UNMAPPABLE_SCHEMA_QUARANTINED", unmapErr.code)

        val imbalancedCsv = """
            일자코드,문서번호,계정코드,계정명칭,거래처코드,차변금액,대변금액,적요내용
            2026-11-12,U-BAD,50100,상품매입,V-KR-01,100001,0,불균형 차변
            2026-11-12,U-BAD,25100,외상매입금,V-KR-01,0,100000,불균형 대변
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val imbalancedEntity = EntityId("ENT_ACC004_IMBALANCED")
        val imbalancedScrubbed = Sw00LocalPiiScrubber.scrubOffline(
            descriptor = Sw00IntakeDescriptor(fileName = "acc004_imbalanced.csv", contentBytes = imbalancedCsv),
            localSalt = localSalt,
            entityId = imbalancedEntity,
            discoveredProfileId = "BT17_ACC004_IMBALANCED_V1",
        )
        val imbProbe = Bt17UnseenSchemaMapper.buildZeroPiiStructuralProbe(
            imbalancedEntity,
            Sw00InputFormat.CSV,
            Bt17UnseenSchemaMapper.extractHygienicTabularData(imbalancedScrubbed),
        )
        val imbProvider = RecordedFixtureSchemaDiscoveryProvider(
            fixturesByHeaderFingerprint = mapOf(
                imbProbe.headerFingerprintSha256 to Bt17SchemaDiscoveryProposal(
                    providerId = "ACC004_IMBALANCED_DISCOVERY",
                    discoveredProfileId = ErpProfileId("BT17_ACC004_IMBALANCED_V1"),
                    canonicalToColumnIndex = mapOf(
                        "date" to 0,
                        "voucher_no" to 1,
                        "account_code" to 2,
                        "account_name" to 3,
                        "counterparty" to 4,
                        "debit" to 5,
                        "credit" to 6,
                        "memo" to 7,
                    ),
                ),
            ),
        )
        val imbErr = assertFailsWith<OnboardingError>("+1 KRW out-of-balance unseen export must quarantine fail-closed") {
            bt17Service.discoverFreezeAndMap(imbalancedEntity, imbalancedScrubbed, imbProvider)
        }
        assertEquals("ERR_BT17_TIEOUT_BREAK_QUARANTINED", imbErr.code)

        writerPool.connection.use { conn ->
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, partialUnmapEntity.value)
            val recordedUnmapped = conn.prepareStatement(
                "SELECT unmapped_columns FROM onboarding.bt17_quarantine_log WHERE entity_id = ? AND reason_code = 'ERR_BT17_UNMAPPABLE_SCHEMA_QUARANTINED'",
            ).use { ps ->
                ps.setString(1, partialUnmapEntity.value)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next(), "Expected quarantine log row for explicit unmappable column")
                    @Suppress("UNCHECKED_CAST")
                    (rs.getArray(1).array as Array<String>).toList()
                }
            }
            assertEquals(
                listOf("UNMAPPABLE:미상컬럼_XYZ"),
                recordedUnmapped,
                "Quarantine log must record exact unmapped column, got $recordedUnmapped",
            )

            val frozenPartial = conn.prepareStatement(
                "SELECT COUNT(*) FROM onboarding.bt17_discovered_mapper WHERE entity_id = ?",
            ).use { ps ->
                ps.setString(1, partialUnmapEntity.value)
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            assertEquals(0, frozenPartial, "Schema with unmappable column must persist 0 frozen mappers")

            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, imbalancedEntity.value)
            val imbalancedQuarantineCount = conn.prepareStatement(
                "SELECT COUNT(*) FROM onboarding.bt17_quarantine_log WHERE entity_id = ? AND reason_code = 'ERR_BT17_TIEOUT_BREAK_QUARANTINED'",
            ).use { ps ->
                ps.setString(1, imbalancedEntity.value)
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            assertEquals(1, imbalancedQuarantineCount, "Imbalanced unseen schema must record explicit quarantine log row for tie-out failure")

            val frozenImbalanced = conn.prepareStatement(
                "SELECT COUNT(*) FROM onboarding.bt17_discovered_mapper WHERE entity_id = ?",
            ).use { ps ->
                ps.setString(1, imbalancedEntity.value)
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            assertEquals(0, frozenImbalanced, "Imbalanced unseen schema must persist 0 frozen mappers")
        }
    }
}
