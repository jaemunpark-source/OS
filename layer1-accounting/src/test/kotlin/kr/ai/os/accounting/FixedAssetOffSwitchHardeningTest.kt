package kr.ai.os.accounting

import com.zaxxer.hikari.HikariConfig
import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.ScaledDecimal
import kr.ai.os.core.WriteGate
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.io.IOException
import java.net.Proxy
import java.net.ProxySelector
import java.net.SocketAddress
import java.net.URI
import java.sql.DriverManager
import java.sql.SQLException
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Companion live PostgreSQL 18 hardening tests for Breaker #5 (`ACC-003` Layer 1 fixed-asset off-switch):
 * - Provisions `t3.entity_chain_head` and ALL `public.entitlement_module` rows strictly through core-owned
 *   `WriteGate.withEntityChainTx` / `WriteGateTx.appendEntitlementModuleVersion` (zero raw T3/entitlement SQL writes).
 * - Exercises refusal, zero-write proof, non-FA allow, and `FA-01` LIVE allow across ALL sibling Layer 1 posting
 *   entrypoints: `postApVoucher`, `postMonthlyConsolidatedAp`, and `FxAccountingService.postForeignApInvoice`.
 * - Proves zero DB write attempts (including in-place updates and rolled-back writes) via a PostgreSQL
 *   `READ ONLY` session pool (`SQLSTATE 25006` trap with positive self-check) plus full persisted row digests.
 * - Deterministically verifies PostgreSQL `FOR SHARE` row-lock blocking via `pg_blocking_pids(pid)` AND forces
 *   exact TOCTOU interleaving (pre-check sees `LIVE` -> blocked on `t3.entity_chain_head` -> revocation commits ->
 *   in-transaction `FOR SHARE` check refuses with `ERR_DISABLED_VERIFIED_BRANCH`) on both `postJournalEntry`
 *   and `postMonthlyConsolidatedAp`.
 * - Instruments the JVM outbound HTTP/model boundary via `ProxySelector` with positive probe self-check.
 */
class FixedAssetOffSwitchHardeningTest {
    private lateinit var baseCfg: PgConfig
    private lateinit var testCfg: PgConfig
    private lateinit var dbName: String
    private lateinit var writerPool: HikariDataSource
    private lateinit var readOnlyPool: HikariDataSource
    private lateinit var writeGate: WriteGate
    private lateinit var coreService: KoreanAccountingCoreService
    private lateinit var fxService: FxAccountingService
    private lateinit var readOnlyCoreService: KoreanAccountingCoreService
    private lateinit var readOnlyFxService: FxAccountingService

    private val entityShadow = EntityId("ENT_FA_HARD_SHADOW")
    private val entityFaOff = EntityId("ENT_FA_HARD_OFF")
    private val entityFaShadow = EntityId("ENT_FA_HARD_ENT_SHADOW")
    private val entityFaEvalFalse = EntityId("ENT_FA_HARD_EVAL_FALSE")
    private val entityFaReadOnly = EntityId("ENT_FA_HARD_RUNG1")
    private val entityFaLive = EntityId("ENT_FA_HARD_LIVE")
    private val entityRaceRowLock = EntityId("ENT_FA_HARD_RACE_ROW")
    private val entityRaceJournalToctou = EntityId("ENT_FA_HARD_RACE_JE")
    private val entityRaceWolhapToctou = EntityId("ENT_FA_HARD_RACE_WOLHAP")

    private val fa01RowIds = mutableMapOf<EntityId, UUID>()
    private val periodNov = PeriodId("2026-11")
    private val branchId = Layer1FixedAssetOffSwitchGuard.BRANCH_FIXED_ASSETS

    private data class Fa01Spec(
        val activationState: String,
        val evalPassed: Boolean,
        val evalRung: String,
    )

    private fun cfoFor(entityId: EntityId): ActorRef = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:cfo_${entityId.value.lowercase()}",
        seatId = "SEAT_CFO",
        personTokenId = "pers_cfo_${entityId.value.lowercase()}",
        principalKeyId = "pkey_cfo_${entityId.value.lowercase()}",
        hw2faVerified = true,
    )

    private fun makerFor(entityId: EntityId): ActorRef = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:maker_${entityId.value.lowercase()}",
        seatId = "SEAT_AP_STAFF",
        personTokenId = "pers_maker_${entityId.value.lowercase()}",
        principalKeyId = "pkey_maker_${entityId.value.lowercase()}",
        hw2faVerified = false,
    )

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        dbName = "os_l1_fa_hard_${UUID.randomUUID().toString().replace("-", "").take(10)}"
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("CREATE DATABASE $dbName")
            }
        }
        testCfg = baseCfg.copy(database = dbName)
        DatabasePool.bootstrapSchemaAndRoles(testCfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(testCfg, listOf(PeriodId("2026-10"), periodNov, PeriodId("2026-12")))
        Layer1AccountingSchema.bootstrap(testCfg, resetLayer1 = false)

        writerPool = DatabasePool.createPool(testCfg, testCfg.writerRole, testCfg.writerPassword, "l1-fa-hard-writer", maxPoolSize = 14)
        readOnlyPool = HikariDataSource(
            HikariConfig().apply {
                jdbcUrl = testCfg.jdbcUrl()
                username = testCfg.writerRole
                password = testCfg.writerPassword
                poolName = "l1-fa-hard-readonly-trap"
                maximumPoolSize = 4
                isReadOnly = true
            },
        )
        writeGate = WriteGate(writerPool)
        coreService = KoreanAccountingCoreService(writerPool, writeGate)
        fxService = FxAccountingService(writerPool, writeGate)
        readOnlyCoreService = KoreanAccountingCoreService(readOnlyPool, WriteGate(readOnlyPool))
        readOnlyFxService = FxAccountingService(readOnlyPool, WriteGate(readOnlyPool))

        fxService.recordOfficialFxRate(
            OfficialFxRate(LocalDate.of(2026, 11, 20), "USD", ScaledDecimal(140_000L, 2)),
        )

        seedEntity(entityShadow, fa01 = null)
        seedEntity(entityFaOff, fa01 = Fa01Spec("OFF", evalPassed = false, evalRung = "RUNG_3_AUTO_STATUTORY"))
        seedEntity(entityFaShadow, fa01 = Fa01Spec("SHADOW", evalPassed = false, evalRung = "RUNG_2_DRAFT"))
        seedEntity(entityFaEvalFalse, fa01 = Fa01Spec("LIVE", evalPassed = false, evalRung = "RUNG_3_AUTO_STATUTORY"))
        seedEntity(entityFaReadOnly, fa01 = Fa01Spec("LIVE", evalPassed = true, evalRung = "RUNG_1_READ"))
        seedEntity(entityFaLive, fa01 = Fa01Spec("LIVE", evalPassed = true, evalRung = "RUNG_3_AUTO_STATUTORY"))
        seedEntity(entityRaceRowLock, fa01 = Fa01Spec("LIVE", evalPassed = true, evalRung = "RUNG_3_AUTO_STATUTORY"))
        seedEntity(entityRaceJournalToctou, fa01 = Fa01Spec("LIVE", evalPassed = true, evalRung = "RUNG_3_AUTO_STATUTORY"))
        seedEntity(entityRaceWolhapToctou, fa01 = Fa01Spec("LIVE", evalPassed = true, evalRung = "RUNG_3_AUTO_STATUTORY"))
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::readOnlyPool.isInitialized) readOnlyPool.close()
        if (::writerPool.isInitialized) writerPool.close()
        if (::baseCfg.isInitialized && ::dbName.isInitialized) {
            DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                conn.autoCommit = true
                conn.createStatement().use { st ->
                    st.execute("DROP DATABASE IF EXISTS $dbName WITH (FORCE)")
                }
            }
        }
    }

    private fun seedEntity(entityId: EntityId, fa01: Fa01Spec?) {
        val cfo = cfoFor(entityId)
        val maker = makerFor(entityId)

        // Provision t3.entity_chain_head, 5D policy act, and all entitlement_module rows strictly through WriteGate.
        val cfoPolicyActId = writeGate.withEntityChainTx(
            entityId = entityId,
            requestedNowUtc = Instant.parse("2026-11-01T00:00:00Z"),
        ) { tx ->
            for (mod in listOf(
                Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                Layer1AccountingModule.MOD_FN01_AP,
                Layer1AccountingModule.MOD_CS040_FX,
            )) {
                tx.appendEntitlementModuleVersion(
                    previousRowId = UUID.randomUUID(),
                    moduleId = mod,
                    packId = Layer1AccountingModule.PACK_ID_FINANCE,
                    subledgerDomain = "gl",
                    ownerSeatId = "SEAT_CFO",
                    activationState = "LIVE",
                    oracleClass = "EXTERNAL_ORACLE",
                    evalRung = "RUNG_3_AUTO_STATUTORY",
                    autonomyPolicyClass = "ORACLE_ELIGIBLE",
                    graduatedActionSpecs = emptyList(),
                    graduationEvidenceJson = null,
                    evalPassed = true,
                    ledgerModeCompatibility = "BESIDE_ERP_DRAFT_OK",
                    effectiveSeq = 0L,
                )
            }
            if (fa01 != null) {
                val faRowId = tx.appendEntitlementModuleVersion(
                    previousRowId = UUID.randomUUID(),
                    moduleId = Layer1AccountingModule.MOD_FA01_FIXED_ASSETS,
                    packId = Layer1AccountingModule.PACK_ID_FINANCE,
                    subledgerDomain = "gl",
                    ownerSeatId = "SEAT_CFO",
                    activationState = fa01.activationState,
                    oracleClass = "EXTERNAL_ORACLE",
                    evalRung = fa01.evalRung,
                    autonomyPolicyClass = "ORACLE_ELIGIBLE",
                    graduatedActionSpecs = emptyList(),
                    graduationEvidenceJson = null,
                    evalPassed = fa01.evalPassed,
                    ledgerModeCompatibility = "BESIDE_ERP_DRAFT_OK",
                    effectiveSeq = 0L,
                )
                fa01RowIds[entityId] = faRowId
            }
            val sha = CanonicalJson.sha256Tagged("fa_hardening_policy_init:${entityId.value}")
            tx.sealAct(
                bundleSha256 = sha,
                actKind = "POLICY_CONFIG_APPROVAL",
                outcome = "COMMITTED",
                uiLaneLabel = "5D",
                actor = cfo,
                actPayloadSha256 = sha,
                bumpRecordedSeq = true,
            ).actId
        }

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO public.t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['vendor.kr_statutory.v1','vendor.finance.v1'],0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }

            for ((seatId, seatCode, roles) in listOf(
                Triple("SEAT_CFO", "CFO", arrayOf("CFO")),
                Triple("SEAT_AP_STAFF", "AP_STAFF", emptyArray<String>()),
            )) {
                conn.prepareStatement(
                    """
                    INSERT INTO public.t1_org_seat
                        (row_id, seat_id, entity_id, seat_code, seat_kind, parent_edges_json, compartment_ids, role_tags, status, valid_from_seq)
                    VALUES (?,?,?,?,'INDIVIDUAL_SEAT','[]'::jsonb,ARRAY['FINANCE','PLANT'],?,'ACTIVE',0)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, seatId)
                    ps.setString(3, entityId.value)
                    ps.setString(4, seatCode)
                    ps.setArray(5, conn.createArrayOf("text", roles))
                    ps.executeUpdate()
                }
            }

            for (actor in listOf(cfo, maker)) {
                conn.prepareStatement(
                    "INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, valid_from_seq) VALUES (?,?,?,?,?,?,0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, "hold_${entityId.value}_${actor.seatId}")
                    ps.setString(3, entityId.value)
                    ps.setString(4, actor.seatId)
                    ps.setString(5, actor.personTokenId)
                    ps.setString(6, actor.principalKeyId)
                    ps.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId.value)
                    ps.setString(3, actor.personTokenId)
                    ps.setString(4, actor.principalKeyId)
                    ps.setString(5, "hw_${actor.personTokenId}")
                    ps.executeUpdate()
                }
            }

            for (rt in listOf("fin.ap_voucher", "fin.ap_wolhap_consolidated", "fin.ap_foreign_invoice")) {
                conn.prepareStatement(
                    """
                    INSERT INTO public.b3a_authority_matrix
                        (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale, valid_from_seq)
                    VALUES (?,?,'SEAT_CFO','vendor.finance.v1',?,500000000,1000000000,'KRW',0,0)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId.value)
                    ps.setString(3, rt)
                    ps.executeUpdate()
                }
            }

            Layer1PolicyStore.configureEntityParam(conn, entityId, CommercialParamKey.AP_PRICE_VARIANCE_TOLERANCE_BPS, mapOf("bps" to 100), cfoPolicyActId, 1L)
            Layer1PolicyStore.configureEntityParam(conn, entityId, CommercialParamKey.AP_QTY_VARIANCE_TOLERANCE_BPS, mapOf("bps" to 50), cfoPolicyActId, 1L)
            Layer1PolicyStore.configureEntityParam(conn, entityId, CommercialParamKey.DEFAULT_PAYMENT_TERMS_DAYS, mapOf("days" to 30), cfoPolicyActId, 1L)
            Layer1PolicyStore.configureEntityParam(conn, entityId, CommercialParamKey.JEONGYEOL_SINGLE_CAP_MINOR, mapOf("amount_minor" to 50_000_000L), cfoPolicyActId, 1L, "KRW", 0)
            Layer1PolicyStore.configureEntityParam(conn, entityId, CommercialParamKey.JEONGYEOL_ROLLING_24H_CAP_MINOR, mapOf("amount_minor" to 100_000_000L), cfoPolicyActId, 1L, "KRW", 0)
            Layer1PolicyStore.configureEntityParam(conn, entityId, CommercialParamKey.JEONGYEOL_ROLLING_30D_CAP_MINOR, mapOf("amount_minor" to 250_000_000L), cfoPolicyActId, 1L, "KRW", 0)

            conn.commit()
        }
    }

    /**
     * Full row-content digest across core + Layer 1 tables so even in-place mutations
     * (e.g., balance_current, balance_period, record_head, entity_chain_head) change the digest.
     */
    private data class EntityContentDigest(
        val chainHeadDigest: String,
        val eventsDigest: String,
        val sealedActsDigest: String,
        val ledgerLegsDigest: String,
        val balanceCurrentDigest: String,
        val balancePeriodDigest: String,
        val recordHeadDigest: String,
        val recordLinkDigest: String,
        val outboxDigest: String,
        val vatDigest: String,
        val spendDigest: String,
        val fxPackDigest: String,
    )

    private fun digestEntityState(entityId: EntityId): EntityContentDigest = writerPool.connection.use { conn ->
        fun tableDigest(table: String): String = conn.prepareStatement(
            "SELECT COALESCE(md5(string_agg(t::text, E'\\n' ORDER BY t::text)), 'EMPTY') FROM $table t WHERE entity_id = ?",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.executeQuery().use { rs -> rs.next(); rs.getString(1) }
        }
        EntityContentDigest(
            chainHeadDigest = tableDigest("t3.entity_chain_head"),
            eventsDigest = tableDigest("public.event"),
            sealedActsDigest = tableDigest("t3.sealed_act"),
            ledgerLegsDigest = tableDigest("public.ledger_leg"),
            balanceCurrentDigest = tableDigest("public.balance_current"),
            balancePeriodDigest = tableDigest("public.balance_period"),
            recordHeadDigest = tableDigest("public.record_head"),
            recordLinkDigest = tableDigest("public.record_link"),
            outboxDigest = tableDigest("public.outbound_dispatch_outbox"),
            vatDigest = tableDigest("l1_acct.vat_invoice_registry"),
            spendDigest = tableDigest("l1_acct.counterparty_contract_spend_log"),
            fxPackDigest = tableDigest("l1_acct.fx_regulatory_report_pack"),
        )
    }

    private fun assertDisabledFixedAssetRefusal(err: Layer0Error, context: String) {
        assertEquals("ERR_DISABLED_VERIFIED_BRANCH", err.code, "Expected ERR_DISABLED_VERIFIED_BRANCH for $context")
        assertTrue(err.message.contains(branchId), "Refusal for $context must reference '$branchId': ${err.message}")
        assertTrue(err.message.contains("DISABLED_VERIFIED"), "Refusal for $context must state DISABLED_VERIFIED: ${err.message}")
    }

    private fun disabledEntities(): List<Pair<String, EntityId>> = listOf(
        "unprovisioned" to entityShadow,
        "fa01_off" to entityFaOff,
        "fa01_shadow" to entityFaShadow,
        "fa01_eval_false" to entityFaEvalFalse,
        "fa01_rung1_read" to entityFaReadOnly,
    )

    private fun waitForBlockedBackend(blockerPid: Int, timeoutMs: Long = 5_000L): Int {
        val deadline = System.currentTimeMillis() + timeoutMs
        DriverManager.getConnection(testCfg.jdbcUrl(), testCfg.superUser, testCfg.superPassword).use { adminConn ->
            adminConn.autoCommit = true
            while (System.currentTimeMillis() < deadline) {
                adminConn.prepareStatement(
                    """
                    SELECT pid
                    FROM pg_stat_activity
                    WHERE datname = current_database()
                      AND pid <> ?
                      AND wait_event_type = 'Lock'
                      AND ? = ANY(pg_blocking_pids(pid))
                    LIMIT 1
                    """.trimIndent(),
                ).use { ps ->
                    ps.setInt(1, blockerPid)
                    ps.setInt(2, blockerPid)
                    ps.executeQuery().use { rs ->
                        if (rs.next()) {
                            return rs.getInt(1)
                        }
                    }
                }
                Thread.sleep(25L)
            }
        }
        throw AssertionError("Timed out waiting for PostgreSQL to report a backend blocked by pid=$blockerPid")
    }

    @Test
    fun test01_postApVoucher_zeroWriteAttemptTrapAndContentDigest_andAllowedWhenLiveOrNonFa() {
        // Positive self-check on the READ ONLY write-attempt trap: a non-FA posting MUST hit PG SQLSTATE 25006.
        val readOnlyTrapErr = assertFailsWith<SQLException>("READ ONLY pool must reject actual write attempts") {
            readOnlyCoreService.postApVoucher(
                ApVoucherRequest(
                    entityId = entityShadow,
                    actor = cfoFor(entityShadow),
                    occurredOn = LocalDate.of(2026, 11, 20),
                    attributedPeriod = periodNov,
                    counterpartyId = "VENDOR_TRAP_SELFCHECK",
                    contractId = "CTR_TRAP_SELFCHECK",
                    supplyAmountKrw = 100_000L,
                    expenseAccountId = KoreanAccounts.INVENTORY,
                    threeWayMatch = ThreeWayMatchInput(10_000L, 10L, 10L, 10_000L, 10L),
                    makerPersonTokenId = makerFor(entityShadow).personTokenId,
                    makerPrincipalKeyId = makerFor(entityShadow).principalKeyId,
                    nowUtc = Instant.parse("2026-11-20T00:59:00Z"),
                ),
            )
        }
        assertEquals("25006", readOnlyTrapErr.sqlState, "Expected PostgreSQL read_only_sql_transaction (25006)")

        for ((label, ent) in disabledEntities()) {
            val beforeDigest = digestEntityState(ent)
            for (acct in listOf("20100_MACHINERY", " 20600_equipment ", "81800_DEPRECIATION")) {
                val req = ApVoucherRequest(
                    entityId = ent,
                    actor = cfoFor(ent),
                    occurredOn = LocalDate.of(2026, 11, 20),
                    attributedPeriod = periodNov,
                    counterpartyId = "VENDOR_FA_1",
                    contractId = "CTR_FA_1",
                    supplyAmountKrw = 1_000_000L,
                    expenseAccountId = acct,
                    threeWayMatch = ThreeWayMatchInput(100_000L, 10L, 10L, 100_000L, 10L),
                    makerPersonTokenId = makerFor(ent).personTokenId,
                    makerPrincipalKeyId = makerFor(ent).principalKeyId,
                    nowUtc = Instant.parse("2026-11-20T01:00:00Z"),
                )
                // Proves PostgreSQL executes ZERO write statements (not even rolled-back writes or in-place updates).
                val errRo = assertFailsWith<Layer0Error>("Expected AP refusal on READ ONLY pool for $label / $acct") {
                    readOnlyCoreService.postApVoucher(req)
                }
                assertDisabledFixedAssetRefusal(errRo, "postApVoucher:readonly:$label:$acct")

                val errRw = assertFailsWith<Layer0Error>("Expected AP refusal on writer pool for $label / $acct") {
                    coreService.postApVoucher(req)
                }
                assertDisabledFixedAssetRefusal(errRw, "postApVoucher:writer:$label:$acct")
            }
            assertEquals(beforeDigest, digestEntityState(ent), "Refused postApVoucher ($label) must leave full DB content digest unchanged")
        }

        // Non-fixed-asset AP voucher posts normally while FA-01 is disabled.
        val nonFaRes = coreService.postApVoucher(
            ApVoucherRequest(
                entityId = entityShadow,
                actor = cfoFor(entityShadow),
                occurredOn = LocalDate.of(2026, 11, 20),
                attributedPeriod = periodNov,
                counterpartyId = "VENDOR_INV_1",
                contractId = "CTR_INV_1",
                supplyAmountKrw = 1_000_000L,
                expenseAccountId = KoreanAccounts.INVENTORY,
                threeWayMatch = ThreeWayMatchInput(100_000L, 10L, 10L, 100_000L, 10L),
                makerPersonTokenId = makerFor(entityShadow).personTokenId,
                makerPrincipalKeyId = makerFor(entityShadow).principalKeyId,
                nowUtc = Instant.parse("2026-11-20T01:01:00Z"),
            ),
        )
        assertNotNull(nonFaRes.eventId)

        // Fixed-asset AP voucher posts normally when FA-01 is LIVE.
        val liveRes = coreService.postApVoucher(
            ApVoucherRequest(
                entityId = entityFaLive,
                actor = cfoFor(entityFaLive),
                occurredOn = LocalDate.of(2026, 11, 20),
                attributedPeriod = periodNov,
                counterpartyId = "VENDOR_FA_LIVE",
                contractId = "CTR_FA_LIVE",
                supplyAmountKrw = 2_000_000L,
                expenseAccountId = "20100_MACHINERY",
                threeWayMatch = ThreeWayMatchInput(200_000L, 10L, 10L, 200_000L, 10L),
                makerPersonTokenId = makerFor(entityFaLive).personTokenId,
                makerPrincipalKeyId = makerFor(entityFaLive).principalKeyId,
                nowUtc = Instant.parse("2026-11-20T01:02:00Z"),
            ),
        )
        assertNotNull(liveRes.eventId)
    }

    @Test
    fun test02_postMonthlyConsolidatedAp_zeroWriteAttemptTrapAndContentDigest_andAllowedWhenLiveOrNonFa() {
        for ((label, ent) in disabledEntities()) {
            val beforeDigest = digestEntityState(ent)
            for (acct in listOf("20600_EQUIPMENT", "8180_DEPR")) {
                val errRo = assertFailsWith<Layer0Error>("Expected wolhap refusal on READ ONLY pool for $label / $acct") {
                    readOnlyCoreService.postMonthlyConsolidatedAp(
                        entityId = ent,
                        actor = cfoFor(ent),
                        consolidationDate = LocalDate.of(2026, 11, 20),
                        attributedPeriod = periodNov,
                        counterpartyId = "VENDOR_WOLHAP_FA",
                        contractId = "CTR_WOLHAP_FA",
                        deliveryRecordIds = listOf(UUID.randomUUID(), UUID.randomUUID()),
                        consolidatedSupplyKrw = 1_500_000L,
                        expenseAccountId = acct,
                        makerPersonTokenId = makerFor(ent).personTokenId,
                        makerPrincipalKeyId = makerFor(ent).principalKeyId,
                        nowUtc = Instant.parse("2026-11-20T02:00:00Z"),
                    )
                }
                assertDisabledFixedAssetRefusal(errRo, "postMonthlyConsolidatedAp:readonly:$label:$acct")

                val errRw = assertFailsWith<Layer0Error>("Expected wolhap refusal on writer pool for $label / $acct") {
                    coreService.postMonthlyConsolidatedAp(
                        entityId = ent,
                        actor = cfoFor(ent),
                        consolidationDate = LocalDate.of(2026, 11, 20),
                        attributedPeriod = periodNov,
                        counterpartyId = "VENDOR_WOLHAP_FA",
                        contractId = "CTR_WOLHAP_FA",
                        deliveryRecordIds = listOf(UUID.randomUUID(), UUID.randomUUID()),
                        consolidatedSupplyKrw = 1_500_000L,
                        expenseAccountId = acct,
                        makerPersonTokenId = makerFor(ent).personTokenId,
                        makerPrincipalKeyId = makerFor(ent).principalKeyId,
                        nowUtc = Instant.parse("2026-11-20T02:00:00Z"),
                    )
                }
                assertDisabledFixedAssetRefusal(errRw, "postMonthlyConsolidatedAp:writer:$label:$acct")
            }
            assertEquals(beforeDigest, digestEntityState(ent), "Refused postMonthlyConsolidatedAp ($label) must leave full DB content digest unchanged")
        }

        // Non-fixed-asset wolhap posts normally while FA-01 is disabled.
        val nonFaRes = coreService.postMonthlyConsolidatedAp(
            entityId = entityShadow,
            actor = cfoFor(entityShadow),
            consolidationDate = LocalDate.of(2026, 11, 20),
            attributedPeriod = periodNov,
            counterpartyId = "VENDOR_WOLHAP_INV",
            contractId = "CTR_WOLHAP_INV",
            deliveryRecordIds = listOf(UUID.randomUUID()),
            consolidatedSupplyKrw = 1_500_000L,
            expenseAccountId = KoreanAccounts.INVENTORY,
            makerPersonTokenId = makerFor(entityShadow).personTokenId,
            makerPrincipalKeyId = makerFor(entityShadow).principalKeyId,
            nowUtc = Instant.parse("2026-11-20T02:01:00Z"),
        )
        assertNotNull(nonFaRes.eventId)

        // Fixed-asset wolhap posts normally when FA-01 is LIVE (acquiring FOR SHARE row lock through commit).
        val liveRes = coreService.postMonthlyConsolidatedAp(
            entityId = entityFaLive,
            actor = cfoFor(entityFaLive),
            consolidationDate = LocalDate.of(2026, 11, 20),
            attributedPeriod = periodNov,
            counterpartyId = "VENDOR_WOLHAP_LIVE",
            contractId = "CTR_WOLHAP_LIVE",
            deliveryRecordIds = listOf(UUID.randomUUID()),
            consolidatedSupplyKrw = 1_500_000L,
            expenseAccountId = "20600_EQUIPMENT",
            makerPersonTokenId = makerFor(entityFaLive).personTokenId,
            makerPrincipalKeyId = makerFor(entityFaLive).principalKeyId,
            nowUtc = Instant.parse("2026-11-20T02:02:00Z"),
        )
        assertNotNull(liveRes.eventId)
    }

    @Test
    fun test03_postForeignApInvoice_zeroWriteAttemptTrapAndContentDigest_andAllowedWhenLiveOrNonFa() {
        for ((label, ent) in disabledEntities()) {
            val beforeDigest = digestEntityState(ent)
            for (acct in listOf("20100_MACHINERY", "81800_DEPRECIATION")) {
                val req = ForeignApInvoiceRequest(
                    entityId = ent,
                    actor = cfoFor(ent),
                    occurredOn = LocalDate.of(2026, 11, 20),
                    attributedPeriod = periodNov,
                    counterpartyId = "VENDOR_FX_FA",
                    foreignAmount = MinorAmount(600_000L, "USD", 2),
                    contractId = "CTR_FX_FA",
                    makerPersonTokenId = makerFor(ent).personTokenId,
                    makerPrincipalKeyId = makerFor(ent).principalKeyId,
                    expenseAccountId = acct,
                    nowUtc = Instant.parse("2026-11-20T03:00:00Z"),
                )
                val errRo = assertFailsWith<Layer0Error>("Expected foreign AP refusal on READ ONLY pool for $label / $acct") {
                    readOnlyFxService.postForeignApInvoice(req)
                }
                assertDisabledFixedAssetRefusal(errRo, "postForeignApInvoice:readonly:$label:$acct")

                val errRw = assertFailsWith<Layer0Error>("Expected foreign AP refusal on writer pool for $label / $acct") {
                    fxService.postForeignApInvoice(req)
                }
                assertDisabledFixedAssetRefusal(errRw, "postForeignApInvoice:writer:$label:$acct")
            }
            assertEquals(beforeDigest, digestEntityState(ent), "Refused postForeignApInvoice ($label) must leave full DB content digest unchanged")
        }

        // Non-fixed-asset foreign AP posts normally while FA-01 is disabled.
        val nonFaRes = fxService.postForeignApInvoice(
            ForeignApInvoiceRequest(
                entityId = entityShadow,
                actor = cfoFor(entityShadow),
                occurredOn = LocalDate.of(2026, 11, 20),
                attributedPeriod = periodNov,
                counterpartyId = "VENDOR_FX_INV",
                foreignAmount = MinorAmount(200_000L, "USD", 2),
                contractId = "CTR_FX_INV",
                makerPersonTokenId = makerFor(entityShadow).personTokenId,
                makerPrincipalKeyId = makerFor(entityShadow).principalKeyId,
                expenseAccountId = KoreanAccounts.INVENTORY,
                nowUtc = Instant.parse("2026-11-20T03:01:00Z"),
            ),
        )
        assertNotNull(nonFaRes.eventId)

        // Fixed-asset foreign AP posts normally when FA-01 is LIVE.
        val liveRes = fxService.postForeignApInvoice(
            ForeignApInvoiceRequest(
                entityId = entityFaLive,
                actor = cfoFor(entityFaLive),
                occurredOn = LocalDate.of(2026, 11, 20),
                attributedPeriod = periodNov,
                counterpartyId = "VENDOR_FX_LIVE",
                foreignAmount = MinorAmount(600_000L, "USD", 2),
                contractId = "CTR_FX_LIVE",
                makerPersonTokenId = makerFor(entityFaLive).personTokenId,
                makerPrincipalKeyId = makerFor(entityFaLive).principalKeyId,
                expenseAccountId = "20100_MACHINERY",
                nowUtc = Instant.parse("2026-11-20T03:02:00Z"),
            ),
        )
        assertNotNull(liveRes.eventId)
    }

    @Test
    fun test04_forShareRowLockBlocksWriteGateRevocation_verifiedViaPgBlockingPids() {
        val prevFa01RowId = requireNotNull(fa01RowIds[entityRaceRowLock])
        val holderPid = AtomicLong(-1L)
        val lockAcquired = CountDownLatch(1)
        val releaseHolder = CountDownLatch(1)
        val revocationCommitted = AtomicBoolean(false)
        val asyncError = AtomicReference<Throwable?>(null)

        val exec = Executors.newFixedThreadPool(2)
        try {
            // Holder acquires ONLY FOR SHARE on FA-01 via assertFixedAssetsEntitledLive (not entity_chain_head).
            val holderFuture = exec.submit {
                try {
                    writerPool.connection.use { conn ->
                        conn.autoCommit = false
                        conn.prepareStatement("SELECT pg_backend_pid()").use { ps ->
                            ps.executeQuery().use { rs -> rs.next(); holderPid.set(rs.getInt(1).toLong()) }
                        }
                        Layer1FixedAssetOffSwitchGuard.assertFixedAssetsEntitledLive(
                            conn = conn,
                            entityId = entityRaceRowLock,
                            lockRowInTx = true,
                        )
                        lockAcquired.countDown()
                        assertTrue(releaseHolder.await(10, TimeUnit.SECONDS))
                        conn.commit()
                    }
                } catch (t: Throwable) {
                    asyncError.compareAndSet(null, t)
                    lockAcquired.countDown()
                }
            }

            assertTrue(lockAcquired.await(10, TimeUnit.SECONDS), "Holder must acquire FOR SHARE lock")
            val pid = holderPid.get().toInt()
            assertTrue(pid > 0)

            // Revoker uses core-owned WriteGate.withEntityChainTx -> appendEntitlementModuleVersion (no raw SQL).
            val revokerFuture = exec.submit {
                try {
                    writeGate.withEntityChainTx(
                        entityId = entityRaceRowLock,
                        requestedNowUtc = Instant.parse("2026-11-25T04:00:00Z"),
                    ) { tx ->
                        val effSeq = tx.peekNextRecordedSeq()
                        tx.appendEntitlementModuleVersion(
                            previousRowId = prevFa01RowId,
                            moduleId = Layer1AccountingModule.MOD_FA01_FIXED_ASSETS,
                            packId = Layer1AccountingModule.PACK_ID_FINANCE,
                            subledgerDomain = "gl",
                            ownerSeatId = "SEAT_CFO",
                            activationState = "OFF",
                            oracleClass = "EXTERNAL_ORACLE",
                            evalRung = "RUNG_3_AUTO_STATUTORY",
                            autonomyPolicyClass = "ORACLE_ELIGIBLE",
                            graduatedActionSpecs = emptyList(),
                            graduationEvidenceJson = null,
                            evalPassed = false,
                            ledgerModeCompatibility = "BESIDE_ERP_DRAFT_OK",
                            effectiveSeq = effSeq,
                        )
                    }
                    revocationCommitted.set(true)
                } catch (t: Throwable) {
                    asyncError.compareAndSet(null, t)
                }
            }

            // Deterministic PostgreSQL proof: verify revoker backend is actively blocked by holderPid on the row lock.
            val blockedPid = waitForBlockedBackend(blockerPid = pid)
            assertTrue(blockedPid > 0 && blockedPid != pid)
            assertFalse(
                revocationCommitted.get(),
                "WriteGate FA-01 revocation must remain blocked while FOR SHARE lock is held",
            )

            releaseHolder.countDown()
            holderFuture.get(10, TimeUnit.SECONDS)
            revokerFuture.get(10, TimeUnit.SECONDS)
            assertEquals(null, asyncError.get(), "Unexpected async error: ${asyncError.get()}")
            assertTrue(revocationCommitted.get(), "Revocation must commit once FOR SHARE lock is released")
        } finally {
            exec.shutdownNow()
        }

        // Verify the prior FA-01 row was closed (exactly 1 closed row) and 1 new OFF row is active.
        writerPool.connection.use { conn ->
            val closedCount = conn.prepareStatement(
                "SELECT COUNT(*) FROM public.entitlement_module WHERE entity_id = ? AND row_id = ? AND valid_to_seq IS NOT NULL",
            ).use { ps ->
                ps.setString(1, entityRaceRowLock.value)
                ps.setObject(2, prevFa01RowId)
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            assertEquals(1, closedCount, "Expected exactly 1 prior FA-01 entitlement row closed by revocation")

            val activeState = conn.prepareStatement(
                "SELECT activation_state, eval_passed FROM public.entitlement_module WHERE entity_id = ? AND module_id = 'FA-01' AND valid_to_seq IS NULL",
            ).use { ps ->
                ps.setString(1, entityRaceRowLock.value)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    rs.getString("activation_state") to rs.getBoolean("eval_passed")
                }
            }
            assertEquals("OFF" to false, activeState)
        }

        // Calling lockRowInTx=true on an autoCommit connection must fail closed immediately.
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            val err = assertFailsWith<Layer0Error> {
                Layer1FixedAssetOffSwitchGuard.assertFixedAssetsEntitledLive(conn, entityFaLive, lockRowInTx = true)
            }
            assertEquals("ERR_DISABLED_VERIFIED_BRANCH", err.code)
        }
    }

    @Test
    fun test05_coordinatedToctouInterleaving_preCheckSeesLiveThenRevocationCommits_inTxCheckRefusesBothJournalAndWolhap() {
        // Exercise deterministic TOCTOU ordering on BOTH postJournalEntry and postMonthlyConsolidatedAp:
        // 1. Revoker locks t3.entity_chain_head while FA-01 is STILL LIVE.
        // 2. Poster runs pre-check (PASSES because FA-01 is LIVE) and blocks on t3.entity_chain_head (confirmed via pg_blocking_pids).
        // 3. Revoker revokes FA-01 -> OFF via WriteGateTx.appendEntitlementModuleVersion and commits.
        // 4. Poster enters transaction, runs in-tx FOR SHARE check, and MUST throw ERR_DISABLED_VERIFIED_BRANCH with 0 DB writes.
        fun verifyCoordinatedToctou(entityId: EntityId, label: String, invokePoster: () -> Unit) {
            val prevFa01RowId = requireNotNull(fa01RowIds[entityId])
            val chainHolderPid = AtomicLong(-1L)
            val chainLocked = CountDownLatch(1)
            val posterBlockedAtChain = CountDownLatch(1)
            val posterErr = AtomicReference<Throwable?>(null)
            val revokerErr = AtomicReference<Throwable?>(null)

            val beforeDigest = digestEntityState(entityId)
            val pool = Executors.newFixedThreadPool(2)
            try {
                val revokerFuture = pool.submit {
                    try {
                        writeGate.withEntityChainTx(
                            entityId = entityId,
                            requestedNowUtc = Instant.parse("2026-11-26T01:00:00Z"),
                        ) { tx ->
                            val pid = tx.queryReadOnly(
                                sql = "SELECT pg_backend_pid()",
                                binder = {},
                                mapper = { rs -> rs.next(); rs.getInt(1) },
                            )
                            chainHolderPid.set(pid.toLong())
                            chainLocked.countDown()
                            assertTrue(posterBlockedAtChain.await(10, TimeUnit.SECONDS))

                            val effSeq = tx.peekNextRecordedSeq()
                            tx.appendEntitlementModuleVersion(
                                previousRowId = prevFa01RowId,
                                moduleId = Layer1AccountingModule.MOD_FA01_FIXED_ASSETS,
                                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                                subledgerDomain = "gl",
                                ownerSeatId = "SEAT_CFO",
                                activationState = "OFF",
                                oracleClass = "EXTERNAL_ORACLE",
                                evalRung = "RUNG_3_AUTO_STATUTORY",
                                autonomyPolicyClass = "ORACLE_ELIGIBLE",
                                graduatedActionSpecs = emptyList(),
                                graduationEvidenceJson = null,
                                evalPassed = false,
                                ledgerModeCompatibility = "BESIDE_ERP_DRAFT_OK",
                                effectiveSeq = effSeq,
                            )
                        }
                    } catch (t: Throwable) {
                        revokerErr.compareAndSet(null, t)
                        chainLocked.countDown()
                    }
                }

                assertTrue(chainLocked.await(10, TimeUnit.SECONDS), "Revoker must lock entity_chain_head ($label)")
                val holderPid = chainHolderPid.get().toInt()
                assertTrue(holderPid > 0)

                val posterFuture = pool.submit {
                    try {
                        invokePoster()
                    } catch (t: Throwable) {
                        posterErr.set(t)
                    }
                }

                // Wait until PostgreSQL confirms poster passed its pre-check and is blocked on holderPid's chain lock.
                val blockedPosterPid = waitForBlockedBackend(blockerPid = holderPid)
                assertTrue(blockedPosterPid > 0 && blockedPosterPid != holderPid)
                posterBlockedAtChain.countDown()

                revokerFuture.get(10, TimeUnit.SECONDS)
                posterFuture.get(10, TimeUnit.SECONDS)
                assertEquals(null, revokerErr.get(), "Unexpected revoker error ($label): ${revokerErr.get()}")
            } finally {
                pool.shutdownNow()
            }

            val thrown = posterErr.get()
            assertTrue(
                thrown is Layer0Error,
                "Expected in-tx Layer0Error refusal after TOCTOU revocation ($label), got: $thrown",
            )
            assertDisabledFixedAssetRefusal(thrown as Layer0Error, "toctou:$label")

            // Revoker only updated entitlement_module (not events/legs/balances/record_links/vat/spend/fx/sealed_acts).
            val afterDigest = digestEntityState(entityId)
            assertEquals(beforeDigest.eventsDigest, afterDigest.eventsDigest, "TOCTOU refused $label must commit 0 events")
            assertEquals(beforeDigest.sealedActsDigest, afterDigest.sealedActsDigest, "TOCTOU refused $label must commit 0 sealed acts")
            assertEquals(beforeDigest.ledgerLegsDigest, afterDigest.ledgerLegsDigest, "TOCTOU refused $label must commit 0 ledger legs")
            assertEquals(beforeDigest.balanceCurrentDigest, afterDigest.balanceCurrentDigest, "TOCTOU refused $label must leave balances unchanged")
            assertEquals(beforeDigest.recordLinkDigest, afterDigest.recordLinkDigest, "TOCTOU refused $label must commit 0 record links")
            assertEquals(beforeDigest.vatDigest, afterDigest.vatDigest, "TOCTOU refused $label must commit 0 VAT rows")
            assertEquals(beforeDigest.spendDigest, afterDigest.spendDigest, "TOCTOU refused $label must commit 0 spend rows")
        }

        verifyCoordinatedToctou(entityRaceJournalToctou, "postJournalEntry") {
            coreService.postJournalEntry(
                JournalEntryRequest(
                    entityId = entityRaceJournalToctou,
                    actor = cfoFor(entityRaceJournalToctou),
                    occurredOn = LocalDate.of(2026, 11, 26),
                    attributedPeriod = periodNov,
                    recordType = "gl.fixed_asset_acquisition",
                    legs = listOf(
                        LedgerLegInput(accountOrBinId = "20100_MACHINERY", amount = MinorAmount(500_000L), functionalAmount = 500_000L),
                        LedgerLegInput(accountOrBinId = KoreanAccounts.AP_TRADE, amount = MinorAmount(-500_000L), functionalAmount = -500_000L),
                    ),
                    nowUtc = Instant.parse("2026-11-26T01:00:05Z"),
                ),
            )
        }

        verifyCoordinatedToctou(entityRaceWolhapToctou, "postMonthlyConsolidatedAp") {
            coreService.postMonthlyConsolidatedAp(
                entityId = entityRaceWolhapToctou,
                actor = cfoFor(entityRaceWolhapToctou),
                consolidationDate = LocalDate.of(2026, 11, 26),
                attributedPeriod = periodNov,
                counterpartyId = "VENDOR_TOCTOU_WOLHAP",
                contractId = "CTR_TOCTOU_WOLHAP",
                deliveryRecordIds = listOf(UUID.randomUUID()),
                consolidatedSupplyKrw = 400_000L,
                expenseAccountId = "20600_EQUIPMENT",
                makerPersonTokenId = makerFor(entityRaceWolhapToctou).personTokenId,
                makerPrincipalKeyId = makerFor(entityRaceWolhapToctou).principalKeyId,
                nowUtc = Instant.parse("2026-11-26T01:00:06Z"),
            )
        }
    }

    @Test
    fun test06_outboundHttpAndModelBoundaryInstrumentation_zeroModelCallsDuringRefusedRequests() {
        val observedOutboundUris = CopyOnWriteArrayList<URI>()
        val previousSelector = ProxySelector.getDefault()
        val recordingSelector = object : ProxySelector() {
            override fun select(uri: URI): MutableList<Proxy> {
                observedOutboundUris.add(uri)
                return mutableListOf(Proxy.NO_PROXY)
            }

            override fun connectFailed(uri: URI?, sa: SocketAddress?, ioe: IOException?) {
                if (uri != null) observedOutboundUris.add(uri)
            }
        }

        ProxySelector.setDefault(recordingSelector)
        try {
            // Positive probe self-check: prove an outbound model HTTP selection IS captured by this boundary hook.
            ProxySelector.getDefault().select(URI.create("https://bedrock-runtime.ap-northeast-2.amazonaws.com/model/invoke"))
            assertEquals(1, observedOutboundUris.size, "Outbound HTTP boundary probe must capture model URIs")
            observedOutboundUris.clear()

            // Exercise refused fixed-asset requests across all 4 guarded entrypoints under live instrumentation.
            assertDisabledFixedAssetRefusal(
                assertFailsWith<Layer0Error> {
                    coreService.postJournalEntry(
                        JournalEntryRequest(
                            entityId = entityShadow,
                            actor = cfoFor(entityShadow),
                            occurredOn = LocalDate.of(2026, 11, 20),
                            attributedPeriod = periodNov,
                            recordType = "gl.fixed_asset_acquisition",
                            legs = listOf(
                                LedgerLegInput(accountOrBinId = "20100_MACHINERY", amount = MinorAmount(1_000_000L), functionalAmount = 1_000_000L),
                                LedgerLegInput(accountOrBinId = KoreanAccounts.AP_TRADE, amount = MinorAmount(-1_000_000L), functionalAmount = -1_000_000L),
                            ),
                            nowUtc = Instant.parse("2026-11-20T06:00:00Z"),
                        ),
                    )
                },
                "instrumented_postJournalEntry",
            )
            assertDisabledFixedAssetRefusal(
                assertFailsWith<Layer0Error> {
                    coreService.postApVoucher(
                        ApVoucherRequest(
                            entityId = entityShadow,
                            actor = cfoFor(entityShadow),
                            occurredOn = LocalDate.of(2026, 11, 20),
                            attributedPeriod = periodNov,
                            counterpartyId = "VENDOR_INST",
                            contractId = "CTR_INST",
                            supplyAmountKrw = 1_000_000L,
                            expenseAccountId = "20100_MACHINERY",
                            threeWayMatch = ThreeWayMatchInput(100_000L, 10L, 10L, 100_000L, 10L),
                            makerPersonTokenId = makerFor(entityShadow).personTokenId,
                            makerPrincipalKeyId = makerFor(entityShadow).principalKeyId,
                            nowUtc = Instant.parse("2026-11-20T06:00:01Z"),
                        ),
                    )
                },
                "instrumented_postApVoucher",
            )
            assertDisabledFixedAssetRefusal(
                assertFailsWith<Layer0Error> {
                    coreService.postMonthlyConsolidatedAp(
                        entityId = entityShadow,
                        actor = cfoFor(entityShadow),
                        consolidationDate = LocalDate.of(2026, 11, 20),
                        attributedPeriod = periodNov,
                        counterpartyId = "VENDOR_INST_W",
                        contractId = "CTR_INST_W",
                        deliveryRecordIds = listOf(UUID.randomUUID()),
                        consolidatedSupplyKrw = 1_000_000L,
                        expenseAccountId = "81800_DEPRECIATION",
                        makerPersonTokenId = makerFor(entityShadow).personTokenId,
                        makerPrincipalKeyId = makerFor(entityShadow).principalKeyId,
                        nowUtc = Instant.parse("2026-11-20T06:00:02Z"),
                    )
                },
                "instrumented_postMonthlyConsolidatedAp",
            )
            assertDisabledFixedAssetRefusal(
                assertFailsWith<Layer0Error> {
                    fxService.postForeignApInvoice(
                        ForeignApInvoiceRequest(
                            entityId = entityShadow,
                            actor = cfoFor(entityShadow),
                            occurredOn = LocalDate.of(2026, 11, 20),
                            attributedPeriod = periodNov,
                            counterpartyId = "VENDOR_INST_FX",
                            foreignAmount = MinorAmount(100_000L, "USD", 2),
                            contractId = "CTR_INST_FX",
                            makerPersonTokenId = makerFor(entityShadow).personTokenId,
                            makerPrincipalKeyId = makerFor(entityShadow).principalKeyId,
                            expenseAccountId = "20100_MACHINERY",
                            nowUtc = Instant.parse("2026-11-20T06:00:03Z"),
                        ),
                    )
                },
                "instrumented_postForeignApInvoice",
            )

            assertTrue(
                observedOutboundUris.isEmpty(),
                "Refused fixed-asset requests must make 0 outbound HTTP/model calls, observed: $observedOutboundUris",
            )
        } finally {
            ProxySelector.setDefault(previousSelector)
        }

        // Also assert zero persisted non-NONE model invocations in t3.sealed_act.
        writerPool.connection.use { conn ->
            conn.prepareStatement(
                "SELECT COUNT(*) FROM t3.sealed_act WHERE model_origin <> 'NONE' OR model_snapshot_id <> 'NONE'",
            ).use { ps ->
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals(0L, rs.getLong(1), "Layer 1 accounting services must never record LLM model invocations")
                }
            }
        }
    }
}
