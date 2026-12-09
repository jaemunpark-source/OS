package kr.ai.os.accounting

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
import java.sql.DriverManager
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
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
 * - Provisions `t3.entity_chain_head` strictly through core-owned `WriteGate.withEntityChainTx` (zero raw T3 inserts).
 * - Covers all sibling account-accepting Layer 1 posting entrypoints:
 *   `postApVoucher`, `postMonthlyConsolidatedAp`, and `FxAccountingService.postForeignApInvoice`.
 * - Proves shared serialization through commit between `FA-01` revocation and in-flight posting:
 *   (a) PostgreSQL `FOR SHARE` row lock blocking out-of-band `UPDATE public.entitlement_module` until commit;
 *   (b) Shared `t3.entity_chain_head FOR UPDATE` serialization with `WriteGateTx.appendEntitlementModuleVersion`.
 * - Verifies deterministic zero-model-invocation boundary directly (no external HTTP/LLM fields; `model_origin = 'NONE'`).
 */
class FixedAssetOffSwitchHardeningTest {
    private lateinit var baseCfg: PgConfig
    private lateinit var testCfg: PgConfig
    private lateinit var dbName: String
    private lateinit var writerPool: HikariDataSource
    private lateinit var writeGate: WriteGate
    private lateinit var coreService: KoreanAccountingCoreService
    private lateinit var fxService: FxAccountingService

    private val entityShadow = EntityId("ENT_FA_HARD_SHADOW")
    private val entityFaOff = EntityId("ENT_FA_HARD_OFF")
    private val entityFaShadow = EntityId("ENT_FA_HARD_ENT_SHADOW")
    private val entityFaEvalFalse = EntityId("ENT_FA_HARD_EVAL_FALSE")
    private val entityFaReadOnly = EntityId("ENT_FA_HARD_RUNG1")
    private val entityFaLive = EntityId("ENT_FA_HARD_LIVE")
    private val entityRaceRowLock = EntityId("ENT_FA_HARD_RACE_ROW")
    private val entityRaceChainLock = EntityId("ENT_FA_HARD_RACE_CHAIN")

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

        writerPool = DatabasePool.createPool(testCfg, testCfg.writerRole, testCfg.writerPassword, "l1-fa-hard-writer", maxPoolSize = 12)
        writeGate = WriteGate(writerPool)
        coreService = KoreanAccountingCoreService(writerPool, writeGate)
        fxService = FxAccountingService(writerPool, writeGate)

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
        seedEntity(entityRaceChainLock, fa01 = Fa01Spec("LIVE", evalPassed = true, evalRung = "RUNG_3_AUTO_STATUTORY"))
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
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

        // Provision t3.entity_chain_head strictly via core-owned WriteGate API (no direct t3 SQL insert).
        val cfoPolicyActId = writeGate.withEntityChainTx(
            entityId = entityId,
            requestedNowUtc = Instant.parse("2026-11-01T00:00:00Z"),
        ) { tx ->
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

            for (mod in listOf(
                Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                Layer1AccountingModule.MOD_FN01_AP,
                Layer1AccountingModule.MOD_CS040_FX,
            )) {
                conn.prepareStatement(
                    """
                    INSERT INTO public.entitlement_module
                        (row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id,
                         activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq)
                    VALUES (?,?,?,'vendor.finance.v1','gl','SEAT_CFO','LIVE','EXTERNAL_ORACLE','RUNG_3_AUTO_STATUTORY','ORACLE_ELIGIBLE',TRUE,0)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId.value)
                    ps.setString(3, mod)
                    ps.executeUpdate()
                }
            }

            if (fa01 != null) {
                conn.prepareStatement(
                    """
                    INSERT INTO public.entitlement_module
                        (row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id,
                         activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq)
                    VALUES (?,?,'FA-01','vendor.finance.v1','gl','SEAT_CFO',?,'EXTERNAL_ORACLE',?,'ORACLE_ELIGIBLE',?,0)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId.value)
                    ps.setString(3, fa01.activationState)
                    ps.setString(4, fa01.evalRung)
                    ps.setBoolean(5, fa01.evalPassed)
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

    private data class FullDbSnapshot(
        val chainLastSeq: Long,
        val events: Long,
        val sealedActs: Long,
        val ledgerLegs: Long,
        val recordLinks: Long,
        val outboxRows: Long,
        val vatRows: Long,
        val spendRows: Long,
        val fxPackRows: Long,
    )

    private fun snapshotDb(entityId: EntityId): FullDbSnapshot = writerPool.connection.use { conn ->
        fun q(sql: String): Long = conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId.value)
            ps.executeQuery().use { rs -> if (rs.next()) rs.getLong(1) else 0L }
        }
        FullDbSnapshot(
            chainLastSeq = q("SELECT COALESCE(MAX(last_t3_seq), 0) FROM t3.entity_chain_head WHERE entity_id = ?"),
            events = q("SELECT COUNT(*) FROM public.event WHERE entity_id = ?"),
            sealedActs = q("SELECT COUNT(*) FROM t3.sealed_act WHERE entity_id = ?"),
            ledgerLegs = q("SELECT COUNT(*) FROM public.ledger_leg WHERE entity_id = ?"),
            recordLinks = q("SELECT COUNT(*) FROM public.record_link WHERE entity_id = ?"),
            outboxRows = q("SELECT COUNT(*) FROM public.outbound_dispatch_outbox WHERE entity_id = ?"),
            vatRows = q("SELECT COUNT(*) FROM l1_acct.vat_invoice_registry WHERE entity_id = ?"),
            spendRows = q("SELECT COUNT(*) FROM l1_acct.counterparty_contract_spend_log WHERE entity_id = ?"),
            fxPackRows = q("SELECT COUNT(*) FROM l1_acct.fx_regulatory_report_pack WHERE entity_id = ?"),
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

    @Test
    fun test01_postApVoucher_fixedAssetAndDepreciationRefusedWithZeroWrites_andAllowedWhenLiveOrNonFa() {
        for ((label, ent) in disabledEntities()) {
            val before = snapshotDb(ent)
            for (acct in listOf("20100_MACHINERY", " 20600_equipment ", "81800_DEPRECIATION")) {
                val err = assertFailsWith<Layer0Error>("Expected AP refusal for $label / $acct") {
                    coreService.postApVoucher(
                        ApVoucherRequest(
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
                        ),
                    )
                }
                assertDisabledFixedAssetRefusal(err, "postApVoucher:$label:$acct")
            }
            assertEquals(before, snapshotDb(ent), "Refused postApVoucher ($label) must write 0 DB rows")
        }

        // Non-fixed-asset AP voucher posts normally while FA-01 is disabled.
        val beforeNonFa = snapshotDb(entityShadow)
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
        assertEquals(beforeNonFa.events + 1L, snapshotDb(entityShadow).events)

        // Fixed-asset AP voucher posts normally when FA-01 is LIVE.
        val beforeLive = snapshotDb(entityFaLive)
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
        assertEquals(beforeLive.events + 1L, snapshotDb(entityFaLive).events)
    }

    @Test
    fun test02_postMonthlyConsolidatedAp_fixedAssetAndDepreciationRefusedWithZeroWrites_andAllowedWhenLiveOrNonFa() {
        for ((label, ent) in disabledEntities()) {
            val before = snapshotDb(ent)
            for (acct in listOf("20600_EQUIPMENT", "8180_DEPR")) {
                val err = assertFailsWith<Layer0Error>("Expected wolhap refusal for $label / $acct") {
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
                assertDisabledFixedAssetRefusal(err, "postMonthlyConsolidatedAp:$label:$acct")
            }
            assertEquals(before, snapshotDb(ent), "Refused postMonthlyConsolidatedAp ($label) must write 0 DB rows")
        }

        // Non-fixed-asset wolhap posts normally while FA-01 is disabled.
        val beforeNonFa = snapshotDb(entityShadow)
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
        val afterNonFa = snapshotDb(entityShadow)
        assertEquals(beforeNonFa.events + 1L, afterNonFa.events)
        assertEquals(beforeNonFa.recordLinks + 1L, afterNonFa.recordLinks)

        // Fixed-asset wolhap posts normally when FA-01 is LIVE.
        val beforeLive = snapshotDb(entityFaLive)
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
        val afterLive = snapshotDb(entityFaLive)
        assertEquals(beforeLive.events + 1L, afterLive.events)
        assertEquals(beforeLive.recordLinks + 1L, afterLive.recordLinks)
    }

    @Test
    fun test03_postForeignApInvoice_fixedAssetAndDepreciationRefusedWithZeroWrites_andAllowedWhenLiveOrNonFa() {
        for ((label, ent) in disabledEntities()) {
            val before = snapshotDb(ent)
            for (acct in listOf("20100_MACHINERY", "81800_DEPRECIATION")) {
                val err = assertFailsWith<Layer0Error>("Expected foreign AP refusal for $label / $acct") {
                    fxService.postForeignApInvoice(
                        ForeignApInvoiceRequest(
                            entityId = ent,
                            actor = cfoFor(ent),
                            occurredOn = LocalDate.of(2026, 11, 20),
                            attributedPeriod = periodNov,
                            counterpartyId = "VENDOR_FX_FA",
                            foreignAmount = MinorAmount(600_000L, "USD", 2), // $6,000 (> $5,000 FX Act threshold)
                            contractId = "CTR_FX_FA",
                            makerPersonTokenId = makerFor(ent).personTokenId,
                            makerPrincipalKeyId = makerFor(ent).principalKeyId,
                            expenseAccountId = acct,
                            nowUtc = Instant.parse("2026-11-20T03:00:00Z"),
                        ),
                    )
                }
                assertDisabledFixedAssetRefusal(err, "postForeignApInvoice:$label:$acct")
            }
            assertEquals(before, snapshotDb(ent), "Refused postForeignApInvoice ($label) must write 0 DB rows")
        }

        // Non-fixed-asset foreign AP posts normally while FA-01 is disabled.
        val beforeNonFa = snapshotDb(entityShadow)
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
        assertEquals(beforeNonFa.events + 1L, snapshotDb(entityShadow).events)

        // Fixed-asset foreign AP posts normally when FA-01 is LIVE.
        val beforeLive = snapshotDb(entityFaLive)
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
        val afterLive = snapshotDb(entityFaLive)
        assertEquals(beforeLive.events + 1L, afterLive.events)
        assertEquals(beforeLive.fxPackRows + 1L, afterLive.fxPackRows)
    }

    @Test
    fun test04_sharedSerialization_forShareBlocksOutOfBandRevocationAndChainHeadSerializesAuthorizedRevocation() {
        // 4a. Verify FOR SHARE row lock inside assertFixedAssetsEntitledLive(conn, entityId, lockRowInTx = true)
        // physically blocks an out-of-band UPDATE on public.entitlement_module until commit.
        val lockAcquired = CountDownLatch(1)
        val releasePostingTx = CountDownLatch(1)
        val revocationStarted = CountDownLatch(1)
        val revocationCommitted = AtomicBoolean(false)
        val asyncError = AtomicReference<Throwable?>(null)

        val exec = Executors.newFixedThreadPool(2)
        try {
            val holderFuture = exec.submit {
                try {
                    writerPool.connection.use { conn ->
                        conn.autoCommit = false
                        Layer1FixedAssetOffSwitchGuard.assertFixedAssetsEntitledLive(
                            conn = conn,
                            entityId = entityRaceRowLock,
                            lockRowInTx = true,
                        )
                        lockAcquired.countDown()
                        assertTrue(releasePostingTx.await(10, TimeUnit.SECONDS))
                        conn.commit()
                    }
                } catch (t: Throwable) {
                    asyncError.compareAndSet(null, t)
                    lockAcquired.countDown()
                }
            }

            assertTrue(lockAcquired.await(10, TimeUnit.SECONDS), "Holder must acquire FOR SHARE lock")

            val revokerFuture = exec.submit {
                try {
                    writerPool.connection.use { conn ->
                        conn.autoCommit = false
                        revocationStarted.countDown()
                        conn.prepareStatement(
                            "UPDATE public.entitlement_module SET valid_to_seq = 999 WHERE entity_id = ? AND module_id = 'FA-01' AND valid_to_seq IS NULL",
                        ).use { ps ->
                            ps.setString(1, entityRaceRowLock.value)
                            ps.executeUpdate()
                        }
                        conn.commit()
                        revocationCommitted.set(true)
                    }
                } catch (t: Throwable) {
                    asyncError.compareAndSet(null, t)
                }
            }

            assertTrue(revocationStarted.await(10, TimeUnit.SECONDS))
            // Wait briefly for PG to enqueue the UPDATE on the FOR SHARE row lock and confirm it has NOT committed.
            Thread.sleep(300L)
            assertFalse(
                revocationCommitted.get(),
                "Out-of-band FA-01 revocation UPDATE must stay blocked while posting transaction holds FOR SHARE lock",
            )
            releasePostingTx.countDown()

            holderFuture.get(10, TimeUnit.SECONDS)
            revokerFuture.get(10, TimeUnit.SECONDS)
            assertEquals(null, asyncError.get(), "Unexpected async error in FOR SHARE serialization test: ${asyncError.get()}")
            assertTrue(revocationCommitted.get(), "Revocation UPDATE must complete once posting transaction commits")
        } finally {
            exec.shutdownNow()
        }

        // Calling lockRowInTx=true on an autoCommit connection must fail closed immediately.
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            val err = assertFailsWith<Layer0Error> {
                Layer1FixedAssetOffSwitchGuard.assertFixedAssetsEntitledLive(conn, entityFaLive, lockRowInTx = true)
            }
            assertEquals("ERR_DISABLED_VERIFIED_BRANCH", err.code)
        }

        // 4b. Verify shared t3.entity_chain_head FOR UPDATE serialization between authorized
        // WriteGateTx.appendEntitlementModuleVersion(FA-01 -> OFF) and concurrent postJournalEntry + postMonthlyConsolidatedAp.
        val fa01RowId = writerPool.connection.use { conn ->
            conn.prepareStatement(
                "SELECT row_id FROM public.entitlement_module WHERE entity_id = ? AND module_id = 'FA-01' AND valid_to_seq IS NULL LIMIT 1",
            ).use { ps ->
                ps.setString(1, entityRaceChainLock.value)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    rs.getObject(1) as UUID
                }
            }
        }

        val startGate = CountDownLatch(1)
        val revocationSeq = AtomicLong(-1L)
        val committedEventIds = mutableListOf<UUID>()
        val refusedCount = AtomicLong(0L)
        val raceErr = AtomicReference<Throwable?>(null)
        val pool = Executors.newFixedThreadPool(4)
        try {
            val revokeTask = pool.submit {
                try {
                    assertTrue(startGate.await(10, TimeUnit.SECONDS))
                    writeGate.withEntityChainTx(
                        entityId = entityRaceChainLock,
                        requestedNowUtc = Instant.parse("2026-11-25T05:00:00Z"),
                    ) { tx ->
                        val effSeq = tx.peekNextRecordedSeq()
                        tx.appendEntitlementModuleVersion(
                            previousRowId = fa01RowId,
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
                        val sha = CanonicalJson.sha256Tagged("revoke_fa01:${entityRaceChainLock.value}")
                        val receipt = tx.sealAct(
                            bundleSha256 = sha,
                            actKind = "ENTITLEMENT_REVOKE_FA01",
                            outcome = "COMMITTED",
                            uiLaneLabel = "5D",
                            actor = cfoFor(entityRaceChainLock),
                            actPayloadSha256 = sha,
                            bumpRecordedSeq = true,
                        )
                        revocationSeq.set(requireNotNull(receipt.recordedSeq) { "bumpRecordedSeq=true must return recordedSeq" })
                    }
                } catch (t: Throwable) {
                    raceErr.compareAndSet(null, t)
                }
            }

            val journalTasks = (0 until 2).map { i ->
                pool.submit {
                    try {
                        assertTrue(startGate.await(10, TimeUnit.SECONDS))
                        val (evId, _) = coreService.postJournalEntry(
                            JournalEntryRequest(
                                entityId = entityRaceChainLock,
                                actor = cfoFor(entityRaceChainLock),
                                occurredOn = LocalDate.of(2026, 11, 25),
                                attributedPeriod = periodNov,
                                recordType = "gl.fixed_asset_acquisition",
                                legs = listOf(
                                    LedgerLegInput(accountOrBinId = "20100_MACHINERY", amount = MinorAmount(500_000L), functionalAmount = 500_000L),
                                    LedgerLegInput(accountOrBinId = KoreanAccounts.AP_TRADE, amount = MinorAmount(-500_000L), functionalAmount = -500_000L),
                                ),
                                nowUtc = Instant.parse("2026-11-25T05:00:01Z").plusSeconds(i.toLong()),
                            ),
                        )
                        synchronized(committedEventIds) { committedEventIds.add(evId) }
                    } catch (e: Layer0Error) {
                        assertDisabledFixedAssetRefusal(e, "race_journal_$i")
                        refusedCount.incrementAndGet()
                    } catch (t: Throwable) {
                        raceErr.compareAndSet(null, t)
                    }
                }
            }

            val wolhapTask = pool.submit {
                try {
                    assertTrue(startGate.await(10, TimeUnit.SECONDS))
                    val res = coreService.postMonthlyConsolidatedAp(
                        entityId = entityRaceChainLock,
                        actor = cfoFor(entityRaceChainLock),
                        consolidationDate = LocalDate.of(2026, 11, 25),
                        attributedPeriod = periodNov,
                        counterpartyId = "VENDOR_RACE",
                        contractId = "CTR_RACE",
                        deliveryRecordIds = listOf(UUID.randomUUID()),
                        consolidatedSupplyKrw = 400_000L,
                        expenseAccountId = "20600_EQUIPMENT",
                        makerPersonTokenId = makerFor(entityRaceChainLock).personTokenId,
                        makerPrincipalKeyId = makerFor(entityRaceChainLock).principalKeyId,
                        nowUtc = Instant.parse("2026-11-25T05:00:03Z"),
                    )
                    synchronized(committedEventIds) { committedEventIds.add(res.eventId) }
                } catch (e: Layer0Error) {
                    assertDisabledFixedAssetRefusal(e, "race_wolhap")
                    refusedCount.incrementAndGet()
                } catch (t: Throwable) {
                    raceErr.compareAndSet(null, t)
                }
            }

            startGate.countDown()
            revokeTask.get(15, TimeUnit.SECONDS)
            journalTasks.forEach { it.get(15, TimeUnit.SECONDS) }
            wolhapTask.get(15, TimeUnit.SECONDS)
            assertEquals(null, raceErr.get(), "Unexpected error during chain-lock revocation race: ${raceErr.get()}")
        } finally {
            pool.shutdownNow()
        }

        val revSeq = revocationSeq.get()
        assertTrue(revSeq > 0L, "Revocation act must have committed with positive recorded_seq")
        assertEquals(3L, committedEventIds.size.toLong() + refusedCount.get())

        // Every fixed-asset event that committed MUST have recorded_seq strictly < revocationSeq (zero post-revocation commits).
        writerPool.connection.use { conn ->
            for (evId in committedEventIds) {
                conn.prepareStatement("SELECT recorded_seq FROM public.event WHERE entity_id = ? AND event_id = ?").use { ps ->
                    ps.setString(1, entityRaceChainLock.value)
                    ps.setObject(2, evId)
                    ps.executeQuery().use { rs ->
                        assertTrue(rs.next())
                        val evSeq = rs.getLong(1)
                        assertTrue(
                            evSeq < revSeq,
                            "Fixed-asset event $evId committed at seq=$evSeq >= revocation seq=$revSeq (serialization breach)",
                        )
                    }
                }
            }
        }

        // Subsequent fixed-asset posting after revocation MUST fail closed with 0 DB writes.
        val beforePostRevoke = snapshotDb(entityRaceChainLock)
        val postRevokeErr = assertFailsWith<Layer0Error> {
            coreService.postJournalEntry(
                JournalEntryRequest(
                    entityId = entityRaceChainLock,
                    actor = cfoFor(entityRaceChainLock),
                    occurredOn = LocalDate.of(2026, 11, 26),
                    attributedPeriod = periodNov,
                    recordType = "gl.journal_entry",
                    legs = listOf(
                        LedgerLegInput(accountOrBinId = "20100_MACHINERY", amount = MinorAmount(100_000L), functionalAmount = 100_000L),
                        LedgerLegInput(accountOrBinId = KoreanAccounts.AP_TRADE, amount = MinorAmount(-100_000L), functionalAmount = -100_000L),
                    ),
                    nowUtc = Instant.parse("2026-11-26T01:00:00Z"),
                ),
            )
        }
        assertDisabledFixedAssetRefusal(postRevokeErr, "post_after_revocation")
        assertEquals(beforePostRevoke, snapshotDb(entityRaceChainLock))
    }

    @Test
    fun test05_deterministicZeroModelBoundary_noModelClientFieldsAndSealedActsModelOriginNone() {
        // Direct structural proof: KoreanAccountingCoreService and FxAccountingService hold zero LLM/HTTP client fields.
        val allowedFieldTypePrefixes = listOf(
            "com.zaxxer.hikari.",
            "kr.ai.os.core.WriteGate",
            "boolean",
        )
        for (clazz in listOf(KoreanAccountingCoreService::class.java, FxAccountingService::class.java)) {
            for (field in clazz.declaredFields) {
                val typeName = field.type.name
                if (field.isSynthetic || typeName == clazz.name || typeName.endsWith("\$Companion")) continue
                assertTrue(
                    allowedFieldTypePrefixes.any { typeName.startsWith(it) },
                    "Unexpected external/model dependency field '${field.name}: $typeName' on ${clazz.simpleName}",
                )
            }
        }

        // Every sealed act persisted by Layer 1 in this test DB must record model_origin = 'NONE' and model_snapshot_id = 'NONE'.
        writerPool.connection.use { conn ->
            conn.prepareStatement(
                "SELECT COUNT(*) FROM t3.sealed_act WHERE model_origin <> 'NONE' OR model_snapshot_id <> 'NONE'",
            ).use { ps ->
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals(0L, rs.getLong(1), "Layer 1 accounting services must never invoke LLM models")
                }
            }
        }
    }
}
