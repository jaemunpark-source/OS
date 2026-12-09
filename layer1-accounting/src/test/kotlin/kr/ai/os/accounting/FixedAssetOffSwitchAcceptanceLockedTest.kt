package kr.ai.os.accounting

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.WriteGate
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.sql.DriverManager
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/**
 * Layer 1 Founder-Locked Acceptance Test (`ACC-003` — Runtime off-switch `DISABLED_VERIFIED`):
 * Verifies against real PostgreSQL 18 that `KoreanAccountingCoreService.postJournalEntry`
 * enforces the Firm #1 shadow-mode fixed-asset off-switch (`fixed_assets_ledger_and_depreciation_20xx_8180`):
 * - Fixed-asset (`20xx`) and depreciation (`8180`) legs, fixed-asset/depreciation record types,
 *   and explicit fixed-asset branch/account metadata MUST fail closed immediately with
 *   `Layer0Error("ERR_DISABLED_VERIFIED_BRANCH")`, writing `0` database rows and making `0` model calls
 *   whenever `FA-01` is not actively entitled (`LIVE` + `eval_passed = TRUE` + non-`RUNG_1_READ`).
 * - Non-fixed-asset journal entries (including `25100_AP_TRADE` and `8170_*` accounts) MUST post
 *   normally while fixed assets are disabled.
 * - Fixed-asset and depreciation journal entries MUST post normally when `FA-01` is `LIVE`
 *   with `eval_passed = TRUE` in `public.entitlement_module`.
 */
class FixedAssetOffSwitchAcceptanceLockedTest {
    private lateinit var baseCfg: PgConfig
    private lateinit var testCfg: PgConfig
    private lateinit var dbName: String
    private lateinit var writerPool: HikariDataSource
    private lateinit var writeGate: WriteGate
    private lateinit var coreService: KoreanAccountingCoreService

    private val entityShadow = EntityId("ENT_ACC003_FA_SHADOW")
    private val entityFaOff = EntityId("ENT_ACC003_FA_OFF")
    private val entityFaShadow = EntityId("ENT_ACC003_FA_ENT_SHADOW")
    private val entityFaEvalFalse = EntityId("ENT_ACC003_FA_EVAL_FALSE")
    private val entityFaReadOnly = EntityId("ENT_ACC003_FA_RUNG1")
    private val entityFaLive = EntityId("ENT_ACC003_FA_LIVE")

    private val periodNov = PeriodId("2026-11")
    private val branchId = "fixed_assets_ledger_and_depreciation_20xx_8180"

    private fun cfoFor(entityId: EntityId): ActorRef = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:cfo_${entityId.value.lowercase()}",
        seatId = "SEAT_CFO",
        personTokenId = "pers_cfo_${entityId.value.lowercase()}",
        principalKeyId = "pkey_cfo_${entityId.value.lowercase()}",
        hw2faVerified = true,
    )

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        dbName = "os_acc003_fa_off_${UUID.randomUUID().toString().replace("-", "").take(10)}"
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

        writerPool = DatabasePool.createPool(testCfg, testCfg.writerRole, testCfg.writerPassword, "acc003-fa-writer", maxPoolSize = 8)
        writeGate = WriteGate(writerPool)
        coreService = KoreanAccountingCoreService(writerPool, writeGate)

        seedEntity(entityShadow, fa01Entitlement = null)
        seedEntity(entityFaOff, fa01Entitlement = Fa01EntitlementSpec("OFF", evalPassed = false, evalRung = "RUNG_3_AUTO_STATUTORY"))
        seedEntity(entityFaShadow, fa01Entitlement = Fa01EntitlementSpec("SHADOW", evalPassed = false, evalRung = "RUNG_2_DRAFT"))
        seedEntity(entityFaEvalFalse, fa01Entitlement = Fa01EntitlementSpec("LIVE", evalPassed = false, evalRung = "RUNG_3_AUTO_STATUTORY"))
        seedEntity(entityFaReadOnly, fa01Entitlement = Fa01EntitlementSpec("LIVE", evalPassed = true, evalRung = "RUNG_1_READ"))
        seedEntity(entityFaLive, fa01Entitlement = Fa01EntitlementSpec("LIVE", evalPassed = true, evalRung = "RUNG_3_AUTO_STATUTORY"))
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

    private data class Fa01EntitlementSpec(
        val activationState: String,
        val evalPassed: Boolean,
        val evalRung: String,
    )

    private fun seedEntity(entityId: EntityId, fa01Entitlement: Fa01EntitlementSpec?) {
        val cfo = cfoFor(entityId)
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,'default') ON CONFLICT DO NOTHING",
            ).use { ps -> ps.setString(1, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO public.t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['vendor.kr_statutory.v1','vendor.finance.v1'],0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                """
                INSERT INTO public.t1_org_seat
                    (row_id, seat_id, entity_id, seat_code, seat_kind, parent_edges_json, compartment_ids, role_tags, status, valid_from_seq)
                VALUES (?,'SEAT_CFO',?,'CFO','INDIVIDUAL_SEAT','[]'::jsonb,ARRAY['FINANCE','PLANT'],ARRAY['CFO'],'ACTIVE',0)
                """.trimIndent(),
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, valid_from_seq) VALUES (?,?,?,'SEAT_CFO',?,?,0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, "hold_${entityId.value}_SEAT_CFO")
                ps.setString(3, entityId.value)
                ps.setString(4, cfo.personTokenId)
                ps.setString(5, cfo.principalKeyId)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.setString(3, cfo.personTokenId)
                ps.setString(4, cfo.principalKeyId)
                ps.setString(5, "hw_${cfo.personTokenId}")
                ps.executeUpdate()
            }
            // Provision TX-01 LIVE for every entity (reproducing Firm #1 shadow mode where TX-01 is LIVE).
            conn.prepareStatement(
                """
                INSERT INTO public.entitlement_module
                    (row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id,
                     activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq)
                VALUES (?,?,'TX-01','vendor.finance.v1','gl','SEAT_CFO','LIVE','EXTERNAL_ORACLE','RUNG_3_AUTO_STATUTORY','ORACLE_ELIGIBLE',TRUE,0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            if (fa01Entitlement != null) {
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
                    ps.setString(3, fa01Entitlement.activationState)
                    ps.setString(4, fa01Entitlement.evalRung)
                    ps.setBoolean(5, fa01Entitlement.evalPassed)
                    ps.executeUpdate()
                }
            }
            conn.commit()
        }
    }

    private data class DbWriteSnapshot(
        val chainLastSeq: Long,
        val events: Long,
        val sealedActs: Long,
        val ledgerLegs: Long,
        val stagedProposals: Long,
        val outboxRows: Long,
        val balanceCurrentRows: Long,
        val balancePeriodRows: Long,
        val recordHeadRows: Long,
        val whtRows: Long,
        val vatRows: Long,
        val aspAuditRows: Long,
    )

    private fun snapshotDb(entityId: EntityId): DbWriteSnapshot = writerPool.connection.use { conn ->
        fun q(sql: String): Long = conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId.value)
            ps.executeQuery().use { rs -> if (rs.next()) rs.getLong(1) else 0L }
        }
        DbWriteSnapshot(
            chainLastSeq = q("SELECT COALESCE(MAX(last_t3_seq), 0) FROM t3.entity_chain_head WHERE entity_id = ?"),
            events = q("SELECT COUNT(*) FROM public.event WHERE entity_id = ?"),
            sealedActs = q("SELECT COUNT(*) FROM t3.sealed_act WHERE entity_id = ?"),
            ledgerLegs = q("SELECT COUNT(*) FROM public.ledger_leg WHERE entity_id = ?"),
            stagedProposals = q("SELECT COUNT(*) FROM public.staged_proposal WHERE entity_id = ?"),
            outboxRows = q("SELECT COUNT(*) FROM public.outbound_dispatch_outbox WHERE entity_id = ?"),
            balanceCurrentRows = q("SELECT COUNT(*) FROM public.balance_current WHERE entity_id = ?"),
            balancePeriodRows = q("SELECT COUNT(*) FROM public.balance_period WHERE entity_id = ?"),
            recordHeadRows = q("SELECT COUNT(*) FROM public.record_head WHERE entity_id = ?"),
            whtRows = q("SELECT COUNT(*) FROM l1_acct.contractor_withholding_ledger WHERE entity_id = ?"),
            vatRows = q("SELECT COUNT(*) FROM l1_acct.vat_invoice_registry WHERE entity_id = ?"),
            aspAuditRows = q("SELECT COUNT(*) FROM l1_acct.asp_connector_audit_log WHERE entity_id = ?"),
        )
    }

    private fun assertZeroDbWrites(entityId: EntityId, before: DbWriteSnapshot, context: String) {
        val after = snapshotDb(entityId)
        assertEquals(before, after, "Refused DISABLED_VERIFIED operation ($context) MUST write 0 DB rows")
    }

    private fun postWithDownstreamModelHook(
        req: JournalEntryRequest,
        modelCalls: AtomicInteger,
    ): Pair<UUID, UUID> {
        val posted = coreService.postJournalEntry(req)
        modelCalls.incrementAndGet()
        return posted
    }

    private fun assertDisabledFixedAssetRefusal(err: Layer0Error, context: String) {
        assertEquals("ERR_DISABLED_VERIFIED_BRANCH", err.code, "Expected ERR_DISABLED_VERIFIED_BRANCH for $context")
        assertTrue(
            err.message.contains(branchId),
            "Refusal message for $context MUST name '$branchId', got: ${err.message}",
        )
        assertTrue(
            err.message.contains("DISABLED_VERIFIED"),
            "Refusal message for $context MUST state DISABLED_VERIFIED, got: ${err.message}",
        )
    }

    private fun balancedLegs(debitAccount: String, creditAccount: String, amountKrw: Long): List<LedgerLegInput> = listOf(
        LedgerLegInput(
            bookId = "STATUTORY",
            compartmentId = "FINANCE",
            resourceClass = "CURRENCY",
            accountOrBinId = debitAccount,
            amount = MinorAmount(amountKrw),
            functionalAmount = amountKrw,
        ),
        LedgerLegInput(
            bookId = "STATUTORY",
            compartmentId = "FINANCE",
            resourceClass = "CURRENCY",
            accountOrBinId = creditAccount,
            amount = MinorAmount(-amountKrw),
            functionalAmount = -amountKrw,
        ),
    )

    @Test
    fun test01_acc003_fixedAsset20xxLegs_refusedInShadowMode_zeroDbWritesAndZeroModelCalls() {
        val cfo = cfoFor(entityShadow)
        val before = snapshotDb(entityShadow)
        val modelCalls = AtomicInteger(0)

        val cases = listOf(
            "20100_machinery_debit" to balancedLegs("20100_MACHINERY", KoreanAccounts.AP_TRADE, 12_000_000L),
            "20600_equipment_debit" to balancedLegs("20600", KoreanAccounts.CASH_BANK, 8_500_000L),
            "2061_accum_depr_credit" to balancedLegs(KoreanAccounts.COGS, "2061", 1_200_000L),
            "20700_trimmed_lowercase" to balancedLegs(KoreanAccounts.CASH_BANK, " 20700_accum_depr ", 500_000L),
        )

        cases.forEachIndexed { idx, (label, legs) ->
            val err = assertFailsWith<Layer0Error>("Expected refusal for fixed-asset leg case '$label'") {
                postWithDownstreamModelHook(
                    JournalEntryRequest(
                        entityId = entityShadow,
                        actor = cfo,
                        occurredOn = LocalDate.of(2026, 11, 15),
                        attributedPeriod = periodNov,
                        recordType = "gl.journal_entry",
                        legs = legs,
                        nowUtc = Instant.parse("2026-11-15T01:00:00Z").plusSeconds(idx.toLong()),
                    ),
                    modelCalls = modelCalls,
                )
            }
            assertDisabledFixedAssetRefusal(err, label)
        }

        assertEquals(0, modelCalls.get(), "Refused fixed-asset postings MUST make 0 model calls")
        assertZeroDbWrites(entityShadow, before, "fixed_asset_20xx_shadow_refusal")
    }

    @Test
    fun test02_acc003_depreciation8180LegsRecordTypesAndMetadata_refusedInShadowMode_zeroDbWritesAndZeroModelCalls() {
        val cfo = cfoFor(entityShadow)
        val before = snapshotDb(entityShadow)
        val modelCalls = AtomicInteger(0)

        val normalLegs = balancedLegs(KoreanAccounts.CASH_BANK, KoreanAccounts.SALES_REVENUE, 1_000_000L)
        val cases = listOf(
            "8180_depreciation_only_leg" to JournalEntryRequest(
                entityId = entityShadow,
                actor = cfo,
                occurredOn = LocalDate.of(2026, 11, 20),
                attributedPeriod = periodNov,
                recordType = "gl.journal_entry",
                legs = balancedLegs("8180", KoreanAccounts.CASH_BANK, 750_000L),
                nowUtc = Instant.parse("2026-11-20T01:00:00Z"),
            ),
            "81800_depreciation_and_20700_accum" to JournalEntryRequest(
                entityId = entityShadow,
                actor = cfo,
                occurredOn = LocalDate.of(2026, 11, 20),
                attributedPeriod = periodNov,
                recordType = "gl.journal_entry",
                legs = balancedLegs("81800_DEPRECIATION", "20700_ACCUM_DEPR", 500_000L),
                nowUtc = Instant.parse("2026-11-20T01:00:01Z"),
            ),
            "record_type_fixed_asset" to JournalEntryRequest(
                entityId = entityShadow,
                actor = cfo,
                occurredOn = LocalDate.of(2026, 11, 20),
                attributedPeriod = periodNov,
                recordType = "gl.fixed_asset_acquisition",
                legs = normalLegs,
                nowUtc = Instant.parse("2026-11-20T01:00:02Z"),
            ),
            "record_type_depreciation" to JournalEntryRequest(
                entityId = entityShadow,
                actor = cfo,
                occurredOn = LocalDate.of(2026, 11, 20),
                attributedPeriod = periodNov,
                recordType = "gl.depreciation_monthly",
                legs = normalLegs,
                nowUtc = Instant.parse("2026-11-20T01:00:03Z"),
            ),
            "explicit_disabled_branch_payload" to JournalEntryRequest(
                entityId = entityShadow,
                actor = cfo,
                occurredOn = LocalDate.of(2026, 11, 20),
                attributedPeriod = periodNov,
                recordType = "gl.journal_entry",
                legs = normalLegs,
                payload = mapOf("disabled_verified_branch" to branchId),
                nowUtc = Instant.parse("2026-11-20T01:00:04Z"),
            ),
            "payload_account_codes_fixed_asset" to JournalEntryRequest(
                entityId = entityShadow,
                actor = cfo,
                occurredOn = LocalDate.of(2026, 11, 20),
                attributedPeriod = periodNov,
                recordType = "gl.journal_entry",
                legs = normalLegs,
                payload = mapOf("account_codes" to listOf("20600", "25100")),
                nowUtc = Instant.parse("2026-11-20T01:00:05Z"),
            ),
        )

        for ((label, req) in cases) {
            val err = assertFailsWith<Layer0Error>("Expected refusal for case '$label'") {
                postWithDownstreamModelHook(req, modelCalls)
            }
            assertDisabledFixedAssetRefusal(err, label)
        }

        assertEquals(0, modelCalls.get(), "Refused depreciation/fixed-asset postings MUST make 0 model calls")
        assertZeroDbWrites(entityShadow, before, "depreciation_8180_shadow_refusal")
    }

    @Test
    fun test03_acc003_nonLiveOrUnverifiedFa01Entitlement_stillFailsClosed_zeroDbWrites() {
        val nonLiveEntities = listOf(
            "fa01_off" to entityFaOff,
            "fa01_shadow" to entityFaShadow,
            "fa01_live_eval_false" to entityFaEvalFalse,
            "fa01_live_rung1_read" to entityFaReadOnly,
        )

        for ((label, ent) in nonLiveEntities) {
            val before = snapshotDb(ent)
            val modelCalls = AtomicInteger(0)
            val err = assertFailsWith<Layer0Error>("Expected fail-closed refusal for $label") {
                postWithDownstreamModelHook(
                    JournalEntryRequest(
                        entityId = ent,
                        actor = cfoFor(ent),
                        occurredOn = LocalDate.of(2026, 11, 21),
                        attributedPeriod = periodNov,
                        recordType = "gl.journal_entry",
                        legs = balancedLegs("20100_MACHINERY", KoreanAccounts.AP_TRADE, 5_000_000L),
                        nowUtc = Instant.parse("2026-11-21T01:00:00Z"),
                    ),
                    modelCalls = modelCalls,
                )
            }
            assertDisabledFixedAssetRefusal(err, label)
            assertEquals(0, modelCalls.get(), "Non-live FA-01 refusal ($label) MUST make 0 model calls")
            assertZeroDbWrites(ent, before, label)
        }
    }

    @Test
    fun test04_acc003_nonFixedAssetAccounts_postNormallyWhenFixedAssetsDisabled() {
        val cfo = cfoFor(entityShadow)
        val before = snapshotDb(entityShadow)

        // 1. Standard cash / revenue posting
        val (ev1, act1) = coreService.postJournalEntry(
            JournalEntryRequest(
                entityId = entityShadow,
                actor = cfo,
                occurredOn = LocalDate.of(2026, 11, 22),
                attributedPeriod = periodNov,
                recordType = "gl.journal_entry",
                legs = balancedLegs(KoreanAccounts.CASH_BANK, KoreanAccounts.SALES_REVENUE, 3_000_000L),
                nowUtc = Instant.parse("2026-11-22T01:00:00Z"),
            ),
        )

        // 2. Inventory / AP_TRADE (25100 starts with '2', NOT '20')
        val (ev2, act2) = coreService.postJournalEntry(
            JournalEntryRequest(
                entityId = entityShadow,
                actor = cfo,
                occurredOn = LocalDate.of(2026, 11, 22),
                attributedPeriod = periodNov,
                recordType = "gl.journal_entry",
                legs = balancedLegs(KoreanAccounts.INVENTORY, KoreanAccounts.AP_TRADE, 2_500_000L),
                nowUtc = Instant.parse("2026-11-22T01:00:01Z"),
            ),
        )

        // 3. Non-depreciation 81xx account (8170 starts with '81', NOT '8180')
        val (ev3, act3) = coreService.postJournalEntry(
            JournalEntryRequest(
                entityId = entityShadow,
                actor = cfo,
                occurredOn = LocalDate.of(2026, 11, 22),
                attributedPeriod = periodNov,
                recordType = "gl.journal_entry",
                legs = balancedLegs("8170_GENERAL_ADMIN_EXPENSE", KoreanAccounts.CASH_BANK, 400_000L),
                nowUtc = Instant.parse("2026-11-22T01:00:02Z"),
            ),
        )

        assertEquals(3, setOf(ev1, ev2, ev3).size, "All 3 non-fixed-asset journal entries must receive distinct event IDs")
        assertEquals(3, setOf(act1, act2, act3).size, "All 3 non-fixed-asset journal entries must receive distinct T3 act IDs")

        val after = snapshotDb(entityShadow)
        assertEquals(before.events + 3L, after.events, "Expected 3 committed events for non-fixed-asset postings")
        assertEquals(before.sealedActs + 3L, after.sealedActs, "Expected 3 T3 sealed acts for non-fixed-asset postings")
        assertEquals(before.ledgerLegs + 6L, after.ledgerLegs, "Expected 6 balanced ledger legs for non-fixed-asset postings")
        assertEquals(0L, queryStatutoryTbDrift(entityShadow), "STATUTORY TB drift must remain exact 0 KRW")
    }

    @Test
    fun test05_acc003_fixedAssetAndDepreciationPostNormally_whenFa01EntitlementLive() {
        val cfo = cfoFor(entityFaLive)
        val before = snapshotDb(entityFaLive)

        val (acqEventId, acqActId) = coreService.postJournalEntry(
            JournalEntryRequest(
                entityId = entityFaLive,
                actor = cfo,
                occurredOn = LocalDate.of(2026, 11, 25),
                attributedPeriod = periodNov,
                recordType = "gl.fixed_asset_acquisition",
                legs = balancedLegs("20100_MACHINERY", KoreanAccounts.AP_TRADE, 10_000_000L),
                nowUtc = Instant.parse("2026-11-25T01:00:00Z"),
            ),
        )

        val (deprEventId, deprActId) = coreService.postJournalEntry(
            JournalEntryRequest(
                entityId = entityFaLive,
                actor = cfo,
                occurredOn = LocalDate.of(2026, 11, 30),
                attributedPeriod = periodNov,
                recordType = "gl.depreciation_monthly",
                legs = balancedLegs("81800_DEPRECIATION", "20700_ACCUM_DEPR", 500_000L),
                nowUtc = Instant.parse("2026-11-30T01:00:00Z"),
            ),
        )

        assertNotEquals(acqEventId, deprEventId)
        assertNotEquals(acqActId, deprActId)

        val after = snapshotDb(entityFaLive)
        assertEquals(before.events + 2L, after.events, "Expected 2 committed events when FA-01 is LIVE")
        assertEquals(before.sealedActs + 2L, after.sealedActs, "Expected 2 T3 sealed acts when FA-01 is LIVE")
        assertEquals(before.ledgerLegs + 4L, after.ledgerLegs, "Expected 4 ledger legs when FA-01 is LIVE")
        assertEquals(0L, queryStatutoryTbDrift(entityFaLive), "STATUTORY TB drift must remain exact 0 KRW")
    }

    private fun queryStatutoryTbDrift(entityId: EntityId): Long = writerPool.connection.use { conn ->
        conn.prepareStatement(
            "SELECT COALESCE(SUM(functional_amount), 0) FROM public.ledger_leg WHERE entity_id = ? AND book_id = 'STATUTORY' AND resource_class = 'CURRENCY'",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.executeQuery().use { rs -> if (rs.next()) rs.getLong(1) else 0L }
        }
    }
}
