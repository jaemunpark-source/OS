package kr.ai.os.onboarding

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.sql.DriverManager
import java.sql.SQLException
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * Executable `F7` + `G5-3` Schema-Evolution Reset Drill against live PG18 (`onboarding.*`, zero core unfreeze).
 * Populates a 12-month synthetic dataset at v1 (V001+V002), applies additive forward v1->v2 column migrations (V003)
 * with zero data loss, verifies checksum tamper detection & idempotent replay, and runs deterministic non-core
 * projection rebuilds in `< 5` minutes (`< 300,000 ms`).
 */
class G53SchemaEvolutionDrillTest {
    private lateinit var baseCfg: PgConfig
    private lateinit var cfg: PgConfig
    private lateinit var writerPool: HikariDataSource

    private val testDbName = "os_g53_schema_evolution_drill_test"
    private val entityId = EntityId("ENT_G53_EVOLUTION_12MO")

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        cfg = baseCfg.copy(database = testDbName)
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("DROP DATABASE IF EXISTS $testDbName WITH (FORCE)")
                st.execute("CREATE DATABASE $testDbName")
            }
        }
        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfg, (1..12).map { PeriodId("2026-%02d".format(it)) })
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::writerPool.isInitialized) writerPool.close()
        if (::baseCfg.isInitialized) {
            runCatching {
                DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { st ->
                        st.execute("DROP DATABASE IF EXISTS $testDbName WITH (FORCE)")
                    }
                }
            }
        }
    }

    @Test
    fun test01G53TwelveMonthForwardV1ToV2EvolutionZeroDataLossAndDeterministicProjectionRebuildUnder5Min() {
        val drillStartNanos = System.nanoTime()

        // Apply V001 + V002 (v1 baseline prior to V003 additive column evolution).
        val v1Report = OnboardingDatabaseBootstrap.applyForwardMigrations(cfg, targetMaxVersion = 2)
        assertEquals(2, v1Report.newlyApplied.size)
        assertEquals(2, v1Report.currentVersion)

        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "g53-drill-writer", maxPoolSize = 4)

        // Populate 12 full months (2026-01 .. 2026-12) of synthetic balanced ledger snapshots at v1.
        var expectedAnnualDebit = 0L
        var expectedAnnualCredit = 0L
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                """
                INSERT INTO onboarding.g53_monthly_snapshot (
                    snapshot_id, entity_id, period_ym, erp_profile,
                    voucher_count, total_debit_krw, total_credit_krw, snapshot_sha256
                ) VALUES (?,?,?,?,?,?,?,?)
                """.trimIndent(),
            ).use { ps ->
                for (month in 1..12) {
                    val ym = "2026-%02d".format(month)
                    val amt = 50_000_000L + (month.toLong() * 3_250_000L)
                    expectedAnnualDebit += amt
                    expectedAnnualCredit += amt
                    val sha = CanonicalJson.sha256Tagged("$entityId|$ym|$amt")
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId.value)
                    ps.setString(3, ym)
                    ps.setString(4, "BT17_DRILL_ERP_V1")
                    ps.setInt(5, 100 + month * 5)
                    ps.setLong(6, amt)
                    ps.setLong(7, amt)
                    ps.setString(8, sha)
                    ps.addBatch()
                }
                ps.executeBatch()
            }
            conn.commit()
        }

        // Apply forward v1 -> v2 + V004 FORCE RLS + V005 CG3/CG4 hardening migrations on top of live populated 12-month data with ZERO schema drop.
        val v2Report = OnboardingDatabaseBootstrap.applyForwardMigrations(cfg)
        assertEquals(3, v2Report.newlyApplied.size)
        assertEquals("V003__g53_expand_migrate_evolution_v2", v2Report.newlyApplied[0].migrationId)
        assertEquals("V004__onboarding_force_rls_and_constraints", v2Report.newlyApplied[1].migrationId)
        assertEquals("V005__onboarding_cg3_cg4_hardening", v2Report.newlyApplied[2].migrationId)
        assertEquals(2, v2Report.alreadyAppliedCount)
        assertEquals(5, v2Report.currentVersion)

        // Verify idempotent re-run applies 0 migrations and validates all 5 checksums cleanly.
        val replayReport = OnboardingDatabaseBootstrap.applyForwardMigrations(cfg)
        assertEquals(0, replayReport.newlyApplied.size)
        assertEquals(5, replayReport.alreadyAppliedCount)

        // Verify 0 data loss across all 12 months + new v2 columns populated and constrained (under FORCE RLS tenant GUC).
        var migratedMonths = 0
        var migratedDebit = 0L
        var migratedCredit = 0L
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityId.value)
            conn.prepareStatement(
                """
                SELECT period_ym, total_debit_krw, total_credit_krw,
                       evolution_schema_tag, v2_reconciled_flag, v2_evolution_epoch
                FROM onboarding.g53_monthly_snapshot
                WHERE entity_id = ?
                ORDER BY period_ym ASC
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        migratedMonths++
                        migratedDebit += rs.getLong("total_debit_krw")
                        migratedCredit += rs.getLong("total_credit_krw")
                        assertEquals("v2", rs.getString("evolution_schema_tag"))
                        assertTrue(rs.getBoolean("v2_reconciled_flag"))
                        assertEquals(2, rs.getInt("v2_evolution_epoch"))
                    }
                }
            }
            conn.commit()
        }
        assertEquals(12, migratedMonths, "All 12 months must survive v1->v2 forward evolution intact")
        assertEquals(expectedAnnualDebit, migratedDebit)
        assertEquals(expectedAnnualCredit, migratedCredit)

        // Deterministic non-core projection rebuild drill (executed twice to prove byte-identical digest).
        val rebuild1 = OnboardingDatabaseBootstrap.executeTestEphemeralProjectionRebuildDrill(cfg, entityId)
        val rebuild2 = OnboardingDatabaseBootstrap.executeTestEphemeralProjectionRebuildDrill(cfg, entityId)
        assertEquals(12, rebuild1.monthsRebuilt)
        assertEquals(expectedAnnualDebit, rebuild1.totalDebitKrw)
        assertEquals(expectedAnnualCredit, rebuild1.totalCreditKrw)
        assertEquals(
            rebuild1.projectionDigestSha256,
            rebuild2.projectionDigestSha256,
            "Deterministic projection rebuild must produce byte-identical digest",
        )

        // Verify Core Layer-0 41 base tables remain 100% untouched.
        val coreCounts = DatabasePool.countBaseTables(writerPool)
        assertEquals(41, coreCounts.values.sum())

        val totalElapsedMs = (System.nanoTime() - drillStartNanos) / 1_000_000L
        assertTrue(totalElapsedMs < 300_000L, "G5-3 schema evolution + rebuild drill must complete in < 5 min, took ${totalElapsedMs}ms")
    }

    @Test
    fun test02ForwardMigrationRunnerRejectsVersionRegressionTamperedChecksumAndCoreSchemaTarget() {
        // Version regression check (attempting to target max version 2 after V003 is applied).
        val regErr = assertFailsWith<OnboardingError> {
            OnboardingDatabaseBootstrap.applyForwardMigrations(cfg, targetMaxVersion = 2)
        }
        assertEquals("ERR_MIGRATION_VERSION_REGRESSION", regErr.code)

        // Core schema mutation fence: runner must refuse public / t3 / pii_vault targets.
        val coreErr = assertFailsWith<OnboardingError> {
            SqlMigrationBootstrap.applyForwardMigrations(
                cfg = cfg,
                schemaName = "public",
                migrations = OnboardingDatabaseBootstrap.FORWARD_MIGRATIONS,
                resourceLoader = OnboardingDatabaseBootstrap::class.java,
                postApplyGrants = { _, _ -> },
            )
        }
        assertEquals("ERR_MIGRATION_INVALID_SCHEMA", coreErr.code)

        // MJ-01: Verify l0_core_writer and l0_mod_writer_onboarding get SQLSTATE 42501 on INSERT/UPDATE/DELETE on onboarding.schema_migrations.
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            for (dml in listOf(
                "INSERT INTO onboarding.schema_migrations (version, migration_id, description, checksum_sha256, execution_ms) VALUES (99, 'V099__forged', 'forged', 'sha256:0', 0)",
                "UPDATE onboarding.schema_migrations SET description = 'tampered' WHERE version = 3",
                "DELETE FROM onboarding.schema_migrations WHERE version = 3",
            )) {
                val sp = conn.setSavepoint()
                val ex = assertFailsWith<SQLException>("l0_core_writer must fail 42501 on: $dml") {
                    conn.createStatement().use { it.executeUpdate(dml) }
                }
                assertEquals("42501", ex.sqlState)
                conn.rollback(sp)
            }
            conn.createStatement().use { it.execute("SET LOCAL ROLE l0_mod_writer_onboarding") }
            for (dml in listOf(
                "INSERT INTO onboarding.schema_migrations (version, migration_id, description, checksum_sha256, execution_ms) VALUES (98, 'V098__forged', 'forged', 'sha256:0', 0)",
                "UPDATE onboarding.schema_migrations SET description = 'tampered' WHERE version = 3",
                "DELETE FROM onboarding.schema_migrations WHERE version = 3",
            )) {
                val sp = conn.setSavepoint()
                val ex = assertFailsWith<SQLException>("l0_mod_writer_onboarding must fail 42501 on: $dml") {
                    conn.createStatement().use { it.executeUpdate(dml) }
                }
                assertEquals("42501", ex.sqlState)
                conn.rollback(sp)
            }
            conn.rollback()
        }

        // BLOCKER-4: Verify FORCE ROW LEVEL SECURITY is enabled on onboarding.schema_migrations.
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.prepareStatement(
                """
                SELECT c.relrowsecurity, c.relforcerowsecurity
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'onboarding' AND c.relname = 'schema_migrations'
                """.trimIndent(),
            ).use { ps ->
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertTrue(rs.getBoolean("relrowsecurity"), "onboarding.schema_migrations must have ENABLE RLS")
                    assertTrue(rs.getBoolean("relforcerowsecurity"), "onboarding.schema_migrations must have FORCE RLS")
                }
            }
        }

        // MN-02: Drill helper rejects non-test/non-drill DB names and nonDestructiveSchemaMode=true.
        assertEquals(
            "ERR_DESTRUCTIVE_RESET_FORBIDDEN",
            assertFailsWith<OnboardingError> {
                OnboardingDatabaseBootstrap.executeTestEphemeralProjectionRebuildDrill(
                    cfg = cfg.copy(database = "os_prod"),
                    entityId = entityId,
                )
            }.code,
        )
        assertEquals(
            "ERR_DESTRUCTIVE_SCHEMA_RESET_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                OnboardingDatabaseBootstrap.executeTestEphemeralProjectionRebuildDrill(
                    cfg = cfg.copy(nonDestructiveSchemaMode = true),
                    entityId = entityId,
                )
            }.code,
        )

        // MJ-01 + Checksum tamper detection: fn_forbid_mutation blocks direct admin UPDATE/DELETE; simulating storage-level
        // tamper (temporarily bypassing trigger in admin session) still trips ERR_MIGRATION_CHECKSUM_MISMATCH.
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.autoCommit = true
            assertFailsWith<SQLException>("trg_schema_migrations_immutable must block direct UPDATE") {
                conn.prepareStatement(
                    "UPDATE onboarding.schema_migrations SET checksum_sha256 = 'sha256:0000000000000000000000000000000000000000000000000000000000000000' WHERE version = 3",
                ).use { it.executeUpdate() }
            }
            conn.createStatement().use { st ->
                st.execute("ALTER TABLE onboarding.schema_migrations DISABLE TRIGGER trg_schema_migrations_immutable")
                try {
                    st.executeUpdate(
                        "UPDATE onboarding.schema_migrations SET checksum_sha256 = 'sha256:0000000000000000000000000000000000000000000000000000000000000000' WHERE version = 3",
                    )
                } finally {
                    st.execute("ALTER TABLE onboarding.schema_migrations ENABLE TRIGGER trg_schema_migrations_immutable")
                }
            }
        }
        val tamperErr = assertFailsWith<OnboardingError> {
            OnboardingDatabaseBootstrap.applyForwardMigrations(cfg)
        }
        assertEquals("ERR_MIGRATION_CHECKSUM_MISMATCH", tamperErr.code)
    }
}
