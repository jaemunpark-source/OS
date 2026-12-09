package kr.ai.os.workbench

import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.PgConfig
import kr.ai.os.onboarding.ForwardMigrationReport
import kr.ai.os.onboarding.OnboardingDatabaseBootstrap
import kr.ai.os.onboarding.ProjectionRebuildDrillReceipt
import kr.ai.os.onboarding.SqlMigrationBootstrap
import kr.ai.os.onboarding.SqlMigrationSpec
import java.sql.DriverManager

/**
 * Week-1 `:web-workbench` module marker, `FB-Skip-Update` isolated screen fence, and forward-only PG18 bootstrap.
 */
object WebWorkbenchModule {
    const val MODULE_ID: String = ":web-workbench"
    const val SCHEMA_NAME: String = "web_workbench"
}

class WebWorkbenchError(
    val code: String,
    override val message: String,
    val httpStatus: Int = 400,
) : RuntimeException("$code: $message")

/**
 * `FB-Skip-Update` guardrail for selective lightweight customer-specific screens (`<=1` week):
 * strictly isolated under `cust.<entity_id>.*`, zero core screen forks, zero custom accounting math in UI code.
 */
data class IsolatedCustomerScreenSpec(
    val namespace: String,
    val entityId: EntityId,
    val screenId: String,
    val coreScreenFork: Boolean = false,
    val containsAccountingMath: Boolean = false,
) {
    init {
        val expectedPrefix = "cust.${entityId.value}."
        if (!namespace.startsWith(expectedPrefix) || namespace.length <= expectedPrefix.length) {
            throw WebWorkbenchError(
                "ERR_FB_SKIP_UPDATE_NAMESPACE_VIOLATION",
                "Selective customer screen must live strictly under '$expectedPrefix*'; got '$namespace'",
                httpStatus = 403,
            )
        }
        if (coreScreenFork) {
            throw WebWorkbenchError(
                "ERR_FB_SKIP_UPDATE_CORE_FORK_FORBIDDEN",
                "FB-Skip-Update forbids core screen forks ('$namespace')",
                httpStatus = 403,
            )
        }
        if (containsAccountingMath) {
            throw WebWorkbenchError(
                "ERR_FB_SKIP_UPDATE_UI_MATH_FORBIDDEN",
                "FB-Skip-Update forbids custom accounting math in UI code ('$namespace')",
                httpStatus = 403,
            )
        }
    }
}

object WebWorkbenchDatabaseBootstrap {
    private val PROJ_DRILL_SCHEMA_REGEX = Regex("""^[a-z][a-z0-9_]*_proj_drill$""")
    private val ALLOWED_RESET_DB_REGEX = Regex("""^[a-z0-9_]+_(test|drill)$""")

    val FORWARD_MIGRATIONS: List<SqlMigrationSpec> = listOf(
        SqlMigrationSpec(
            version = 1,
            migrationId = "V001__web_workbench_baseline",
            description = "Baseline web_workbench shadow workflow case, stage audit, and G5-3 summary tables",
            resourcePath = "/sql/migrations/V001__web_workbench_baseline.sql",
        ),
        SqlMigrationSpec(
            version = 2,
            migrationId = "V002__web_workbench_v2_evolution",
            description = "G5-3 additive v1->v2 columns on shadow_workflow_case and monthly summary",
            resourcePath = "/sql/migrations/V002__web_workbench_v2_evolution.sql",
        ),
        SqlMigrationSpec(
            version = 3,
            migrationId = "V003__web_workbench_force_rls_and_fks",
            description = "Fail-closed FORCE RLS across all 3 web_workbench tables and composite tenant audit FK",
            resourcePath = "/sql/migrations/V003__web_workbench_force_rls_and_fks.sql",
        ),
        SqlMigrationSpec(
            version = 4,
            migrationId = "V004__web_workbench_stage_monotonicity",
            description = "Monotonic case stage check constraint and immutable signed B1/T3 trigger",
            resourcePath = "/sql/migrations/V004__web_workbench_stage_monotonicity.sql",
        ),
        SqlMigrationSpec(
            version = 5,
            migrationId = "V005__web_workbench_cg4_hardening",
            description = "CG4 hardening: maker/reviewer SoD columns, diff_sha256/diff_revision CAS, BEFORE INSERT guard, and immutable SW01 receipt trigger",
            resourcePath = "/sql/migrations/V005__web_workbench_cg4_hardening.sql",
        ),
    )

    /**
     * Production forward-only SQL migration entry point (`F7`, zero schema drops).
     */
    fun applyForwardMigrations(
        cfg: PgConfig,
        targetMaxVersion: Int? = null,
    ): ForwardMigrationReport {
        val selected = if (targetMaxVersion == null) {
            FORWARD_MIGRATIONS
        } else {
            FORWARD_MIGRATIONS.filter { it.version <= targetMaxVersion }
        }
        return SqlMigrationBootstrap.applyForwardMigrations(
            cfg = cfg,
            schemaName = WebWorkbenchModule.SCHEMA_NAME,
            migrations = selected,
            resourceLoader = WebWorkbenchDatabaseBootstrap::class.java,
            postApplyGrants = ::applyLeastPrivilegeGrants,
        )
    }

    /**
     * Test-ephemeral non-core projection rebuild drill (`G5-3`) for `web_workbench.*`.
     * Strictly confined to `*_proj_drill` schemas — never drops `web_workbench`, `public`, `t3`, or `pii_vault`.
     */
    fun executeTestEphemeralProjectionRebuildDrill(
        cfg: PgConfig,
        entityId: EntityId,
        projectionSchema: String = "web_workbench_proj_drill",
    ): ProjectionRebuildDrillReceipt {
        DatabasePool.assertSchemaResetAllowed(cfg, resetRequested = true)
        if (!ALLOWED_RESET_DB_REGEX.matches(cfg.database.trim().lowercase())) {
            throw WebWorkbenchError(
                "ERR_DESTRUCTIVE_RESET_FORBIDDEN",
                "executeTestEphemeralProjectionRebuildDrill is restricted strictly to *_test or *_drill databases; rejected '${cfg.database}'",
                httpStatus = 403,
            )
        }
        if (!PROJ_DRILL_SCHEMA_REGEX.matches(projectionSchema)) {
            throw WebWorkbenchError(
                "ERR_G53_INVALID_DRILL_SCHEMA",
                "Projection rebuild drill schema must end with '_proj_drill'; rejected '$projectionSchema'",
            )
        }
        val startNanos = System.nanoTime()
        val rows = mutableListOf<Map<String, Any>>()
        var sumVerified = 0L

        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            try {
                adminConn.createStatement().use { st ->
                    st.execute("DROP SCHEMA IF EXISTS $projectionSchema CASCADE")
                    st.execute("CREATE SCHEMA $projectionSchema")
                    st.execute(
                        """
                        CREATE TABLE $projectionSchema.workbench_monthly_rollup (
                            entity_id TEXT NOT NULL,
                            period_ym TEXT NOT NULL,
                            cases_reviewed INTEGER NOT NULL,
                            diff_exceptions_resolved INTEGER NOT NULL,
                            verified_krw_total BIGINT NOT NULL,
                            evolution_schema_tag TEXT NOT NULL,
                            source_sha256 TEXT NOT NULL,
                            PRIMARY KEY (entity_id, period_ym)
                        )
                        """.trimIndent(),
                    )
                    st.execute("ALTER TABLE $projectionSchema.workbench_monthly_rollup ENABLE ROW LEVEL SECURITY")
                    st.execute("ALTER TABLE $projectionSchema.workbench_monthly_rollup FORCE ROW LEVEL SECURITY")
                    st.execute("DROP POLICY IF EXISTS p_rls_tenant_workbench_monthly_rollup ON $projectionSchema.workbench_monthly_rollup")
                    st.execute(
                        """
                        CREATE POLICY p_rls_tenant_workbench_monthly_rollup
                            ON $projectionSchema.workbench_monthly_rollup
                            AS PERMISSIVE FOR ALL
                            USING (entity_id = NULLIF(current_setting('app.current_entity_id', true), ''))
                            WITH CHECK (entity_id = NULLIF(current_setting('app.current_entity_id', true), ''))
                        """.trimIndent(),
                    )
                    st.execute("REVOKE ALL ON SCHEMA $projectionSchema FROM PUBLIC")
                    st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA $projectionSchema FROM PUBLIC")
                    st.execute("REVOKE ALL ON SCHEMA $projectionSchema FROM ${cfg.readerRole}")
                    st.execute("GRANT USAGE ON SCHEMA $projectionSchema TO ${cfg.writerRole}")
                    st.execute("GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA $projectionSchema TO ${cfg.writerRole}")
                }

                OnboardingDatabaseBootstrap.setLocalEntityContext(adminConn, entityId)
                adminConn.prepareStatement(
                    """
                    INSERT INTO $projectionSchema.workbench_monthly_rollup (
                        entity_id, period_ym, cases_reviewed, diff_exceptions_resolved,
                        verified_krw_total, evolution_schema_tag, source_sha256
                    )
                    SELECT entity_id, period_ym, cases_reviewed, diff_exceptions_resolved,
                           verified_krw_total, evolution_schema_tag, summary_sha256
                    FROM web_workbench.g53_workbench_monthly_summary
                    WHERE entity_id = ?
                    ORDER BY period_ym ASC
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.executeUpdate()
                }

                adminConn.prepareStatement(
                    """
                    SELECT period_ym, cases_reviewed, diff_exceptions_resolved,
                           verified_krw_total, evolution_schema_tag, source_sha256
                    FROM $projectionSchema.workbench_monthly_rollup
                    WHERE entity_id = ?
                    ORDER BY period_ym ASC
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.executeQuery().use { rs ->
                        while (rs.next()) {
                            val amt = rs.getLong("verified_krw_total")
                            sumVerified = Math.addExact(sumVerified, amt)
                            rows.add(
                                linkedMapOf(
                                    "period_ym" to rs.getString("period_ym"),
                                    "cases_reviewed" to rs.getInt("cases_reviewed"),
                                    "diff_exceptions_resolved" to rs.getInt("diff_exceptions_resolved"),
                                    "verified_krw_total" to amt,
                                    "evolution_schema_tag" to rs.getString("evolution_schema_tag"),
                                    "source_sha256" to rs.getString("source_sha256"),
                                ),
                            )
                        }
                    }
                }
                adminConn.commit()
            } catch (e: Throwable) {
                runCatching { adminConn.rollback() }
                throw e
            }
        }

        val elapsedMs = maxOf(0L, (System.nanoTime() - startNanos) / 1_000_000L)
        val digest = CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                linkedMapOf(
                    "entity_id" to entityId.value,
                    "months_rebuilt" to rows.size,
                    "verified_krw_total" to sumVerified,
                    "rows" to rows,
                ),
            ),
        )
        return ProjectionRebuildDrillReceipt(
            projectionSchema = projectionSchema,
            entityId = entityId.value,
            monthsRebuilt = rows.size,
            totalDebitKrw = sumVerified,
            totalCreditKrw = sumVerified,
            projectionDigestSha256 = digest,
            elapsedMs = elapsedMs,
        )
    }

    private fun applyLeastPrivilegeGrants(st: java.sql.Statement, cfg: PgConfig) {
        val auditorRole = "l0_auditor_readonly"
        st.execute("REVOKE ALL ON SCHEMA web_workbench FROM PUBLIC")
        st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA web_workbench FROM PUBLIC")
        st.execute("REVOKE ALL ON SCHEMA web_workbench FROM ${cfg.readerRole}")
        st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA web_workbench FROM ${cfg.readerRole}")
        st.execute(
            """
            DO ${'$'}${'$'}
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '$auditorRole') THEN
                    REVOKE ALL ON SCHEMA web_workbench FROM $auditorRole;
                    REVOKE ALL ON ALL TABLES IN SCHEMA web_workbench FROM $auditorRole;
                END IF;
            END
            ${'$'}${'$'};
            """.trimIndent(),
        )
        st.execute("REVOKE ALL ON SCHEMA web_workbench FROM ${cfg.writerRole}")
        st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA web_workbench FROM ${cfg.writerRole}")
        st.execute("GRANT USAGE ON SCHEMA web_workbench TO ${cfg.writerRole}")
        st.execute("GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA web_workbench TO ${cfg.writerRole}")
        st.execute("GRANT UPDATE ON web_workbench.shadow_workflow_case TO ${cfg.writerRole}")
        DatabasePool.enforcePostExtensionPrivilegeLockdown(st, cfg)

        // Provision & lock down SafeModuleTxExecutor sandbox role `l0_mod_writer_web_workbench` (BL-02)
        // and lock down `web_workbench.schema_migrations` against all runtime/sandbox roles (MJ-01).
        st.execute(
            """
            DO ${'$'}${'$'}
            DECLARE
                v_db TEXT := current_database();
                v_mod_role TEXT := 'l0_mod_writer_web_workbench';
                v_other TEXT;
                v_fn RECORD;
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'l0_module_readonly') THEN
                    REVOKE ALL ON SCHEMA web_workbench FROM l0_module_readonly;
                    REVOKE ALL ON ALL TABLES IN SCHEMA web_workbench FROM l0_module_readonly;
                    REVOKE ALL ON ALL SEQUENCES IN SCHEMA web_workbench FROM l0_module_readonly;
                    REVOKE ALL ON ALL FUNCTIONS IN SCHEMA web_workbench FROM l0_module_readonly;
                    GRANT USAGE ON SCHEMA web_workbench TO l0_module_readonly;
                    GRANT SELECT ON ALL TABLES IN SCHEMA web_workbench TO l0_module_readonly;
                END IF;

                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_mod_role) THEN
                    EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT', v_mod_role);
                END IF;
                EXECUTE format('GRANT %I TO ${cfg.writerRole} WITH INHERIT FALSE, SET TRUE', v_mod_role);
                EXECUTE format('REVOKE ALL ON SCHEMA public, t3, pii_vault FROM %I', v_mod_role);
                EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA public, t3, pii_vault FROM %I', v_mod_role);
                EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA public, t3, pii_vault FROM %I', v_mod_role);
                EXECUTE format('REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public, t3, pii_vault FROM %I', v_mod_role);
                IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'audit_ro') THEN
                    EXECUTE format('REVOKE ALL ON SCHEMA audit_ro FROM %I', v_mod_role);
                    EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA audit_ro FROM %I', v_mod_role);
                END IF;
                EXECUTE format('REVOKE TEMP ON DATABASE %I FROM %I', v_db, v_mod_role);
                EXECUTE format('GRANT USAGE ON SCHEMA public, t3 TO %I', v_mod_role);
                EXECUTE format('GRANT SELECT ON ALL TABLES IN SCHEMA public TO %I', v_mod_role);
                EXECUTE format('GRANT SELECT ON ALL TABLES IN SCHEMA t3 TO %I', v_mod_role);
                IF to_regprocedure('public.fn_forbid_mutation()') IS NOT NULL THEN
                    EXECUTE format('GRANT EXECUTE ON FUNCTION public.fn_forbid_mutation() TO %I', v_mod_role);
                END IF;
                FOR v_other IN
                    SELECT nspname FROM pg_namespace
                    WHERE nspname IN ('core_memory', 'brain', 'l1_acct', 'approval_desk', 'gateway', 'onboarding')
                LOOP
                    EXECUTE format('REVOKE ALL ON SCHEMA %I FROM %I', v_other, v_mod_role);
                    EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM %I', v_other, v_mod_role);
                    EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', v_other, v_mod_role);
                    EXECUTE format('GRANT SELECT ON ALL TABLES IN SCHEMA %I TO %I', v_other, v_mod_role);
                END LOOP;

                EXECUTE format('REVOKE ALL ON SCHEMA web_workbench FROM %I', v_mod_role);
                EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA web_workbench FROM %I', v_mod_role);
                EXECUTE format('GRANT USAGE ON SCHEMA web_workbench TO %I', v_mod_role);
                EXECUTE format('GRANT SELECT ON ALL TABLES IN SCHEMA web_workbench TO %I', v_mod_role);
                EXECUTE format('GRANT INSERT ON web_workbench.shadow_workflow_case, web_workbench.shadow_stage_audit, web_workbench.g53_workbench_monthly_summary TO %I', v_mod_role);
                EXECUTE format('GRANT UPDATE ON web_workbench.shadow_workflow_case TO %I', v_mod_role);
                IF to_regprocedure('web_workbench.fn_enforce_case_stage_monotonicity()') IS NOT NULL THEN
                    EXECUTE format('GRANT EXECUTE ON FUNCTION web_workbench.fn_enforce_case_stage_monotonicity() TO %I, %I', '${cfg.writerRole}', v_mod_role);
                END IF;
                IF to_regprocedure('web_workbench.fn_enforce_case_insert_initial_stage()') IS NOT NULL THEN
                    EXECUTE format('GRANT EXECUTE ON FUNCTION web_workbench.fn_enforce_case_insert_initial_stage() TO %I, %I', '${cfg.writerRole}', v_mod_role);
                END IF;

                EXECUTE format('REVOKE EXECUTE ON FUNCTION pg_catalog.set_config(text, text, boolean) FROM %I', v_mod_role);
                FOR v_fn IN
                    SELECT 'pg_catalog.' || p.oid::regprocedure::text AS sig
                    FROM pg_proc p
                    JOIN pg_namespace n ON n.oid = p.pronamespace
                    WHERE n.nspname = 'pg_catalog'
                      AND (
                          p.proname LIKE '%_to_xml%'
                          OR p.proname IN (
                              'ts_stat', 'ts_rewrite', 'pg_notify', 'pg_sleep', 'pg_sleep_for', 'pg_sleep_until',
                              'pg_read_file', 'pg_read_binary_file', 'pg_ls_dir', 'pg_stat_file',
                              'pg_terminate_backend', 'pg_cancel_backend', 'pg_reload_conf', 'pg_rotate_logfile'
                          )
                          OR p.proname LIKE 'lo_%'
                          OR p.proname IN ('loread', 'lowrite')
                          OR p.proname LIKE 'pg_%advisory_%lock%'
                      )
                LOOP
                    EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM %I', v_fn.sig, v_mod_role);
                END LOOP;

            END
            ${'$'}${'$'};
            """.trimIndent(),
        )
        // MJ-01 / BLOCKER-4: Re-revoke runtime DML on BOTH onboarding.schema_migrations & web_workbench.schema_migrations
        // after DatabasePool.enforcePostExtensionPrivilegeLockdown regardless of multi-module boot order.
        SqlMigrationBootstrap.revokeRuntimeMigrationTableWrites(st, cfg, auditorRole)
    }
}
