package kr.ai.os.core

import com.zaxxer.hikari.HikariConfig
import com.zaxxer.hikari.HikariDataSource
import java.sql.DriverManager

data class PgConfig(
    val host: String = System.getenv("OS_PG_HOST") ?: "127.0.0.1",
    val port: Int = (System.getenv("OS_PG_PORT") ?: "55455").toInt(),
    val database: String = System.getenv("OS_PG_DB") ?: "os_layer0_test",
    val superUser: String = System.getenv("OS_PG_ADMIN_USER") ?: System.getenv("USER") ?: "postgres",
    val superPassword: String = System.getenv("OS_PG_ADMIN_PASSWORD") ?: "",
    val writerRole: String = "l0_core_writer",
    val writerPassword: String = System.getenv("OS_PG_WRITER_PASSWORD") ?: "l0_core_writer_local_pw",
    val readerRole: String = "l0_pack_reader",
    val readerPassword: String = System.getenv("OS_PG_READER_PASSWORD") ?: "l0_pack_reader_local_pw",
    val nonDestructiveSchemaMode: Boolean = System.getenv("OS_NON_DESTRUCTIVE_SCHEMA_MODE")?.equals("true", ignoreCase = true) == true,
) {
    fun jdbcUrl(): String = "jdbc:postgresql://$host:$port/$database"
}

object DatabasePool {
    fun assertSchemaResetAllowed(cfg: PgConfig, resetRequested: Boolean) {
        if (resetRequested && cfg.nonDestructiveSchemaMode) {
            throw Layer0Error(
                "ERR_DESTRUCTIVE_SCHEMA_RESET_FORBIDDEN",
                "Destructive schema reset is disabled while PgConfig.nonDestructiveSchemaMode=true",
            )
        }
    }

    fun createPool(
        cfg: PgConfig,
        username: String,
        password: String?,
        poolName: String,
        maxPoolSize: Int = 28,
        autoCommit: Boolean = false,
    ): HikariDataSource {
        val hc = HikariConfig().apply {
            jdbcUrl = cfg.jdbcUrl()
            this.username = username
            if (!password.isNullOrEmpty()) this.password = password
            this.poolName = poolName
            maximumPoolSize = maxPoolSize
            minimumIdle = minOf(4, maxPoolSize)
            isAutoCommit = autoCommit
            connectionTimeout = 10_000
            if (minimumIdle < maximumPoolSize) {
                idleTimeout = 60_000
            }
            addDataSourceProperty("reWriteBatchedInserts", "true")
            addDataSourceProperty("ApplicationName", poolName)
        }
        return HikariDataSource(hc)
    }

    /**
     * Applies Spec 4A v5.2 41-table DDL under admin ownership and enforces strict least-privilege role walls:
     * - `l0_core_writer`: DML only; zero schema CREATE; zero EXECUTE on partition DDL function.
     * - `l0_pack_reader`: strictly read-only on declared derived tables/views; zero pii_vault.*, zero t3.*.
     */
    fun bootstrapSchemaAndRoles(cfg: PgConfig, resetSchemas: Boolean = false) {
        assertSchemaResetAllowed(cfg, resetSchemas)
        val ddl = requireNotNull(
            DatabasePool::class.java.getResourceAsStream("/sql/schema_v52.sql"),
        ) { "Missing /sql/schema_v52.sql resource" }.bufferedReader().readText()

        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            adminConn.createStatement().use { st ->
                if (resetSchemas) {
                    st.execute("DROP PUBLICATION IF EXISTS b1_causal_stream")
                    st.execute("DROP SCHEMA IF EXISTS t3, pii_vault, public CASCADE")
                    st.execute("CREATE SCHEMA public")
                }
                st.execute(
                    """
                    DO ${'$'}${'$'}
                    BEGIN
                        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${cfg.writerRole}') THEN
                            CREATE ROLE ${cfg.writerRole} LOGIN PASSWORD '${cfg.writerPassword}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
                        END IF;
                        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${cfg.readerRole}') THEN
                            CREATE ROLE ${cfg.readerRole} LOGIN PASSWORD '${cfg.readerPassword}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
                        END IF;
                    END
                    ${'$'}${'$'};
                    """.trimIndent(),
                )
                st.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
                st.execute(ddl)
                st.execute("REVOKE ALL ON SCHEMA t3, pii_vault FROM PUBLIC")
                grantRolePrivileges(st, cfg)
            }
            adminConn.commit()
        }
    }

    private fun grantRolePrivileges(st: java.sql.Statement, cfg: PgConfig) {
        enforcePostExtensionPrivilegeLockdown(st, cfg)
    }

    /**
     * Explicit, idempotent post-extension privilege lockdown policy invoked after every schema or extension
     * bootstrap/upgrade so direct logins for `l0_pack_reader`, `l0_auditor_readonly`, and `l0_core_writer`
     * yield 100% identical PostgreSQL ACLs regardless of module load order or in-place upgrades.
     */
    fun enforcePostExtensionPrivilegeLockdown(st: java.sql.Statement, cfg: PgConfig) {
        val writerRole = cfg.writerRole
        val readerRole = cfg.readerRole
        val auditorRole = "l0_auditor_readonly"

        // 1. Strip PUBLIC defaults across core schemas (including pg_trgm/extension functions installed in public).
        st.execute("REVOKE ALL ON SCHEMA public, t3, pii_vault FROM PUBLIC")
        st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA public, t3, pii_vault FROM PUBLIC")
        st.execute("REVOKE ALL ON ALL SEQUENCES IN SCHEMA public, t3, pii_vault FROM PUBLIC")
        st.execute("REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public, t3, pii_vault FROM PUBLIC")

        // 2. Least-privilege grants for l0_core_writer:
        //    - public & t3: SELECT, INSERT, UPDATE only (zero DELETE on append-only/temporal ledgers).
        //    - pii_vault: SELECT, INSERT, UPDATE, DELETE (statutory key/PII erasure only).
        st.execute("REVOKE ALL ON SCHEMA public, t3, pii_vault FROM $writerRole")
        st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA public, t3, pii_vault FROM $writerRole")
        st.execute("REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public, t3, pii_vault FROM $writerRole")
        st.execute("GRANT USAGE ON SCHEMA public, t3, pii_vault TO $writerRole")
        st.execute("GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO $writerRole")
        st.execute("GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA t3 TO $writerRole")
        st.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA pii_vault TO $writerRole")
        st.execute("ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE DELETE ON TABLES FROM $writerRole")
        st.execute("ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE ON TABLES TO $writerRole")

        // 3. Least-privilege grants for l0_pack_reader on core schemas:
        //    strictly read-only on declared derived tables/views; zero functions (incl. pg_trgm similarity).
        st.execute("REVOKE ALL ON SCHEMA public, t3, pii_vault FROM $readerRole")
        st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA public, t3, pii_vault FROM $readerRole")
        st.execute("REVOKE ALL ON ALL SEQUENCES IN SCHEMA public, t3, pii_vault FROM $readerRole")
        st.execute("REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public, t3, pii_vault FROM $readerRole")
        st.execute("GRANT USAGE ON SCHEMA public TO $readerRole")
        st.execute("GRANT SELECT ON public.record_head, public.balance_current, public.balance_period, public.record_link, public.v_pack_compartment_records TO $readerRole")

        // 4. Re-assert exact function/TEMP/advisory-lock boundaries across core, extension, and optional module schemas.
        st.execute(
            """
            DO ${'$'}${'$'}
            DECLARE
                v_db TEXT := current_database();
                v_fn RECORD;
                v_schema TEXT;
                v_has_auditor BOOLEAN := EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '$auditorRole');
            BEGIN
                IF to_regprocedure('public.fn_period_partitions_provisioned(text)') IS NOT NULL THEN
                    GRANT EXECUTE ON FUNCTION public.fn_period_partitions_provisioned(TEXT) TO $writerRole;
                END IF;
                IF to_regprocedure('public.fn_forbid_mutation()') IS NOT NULL THEN
                    GRANT EXECUTE ON FUNCTION public.fn_forbid_mutation() TO $writerRole;
                END IF;
                IF to_regprocedure('public.fn_t1_temporal_guard()') IS NOT NULL THEN
                    GRANT EXECUTE ON FUNCTION public.fn_t1_temporal_guard() TO $writerRole;
                END IF;
                IF to_regprocedure('public.fn_ensure_period_partitions(text)') IS NOT NULL THEN
                    REVOKE EXECUTE ON FUNCTION public.fn_ensure_period_partitions(TEXT) FROM PUBLIC, $writerRole, $readerRole;
                    IF v_has_auditor THEN
                        REVOKE EXECUTE ON FUNCTION public.fn_ensure_period_partitions(TEXT) FROM $auditorRole;
                    END IF;
                END IF;

                -- Grant pg_trgm, pg_bigm, and vector extension functions strictly to $writerRole; never PUBLIC / $readerRole / $auditorRole.
                FOR v_fn IN
                    SELECT p.oid::regprocedure AS sig
                    FROM pg_proc p
                    JOIN pg_namespace n ON n.oid = p.pronamespace
                    JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass AND d.refclassid = 'pg_extension'::regclass
                    JOIN pg_extension e ON e.oid = d.refobjid
                    WHERE n.nspname = 'public'
                      AND e.extname IN ('pg_trgm', 'pg_bigm', 'vector')
                LOOP
                    EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', v_fn.sig);
                    EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM $readerRole', v_fn.sig);
                    IF v_has_auditor THEN
                        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM $auditorRole', v_fn.sig);
                    END IF;
                    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO $writerRole', v_fn.sig);
                END LOOP;

                -- Ensure PUBLIC and $auditorRole hold zero privileges on protected module schemas if installed.
                FOR v_schema IN
                    SELECT nspname FROM pg_namespace
                    WHERE nspname IN ('core_memory', 'brain', 'l1_acct', 'approval_desk', 'gateway', 'onboarding')
                LOOP
                    EXECUTE format('REVOKE ALL ON SCHEMA %I FROM PUBLIC', v_schema);
                    EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM PUBLIC', v_schema);
                    EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA %I FROM PUBLIC', v_schema);
                    EXECUTE format('REVOKE ALL ON ALL FUNCTIONS IN SCHEMA %I FROM PUBLIC', v_schema);
                    IF v_has_auditor THEN
                        EXECUTE format('REVOKE ALL ON SCHEMA %I FROM $auditorRole', v_schema);
                        EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM $auditorRole', v_schema);
                        EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA %I FROM $auditorRole', v_schema);
                        EXECUTE format('REVOKE ALL ON ALL FUNCTIONS IN SCHEMA %I FROM $auditorRole', v_schema);
                    END IF;
                END LOOP;

                IF v_has_auditor THEN
                    REVOKE ALL ON SCHEMA public, t3, pii_vault FROM $auditorRole;
                    REVOKE ALL ON ALL TABLES IN SCHEMA public, t3, pii_vault FROM $auditorRole;
                    REVOKE ALL ON ALL SEQUENCES IN SCHEMA public, t3, pii_vault FROM $auditorRole;
                    REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public, t3, pii_vault FROM $auditorRole;
                    IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'audit_ro') THEN
                        REVOKE ALL ON SCHEMA audit_ro FROM PUBLIC;
                        REVOKE ALL ON ALL TABLES IN SCHEMA audit_ro FROM PUBLIC;
                        REVOKE ALL ON SCHEMA audit_ro FROM $readerRole;
                        REVOKE ALL ON ALL TABLES IN SCHEMA audit_ro FROM $readerRole;
                        GRANT USAGE ON SCHEMA audit_ro TO $auditorRole;
                        REVOKE CREATE ON SCHEMA audit_ro FROM $auditorRole;
                        GRANT SELECT ON ALL TABLES IN SCHEMA audit_ro TO $auditorRole;
                    END IF;
                END IF;

                -- Uniform database TEMP & advisory-lock lockdown across all boot orders.
                EXECUTE format('REVOKE TEMP ON DATABASE %I FROM PUBLIC', v_db);
                IF v_has_auditor THEN
                    EXECUTE format('REVOKE TEMP ON DATABASE %I FROM $auditorRole', v_db);
                END IF;
                EXECUTE format('GRANT TEMP ON DATABASE %I TO $writerRole', v_db);
                EXECUTE format('GRANT TEMP ON DATABASE %I TO $readerRole', v_db);

                FOR v_fn IN
                    SELECT p.oid::regprocedure AS sig
                    FROM pg_proc p
                    JOIN pg_namespace n ON n.oid = p.pronamespace
                    WHERE n.nspname = 'pg_catalog'
                      AND p.proname LIKE 'pg_%advisory_%lock%'
                LOOP
                    EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', v_fn.sig);
                    EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM $readerRole', v_fn.sig);
                    IF v_has_auditor THEN
                        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM $auditorRole', v_fn.sig);
                    END IF;
                    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO $writerRole', v_fn.sig);
                END LOOP;

                -- 5. SafeModuleTxExecutor DB-layer least-privilege sandbox roles (NOLOGIN NOINHERIT;
                --    l0_core_writer holds SET-only membership via SET LOCAL ROLE inside SAVEPOINT).
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'l0_module_readonly') THEN
                    CREATE ROLE l0_module_readonly NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
                END IF;
                EXECUTE 'GRANT l0_module_readonly TO $writerRole WITH INHERIT FALSE, SET TRUE';
                REVOKE ALL ON SCHEMA public, t3, pii_vault FROM l0_module_readonly;
                REVOKE ALL ON ALL TABLES IN SCHEMA public, t3, pii_vault FROM l0_module_readonly;
                REVOKE ALL ON ALL SEQUENCES IN SCHEMA public, t3, pii_vault FROM l0_module_readonly;
                REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public, t3, pii_vault FROM l0_module_readonly;
                IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'audit_ro') THEN
                    REVOKE ALL ON SCHEMA audit_ro FROM l0_module_readonly;
                    REVOKE ALL ON ALL TABLES IN SCHEMA audit_ro FROM l0_module_readonly;
                END IF;
                EXECUTE format('REVOKE TEMP ON DATABASE %I FROM l0_module_readonly', v_db);
                GRANT USAGE ON SCHEMA public, t3 TO l0_module_readonly;
                GRANT SELECT ON ALL TABLES IN SCHEMA public TO l0_module_readonly;
                GRANT SELECT ON ALL TABLES IN SCHEMA t3 TO l0_module_readonly;
                IF to_regprocedure('public.fn_period_partitions_provisioned(text)') IS NOT NULL THEN
                    GRANT EXECUTE ON FUNCTION public.fn_period_partitions_provisioned(TEXT) TO l0_module_readonly;
                END IF;
                FOR v_schema IN
                    SELECT nspname FROM pg_namespace
                    WHERE nspname IN ('core_memory', 'brain', 'l1_acct', 'approval_desk', 'gateway', 'onboarding')
                LOOP
                    EXECUTE format('REVOKE ALL ON SCHEMA %I FROM l0_module_readonly', v_schema);
                    EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM l0_module_readonly', v_schema);
                    EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA %I FROM l0_module_readonly', v_schema);
                    EXECUTE format('REVOKE ALL ON ALL FUNCTIONS IN SCHEMA %I FROM l0_module_readonly', v_schema);
                    EXECUTE format('GRANT USAGE ON SCHEMA %I TO l0_module_readonly', v_schema);
                    EXECUTE format('GRANT SELECT ON ALL TABLES IN SCHEMA %I TO l0_module_readonly', v_schema);
                END LOOP;

                FOR v_schema IN
                    SELECT nspname FROM pg_namespace
                    WHERE nspname IN ('core_memory', 'brain', 'l1_acct', 'approval_desk', 'gateway', 'onboarding')
                LOOP
                    DECLARE
                        v_mod_role TEXT := 'l0_mod_writer_' || v_schema;
                        v_other TEXT;
                    BEGIN
                        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_mod_role) THEN
                            EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT', v_mod_role);
                        END IF;
                        EXECUTE format('GRANT %I TO $writerRole WITH INHERIT FALSE, SET TRUE', v_mod_role);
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
                        IF to_regprocedure('public.fn_t1_temporal_guard()') IS NOT NULL THEN
                            EXECUTE format('GRANT EXECUTE ON FUNCTION public.fn_t1_temporal_guard() TO %I', v_mod_role);
                        END IF;
                        FOR v_other IN
                            SELECT nspname FROM pg_namespace
                            WHERE nspname IN ('core_memory', 'brain', 'l1_acct', 'approval_desk', 'gateway', 'onboarding')
                        LOOP
                            EXECUTE format('REVOKE ALL ON SCHEMA %I FROM %I', v_other, v_mod_role);
                            EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM %I', v_other, v_mod_role);
                            EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA %I FROM %I', v_other, v_mod_role);
                            EXECUTE format('REVOKE ALL ON ALL FUNCTIONS IN SCHEMA %I FROM %I', v_other, v_mod_role);
                            EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', v_other, v_mod_role);
                            EXECUTE format('GRANT SELECT ON ALL TABLES IN SCHEMA %I TO %I', v_other, v_mod_role);
                        END LOOP;
                        EXECUTE format('GRANT INSERT, UPDATE ON ALL TABLES IN SCHEMA %I TO %I', v_schema, v_mod_role);
                        EXECUTE format('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA %I TO %I', v_schema, v_mod_role);
                        EXECUTE format('GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA %I TO %I', v_schema, v_mod_role);
                        IF v_schema = 'brain' THEN
                            GRANT DELETE ON ALL TABLES IN SCHEMA brain TO l0_mod_writer_brain;
                        END IF;
                    END;
                END LOOP;

                -- 6. DB-layer pg_catalog dynamic-SQL / GUC / large-object / side-effect lockdown:
                --    Eliminate set_config, *_to_xml*, dynamic ts_stat/ts_rewrite, lo_*/loread/lowrite,
                --    pg_notify, pg_sleep*, advisory locks, and sequence writes from PUBLIC & sandbox roles.
                REVOKE EXECUTE ON FUNCTION pg_catalog.set_config(text, text, boolean) FROM PUBLIC, l0_module_readonly;
                IF v_has_auditor THEN
                    EXECUTE 'REVOKE EXECUTE ON FUNCTION pg_catalog.set_config(text, text, boolean) FROM $auditorRole';
                END IF;
                FOR v_schema IN
                    SELECT nspname FROM pg_namespace
                    WHERE nspname IN ('core_memory', 'brain', 'l1_acct', 'approval_desk', 'gateway', 'onboarding')
                LOOP
                    EXECUTE format('REVOKE EXECUTE ON FUNCTION pg_catalog.set_config(text, text, boolean) FROM %I', 'l0_mod_writer_' || v_schema);
                END LOOP;
                GRANT EXECUTE ON FUNCTION pg_catalog.set_config(text, text, boolean) TO $writerRole, $readerRole;

                FOR v_fn IN
                    SELECT 'pg_catalog.' || p.oid::regprocedure::text AS sig
                    FROM pg_proc p
                    JOIN pg_namespace n ON n.oid = p.pronamespace
                    WHERE n.nspname = 'pg_catalog'
                      AND (
                          p.proname LIKE '%_to_xml%'
                          OR p.proname LIKE 'lo\_%' ESCAPE '\'
                          OR p.proname IN (
                              'loread', 'lowrite', 'pg_notify',
                              'pg_sleep', 'pg_sleep_for', 'pg_sleep_until',
                              'pg_cancel_backend', 'pg_terminate_backend',
                              'pg_export_snapshot', 'pg_logical_emit_message',
                              'pg_import_system_collations'
                          )
                          OR (p.proname IN ('ts_stat', 'ts_rewrite') AND p.provolatile = 'v')
                      )
                LOOP
                    EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC, l0_module_readonly, $readerRole', v_fn.sig);
                    IF v_has_auditor THEN
                        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM $auditorRole', v_fn.sig);
                    END IF;
                    FOR v_schema IN
                        SELECT nspname FROM pg_namespace
                        WHERE nspname IN ('core_memory', 'brain', 'l1_acct', 'approval_desk', 'gateway', 'onboarding')
                    LOOP
                        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM %I', v_fn.sig, 'l0_mod_writer_' || v_schema);
                    END LOOP;
                END LOOP;

                FOR v_fn IN
                    SELECT 'pg_catalog.' || p.oid::regprocedure::text AS sig
                    FROM pg_proc p
                    JOIN pg_namespace n ON n.oid = p.pronamespace
                    WHERE n.nspname = 'pg_catalog'
                      AND (p.proname LIKE 'pg_advisory\_%' ESCAPE '\' OR p.proname LIKE 'pg_try_advisory\_%' ESCAPE '\')
                LOOP
                    EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC, l0_module_readonly, $readerRole', v_fn.sig);
                    IF v_has_auditor THEN
                        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM $auditorRole', v_fn.sig);
                    END IF;
                    FOR v_schema IN
                        SELECT nspname FROM pg_namespace
                        WHERE nspname IN ('core_memory', 'brain', 'l1_acct', 'approval_desk', 'gateway', 'onboarding')
                    LOOP
                        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM %I', v_fn.sig, 'l0_mod_writer_' || v_schema);
                    END LOOP;
                    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO $writerRole', v_fn.sig);
                END LOOP;

                FOR v_fn IN
                    SELECT 'pg_catalog.' || p.oid::regprocedure::text AS sig
                    FROM pg_proc p
                    JOIN pg_namespace n ON n.oid = p.pronamespace
                    WHERE n.nspname = 'pg_catalog'
                      AND p.proname IN ('setval', 'nextval')
                LOOP
                    EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC, l0_module_readonly, $readerRole', v_fn.sig);
                    IF v_has_auditor THEN
                        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM $auditorRole', v_fn.sig);
                    END IF;
                    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO $writerRole', v_fn.sig);
                    FOR v_schema IN
                        SELECT nspname FROM pg_namespace
                        WHERE nspname IN ('core_memory', 'brain', 'l1_acct', 'approval_desk', 'gateway', 'onboarding')
                    LOOP
                        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I', v_fn.sig, 'l0_mod_writer_' || v_schema);
                    END LOOP;
                END LOOP;
            END
            ${'$'}${'$'};
            """.trimIndent(),
        )
    }

    /**
     * Out-of-band rolling partition pre-provisioner (Spec 4A v5.2 §2.3).
     * Runs strictly as admin outside commit transactions with bounded lock_timeout = 2s.
     */
    fun preProvisionPeriods(cfg: PgConfig, periods: Collection<PeriodId>) {
        val sorted = periods.map { it.value }.distinct().sorted()
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            for (p in sorted) {
                adminConn.prepareStatement("SELECT fn_ensure_period_partitions(?)").use { ps ->
                    ps.setString(1, p)
                    ps.execute()
                }
            }
            adminConn.createStatement().use { st ->
                enforcePostExtensionPrivilegeLockdown(st, cfg)
            }
            adminConn.commit()
        }
    }

    fun countBaseTables(pool: HikariDataSource): Map<String, Int> {
        val counts = linkedMapOf<String, Int>()
        val sql = """
            SELECT n.nspname AS schema_name, COUNT(*) AS base_tables
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname IN ('public', 't3', 'pii_vault')
              AND c.relkind IN ('r', 'p')
              AND NOT c.relispartition
            GROUP BY n.nspname
            ORDER BY n.nspname
        """.trimIndent()
        pool.connection.use { conn ->
            conn.prepareStatement(sql).use { ps ->
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        counts[rs.getString("schema_name")] = rs.getInt("base_tables")
                    }
                }
            }
        }
        return counts
    }

    fun listBaseTables(pool: HikariDataSource): Set<String> {
        val tables = linkedSetOf<String>()
        val sql = """
            SELECT n.nspname || '.' || c.relname AS fq
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname IN ('public', 't3', 'pii_vault')
              AND c.relkind IN ('r', 'p')
              AND NOT c.relispartition
            ORDER BY 1
        """.trimIndent()
        pool.connection.use { conn ->
            conn.prepareStatement(sql).use { ps ->
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        tables.add(rs.getString("fq"))
                    }
                }
            }
        }
        return tables
    }
}
