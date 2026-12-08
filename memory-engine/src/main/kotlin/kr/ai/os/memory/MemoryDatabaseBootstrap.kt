package kr.ai.os.memory

import kr.ai.os.core.DatabasePool
import kr.ai.os.core.PgConfig
import java.sql.DriverManager

object MemoryDatabaseBootstrap {
    private fun loadMemoryDdl(): String = requireNotNull(
        MemoryDatabaseBootstrap::class.java.getResourceAsStream("/sql/schema_memory_v1.sql"),
    ) { "Missing /sql/schema_memory_v1.sql resource" }.bufferedReader().readText()

    /**
     * Applies additive `:memory-engine` DDL (`core_memory` Band-1 + `brain` Band-2) idempotently
     * without mutating any `:core-layer0` table or `schema_v52.sql` object.
     */
    fun bootstrapMemorySchema(cfg: PgConfig, resetMemorySchemas: Boolean = false) {
        val ddl = loadMemoryDdl()
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            adminConn.createStatement().use { st ->
                if (resetMemorySchemas) {
                    st.execute("DROP SCHEMA IF EXISTS brain, core_memory CASCADE")
                }
                st.execute(ddl)
                applyLeastPrivilegeGrants(st, cfg)
            }
            adminConn.commit()
        }
    }

    /**
     * Drops rebuildable Band-2 `brain` projection schema via CASCADE to prove zero Band-1 dependency and 100% rebuildability.
     */
    fun dropBrainSchemaCascade(cfg: PgConfig) {
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            adminConn.createStatement().use { st ->
                st.execute("DROP SCHEMA IF EXISTS brain CASCADE")
            }
            adminConn.commit()
        }
    }

    private fun applyLeastPrivilegeGrants(st: java.sql.Statement, cfg: PgConfig) {
        st.execute("REVOKE ALL ON SCHEMA core_memory, brain FROM PUBLIC")
        st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA core_memory, brain FROM PUBLIC")
        st.execute("REVOKE ALL ON SCHEMA core_memory, brain FROM ${cfg.readerRole}")
        st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA core_memory, brain FROM ${cfg.readerRole}")

        st.execute("REVOKE ALL ON SCHEMA core_memory, brain FROM ${cfg.writerRole}")
        st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA core_memory, brain FROM ${cfg.writerRole}")
        st.execute("GRANT USAGE ON SCHEMA core_memory, brain TO ${cfg.writerRole}")
        // Band-1 `core_memory` is append-only / temporal-closing (ZERO DELETE); rebuildable Band-2 `brain` retains DELETE for incremental refresh.
        st.execute("GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA core_memory TO ${cfg.writerRole}")
        st.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA brain TO ${cfg.writerRole}")
        DatabasePool.enforcePostExtensionPrivilegeLockdown(st, cfg)
        lockMemoryExtensionFunctions(st, cfg)
    }

    /**
     * Re-applies least-privilege `vector` and `pg_bigm` extension function grants strictly to `writerRole`
     * (revoked from `PUBLIC`, `readerRole`, and `l0_auditor_readonly`) after downstream schema migrations.
     */
    fun reapplyMemoryExtensionLockdown(cfg: PgConfig) {
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            adminConn.createStatement().use { st ->
                lockMemoryExtensionFunctions(st, cfg)
            }
            adminConn.commit()
        }
    }

    private fun lockMemoryExtensionFunctions(st: java.sql.Statement, cfg: PgConfig) {
        st.execute(
            """
            DO ${'$'}${'$'}
            DECLARE
                v_fn RECORD;
                v_has_auditor BOOLEAN := EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'l0_auditor_readonly');
                v_has_brain_writer BOOLEAN := EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'l0_mod_writer_brain');
                v_has_mod_readonly BOOLEAN := EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'l0_module_readonly');
            BEGIN
                FOR v_fn IN
                    SELECT p.oid::regprocedure AS sig, e.extname AS extname, p.proname AS proname
                    FROM pg_proc p
                    JOIN pg_namespace n ON n.oid = p.pronamespace
                    JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass AND d.refclassid = 'pg_extension'::regclass
                    JOIN pg_extension e ON e.oid = d.refobjid
                    WHERE n.nspname = 'public'
                      AND e.extname IN ('vector', 'pg_bigm', 'pg_trgm')
                LOOP
                    EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', v_fn.sig);
                    EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM ${cfg.readerRole}', v_fn.sig);
                    IF v_has_auditor THEN
                        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM l0_auditor_readonly', v_fn.sig);
                    END IF;
                    IF v_has_mod_readonly THEN
                        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM l0_module_readonly', v_fn.sig);
                    END IF;
                    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO ${cfg.writerRole}', v_fn.sig);
                    IF v_has_brain_writer THEN
                        IF v_fn.extname IN ('vector', 'pg_bigm') AND v_fn.proname <> 'pg_gin_pending_stats' THEN
                            EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO l0_mod_writer_brain', v_fn.sig);
                        ELSE
                            EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM l0_mod_writer_brain', v_fn.sig);
                        END IF;
                    END IF;
                END LOOP;
            END
            ${'$'}${'$'};
            """.trimIndent(),
        )
    }
}
