package kr.ai.os.memory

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
        st.execute("REVOKE ALL ON SCHEMA core_memory, brain FROM ${cfg.readerRole}")
        st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA core_memory, brain FROM ${cfg.readerRole}")

        st.execute("REVOKE ALL ON SCHEMA core_memory, brain FROM ${cfg.writerRole}")
        st.execute("GRANT USAGE ON SCHEMA core_memory, brain TO ${cfg.writerRole}")
        st.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA core_memory, brain TO ${cfg.writerRole}")
        st.execute(
            """
            DO ${'$'}${'$'}
            DECLARE
                v_fn RECORD;
            BEGIN
                FOR v_fn IN
                    SELECT p.oid::regprocedure AS sig
                    FROM pg_proc p
                    JOIN pg_namespace n ON n.oid = p.pronamespace
                    JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass AND d.refclassid = 'pg_extension'::regclass
                    JOIN pg_extension e ON e.oid = d.refobjid
                    WHERE n.nspname = 'public'
                      AND e.extname = 'pg_trgm'
                LOOP
                    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO ${cfg.writerRole}', v_fn.sig);
                END LOOP;
            END
            ${'$'}${'$'};
            """.trimIndent(),
        )
    }
}
