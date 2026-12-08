package kr.ai.os.approval

import kr.ai.os.core.DatabasePool
import kr.ai.os.core.PgConfig
import java.sql.DriverManager

/**
 * Wave-2 `:approval-desk` module entry point and additive PostgreSQL 18 schema bootstrapper.
 */
object ApprovalDeskModule {
    const val MODULE_ID: String = ":approval-desk"
    const val SCHEMA_NAME: String = "approval_desk"

    val M4_SCOREBOARD_VIEWS: List<String> = listOf(
        "approval_desk.v_m4_realized_margin_cash_timeline",
        "approval_desk.v_m4_pending_pumeui_and_ignored_queue",
        "approval_desk.v_m4_object_reversal_edit_rates",
        "approval_desk.v_m4_comm398_pending_queue",
        "approval_desk.v_m4_a04_module_rung_status",
    )
}

object ApprovalDeskSchemaBootstrap {
    private fun loadDdl(): String = requireNotNull(
        ApprovalDeskSchemaBootstrap::class.java.getResourceAsStream("/sql/schema_approval_v1.sql"),
    ) { "Missing /sql/schema_approval_v1.sql resource" }.bufferedReader().readText()

    /**
     * Applies additive `:approval-desk` DDL (`approval_desk` schema) idempotently without mutating `:core-layer0`.
     * Enforces least-privilege role separation: `l0_pack_reader` gets SELECT strictly on the 5 M4 CFO views.
     */
    fun bootstrap(cfg: PgConfig, resetApprovalSchema: Boolean = false) {
        DatabasePool.assertSchemaResetAllowed(cfg, resetApprovalSchema)
        val ddl = loadDdl()
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            adminConn.createStatement().use { st ->
                if (resetApprovalSchema) {
                    st.execute("DROP SCHEMA IF EXISTS approval_desk CASCADE")
                }
                st.execute(ddl)
                applyLeastPrivilegeGrants(st, cfg)
                DatabasePool.enforcePostExtensionPrivilegeLockdown(st, cfg)
            }
            adminConn.commit()
        }
    }

    private fun applyLeastPrivilegeGrants(st: java.sql.Statement, cfg: PgConfig) {
        st.execute("REVOKE ALL ON SCHEMA approval_desk FROM PUBLIC")
        st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA approval_desk FROM PUBLIC")

        st.execute("REVOKE ALL ON SCHEMA approval_desk FROM ${cfg.writerRole}")
        st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA approval_desk FROM ${cfg.writerRole}")
        st.execute("GRANT USAGE ON SCHEMA approval_desk TO ${cfg.writerRole}")
        st.execute("GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA approval_desk TO ${cfg.writerRole}")
        st.execute("GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA approval_desk TO ${cfg.writerRole}")

        st.execute("REVOKE ALL ON SCHEMA approval_desk FROM ${cfg.readerRole}")
        st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA approval_desk FROM ${cfg.readerRole}")
        st.execute("GRANT USAGE ON SCHEMA approval_desk TO ${cfg.readerRole}")
        for (view in ApprovalDeskModule.M4_SCOREBOARD_VIEWS) {
            st.execute("GRANT SELECT ON $view TO ${cfg.readerRole}")
        }
    }
}
