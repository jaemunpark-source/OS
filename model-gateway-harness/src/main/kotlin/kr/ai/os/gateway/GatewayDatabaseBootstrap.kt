package kr.ai.os.gateway

import kr.ai.os.core.DatabasePool
import kr.ai.os.core.PgConfig
import java.sql.DriverManager

object GatewayDatabaseBootstrap {
    private fun loadGatewayDdl(): String = requireNotNull(
        GatewayDatabaseBootstrap::class.java.getResourceAsStream("/sql/schema_gateway_v1.sql"),
    ) { "Missing /sql/schema_gateway_v1.sql resource" }.bufferedReader().readText()

    /**
     * Applies additive `:model-gateway-harness` DDL inside the dedicated `gateway` schema idempotently
     * without touching any `:core-layer0` table or `schema_v52.sql` object.
     */
    fun bootstrapGatewaySchema(cfg: PgConfig, resetGatewaySchema: Boolean = false) {
        val ddl = loadGatewayDdl()
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            adminConn.createStatement().use { st ->
                if (resetGatewaySchema) {
                    st.execute("DROP SCHEMA IF EXISTS gateway CASCADE")
                }
                st.execute(ddl)
                applyLeastPrivilegeGrants(st, cfg)
            }
            adminConn.commit()
        }
    }

    private fun applyLeastPrivilegeGrants(st: java.sql.Statement, cfg: PgConfig) {
        st.execute("REVOKE ALL ON SCHEMA gateway FROM PUBLIC")
        st.execute("REVOKE ALL ON SCHEMA gateway FROM ${cfg.readerRole}")
        st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA gateway FROM ${cfg.readerRole}")
        st.execute("REVOKE ALL ON ALL FUNCTIONS IN SCHEMA gateway FROM PUBLIC, ${cfg.readerRole}")

        st.execute("REVOKE ALL ON SCHEMA gateway FROM ${cfg.writerRole}")
        st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA gateway FROM ${cfg.writerRole}")
        st.execute("GRANT USAGE ON SCHEMA gateway TO ${cfg.writerRole}")

        // Zero DELETE privileges on any gateway table; append-only tables get strictly SELECT + INSERT.
        val appendOnlyTables = listOf(
            "gateway.model_emergency_recall",
            "gateway.eval_gate_receipt",
            "gateway.daily_compute_spend",
            "gateway.box1_enclave_trace",
            "gateway.box1_triage_access_audit",
            "gateway.box2_store3_export_log",
            "gateway.room2_airlock_crossing",
            "gateway.security_alert_log",
        )
        for (table in appendOnlyTables) {
            st.execute("GRANT SELECT, INSERT ON $table TO ${cfg.writerRole}")
        }

        val stateTables = listOf(
            "gateway.model_version_pin",
            "gateway.gateway_entity_policy",
            "gateway.run_circuit_breaker_state",
            "gateway.daily_compute_reservation",
            "gateway.box1_triage_grant",
            "gateway.enclave_freeze_state",
        )
        for (table in stateTables) {
            st.execute("GRANT SELECT, INSERT, UPDATE ON $table TO ${cfg.writerRole}")
        }
        DatabasePool.enforcePostExtensionPrivilegeLockdown(st, cfg)
    }
}
