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
    val APPEND_ONLY_TABLES: List<String> = listOf(
        "approval_desk.lane_5a_simulation_log",
        "approval_desk.bt03_diff_review_log",
        "approval_desk.crutch_settled_outcome",
        "approval_desk.crutch_outcome_reversal_obs",
        "approval_desk.crutch_blind_check",
        "approval_desk.a04_fallback_log",
        "approval_desk.a04_replay_certificate",
        "approval_desk.object_intervention_log",
        "approval_desk.splitting_spend_ledger",
        "approval_desk.sso_assertion_replay_guard",
        "approval_desk.recovery_quorum_vote",
        "approval_desk.r2d_unwind_packet",
        "approval_desk.r2d_reversed_noncash_alloc",
        "approval_desk.r2d_bank_recall_alert",
        "approval_desk.ignored_card_dedup_key",
        "approval_desk.board_398_vote",
        "approval_desk.m4_cfo_read_grant",
    )

    val MUTABLE_GUARDED_TABLES: List<String> = listOf(
        "approval_desk.lane_5b_rollout_gate",
        "approval_desk.seat_digest_preference",
        "approval_desk.aggregate_card_load_daily",
        "approval_desk.execution_plan",
        "approval_desk.entity_shadow_policy",
        "approval_desk.entity_splitting_cap_policy",
        "approval_desk.entity_coa_classification",
        "approval_desk.related_party_registry",
        "approval_desk.board_398_resolution",
        "approval_desk.t1_webauthn_passkey",
        "approval_desk.webauthn_enrollment_challenge",
        "approval_desk.entity_sso_config",
        "approval_desk.recovery_quorum_request",
    )

    val STATIC_CATALOG_TABLES: List<String> = listOf(
        "approval_desk.a04_module_catalog",
        "approval_desk.pack_coa_classification",
    )
}

object ApprovalDeskSchemaBootstrap {
    private const val MODULE_WRITER_ROLE = "l0_mod_writer_approval_desk"

    private fun loadDdl(): String = requireNotNull(
        ApprovalDeskSchemaBootstrap::class.java.getResourceAsStream("/sql/schema_approval_v1.sql"),
    ) { "Missing /sql/schema_approval_v1.sql resource" }.bufferedReader().readText()

    /**
     * Applies additive `:approval-desk` DDL (`approval_desk` schema) idempotently without mutating `:core-layer0`.
     * Enforces least-privilege role separation:
     * - Shared `l0_pack_reader` gets ZERO access to `approval_desk` base tables; read-only `SELECT` on the 5 M4 views is
     *   gated server-side by `approval_desk.fn_m4_verified_cfo_entity()`, which requires a live verified CFO read grant and
     *   active CFO seat holding (returning strictly 0 rows when unverified; CG4-AD-B09, G3-m05).
     * - Writer roles get `SELECT, INSERT` ONLY on append-only tables and narrow trigger-guarded `UPDATE` on mutable tables (CG4-AD-B10).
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
                // Run core extension lockdown BEFORE narrow module grants so broad module-writer UPDATE grants are tightened.
                DatabasePool.enforcePostExtensionPrivilegeLockdown(st, cfg)
                applyLeastPrivilegeGrants(st, cfg)
            }
            adminConn.commit()
        }
    }

    /**
     * Re-applies least-privilege append-only grants on `approval_desk` (e.g., after `DatabasePool.preProvisionPeriods`
     * invokes `enforcePostExtensionPrivilegeLockdown`) without modifying `:core-layer0` (G2-m04).
     */
    fun reapplyLeastPrivilegeGrants(cfg: PgConfig) {
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            adminConn.createStatement().use { st ->
                applyLeastPrivilegeGrants(st, cfg)
            }
            adminConn.commit()
        }
    }

    /**
     * Atomically pre-provisions core periods, executes core post-extension privilege lockdown, and re-applies narrow
     * `approval_desk` grants within a single PostgreSQL transaction under `pg_advisory_xact_lock`, preventing any
     * concurrent privilege-widening gap or partial-commit exposure without modifying `:core-layer0`.
     */
    fun preProvisionPeriodsAndReapplyGrants(cfg: PgConfig, periods: List<kr.ai.os.core.PeriodId>) {
        val sorted = periods.map { it.value }.distinct().sorted()
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            try {
                adminConn.prepareStatement("SELECT pg_advisory_xact_lock(hashtext('approval_desk_grant_lockdown'))").use { ps ->
                    ps.executeQuery().close()
                }
                for (p in sorted) {
                    adminConn.prepareStatement("SELECT fn_ensure_period_partitions(?)").use { ps ->
                        ps.setString(1, p)
                        ps.execute()
                    }
                }
                adminConn.createStatement().use { st ->
                    DatabasePool.enforcePostExtensionPrivilegeLockdown(st, cfg)
                    applyLeastPrivilegeGrants(st, cfg)
                }
                adminConn.commit()
            } catch (e: Throwable) {
                runCatching { adminConn.rollback() }.onFailure { e.addSuppressed(it) }
                throw e
            }
        }
    }

    private fun roleExists(st: java.sql.Statement, roleName: String): Boolean {
        st.executeQuery("SELECT 1 FROM pg_roles WHERE rolname = '${roleName.replace("'", "''")}'").use { rs ->
            return rs.next()
        }
    }

    private fun applyNarrowWriterGrants(st: java.sql.Statement, roleName: String, allowCatalogSeed: Boolean) {
        st.execute("REVOKE ALL ON SCHEMA approval_desk FROM $roleName")
        st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA approval_desk FROM $roleName")
        st.execute("REVOKE ALL ON ALL FUNCTIONS IN SCHEMA approval_desk FROM $roleName")
        st.execute("GRANT USAGE ON SCHEMA approval_desk TO $roleName")
        st.execute("GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA approval_desk TO $roleName")
        for (tbl in ApprovalDeskModule.APPEND_ONLY_TABLES) {
            st.execute("GRANT SELECT, INSERT ON TABLE $tbl TO $roleName")
        }
        for (tbl in ApprovalDeskModule.MUTABLE_GUARDED_TABLES) {
            st.execute("GRANT SELECT, INSERT, UPDATE ON TABLE $tbl TO $roleName")
        }
        for (tbl in ApprovalDeskModule.STATIC_CATALOG_TABLES) {
            if (allowCatalogSeed) {
                st.execute("GRANT SELECT, INSERT, UPDATE ON TABLE $tbl TO $roleName")
            } else {
                st.execute("GRANT SELECT ON TABLE $tbl TO $roleName")
            }
        }
        for (view in ApprovalDeskModule.M4_SCOREBOARD_VIEWS) {
            st.execute("GRANT SELECT ON $view TO $roleName")
        }
    }

    private fun applyLeastPrivilegeGrants(st: java.sql.Statement, cfg: PgConfig) {
        st.execute("REVOKE ALL ON SCHEMA approval_desk FROM PUBLIC")
        st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA approval_desk FROM PUBLIC")
        st.execute("REVOKE ALL ON ALL FUNCTIONS IN SCHEMA approval_desk FROM PUBLIC")

        // CG4-AD-B09: Shared l0_pack_reader has ZERO table grants in approval_desk; M4 views enforce DB-side
        // verified CFO token + live active seat holding via approval_desk.fn_m4_verified_cfo_entity() (0 rows if unverified).
        st.execute("REVOKE ALL ON SCHEMA approval_desk FROM ${cfg.readerRole}")
        st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA approval_desk FROM ${cfg.readerRole}")
        st.execute("REVOKE ALL ON ALL FUNCTIONS IN SCHEMA approval_desk FROM ${cfg.readerRole}")
        st.execute("GRANT USAGE ON SCHEMA approval_desk TO ${cfg.readerRole}")
        st.execute("GRANT EXECUTE ON FUNCTION approval_desk.fn_m4_verified_cfo_entity() TO ${cfg.readerRole}")
        for (view in ApprovalDeskModule.M4_SCOREBOARD_VIEWS) {
            st.execute("GRANT SELECT ON $view TO ${cfg.readerRole}")
        }

        applyNarrowWriterGrants(st, cfg.writerRole, allowCatalogSeed = true)
        if (roleExists(st, MODULE_WRITER_ROLE) && MODULE_WRITER_ROLE != cfg.writerRole) {
            applyNarrowWriterGrants(st, MODULE_WRITER_ROLE, allowCatalogSeed = false)
        }
    }
}
