package kr.ai.os.cpa

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.PgConfig
import java.sql.Connection
import java.sql.DriverManager

data class CpaAuditorPgConfig(
    val base: PgConfig = PgConfig(),
    val auditorRole: String = "l0_auditor_readonly",
    val auditorPassword: String = System.getenv("OS_PG_AUDITOR_PASSWORD") ?: "l0_auditor_readonly_local_pw",
)

object CpaAuditSchemaBootstrap {
    private const val CANONICAL_AUDITOR_ROLE: String = "l0_auditor_readonly"
    private val SCOPED_AUDITOR_ROLE_REGEX = Regex("^l0_auditor_[a-z0-9_]{1,48}$")

    fun applyMigration(cfg: CpaAuditorPgConfig = CpaAuditorPgConfig()) {
        if (cfg.auditorRole != CANONICAL_AUDITOR_ROLE) {
            throw CpaVerifierError("ERR_INVALID_AUDITOR_ROLE", "Auditor role must be canonical '$CANONICAL_AUDITOR_ROLE', got '${cfg.auditorRole}'")
        }
        val ddl = requireNotNull(
            CpaAuditSchemaBootstrap::class.java.getResourceAsStream("/sql/schema_cpa_v1.sql"),
        ) { "Missing /sql/schema_cpa_v1.sql resource" }.bufferedReader().readText()

        DriverManager.getConnection(cfg.base.jdbcUrl(), cfg.base.superUser, cfg.base.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            try {
                adminConn.createStatement().use { st ->
                    st.execute(ddl)
                    val escapedPw = cfg.auditorPassword.replace("'", "''")
                    st.execute("ALTER ROLE ${cfg.auditorRole} LOGIN PASSWORD '$escapedPw'")
                    DatabasePool.enforcePostExtensionPrivilegeLockdown(st, cfg.base)
                    // Re-lock admin-only grant table and trusted SECURITY DEFINER setter after DatabasePool lockdown.
                    st.execute("REVOKE ALL ON TABLE audit_ro.auditor_entity_grant FROM PUBLIC, ${cfg.auditorRole}, ${cfg.base.writerRole}, ${cfg.base.readerRole}")
                    st.execute("REVOKE ALL ON FUNCTION audit_ro.fn_set_auditor_entity_context(TEXT) FROM PUBLIC, ${cfg.base.writerRole}, ${cfg.base.readerRole}")
                    st.execute("GRANT EXECUTE ON FUNCTION audit_ro.fn_set_auditor_entity_context(TEXT) TO ${cfg.auditorRole}")
                }
                adminConn.commit()
            } catch (e: Throwable) {
                runCatching { adminConn.rollback() }
                throw e
            }
        }
    }

    fun grantAuditorEntityAccess(
        cfg: CpaAuditorPgConfig,
        entityId: EntityId,
        roleName: String = cfg.auditorRole,
    ) {
        validateAuditorRoleName(roleName)
        DriverManager.getConnection(cfg.base.jdbcUrl(), cfg.base.superUser, cfg.base.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            try {
                adminConn.prepareStatement(
                    """
                    INSERT INTO audit_ro.auditor_entity_grant (role_name, entity_id, active, granted_at_utc, revoked_at_utc)
                    VALUES (?, ?, TRUE, now(), NULL)
                    ON CONFLICT (role_name, entity_id)
                    DO UPDATE SET active = TRUE, granted_at_utc = now(), revoked_at_utc = NULL
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, roleName)
                    ps.setString(2, entityId.value)
                    ps.executeUpdate()
                }
                adminConn.commit()
            } catch (e: Throwable) {
                runCatching { adminConn.rollback() }
                throw e
            }
        }
    }

    fun revokeAuditorEntityAccess(
        cfg: CpaAuditorPgConfig,
        entityId: EntityId,
        roleName: String = cfg.auditorRole,
    ) {
        validateAuditorRoleName(roleName)
        DriverManager.getConnection(cfg.base.jdbcUrl(), cfg.base.superUser, cfg.base.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            try {
                adminConn.prepareStatement(
                    """
                    UPDATE audit_ro.auditor_entity_grant
                    SET active = FALSE, revoked_at_utc = now()
                    WHERE role_name = ? AND entity_id = ?
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, roleName)
                    ps.setString(2, entityId.value)
                    ps.executeUpdate()
                }
                adminConn.commit()
            } catch (e: Throwable) {
                runCatching { adminConn.rollback() }
                throw e
            }
        }
    }

    fun provisionScopedAuditorRole(
        cfg: CpaAuditorPgConfig,
        roleName: String,
        password: String,
        grantedEntities: Collection<EntityId>,
    ): CpaAuditorPgConfig {
        validateAuditorRoleName(roleName)
        if (roleName == CANONICAL_AUDITOR_ROLE) {
            throw CpaVerifierError("ERR_INVALID_AUDITOR_ROLE", "Use grantAuditorEntityAccess for canonical '$CANONICAL_AUDITOR_ROLE'")
        }
        if (password.isBlank() || password.any { it == '\u0000' || it == '\r' || it == '\n' }) {
            throw CpaVerifierError("ERR_INVALID_AUDITOR_PASSWORD", "Scoped auditor password must be non-blank and free of NUL/CR/LF")
        }
        val escapedPw = password.replace("'", "''")

        DriverManager.getConnection(cfg.base.jdbcUrl(), cfg.base.superUser, cfg.base.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            try {
                adminConn.createStatement().use { st ->
                    st.execute(
                        """
                        DO ${'$'}${'$'}
                        DECLARE
                            v_db TEXT := current_database();
                            v_schema TEXT;
                            v_view RECORD;
                            v_fn RECORD;
                        BEGIN
                            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '$roleName') THEN
                                CREATE ROLE $roleName
                                    LOGIN
                                    NOSUPERUSER
                                    NOCREATEDB
                                    NOCREATEROLE
                                    NOINHERIT
                                    NOREPLICATION
                                    NOBYPASSRLS;
                            END IF;
                            ALTER ROLE $roleName LOGIN PASSWORD '$escapedPw';
                            ALTER ROLE $roleName SET default_transaction_read_only = on;

                            REVOKE ALL ON SCHEMA public, t3, pii_vault FROM $roleName;
                            REVOKE ALL ON ALL TABLES IN SCHEMA public, t3, pii_vault FROM $roleName;
                            REVOKE ALL ON ALL SEQUENCES IN SCHEMA public, t3, pii_vault FROM $roleName;
                            REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public, t3, pii_vault FROM $roleName;
                            FOR v_schema IN
                                SELECT nspname FROM pg_namespace
                                WHERE nspname IN ('core_memory', 'brain', 'l1_acct', 'approval_desk', 'gateway', 'onboarding', 'web_workbench')
                            LOOP
                                EXECUTE format('REVOKE ALL ON SCHEMA %I FROM %I', v_schema, '$roleName');
                                EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM %I', v_schema, '$roleName');
                                EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA %I FROM %I', v_schema, '$roleName');
                                EXECUTE format('REVOKE ALL ON ALL FUNCTIONS IN SCHEMA %I FROM %I', v_schema, '$roleName');
                            END LOOP;

                            EXECUTE format('REVOKE TEMP ON DATABASE %I FROM %I', v_db, '$roleName');
                            REVOKE EXECUTE ON FUNCTION pg_catalog.set_config(text, text, boolean) FROM $roleName;
                            FOR v_fn IN
                                SELECT p.oid::regprocedure AS sig
                                FROM pg_proc p
                                JOIN pg_namespace n ON n.oid = p.pronamespace
                                WHERE n.nspname = 'pg_catalog'
                                  AND p.proname LIKE 'pg_%advisory_%lock%'
                            LOOP
                                EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM %I', v_fn.sig, '$roleName');
                            END LOOP;

                            REVOKE ALL ON SCHEMA audit_ro FROM $roleName;
                            REVOKE ALL ON ALL TABLES IN SCHEMA audit_ro FROM $roleName;
                            REVOKE ALL ON ALL FUNCTIONS IN SCHEMA audit_ro FROM $roleName;
                            GRANT USAGE ON SCHEMA audit_ro TO $roleName;
                            REVOKE CREATE ON SCHEMA audit_ro FROM $roleName;
                            FOR v_view IN
                                SELECT c.relname
                                FROM pg_class c
                                JOIN pg_namespace n ON n.oid = c.relnamespace
                                WHERE n.nspname = 'audit_ro' AND c.relkind = 'v'
                            LOOP
                                EXECUTE format('GRANT SELECT ON audit_ro.%I TO %I', v_view.relname, '$roleName');
                            END LOOP;
                            REVOKE ALL ON TABLE audit_ro.auditor_entity_grant FROM $roleName;
                            GRANT EXECUTE ON FUNCTION audit_ro.fn_set_auditor_entity_context(TEXT) TO $roleName;
                        END
                        ${'$'}${'$'};
                        """.trimIndent(),
                    )
                }
                adminConn.prepareStatement(
                    """
                    INSERT INTO audit_ro.auditor_entity_grant (role_name, entity_id, active, granted_at_utc, revoked_at_utc)
                    VALUES (?, ?, TRUE, now(), NULL)
                    ON CONFLICT (role_name, entity_id)
                    DO UPDATE SET active = TRUE, granted_at_utc = now(), revoked_at_utc = NULL
                    """.trimIndent(),
                ).use { ps ->
                    for (eid in grantedEntities) {
                        ps.setString(1, roleName)
                        ps.setString(2, eid.value)
                        ps.executeUpdate()
                    }
                }
                adminConn.commit()
            } catch (e: Throwable) {
                runCatching { adminConn.rollback() }
                throw e
            }
        }
        return CpaAuditorPgConfig(base = cfg.base, auditorRole = roleName, auditorPassword = password)
    }

    private fun validateAuditorRoleName(roleName: String) {
        if (!SCOPED_AUDITOR_ROLE_REGEX.matches(roleName)) {
            throw CpaVerifierError(
                "ERR_INVALID_AUDITOR_ROLE",
                "Auditor role '$roleName' must match ${SCOPED_AUDITOR_ROLE_REGEX.pattern}",
            )
        }
    }

    fun createAuditorReadOnlyPool(
        cfg: CpaAuditorPgConfig = CpaAuditorPgConfig(),
        poolName: String = "cpa-auditor-ro",
        maxPoolSize: Int = 4,
    ): HikariDataSource = DatabasePool.createPool(
        cfg = cfg.base,
        username = cfg.auditorRole,
        password = cfg.auditorPassword,
        poolName = poolName,
        maxPoolSize = maxPoolSize,
        autoCommit = true,
    )

    fun <T> withAuditorEntityContext(
        auditorConn: Connection,
        entityId: EntityId,
        expectedRole: String = CANONICAL_AUDITOR_ROLE,
        block: () -> T,
    ): T {
        Tx05aPbcPackager.assertAuditorReadOnlyConnection(auditorConn, expectedRole)
        val eid = entityId.value
        if (eid.isBlank() || eid.any { it == '\u0000' || it == '\r' || it == '\n' }) {
            throw CpaVerifierError("ERR_INVALID_ENTITY_CONTEXT", "Auditor entity context must be non-blank and free of NUL/CR/LF")
        }
        val prevAutoCommit = auditorConn.autoCommit
        if (prevAutoCommit) {
            auditorConn.autoCommit = false
            var primaryError: Throwable? = null
            try {
                // Pass entity_id strictly as a bound parameter through the SECURITY DEFINER authorization gate.
                setAuthorizedEntityContextBound(auditorConn, eid)
                return block()
            } catch (t: Throwable) {
                primaryError = t
                throw t
            } finally {
                try {
                    auditorConn.rollback()
                } catch (rbEx: Throwable) {
                    if (primaryError != null) primaryError.addSuppressed(rbEx) else throw rbEx
                } finally {
                    try {
                        auditorConn.autoCommit = true
                    } catch (acEx: Throwable) {
                        if (primaryError != null) primaryError.addSuppressed(acEx) else throw acEx
                    }
                }
            }
        } else {
            val existingEntityId = auditorConn.prepareStatement("SELECT current_setting('app.current_entity_id', true)").use { ps ->
                ps.executeQuery().use { rs ->
                    if (rs.next()) rs.getString(1) else null
                }
            }
            if (!existingEntityId.isNullOrEmpty() && existingEntityId != eid) {
                throw CpaVerifierError(
                    "ERR_ENTITY_CONTEXT_MISMATCH",
                    "Active auditor transaction is scoped to '$existingEntityId', refusing read for '$eid'",
                )
            }
            val shouldRestore = existingEntityId.isNullOrEmpty()
            if (shouldRestore) {
                setAuthorizedEntityContextBound(auditorConn, eid)
            }
            var primaryError: Throwable? = null
            return try {
                block()
            } catch (t: Throwable) {
                primaryError = t
                throw t
            } finally {
                if (shouldRestore) {
                    try {
                        setAuthorizedEntityContextBound(auditorConn, "")
                    } catch (restoreEx: Throwable) {
                        if (primaryError != null) primaryError.addSuppressed(restoreEx) else throw restoreEx
                    }
                }
            }
        }
    }

    private fun setAuthorizedEntityContextBound(conn: Connection, entityIdValue: String) {
        try {
            conn.prepareStatement("SELECT audit_ro.fn_set_auditor_entity_context(?)").use { ps ->
                ps.setString(1, entityIdValue)
                ps.executeQuery().use { rs -> rs.next() }
            }
        } catch (ex: java.sql.SQLException) {
            if (ex.sqlState == "42501" && ex.message?.contains("ERR_AUDITOR_ENTITY_NOT_GRANTED") == true) {
                throw CpaVerifierError(
                    "ERR_AUDITOR_ENTITY_NOT_GRANTED",
                    "Database denied auditor entity context for '$entityIdValue': ${ex.message}",
                )
            }
            throw ex
        }
    }
}
