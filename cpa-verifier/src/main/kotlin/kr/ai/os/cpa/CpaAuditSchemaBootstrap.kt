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
                }
                adminConn.commit()
            } catch (e: Throwable) {
                runCatching { adminConn.rollback() }
                throw e
            }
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
        block: () -> T,
    ): T {
        Tx05aPbcPackager.assertAuditorReadOnlyConnection(auditorConn)
        val eid = entityId.value
        if (eid.isBlank() || eid.any { it == '\u0000' || it == '\r' || it == '\n' }) {
            throw CpaVerifierError("ERR_INVALID_ENTITY_CONTEXT", "Auditor entity context must be non-blank and free of NUL/CR/LF")
        }
        val escapedEid = eid.replace("'", "''")
        val prevAutoCommit = auditorConn.autoCommit
        if (prevAutoCommit) {
            auditorConn.autoCommit = false
            var primaryError: Throwable? = null
            try {
                // l0_auditor_readonly intentionally has pg_catalog.set_config revoked by DatabasePool lockdown;
                // PostgreSQL SQL-level SET LOCAL scopes the GUC strictly to this read-only transaction.
                auditorConn.createStatement().use { st ->
                    st.execute("SET LOCAL app.current_entity_id = '$escapedEid'")
                }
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
                auditorConn.createStatement().use { st ->
                    st.execute("SET LOCAL app.current_entity_id = '$escapedEid'")
                }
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
                        auditorConn.createStatement().use { st ->
                            st.execute("SET LOCAL app.current_entity_id = ''")
                        }
                    } catch (restoreEx: Throwable) {
                        if (primaryError != null) primaryError.addSuppressed(restoreEx) else throw restoreEx
                    }
                }
            }
        }
    }
}
