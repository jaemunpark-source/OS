package kr.ai.os.cpa

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.PgConfig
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
}
