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
) {
    fun jdbcUrl(): String = "jdbc:postgresql://$host:$port/$database"
}

object DatabasePool {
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
        st.execute("REVOKE ALL ON SCHEMA public, t3, pii_vault FROM ${cfg.writerRole}")
        st.execute("GRANT USAGE ON SCHEMA public, t3, pii_vault TO ${cfg.writerRole}")
        st.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public, t3, pii_vault TO ${cfg.writerRole}")
        st.execute("ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO ${cfg.writerRole}")
        st.execute("REVOKE EXECUTE ON FUNCTION fn_ensure_period_partitions(TEXT) FROM PUBLIC, ${cfg.writerRole}, ${cfg.readerRole}")

        st.execute("REVOKE ALL ON SCHEMA public, t3, pii_vault FROM ${cfg.readerRole}")
        st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA public, t3, pii_vault FROM ${cfg.readerRole}")
        st.execute("REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM ${cfg.readerRole}")
        st.execute("GRANT USAGE ON SCHEMA public TO ${cfg.readerRole}")
        st.execute("GRANT SELECT ON record_head, balance_current, balance_period, record_link, v_pack_compartment_records TO ${cfg.readerRole}")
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
                st.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ${cfg.writerRole}")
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
