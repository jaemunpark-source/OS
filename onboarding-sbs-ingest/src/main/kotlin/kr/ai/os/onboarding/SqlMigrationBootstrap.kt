package kr.ai.os.onboarding

import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.PgConfig
import java.sql.Connection
import java.sql.DriverManager
import java.time.Instant

data class SqlMigrationSpec(
    val version: Int,
    val migrationId: String,
    val description: String,
    val resourcePath: String,
) {
    init {
        if (version <= 0) {
            throw OnboardingError("ERR_MIGRATION_INVALID_VERSION", "Migration version must be > 0, got $version")
        }
        if (!MIGRATION_ID_REGEX.matches(migrationId)) {
            throw OnboardingError("ERR_MIGRATION_INVALID_ID", "Invalid migrationId '$migrationId'")
        }
        val expectedPrefix = "V%03d__".format(version)
        if (!migrationId.startsWith(expectedPrefix)) {
            throw OnboardingError(
                "ERR_MIGRATION_INVALID_ID",
                "Migration version $version does not match migrationId prefix '$migrationId' (expected '$expectedPrefix*')",
            )
        }
        if (description.isBlank()) {
            throw OnboardingError("ERR_MIGRATION_INVALID_DESCRIPTION", "Blank description for migration $migrationId")
        }
        if (!resourcePath.startsWith("/")) {
            throw OnboardingError("ERR_MIGRATION_INVALID_RESOURCE", "Resource path must start with '/': '$resourcePath'")
        }
    }

    companion object {
        private val MIGRATION_ID_REGEX = Regex("""^V[0-9]{3}__[a-z0-9_]+$""")
    }
}

data class AppliedMigrationRecord(
    val version: Int,
    val migrationId: String,
    val description: String,
    val checksumSha256: String,
    val executionMs: Long,
    val appliedAtUtc: Instant,
)

data class ForwardMigrationReport(
    val schemaName: String,
    val newlyApplied: List<AppliedMigrationRecord>,
    val alreadyAppliedCount: Int,
    val currentVersion: Int,
    val totalElapsedMs: Long,
)

/**
 * Forward-only, checksummed numbered SQL migration runner (`F7`).
 * Production migration execution is strictly additive (`expand -> migrate -> verify`) with zero schema drops,
 * bounded `lock_timeout = '2s'` / `statement_timeout = '30s'`, and fail-closed SHA-256 tamper detection.
 */
object SqlMigrationBootstrap {
    private val SCHEMA_NAME_REGEX = Regex("""^[a-z][a-z0-9_]{1,47}$""")
    private val FORBIDDEN_PROD_MIGRATION_SQL = Regex("""\bDROP\s+SCHEMA\b""", RegexOption.IGNORE_CASE)

    private val DOLLAR_TAG_REGEX = Regex("""^\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$""")
    // R41-M01(b): Recognize DO/AS/LANGUAGE executable dollar-quote headers regardless of quoted ('plpgsql' -> '') or unquoted language name!
    private val EXEC_DOLLAR_HEADER_REGEX = Regex(
        """(?i)(?:\bDO\s+(?:LANGUAGE\s+(?:''|"[^"]+"|[A-Za-z_][A-Za-z0-9_]*)\s+)?|\bAS\s+|\bLANGUAGE\s+(?:''|"[^"]+"|[A-Za-z_][A-Za-z0-9_]*)\s+)$""",
    )

    /**
     * G3-m01, G4-m01 & D4-M04: Strips SQL line (`-- ...`) and block (`/* ... */`, including nested) comments and masks
     * standard `'...'`, PostgreSQL escape `E'...'` (properly honoring `\'` & `\\`), and non-executable dollar-quoted
     * `$$...$$` / `$tag$...$tag$` string literals (while preserving `DO $$ ... $$` / `AS $$ ... $$` PL/pgSQL DDL bodies
     * bounded cleanly by their closing tag so an apostrophe inside dollar-quoted strings can never desync quoting!).
     */
    internal fun stripSqlComments(sql: String): String {
        val sb = StringBuilder(sql.length)
        var i = 0
        val n = sql.length
        var inSingleQuote = false
        var inEscapeString = false
        var maskedDollarTag: String? = null
        var execDollarTag: String? = null
        var blockDepth = 0
        while (i < n) {
            val c = sql[i]
            val next = if (i + 1 < n) sql[i + 1] else '\u0000'
            when {
                blockDepth > 0 -> {
                    if (c == '/' && next == '*') {
                        blockDepth++
                        i += 2
                    } else if (c == '*' && next == '/') {
                        blockDepth--
                        i += 2
                        if (blockDepth == 0) sb.append(' ')
                    } else {
                        i++
                    }
                }
                maskedDollarTag != null -> {
                    val tag = maskedDollarTag
                    if (sql.startsWith(tag, i)) {
                        sb.append(tag)
                        i += tag.length
                        maskedDollarTag = null
                    } else {
                        i++
                    }
                }
                inSingleQuote -> {
                    if (inEscapeString && c == '\\' && i + 1 < n) {
                        i += 2
                    } else if (c == '\'' && next == '\'') {
                        i += 2
                    } else if (c == '\'') {
                        inSingleQuote = false
                        inEscapeString = false
                        sb.append('\'')
                        i++
                    } else {
                        i++
                    }
                }
                (c == 'E' || c == 'e') && next == '\'' && (i == 0 || (!sql[i - 1].isLetterOrDigit() && sql[i - 1] != '_' && sql[i - 1] != '$')) -> {
                    inSingleQuote = true
                    inEscapeString = true
                    sb.append(c).append('\'')
                    i += 2
                }
                c == '\'' -> {
                    inSingleQuote = true
                    inEscapeString = false
                    sb.append('\'')
                    i++
                }
                c == '$' -> {
                    // R41-M01(a): Require identifier boundary before opening $tag$ so `SELECT 1 AS x$$;` never starts a dollar-quoted literal!
                    val hasDollarBoundary = i == 0 || (!sql[i - 1].isLetterOrDigit() && sql[i - 1] != '_' && sql[i - 1] != '$')
                    val tagMatch = if (hasDollarBoundary) DOLLAR_TAG_REGEX.find(sql.substring(i)) else null
                    if (tagMatch != null) {
                        val tag = tagMatch.value
                        if (execDollarTag != null) {
                            if (tag == execDollarTag) {
                                // Closing tag of an executable DO/AS PL/pgSQL block — resume normal top-level scanning!
                                sb.append(tag)
                                i += tag.length
                                execDollarTag = null
                            } else {
                                // Nested dollar-quoted string literal ($q$...$q$) inside an executable block.
                                sb.append(tag)
                                i += tag.length
                                maskedDollarTag = tag
                            }
                        } else {
                            // R41-M01(b): Preserve DO/AS/LANGUAGE executable bodies for DDL scanning; mask plain string literals ($tag$...$tag$).
                            if (EXEC_DOLLAR_HEADER_REGEX.containsMatchIn(sb.toString())) {
                                sb.append(tag)
                                i += tag.length
                                execDollarTag = tag
                            } else {
                                sb.append(tag)
                                i += tag.length
                                maskedDollarTag = tag
                            }
                        }
                    } else {
                        sb.append(c)
                        i++
                    }
                }
                c == '-' && next == '-' -> {
                    i += 2
                    while (i < n && sql[i] != '\n') i++
                    sb.append('\n')
                }
                c == '/' && next == '*' -> {
                    blockDepth = 1
                    i += 2
                }
                else -> {
                    sb.append(c)
                    i++
                }
            }
        }
        return sb.toString()
    }

    fun applyForwardMigrations(
        cfg: PgConfig,
        schemaName: String,
        migrations: List<SqlMigrationSpec>,
        resourceLoader: Class<*>,
        postApplyGrants: (java.sql.Statement, PgConfig) -> Unit,
    ): ForwardMigrationReport {
        validateSchemaName(schemaName)
        validateMigrationOrder(migrations)

        val startNanos = System.nanoTime()
        val newlyApplied = mutableListOf<AppliedMigrationRecord>()
        var alreadyAppliedCount = 0

        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            try {
                // m-02: Bound lock_timeout & statement_timeout BEFORE ensureMigrationLedgerTable DDL as well.
                adminConn.createStatement().use { st ->
                    st.execute("SET LOCAL lock_timeout = '2s'")
                    st.execute("SET LOCAL statement_timeout = '30s'")
                }
                ensureMigrationLedgerTable(adminConn, schemaName)
                val existing = loadAppliedMigrations(adminConn, schemaName)

                val maxExistingVersion = existing.keys.maxOrNull() ?: 0
                val maxTargetVersion = migrations.maxOfOrNull { it.version } ?: 0
                if (maxTargetVersion < maxExistingVersion) {
                    throw OnboardingError(
                        "ERR_MIGRATION_VERSION_REGRESSION",
                        "Target max version $maxTargetVersion is lower than applied DB version $maxExistingVersion in schema '$schemaName'",
                    )
                }
                val suppliedVersions = migrations.map { it.version }.toSet()
                val missingApplied = existing.keys.filter { it !in suppliedVersions }.sorted()
                if (missingApplied.isNotEmpty()) {
                    throw OnboardingError(
                        "ERR_MIGRATION_MISSING_APPLIED_HISTORY",
                        "Previously applied migration version(s) $missingApplied in '$schemaName' are missing from supplied migration manifest",
                    )
                }

                for (spec in migrations) {
                    val sqlText = loadMigrationSql(resourceLoader, spec.resourcePath)
                    if (FORBIDDEN_PROD_MIGRATION_SQL.containsMatchIn(stripSqlComments(sqlText))) {
                        throw OnboardingError(
                            "ERR_MIGRATION_DESTRUCTIVE_DROP_FORBIDDEN",
                            "Forward migration ${spec.migrationId} in '$schemaName' must never contain DROP SCHEMA",
                        )
                    }
                    val checksum = CanonicalJson.sha256Tagged(sqlText)
                    val prior = existing[spec.version]
                    if (prior != null) {
                        if (prior.migrationId != spec.migrationId || prior.checksumSha256 != checksum) {
                            throw OnboardingError(
                                "ERR_MIGRATION_CHECKSUM_MISMATCH",
                                "Applied migration V${spec.version} in '$schemaName' checksum/id drift detected " +
                                    "(db=${prior.migrationId}/${prior.checksumSha256}, expected=${spec.migrationId}/$checksum)",
                            )
                        }
                        alreadyAppliedCount++
                        continue
                    }
                    if (spec.version < maxExistingVersion) {
                        throw OnboardingError(
                            "ERR_MIGRATION_OUT_OF_ORDER",
                            "Refusing out-of-order unapplied migration V${spec.version} below applied max V$maxExistingVersion in '$schemaName'",
                        )
                    }

                    val migStart = System.nanoTime()
                    adminConn.createStatement().use { st ->
                        st.execute("SET LOCAL lock_timeout = '2s'")
                        st.execute("SET LOCAL statement_timeout = '30s'")
                        st.execute(sqlText)
                    }
                    val execMs = maxOf(0L, (System.nanoTime() - migStart) / 1_000_000L)
                    val appliedAt = recordAppliedMigration(adminConn, schemaName, spec, checksum, execMs)
                    newlyApplied.add(
                        AppliedMigrationRecord(
                            version = spec.version,
                            migrationId = spec.migrationId,
                            description = spec.description,
                            checksumSha256 = checksum,
                            executionMs = execMs,
                            appliedAtUtc = appliedAt,
                        ),
                    )
                }

                adminConn.createStatement().use { st ->
                    postApplyGrants(st, cfg)
                }
                adminConn.commit()
            } catch (e: Throwable) {
                runCatching { adminConn.rollback() }
                throw e
            }
        }

        val totalMs = maxOf(0L, (System.nanoTime() - startNanos) / 1_000_000L)
        return ForwardMigrationReport(
            schemaName = schemaName,
            newlyApplied = newlyApplied,
            alreadyAppliedCount = alreadyAppliedCount,
            currentVersion = migrations.maxOfOrNull { it.version } ?: 0,
            totalElapsedMs = totalMs,
        )
    }

    fun listAppliedMigrations(cfg: PgConfig, schemaName: String): List<AppliedMigrationRecord> {
        validateSchemaName(schemaName)
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            adminConn.autoCommit = true
            return loadAppliedMigrations(adminConn, schemaName).values.sortedBy { it.version }
        }
    }

    private fun validateSchemaName(schemaName: String) {
        if (!SCHEMA_NAME_REGEX.matches(schemaName) || schemaName in setOf("public", "t3", "pii_vault", "pg_catalog")) {
            throw OnboardingError(
                "ERR_MIGRATION_INVALID_SCHEMA",
                "Forward migration runner is restricted to non-core schemas; rejected '$schemaName'",
            )
        }
    }

    private fun validateMigrationOrder(migrations: List<SqlMigrationSpec>) {
        if (migrations.isEmpty()) {
            throw OnboardingError("ERR_MIGRATION_EMPTY_LIST", "At least one migration specification is required")
        }
        val seenIds = mutableSetOf<String>()
        var prevVersion = 0
        for (m in migrations) {
            if (m.version <= prevVersion) {
                throw OnboardingError(
                    "ERR_MIGRATION_UNSORTED",
                    "Migrations must be strictly ascending by version (saw ${m.version} after $prevVersion)",
                )
            }
            if (!seenIds.add(m.migrationId)) {
                throw OnboardingError("ERR_MIGRATION_DUPLICATE_ID", "Duplicate migrationId '${m.migrationId}'")
            }
            prevVersion = m.version
        }
    }

    private fun loadMigrationSql(loader: Class<*>, resourcePath: String): String =
        requireNotNull(loader.getResourceAsStream(resourcePath)) {
            "Missing SQL migration resource '$resourcePath'"
        }.bufferedReader(java.nio.charset.StandardCharsets.UTF_8).use { it.readText() }

    private fun ensureMigrationLedgerTable(conn: Connection, schemaName: String) {
        conn.createStatement().use { st ->
            st.execute("CREATE SCHEMA IF NOT EXISTS $schemaName")
            st.execute(
                """
                CREATE TABLE IF NOT EXISTS $schemaName.schema_migrations (
                    version INTEGER PRIMARY KEY CHECK (version > 0),
                    migration_id TEXT NOT NULL UNIQUE,
                    description TEXT NOT NULL,
                    checksum_sha256 TEXT NOT NULL,
                    execution_ms BIGINT NOT NULL CHECK (execution_ms >= 0),
                    status TEXT NOT NULL DEFAULT 'APPLIED' CHECK (status = 'APPLIED'),
                    applied_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
                )
                """.trimIndent(),
            )
            st.execute("DROP TRIGGER IF EXISTS trg_schema_migrations_immutable ON $schemaName.schema_migrations")
            st.execute(
                """
                CREATE TRIGGER trg_schema_migrations_immutable
                    BEFORE UPDATE OR DELETE ON $schemaName.schema_migrations
                    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation()
                """.trimIndent(),
            )
            // BLOCKER-4: Fail-closed FORCE RLS with strictly read-only SELECT policy and ZERO INSERT/UPDATE/DELETE policies.
            // Superuser migrations bypass RLS cleanly, while every runtime/sandbox role is unconditionally blocked
            // even if a subsequent module bootstrap re-invokes GRANT INSERT ON ALL TABLES IN SCHEMA.
            st.execute("ALTER TABLE $schemaName.schema_migrations ENABLE ROW LEVEL SECURITY")
            st.execute("ALTER TABLE $schemaName.schema_migrations FORCE ROW LEVEL SECURITY")
            st.execute("DROP POLICY IF EXISTS p_rls_schema_migrations_ro ON $schemaName.schema_migrations")
            st.execute(
                """
                CREATE POLICY p_rls_schema_migrations_ro ON $schemaName.schema_migrations
                    AS PERMISSIVE FOR SELECT USING (true)
                """.trimIndent(),
            )
        }
    }

    /**
     * Post-lockdown defense-in-depth privilege revocation across all module `schema_migrations` tables (`BLOCKER-4`).
     * Must be invoked after `DatabasePool.enforcePostExtensionPrivilegeLockdown` in any module bootstrap.
     */
    fun revokeRuntimeMigrationTableWrites(
        st: java.sql.Statement,
        cfg: PgConfig,
        auditorRole: String = "l0_auditor_readonly",
    ) {
        st.execute(
            """
            DO ${'$'}${'$'}
            DECLARE
                v_sch TEXT;
                v_tbl TEXT;
                v_role TEXT;
            BEGIN
                FOREACH v_sch IN ARRAY ARRAY['onboarding', 'web_workbench']
                LOOP
                    v_tbl := v_sch || '.schema_migrations';
                    IF to_regclass(v_tbl) IS NOT NULL THEN
                        EXECUTE format(
                            'REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON %s FROM PUBLIC, %I, %I',
                            v_tbl, '${cfg.writerRole}', '${cfg.readerRole}'
                        );
                        FOREACH v_role IN ARRAY ARRAY[
                            'l0_mod_writer_onboarding',
                            'l0_mod_writer_web_workbench',
                            'l0_module_readonly'
                        ]
                        LOOP
                            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
                                EXECUTE format(
                                    'REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON %s FROM %I',
                                    v_tbl, v_role
                                );
                            END IF;
                        END LOOP;
                        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '$auditorRole') THEN
                            EXECUTE format('REVOKE ALL ON %s FROM %I', v_tbl, '$auditorRole');
                        END IF;
                    END IF;
                END LOOP;
            END
            ${'$'}${'$'};
            """.trimIndent(),
        )
    }

    private fun loadAppliedMigrations(conn: Connection, schemaName: String): Map<Int, AppliedMigrationRecord> {
        val out = linkedMapOf<Int, AppliedMigrationRecord>()
        conn.prepareStatement(
            """
            SELECT version, migration_id, description, checksum_sha256, execution_ms, applied_at_utc
            FROM $schemaName.schema_migrations
            ORDER BY version ASC
            """.trimIndent(),
        ).use { ps ->
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    val rec = AppliedMigrationRecord(
                        version = rs.getInt("version"),
                        migrationId = rs.getString("migration_id"),
                        description = rs.getString("description"),
                        checksumSha256 = rs.getString("checksum_sha256"),
                        executionMs = rs.getLong("execution_ms"),
                        appliedAtUtc = rs.getTimestamp("applied_at_utc").toInstant(),
                    )
                    out[rec.version] = rec
                }
            }
        }
        return out
    }

    private fun recordAppliedMigration(
        conn: Connection,
        schemaName: String,
        spec: SqlMigrationSpec,
        checksumSha256: String,
        executionMs: Long,
    ): Instant {
        val sql = """
            INSERT INTO $schemaName.schema_migrations (
                version, migration_id, description, checksum_sha256, execution_ms, status
            ) VALUES (?, ?, ?, ?, ?, 'APPLIED')
            RETURNING applied_at_utc
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setInt(1, spec.version)
            ps.setString(2, spec.migrationId)
            ps.setString(3, spec.description)
            ps.setString(4, checksumSha256)
            ps.setLong(5, executionMs)
            ps.executeQuery().use { rs ->
                rs.next()
                return rs.getTimestamp(1).toInstant()
            }
        }
    }
}
