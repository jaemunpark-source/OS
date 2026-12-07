package kr.ai.os.onboarding

import kr.ai.os.core.DatabasePool
import kr.ai.os.core.PgConfig
import java.sql.Connection
import java.sql.DriverManager
import java.sql.Timestamp
import java.time.Instant

/**
 * Wave-2 `:onboarding-sbs-ingest` module marker, structured errors, and additive PG18 schema bootstrap.
 */
object OnboardingSbsIngestModule {
    const val MODULE_ID: String = ":onboarding-sbs-ingest"
    const val PACK_ID_ONBOARDING: String = "vendor.onboarding.v1"
    const val SUBLEDGER_SBS_ERP_GL: String = "SBS_ERP_GL"
    const val SUBLEDGER_IN07B_PLANT_COGS: String = "IN07B_PLANT_COGS"
}

class OnboardingError(val code: String, override val message: String) : RuntimeException("$code: $message")

object OnboardingDatabaseBootstrap {
    private fun loadDdl(): String = requireNotNull(
        OnboardingDatabaseBootstrap::class.java.getResourceAsStream("/sql/schema_onboarding_v1.sql"),
    ) { "Missing /sql/schema_onboarding_v1.sql resource" }.bufferedReader().readText()

    /**
     * Applies additive `:onboarding-sbs-ingest` DDL in isolated `onboarding` schema without mutating `:core-layer0`.
     */
    fun bootstrapOnboardingSchema(cfg: PgConfig, resetOnboardingSchema: Boolean = false) {
        val ddl = loadDdl()
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            adminConn.createStatement().use { st ->
                if (resetOnboardingSchema) {
                    st.execute("DROP SCHEMA IF EXISTS onboarding CASCADE")
                }
                st.execute(ddl)
                applyLeastPrivilegeGrants(st, cfg)
            }
            adminConn.commit()
        }
    }

    private fun applyLeastPrivilegeGrants(st: java.sql.Statement, cfg: PgConfig) {
        st.execute("REVOKE ALL ON SCHEMA onboarding FROM PUBLIC")
        st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA onboarding FROM PUBLIC")
        st.execute("REVOKE ALL ON SCHEMA onboarding FROM ${cfg.readerRole}")
        st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA onboarding FROM ${cfg.readerRole}")

        st.execute("REVOKE ALL ON SCHEMA onboarding FROM ${cfg.writerRole}")
        st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA onboarding FROM ${cfg.writerRole}")
        st.execute("GRANT USAGE ON SCHEMA onboarding TO ${cfg.writerRole}")
        st.execute("GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA onboarding TO ${cfg.writerRole}")
        DatabasePool.enforcePostExtensionPrivilegeLockdown(st, cfg)
    }

    /**
     * Atomically advances `public.mirror_sync_watermark` in UTC monotonically (never regresses timestamp).
     */
    fun upsertMirrorSyncWatermarkUtc(
        conn: Connection,
        entityId: String,
        subledgerDomain: String,
        syncedThroughUtc: Instant,
        maxStalenessSeconds: Int = 86_400,
    ): Instant {
        val sql = """
            INSERT INTO public.mirror_sync_watermark
                (entity_id, subledger_domain, synced_through_ts, max_staleness_seconds)
            VALUES (?, ?, ?, ?)
            ON CONFLICT (entity_id, subledger_domain)
            DO UPDATE SET
                synced_through_ts = GREATEST(public.mirror_sync_watermark.synced_through_ts, EXCLUDED.synced_through_ts),
                max_staleness_seconds = EXCLUDED.max_staleness_seconds
            RETURNING synced_through_ts
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.setString(2, subledgerDomain)
            ps.setTimestamp(3, Timestamp.from(syncedThroughUtc))
            ps.setInt(4, maxStalenessSeconds)
            ps.executeQuery().use { rs ->
                rs.next()
                return rs.getTimestamp(1).toInstant()
            }
        }
    }
}
