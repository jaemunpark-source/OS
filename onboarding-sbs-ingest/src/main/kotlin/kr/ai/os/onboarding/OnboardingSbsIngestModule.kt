package kr.ai.os.onboarding

import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.CoreSealHash
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.PgConfig
import kr.ai.os.core.VerifiedSeatInfo
import kr.ai.os.core.WriteGate
import java.math.BigInteger
import java.sql.Connection
import java.sql.DriverManager
import java.time.Instant

/**
 * Wave-2 `:onboarding-sbs-ingest` module marker, structured errors, and forward-only PG18 schema bootstrap.
 */
object OnboardingSbsIngestModule {
    const val MODULE_ID: String = ":onboarding-sbs-ingest"
    const val PACK_ID_ONBOARDING: String = "vendor.onboarding.v1"
    const val SUBLEDGER_SBS_ERP_GL: String = "SBS_ERP_GL"
    const val SUBLEDGER_IN07B_PLANT_COGS: String = "IN07B_PLANT_COGS"
}

class OnboardingError(val code: String, override val message: String) : RuntimeException("$code: $message")

data class ProjectionRebuildDrillReceipt(
    val projectionSchema: String,
    val entityId: String,
    val monthsRebuilt: Int,
    val totalDebitKrw: Long,
    val totalCreditKrw: Long,
    val projectionDigestSha256: String,
    val elapsedMs: Long,
)

private val AUTHORIZED_FINANCE_COMPARTMENTS = setOf("FINANCE", "ACCOUNTING", "TREASURY")
private val AUTHORIZED_FINANCE_ROLE_CODES = setOf("CFO", "ACCOUNTING_MANAGER", "FINANCE_DIRECTOR", "CONTROLLER", "CEO")

/**
 * Verifies an active, tenant-bound human finance/accounting seat inside a `:core-layer0` `WriteGateTx` (`CG4-OB-B11`).
 * Rejects AI/AGENT actors, expired/abolished seats, revoked credentials, cross-tenant seats, non-finance seats,
 * and mismatched payload seat claims.
 */
internal fun verifyOnboardingFinanceSeat(
    tx: WriteGate.WriteGateTx,
    actor: ActorRef,
    claimedSeatIds: Collection<String> = emptyList(),
    allowedRoleCodes: Set<String> = AUTHORIZED_FINANCE_ROLE_CODES,
): VerifiedSeatInfo {
    // G3-B08: Fail closed if caller omits principalKeyId (frozen :core-layer0 skips principal match when null).
    if (actor.principalKeyId.isNullOrBlank()) {
        throw OnboardingError(
            "ERR_ACTOR_NOT_SEATED_OR_EXPIRED",
            "Human actor '${actor.actorId}' missing required principalKeyId for active finance seat verification",
        )
    }
    val seat = try {
        tx.verifyActiveHumanSeatInfo(actor)
    } catch (ex: Layer0Error) {
        throw OnboardingError(ex.code, ex.message ?: ex.code)
    }
    val comps = seat.compartments.map { it.trim().uppercase() }.toSet()
    val roles = (seat.roleTags.map { it.trim().uppercase() } + seat.seatCode.trim().uppercase()).toSet()
    if (comps.none { it in AUTHORIZED_FINANCE_COMPARTMENTS } || roles.none { it in allowedRoleCodes }) {
        throw OnboardingError(
            "ERR_UNAUTHORIZED_SEAT_ROLE",
            "Seat '${seat.seatId}' (code=${seat.seatCode}, compartments=$comps, roleTags=${seat.roleTags}) " +
                "lacks finance/accounting authority required for onboarding mutation",
        )
    }
    for (claimed in claimedSeatIds) {
        val norm = CanonicalJson.normalizeNfc(claimed).trim()
        if (norm != seat.seatId) {
            throw OnboardingError(
                "ERR_ACTOR_SEAT_MISMATCH",
                "Verified human actor seat '${seat.seatId}' does not match claimed seat '$norm'",
            )
        }
    }
    return seat
}

/**
 * Port for monotonic UTC updates to `public.mirror_sync_watermark` (`B-01`).
 * Routes strictly through `:core-layer0` `WriteGate.WriteGateTx.upsertMirrorSyncWatermarkUtc`
 * with zero direct `public.*` DML inside `:onboarding-sbs-ingest`.
 */
interface MirrorWatermarkPort {
    fun upsertMirrorSyncWatermarkUtc(
        tx: WriteGate.WriteGateTx,
        subledgerDomain: String,
        syncedThroughUtc: Instant,
        maxStalenessSeconds: Int = 86_400,
    ): Instant
}

object WriteGateMirrorWatermarkPort : MirrorWatermarkPort {
    override fun upsertMirrorSyncWatermarkUtc(
        tx: WriteGate.WriteGateTx,
        subledgerDomain: String,
        syncedThroughUtc: Instant,
        maxStalenessSeconds: Int,
    ): Instant {
        val targetUtc = CoreSealHash.truncateToMicros(syncedThroughUtc)
        val effNowUtc = CoreSealHash.truncateToMicros(tx.moduleExecutor().effNow)
        val boundedTarget = if (targetUtc.isAfter(effNowUtc)) effNowUtc else targetUtc
        val existingUtc = tx.queryReadOnly(
            sql = "SELECT synced_through_ts FROM public.mirror_sync_watermark WHERE entity_id = ? AND subledger_domain = ?",
            binder = { ps ->
                ps.setString(1, tx.moduleExecutor().entityId.value)
                ps.setString(2, subledgerDomain)
            },
            mapper = { rs -> if (rs.next()) CoreSealHash.truncateToMicros(rs.getTimestamp(1).toInstant()) else null },
        )
        if (existingUtc != null && !boundedTarget.isAfter(existingUtc)) {
            return existingUtc
        }
        return tx.upsertMirrorSyncWatermarkUtc(
            subledgerDomain = subledgerDomain,
            requestedSyncedThroughUtc = boundedTarget,
            maxStalenessSeconds = maxStalenessSeconds,
        )
    }
}

internal fun addExactKrw(a: Long, b: Long, context: String = "amount"): Long =
    try {
        Math.addExact(a, b)
    } catch (_: ArithmeticException) {
        throw OnboardingError("ERR_AMOUNT_OVERFLOW", "Int64 overflow while summing $context ($a + $b)")
    }

internal fun subtractExactKrw(a: Long, b: Long, context: String = "amount"): Long =
    try {
        Math.subtractExact(a, b)
    } catch (_: ArithmeticException) {
        throw OnboardingError("ERR_AMOUNT_OVERFLOW", "Int64 overflow while subtracting $context ($a - $b)")
    }

internal fun negateExactKrw(a: Long, context: String = "amount"): Long =
    try {
        Math.negateExact(a)
    } catch (_: ArithmeticException) {
        throw OnboardingError("ERR_AMOUNT_OVERFLOW", "Int64 overflow while negating $context ($a)")
    }

internal fun absExactKrw(a: Long, context: String = "amount"): Long =
    if (a < 0L) negateExactKrw(a, context) else a

internal fun multiplyExactKrw(a: Long, b: Long, context: String = "amount"): Long =
    try {
        Math.multiplyExact(a, b)
    } catch (_: ArithmeticException) {
        throw OnboardingError("ERR_AMOUNT_OVERFLOW", "Int64 overflow while multiplying $context ($a * $b)")
    }

internal fun ratioFloorExactKrw(amount: Long, numerator: Long, denominator: Long, context: String = "ratio"): Long {
    if (denominator <= 0L) {
        throw OnboardingError("ERR_INVALID_INTEGER_AMOUNT", "Denominator must be > 0 for $context")
    }
    return try {
        BigInteger.valueOf(amount)
            .multiply(BigInteger.valueOf(numerator))
            .divide(BigInteger.valueOf(denominator))
            .longValueExact()
    } catch (_: ArithmeticException) {
        throw OnboardingError("ERR_AMOUNT_OVERFLOW", "Int64 overflow while computing ratio $context ($amount * $numerator / $denominator)")
    }
}

internal inline fun <T> Iterable<T>.sumOfExactKrw(context: String, selector: (T) -> Long): Long {
    var acc = 0L
    for (item in this) {
        acc = addExactKrw(acc, selector(item), context)
    }
    return acc
}

object OnboardingDatabaseBootstrap {
    const val SCHEMA_NAME: String = "onboarding"
    private val PROJ_DRILL_SCHEMA_REGEX = Regex("""^[a-z][a-z0-9_]*_proj_drill$""")
    private val ALLOWED_RESET_DB_REGEX = Regex("""^[a-z0-9_]+_(test|drill)$""")

    val FORWARD_MIGRATIONS: List<SqlMigrationSpec> = listOf(
        SqlMigrationSpec(
            version = 1,
            migrationId = "V001__onboarding_baseline",
            description = "Baseline onboarding SW00, SBS transfer & IN07B plant ingest tables",
            resourcePath = "/sql/schema_onboarding_v1.sql",
        ),
        SqlMigrationSpec(
            version = 2,
            migrationId = "V002__bt17_profile_relax_and_migration_seams",
            description = "Relax hardcoded erp_profile CHECK for BT-17 and add Seam 1/2/G5-3 tables",
            resourcePath = "/sql/migrations/V002__bt17_profile_relax_and_migration_seams.sql",
        ),
        SqlMigrationSpec(
            version = 3,
            migrationId = "V003__g53_expand_migrate_evolution_v2",
            description = "G5-3 additive expand->migrate->verify v1 to v2 column evolution",
            resourcePath = "/sql/migrations/V003__g53_expand_migrate_evolution_v2.sql",
        ),
        SqlMigrationSpec(
            version = 4,
            migrationId = "V004__onboarding_force_rls_and_constraints",
            description = "Fail-closed FORCE RLS across all 15 onboarding tables, composite tenant FK, TX-03a ref & SQL CHECK invariants",
            resourcePath = "/sql/migrations/V004__onboarding_force_rls_and_constraints.sql",
        ),
        SqlMigrationSpec(
            version = 5,
            migrationId = "V005__onboarding_cg3_cg4_hardening",
            description = "CG3/CG4 scan-bound cert FK, RED monetary suppression CHECK/trigger, tenant-bound outbox trigger & BT-17 fingerprint uniqueness",
            resourcePath = "/sql/migrations/V005__onboarding_cg3_cg4_hardening.sql",
        ),
    )

    fun setLocalEntityContext(conn: Connection, entityId: EntityId) {
        setLocalEntityContext(conn, entityId.value)
    }

    fun setLocalEntityContext(conn: Connection, entityId: String) {
        val clean = CanonicalJson.normalizeNfc(entityId).trim()
        if (clean.isEmpty()) {
            throw OnboardingError("ERR_RLS_EMPTY_ENTITY_ID", "Tenant entity_id must not be blank when setting RLS context")
        }
        conn.prepareStatement("SELECT set_config('app.current_entity_id', ?, true)").use { ps ->
            ps.setString(1, clean)
            ps.execute()
        }
    }

    /**
     * Production forward-only SQL migration entry point (`F7`).
     * Strictly additive, checksummed, and idempotent with ZERO schema drops.
     */
    fun applyForwardMigrations(
        cfg: PgConfig,
        targetMaxVersion: Int? = null,
    ): ForwardMigrationReport {
        val selected = if (targetMaxVersion == null) {
            FORWARD_MIGRATIONS
        } else {
            FORWARD_MIGRATIONS.filter { it.version <= targetMaxVersion }
        }
        return SqlMigrationBootstrap.applyForwardMigrations(
            cfg = cfg,
            schemaName = SCHEMA_NAME,
            migrations = selected,
            resourceLoader = OnboardingDatabaseBootstrap::class.java,
            postApplyGrants = ::applyLeastPrivilegeGrants,
        )
    }

    /**
     * Applies additive `:onboarding-sbs-ingest` schema migrations without mutating `:core-layer0`.
     * Production callers must leave `resetOnboardingSchema = false` (forward-only); `true` is reserved
     * strictly for test-ephemeral clean-room initialization.
     */
    fun bootstrapOnboardingSchema(cfg: PgConfig, resetOnboardingSchema: Boolean = false) {
        if (resetOnboardingSchema) {
            resetTestEphemeralOnboardingSchema(cfg)
        }
        applyForwardMigrations(cfg)
    }

    internal fun resetTestEphemeralOnboardingSchema(cfg: PgConfig) {
        DatabasePool.assertSchemaResetAllowed(cfg, resetRequested = true)
        if (!ALLOWED_RESET_DB_REGEX.matches(cfg.database.trim().lowercase())) {
            throw OnboardingError(
                "ERR_DESTRUCTIVE_RESET_FORBIDDEN",
                "resetOnboardingSchema=true is restricted strictly to *_test or *_drill databases; rejected '${cfg.database}'",
            )
        }
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            try {
                adminConn.createStatement().use { st ->
                    st.execute("DROP SCHEMA IF EXISTS onboarding CASCADE")
                }
                adminConn.commit()
            } catch (e: Throwable) {
                runCatching { adminConn.rollback() }
                throw e
            }
        }
    }

    /**
     * Test-ephemeral non-core projection rebuild drill (`G5-3`).
     * Strictly confined to `*_proj_drill` schemas — never drops `onboarding`, `public`, `t3`, or `pii_vault`.
     */
    fun executeTestEphemeralProjectionRebuildDrill(
        cfg: PgConfig,
        entityId: EntityId,
        projectionSchema: String = "onboarding_proj_drill",
    ): ProjectionRebuildDrillReceipt {
        DatabasePool.assertSchemaResetAllowed(cfg, resetRequested = true)
        if (!ALLOWED_RESET_DB_REGEX.matches(cfg.database.trim().lowercase())) {
            throw OnboardingError(
                "ERR_DESTRUCTIVE_RESET_FORBIDDEN",
                "executeTestEphemeralProjectionRebuildDrill is restricted strictly to *_test or *_drill databases; rejected '${cfg.database}'",
            )
        }
        if (projectionSchema.length > 63 || !PROJ_DRILL_SCHEMA_REGEX.matches(projectionSchema)) {
            throw OnboardingError(
                "ERR_G53_INVALID_DRILL_SCHEMA",
                "Ephemeral projection rebuild drill schema must be <= 63 chars and end with '_proj_drill'; rejected '$projectionSchema'",
            )
        }
        val startNanos = System.nanoTime()
        val rows = mutableListOf<Map<String, Any>>()
        var sumDebit = 0L
        var sumCredit = 0L

        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            try {
                adminConn.createStatement().use { st ->
                    st.execute("DROP SCHEMA IF EXISTS $projectionSchema CASCADE")
                    st.execute("CREATE SCHEMA $projectionSchema")
                    st.execute(
                        """
                        CREATE TABLE $projectionSchema.monthly_rollup (
                            entity_id TEXT NOT NULL,
                            period_ym TEXT NOT NULL,
                            voucher_count INTEGER NOT NULL,
                            total_debit_krw BIGINT NOT NULL,
                            total_credit_krw BIGINT NOT NULL,
                            evolution_schema_tag TEXT NOT NULL,
                            source_sha256 TEXT NOT NULL,
                            PRIMARY KEY (entity_id, period_ym)
                        )
                        """.trimIndent(),
                    )
                    st.execute("ALTER TABLE $projectionSchema.monthly_rollup ENABLE ROW LEVEL SECURITY")
                    st.execute("ALTER TABLE $projectionSchema.monthly_rollup FORCE ROW LEVEL SECURITY")
                    st.execute("DROP POLICY IF EXISTS p_rls_tenant_monthly_rollup ON $projectionSchema.monthly_rollup")
                    st.execute(
                        """
                        CREATE POLICY p_rls_tenant_monthly_rollup ON $projectionSchema.monthly_rollup
                            AS PERMISSIVE FOR ALL
                            USING (entity_id = NULLIF(current_setting('app.current_entity_id', true), ''))
                            WITH CHECK (entity_id = NULLIF(current_setting('app.current_entity_id', true), ''))
                        """.trimIndent(),
                    )
                    st.execute("REVOKE ALL ON SCHEMA $projectionSchema FROM PUBLIC")
                    st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA $projectionSchema FROM PUBLIC")
                    st.execute("REVOKE ALL ON SCHEMA $projectionSchema FROM ${cfg.readerRole}")
                    st.execute("GRANT USAGE ON SCHEMA $projectionSchema TO ${cfg.writerRole}")
                    st.execute("GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA $projectionSchema TO ${cfg.writerRole}")
                }

                setLocalEntityContext(adminConn, entityId)
                adminConn.prepareStatement(
                    """
                    INSERT INTO $projectionSchema.monthly_rollup (
                        entity_id, period_ym, voucher_count, total_debit_krw, total_credit_krw,
                        evolution_schema_tag, source_sha256
                    )
                    SELECT entity_id, period_ym, voucher_count, total_debit_krw, total_credit_krw,
                           evolution_schema_tag, snapshot_sha256
                    FROM onboarding.g53_monthly_snapshot
                    WHERE entity_id = ?
                    ORDER BY period_ym ASC
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.executeUpdate()
                }

                adminConn.prepareStatement(
                    """
                    SELECT period_ym, voucher_count, total_debit_krw, total_credit_krw,
                           evolution_schema_tag, source_sha256
                    FROM $projectionSchema.monthly_rollup
                    WHERE entity_id = ?
                    ORDER BY period_ym ASC
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.executeQuery().use { rs ->
                        while (rs.next()) {
                            val dr = rs.getLong("total_debit_krw")
                            val cr = rs.getLong("total_credit_krw")
                            sumDebit = addExactKrw(sumDebit, dr, "g53.onboarding.sumDebit")
                            sumCredit = addExactKrw(sumCredit, cr, "g53.onboarding.sumCredit")
                            rows.add(
                                linkedMapOf(
                                    "period_ym" to rs.getString("period_ym"),
                                    "voucher_count" to rs.getInt("voucher_count"),
                                    "total_debit_krw" to dr,
                                    "total_credit_krw" to cr,
                                    "evolution_schema_tag" to rs.getString("evolution_schema_tag"),
                                    "source_sha256" to rs.getString("source_sha256"),
                                ),
                            )
                        }
                    }
                }
                adminConn.commit()
            } catch (e: Throwable) {
                runCatching { adminConn.rollback() }
                throw e
            }
        }

        val elapsedMs = maxOf(0L, (System.nanoTime() - startNanos) / 1_000_000L)
        val digest = CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                linkedMapOf(
                    "entity_id" to entityId.value,
                    "months_rebuilt" to rows.size,
                    "total_debit_krw" to sumDebit,
                    "total_credit_krw" to sumCredit,
                    "rows" to rows,
                ),
            ),
        )
        return ProjectionRebuildDrillReceipt(
            projectionSchema = projectionSchema,
            entityId = entityId.value,
            monthsRebuilt = rows.size,
            totalDebitKrw = sumDebit,
            totalCreditKrw = sumCredit,
            projectionDigestSha256 = digest,
            elapsedMs = elapsedMs,
        )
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
        // MJ-01 / BLOCKER-4: Lock down all module schema_migrations ledger tables strictly to admin migrations.
        SqlMigrationBootstrap.revokeRuntimeMigrationTableWrites(st, cfg)
    }

    /**
     * Atomically advances `public.mirror_sync_watermark` in UTC monotonically (never regresses timestamp)
     * strictly through `:core-layer0` `WriteGate.WriteGateTx.upsertMirrorSyncWatermarkUtc` bounded by PG `clock_timestamp()`.
     */
    fun upsertMirrorSyncWatermarkUtc(
        writeGate: WriteGate,
        entityId: String,
        subledgerDomain: String,
        syncedThroughUtc: Instant,
        maxStalenessSeconds: Int = 86_400,
    ): Instant = writeGate.withEntityChainTx(
        entityId = EntityId(entityId),
        requestedNowUtc = null,
    ) { tx ->
        WriteGateMirrorWatermarkPort.upsertMirrorSyncWatermarkUtc(
            tx = tx,
            subledgerDomain = subledgerDomain,
            syncedThroughUtc = syncedThroughUtc,
            maxStalenessSeconds = maxStalenessSeconds,
        )
    }
}
