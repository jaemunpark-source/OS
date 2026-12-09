package kr.ai.os.approval

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import java.math.BigInteger
import java.security.SecureRandom
import java.sql.Connection
import java.sql.Timestamp
import java.time.Instant
import java.util.Base64
import java.util.UUID

data class M4ScoreboardSnapshot(
    val marginCashTimeline: List<M4MarginCashRow>,
    val pendingPumeuiQueue: List<M4PendingPumeuiRow>,
    val objectReversalEditRates: List<M4ObjectInterventionRateRow>,
    val comm398PendingQueue: List<M4Comm398PendingRow>,
    val a04ModuleRungStatus: List<M4A04ModuleRungRow>,
)

/**
 * M4 Read-Only CFO Scoreboard Service:
 * Reads strictly from the 5 fixed deterministic PostgreSQL views inside a SINGLE
 * `REPEATABLE READ READ ONLY` transaction alongside DB-verified active CFO cross-department authority
 * and transaction-scoped `app.current_entity_id` RLS context (CG4-AD-B09, Major #4).
 * Shared `l0_pack_reader` has ZERO direct privileges on M4 views.
 * Zero LLM-generated digits, zero floating-point arithmetic, zero individual person IDs.
 */
class M4CfoScoreboardService(
    @Suppress("UNUSED_PARAMETER")
    private val readOnlyPool: HikariDataSource,
    private val authLookupPool: HikariDataSource? = null,
) {
    private val secureRandom = SecureRandom()

    private fun <T> withAuthorizedCfoReadOnlyTx(
        entityId: EntityId,
        caller: ActorRef,
        nowUtc: Instant,
        staffAiSession: StaffAiSessionContext? = null,
        featureFlags: Map<String, Boolean> = emptyMap(),
        block: (Connection) -> T,
    ): T {
        val pool = authLookupPool
            ?: throw Layer0Error(
                if (staffAiSession != null) "ERR_STAFF_AI_AUTH_POOL_REQUIRED" else "ERR_M4_AUTH_POOL_REQUIRED",
                "DB-backed CFO authority lookup pool required for M4 CFO Scoreboard reads",
            )
        pool.connection.use { conn ->
            val prevAutoCommit = conn.autoCommit
            val prevIsolation = conn.transactionIsolation
            val prevReadOnly = conn.isReadOnly
            conn.autoCommit = false
            conn.transactionIsolation = Connection.TRANSACTION_REPEATABLE_READ
            conn.isReadOnly = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, entityId)
                val cfoCtx = try {
                    if (staffAiSession != null) {
                        StaffAiAndSplittingGuard.assertStaffAiSessionScopeWithDb(
                            conn = conn,
                            session = staffAiSession,
                            actor = caller,
                            targetEntityId = entityId,
                            featureFlags = featureFlags,
                            nowUtc = nowUtc,
                        )
                    }
                    StaffAiAndSplittingGuard.verifyCfoCrossDeptReadAuthority(conn, entityId, caller, nowUtc)
                } catch (e: Layer0Error) {
                    if (staffAiSession != null) throw e
                    throw Layer0Error("ERR_M4_CFO_AUTHORITY_REQUIRED", e.message)
                }
                // CG4-AD-B09 + PR30-B02 + PR30-M02: Mint ephemeral transaction-scoped DB-verified CFO read token
                // using verified (cfoSeatId, personTokenId, agentId, clampedNow) and transaction_timestamp() expiry.
                val rawBytes = ByteArray(32)
                secureRandom.nextBytes(rawBytes)
                val rawToken = Base64.getUrlEncoder().withoutPadding().encodeToString(rawBytes)
                val tokenSha256Hex = CanonicalJson.sha256Tagged(rawToken).removePrefix("sha256:")
                val txNow = conn.prepareStatement("SELECT transaction_timestamp()").use { ps ->
                    ps.executeQuery().use { rs -> rs.next(); rs.getTimestamp(1).toInstant() }
                }
                conn.prepareStatement(
                    """
                    INSERT INTO approval_desk.m4_cfo_read_grant (
                        grant_id, entity_id, token_sha256, cfo_seat_id, person_token_id, agent_id,
                        verified_as_of_utc, expires_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId.value)
                    ps.setString(3, tokenSha256Hex)
                    ps.setString(4, cfoCtx.cfoSeatId)
                    ps.setString(5, cfoCtx.personTokenId)
                    ps.setString(6, cfoCtx.agentId)
                    ps.setTimestamp(7, Timestamp.from(cfoCtx.clampedNow))
                    ps.setTimestamp(8, Timestamp.from(txNow.plusSeconds(30L)))
                    ps.executeUpdate()
                }
                conn.prepareStatement("SELECT set_config('app.m4_cfo_read_token', ?, TRUE)").use { ps ->
                    ps.setString(1, rawToken)
                    ps.executeQuery().close()
                }
                val res = block(conn)
                // Always rollback ephemeral read-grant so ZERO persistent rows are written by M4 read queries!
                conn.rollback()
                if (!conn.isClosed) {
                    conn.isReadOnly = prevReadOnly
                    conn.transactionIsolation = prevIsolation
                    conn.autoCommit = prevAutoCommit
                }
                return res
            } catch (e: Throwable) {
                runCatching { conn.rollback() }.onFailure { e.addSuppressed(it) }
                if (!conn.isClosed) {
                    conn.isReadOnly = prevReadOnly
                    conn.transactionIsolation = prevIsolation
                    conn.autoCommit = prevAutoCommit
                }
                throw e
            }
        }
    }

    /**
     * FB-1.3 scoped Staff AI read-only CFO query across all 5 deterministic M4 SQL views.
     * Verifies single-entity pinning, fail-closed authz filters (flag-ON & flag-OFF),
     * and DB-backed CFO seat authority (including active human sponsor check for agents)
     * inside ONE atomic `REPEATABLE READ READ ONLY` snapshot transaction alongside all 5 view reads.
     */
    fun queryAllForStaffAiSession(
        session: StaffAiSessionContext,
        actor: ActorRef,
        targetEntityId: EntityId = session.entityId,
        bookId: String = "STATUTORY",
        featureFlags: Map<String, Boolean> = emptyMap(),
        nowUtc: Instant = Instant.now(),
    ): M4ScoreboardSnapshot {
        if (session.mode != StaffAiMode.READ_ONLY_QUERY) {
            throw Layer0Error("ERR_STAFF_AI_READ_ONLY_REQUIRED", "M4 CFO Scoreboard accepts READ_ONLY_QUERY sessions only")
        }
        return withAuthorizedCfoReadOnlyTx(
            entityId = targetEntityId,
            caller = actor,
            nowUtc = nowUtc,
            staffAiSession = session,
            featureFlags = featureFlags,
        ) { conn ->
            M4ScoreboardSnapshot(
                marginCashTimeline = readRealizedMarginCashTimeline(conn, targetEntityId, bookId),
                pendingPumeuiQueue = readPendingPumeuiAndIgnoredQueue(conn, targetEntityId),
                objectReversalEditRates = readObjectReversalEditRates(conn, targetEntityId),
                comm398PendingQueue = readComm398PendingQueue(conn, targetEntityId),
                a04ModuleRungStatus = readA04ModuleRungStatus(conn, targetEntityId),
            )
        }
    }

    /** View 1: Realized margin and cash timeline (integer minor units + integer bps). */
    fun queryRealizedMarginCashTimeline(
        entityId: EntityId,
        caller: ActorRef,
        bookId: String = "STATUTORY",
        nowUtc: Instant = Instant.now(),
    ): List<M4MarginCashRow> =
        withAuthorizedCfoReadOnlyTx(entityId, caller, nowUtc) { conn ->
            readRealizedMarginCashTimeline(conn, entityId, bookId)
        }

    private fun readRealizedMarginCashTimeline(
        conn: Connection,
        entityId: EntityId,
        bookId: String,
    ): List<M4MarginCashRow> =
        conn.prepareStatement(
            """
            SELECT entity_id, book_id, attributed_period, functional_currency,
                   realized_revenue_minor, realized_cost_minor, realized_margin_minor,
                   realized_margin_bps, net_cash_delta_minor, cumulative_cash_minor
            FROM approval_desk.v_m4_realized_margin_cash_timeline
            WHERE entity_id = ? AND book_id = ?
            ORDER BY attributed_period ASC
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, bookId)
            ps.executeQuery().use { rs ->
                val rows = mutableListOf<M4MarginCashRow>()
                while (rs.next()) {
                    val marginBpsExact = rs.getBigDecimal("realized_margin_bps")?.toBigIntegerExact() ?: BigInteger.ZERO
                    val marginBpsClamped = marginBpsExact
                        .max(BigInteger.valueOf(Long.MIN_VALUE))
                        .min(BigInteger.valueOf(Long.MAX_VALUE))
                        .toLong()
                    rows.add(
                        M4MarginCashRow(
                            entityId = rs.getString("entity_id"),
                            bookId = rs.getString("book_id"),
                            attributedPeriod = rs.getString("attributed_period"),
                            functionalCurrency = rs.getString("functional_currency"),
                            realizedRevenueMinor = rs.getLong("realized_revenue_minor"),
                            realizedCostMinor = rs.getLong("realized_cost_minor"),
                            realizedMarginMinor = rs.getLong("realized_margin_minor"),
                            realizedMarginBps = marginBpsClamped,
                            netCashDeltaMinor = rs.getLong("net_cash_delta_minor"),
                            cumulativeCashMinor = rs.getLong("cumulative_cash_minor"),
                            realizedMarginBpsExact = marginBpsExact,
                        ),
                    )
                }
                rows
            }
        }

    /** View 2: Pending pumeui queue + aggregate ignored-card counts (zero person IDs). */
    fun queryPendingPumeuiAndIgnoredQueue(
        entityId: EntityId,
        caller: ActorRef,
        nowUtc: Instant = Instant.now(),
    ): List<M4PendingPumeuiRow> =
        withAuthorizedCfoReadOnlyTx(entityId, caller, nowUtc) { conn ->
            readPendingPumeuiAndIgnoredQueue(conn, entityId)
        }

    private fun readPendingPumeuiAndIgnoredQueue(
        conn: Connection,
        entityId: EntityId,
    ): List<M4PendingPumeuiRow> =
        conn.prepareStatement(
            """
            SELECT entity_id, module_id, urgency_tier, ui_lane_label,
                   pending_count, pending_exposure_minor, oldest_pending_utc,
                   aggregate_ignored_cards, total_cards_created, total_cards_cleared
            FROM approval_desk.v_m4_pending_pumeui_and_ignored_queue
            WHERE entity_id = ?
            ORDER BY
                CASE urgency_tier WHEN 'STATUTORY_DEADLINE' THEN 0 WHEN 'CASH_BLOCKING' THEN 1 ELSE 2 END ASC,
                pending_exposure_minor DESC, module_id ASC
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.executeQuery().use { rs ->
                val rows = mutableListOf<M4PendingPumeuiRow>()
                while (rs.next()) {
                    val aggIgnoredExact = rs.getLong("aggregate_ignored_cards")
                    val createdExact = rs.getLong("total_cards_created")
                    val clearedExact = rs.getLong("total_cards_cleared")
                    rows.add(
                        M4PendingPumeuiRow(
                            entityId = rs.getString("entity_id"),
                            moduleId = rs.getString("module_id"),
                            urgencyTier = rs.getString("urgency_tier"),
                            uiLaneLabel = rs.getString("ui_lane_label"),
                            pendingCount = rs.getInt("pending_count"),
                            pendingExposureMinor = rs.getLong("pending_exposure_minor"),
                            oldestPendingUtc = rs.getTimestamp("oldest_pending_utc")?.toInstant(),
                            aggregateIgnoredCards = aggIgnoredExact.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(),
                            totalCardsCreated = createdExact.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(),
                            totalCardsCleared = clearedExact.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(),
                            aggregateIgnoredCardsExact = aggIgnoredExact,
                            totalCardsCreatedExact = createdExact,
                            totalCardsClearedExact = clearedExact,
                        ),
                    )
                }
                rows
            }
        }

    /** View 3: Object-level reversal and edit rates (strictly module/record_type level; zero person IDs). */
    fun queryObjectReversalEditRates(
        entityId: EntityId,
        caller: ActorRef,
        nowUtc: Instant = Instant.now(),
    ): List<M4ObjectInterventionRateRow> =
        withAuthorizedCfoReadOnlyTx(entityId, caller, nowUtc) { conn ->
            readObjectReversalEditRates(conn, entityId)
        }

    private fun readObjectReversalEditRates(
        conn: Connection,
        entityId: EntityId,
    ): List<M4ObjectInterventionRateRow> =
        conn.prepareStatement(
            """
            SELECT entity_id, module_id, record_type, total_objects,
                   human_edited_count, reversal_count, spot_override_count,
                   edit_rate_bps, reversal_rate_bps, total_reversed_won_minor
            FROM approval_desk.v_m4_object_reversal_edit_rates
            WHERE entity_id = ?
            ORDER BY module_id ASC, record_type ASC
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.executeQuery().use { rs ->
                val rows = mutableListOf<M4ObjectInterventionRateRow>()
                while (rs.next()) {
                    val exactRev = BigInteger(rs.getString("total_reversed_won_minor").substringBefore('.'))
                    rows.add(
                        M4ObjectInterventionRateRow(
                            entityId = rs.getString("entity_id"),
                            moduleId = rs.getString("module_id"),
                            recordType = rs.getString("record_type"),
                            totalObjects = rs.getInt("total_objects"),
                            humanEditedCount = rs.getInt("human_edited_count"),
                            reversalCount = rs.getInt("reversal_count"),
                            spotOverrideCount = rs.getInt("spot_override_count"),
                            editRateBps = rs.getLong("edit_rate_bps"),
                            reversalRateBps = rs.getLong("reversal_rate_bps"),
                            totalReversedWonMinor = exactRev.min(BigInteger.valueOf(Long.MAX_VALUE)).toLong(),
                            totalReversedWonMinorExact = exactRev,
                        ),
                    )
                }
                rows
            }
        }

    /** View 4: Commercial Act Art. 398 pending board approval queue. */
    fun queryComm398PendingQueue(
        entityId: EntityId,
        caller: ActorRef,
        nowUtc: Instant = Instant.now(),
    ): List<M4Comm398PendingRow> =
        withAuthorizedCfoReadOnlyTx(entityId, caller, nowUtc) { conn ->
            readComm398PendingQueue(conn, entityId)
        }

    private fun readComm398PendingQueue(
        conn: Connection,
        entityId: EntityId,
    ): List<M4Comm398PendingRow> =
        conn.prepareStatement(
            """
            SELECT resolution_id, entity_id, proposal_id, counterparty_id, exposure_minor,
                   currency_code, total_board_directors, required_two_thirds_votes,
                   valid_disinterested_approvals, recused_director_count, quorum_met,
                   status, urgency_tier
            FROM approval_desk.v_m4_comm398_pending_queue
            WHERE entity_id = ?
            ORDER BY exposure_minor DESC, created_at_utc ASC
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.executeQuery().use { rs ->
                val rows = mutableListOf<M4Comm398PendingRow>()
                while (rs.next()) {
                    rows.add(
                        M4Comm398PendingRow(
                            resolutionId = rs.getObject("resolution_id") as UUID,
                            entityId = rs.getString("entity_id"),
                            proposalId = rs.getObject("proposal_id") as UUID,
                            counterpartyId = rs.getString("counterparty_id"),
                            exposureMinor = rs.getLong("exposure_minor"),
                            currencyCode = rs.getString("currency_code"),
                            totalBoardDirectors = rs.getInt("total_board_directors"),
                            requiredTwoThirdsVotes = rs.getInt("required_two_thirds_votes"),
                            validDisinterestedApprovals = rs.getInt("valid_disinterested_approvals"),
                            recusedDirectorCount = rs.getInt("recused_director_count"),
                            quorumMet = rs.getBoolean("quorum_met"),
                            status = rs.getString("status"),
                            urgencyTier = rs.getString("urgency_tier"),
                        ),
                    )
                }
                rows
            }
        }

    /** View 5: A-04 module rung status and rolling 30d outcome health. */
    fun queryA04ModuleRungStatus(
        entityId: EntityId,
        caller: ActorRef,
        nowUtc: Instant = Instant.now(),
    ): List<M4A04ModuleRungRow> =
        withAuthorizedCfoReadOnlyTx(entityId, caller, nowUtc) { conn ->
            readA04ModuleRungStatus(conn, entityId)
        }

    private fun readA04ModuleRungStatus(
        conn: Connection,
        entityId: EntityId,
    ): List<M4A04ModuleRungRow> =
        conn.prepareStatement(
            """
            SELECT entity_id, module_id, bucket_class, oracle_class, eval_rung,
                   autonomy_policy_class, activation_state, eval_passed,
                   graduated_action_specs, graduated_action_count,
                   settled_30d_count, reversals_30d_count, reversals_30d_won_minor,
                   latest_fallback_at_utc, total_fallback_count
            FROM approval_desk.v_m4_a04_module_rung_status
            WHERE entity_id = ?
            ORDER BY module_id ASC
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.executeQuery().use { rs ->
                val rows = mutableListOf<M4A04ModuleRungRow>()
                while (rs.next()) {
                    @Suppress("UNCHECKED_CAST")
                    val grads = (rs.getArray("graduated_action_specs")?.array as? Array<String>)?.toList() ?: emptyList()
                    val exactRev30d = BigInteger(rs.getString("reversals_30d_won_minor").substringBefore('.'))
                    rows.add(
                        M4A04ModuleRungRow(
                            entityId = rs.getString("entity_id"),
                            moduleId = rs.getString("module_id"),
                            bucketClass = rs.getString("bucket_class"),
                            oracleClass = rs.getString("oracle_class"),
                            evalRung = rs.getString("eval_rung"),
                            autonomyPolicyClass = rs.getString("autonomy_policy_class"),
                            activationState = rs.getString("activation_state"),
                            evalPassed = rs.getBoolean("eval_passed"),
                            graduatedActionSpecs = grads,
                            graduatedActionCount = rs.getInt("graduated_action_count"),
                            settled30dCount = rs.getInt("settled_30d_count"),
                            reversals30dCount = rs.getInt("reversals_30d_count"),
                            reversals30dWonMinor = exactRev30d.min(BigInteger.valueOf(Long.MAX_VALUE)).toLong(),
                            latestFallbackAtUtc = rs.getTimestamp("latest_fallback_at_utc")?.toInstant(),
                            totalFallbackCount = rs.getInt("total_fallback_count"),
                            reversals30dWonMinorExact = exactRev30d,
                        ),
                    )
                }
                rows
            }
        }
}
