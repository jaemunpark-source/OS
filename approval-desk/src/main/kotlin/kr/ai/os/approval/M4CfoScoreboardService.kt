package kr.ai.os.approval

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorRef
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import java.sql.Connection
import java.time.Instant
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
 * Reads strictly from the 5 fixed deterministic PostgreSQL views under a read-only pool (`l0_pack_reader`),
 * gated on DB-verified active CFO cross-department authority and transaction-scoped `app.current_entity_id`
 * RLS context (B-03). Zero LLM-generated digits, zero floating-point arithmetic, zero individual person IDs.
 */
class M4CfoScoreboardService(
    private val readOnlyPool: HikariDataSource,
    private val authLookupPool: HikariDataSource? = null,
) {
    private fun verifyAuthorizedCfoCaller(entityId: EntityId, caller: ActorRef, nowUtc: Instant) {
        val pool = authLookupPool
            ?: throw Layer0Error(
                "ERR_M4_AUTH_POOL_REQUIRED",
                "DB-backed CFO authority lookup pool required for M4 CFO Scoreboard reads",
            )
        pool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, entityId)
                StaffAiAndSplittingGuard.verifyCfoCrossDeptReadAuthority(conn, entityId, caller, nowUtc)
                conn.commit()
            } catch (e: Layer0Error) {
                runCatching { conn.rollback() }
                throw Layer0Error("ERR_M4_CFO_AUTHORITY_REQUIRED", e.message)
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    private fun <T> withScopedReadOnlyViewTx(entityId: EntityId, block: (Connection) -> T): T {
        readOnlyPool.connection.use { conn ->
            val prevAutoCommit = conn.autoCommit
            conn.autoCommit = false
            conn.isReadOnly = true
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, entityId)
                val res = block(conn)
                conn.commit()
                if (!conn.isClosed) {
                    conn.autoCommit = prevAutoCommit
                }
                return res
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    /**
     * FB-1.3 scoped Staff AI read-only CFO query across all 5 deterministic M4 SQL views.
     * Verifies single-entity pinning, fail-closed authz filters (flag-ON & flag-OFF),
     * and DB-backed CFO seat authority before executing strictly read-only SQL views.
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
        val pool = authLookupPool
            ?: throw Layer0Error("ERR_STAFF_AI_AUTH_POOL_REQUIRED", "DB-backed CFO authority lookup pool required for Staff AI cross-dept reads")
        pool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, targetEntityId)
                StaffAiAndSplittingGuard.assertStaffAiSessionScopeWithDb(
                    conn = conn,
                    session = session,
                    actor = actor,
                    targetEntityId = targetEntityId,
                    featureFlags = featureFlags,
                    nowUtc = nowUtc,
                )
                StaffAiAndSplittingGuard.verifyCfoCrossDeptReadAuthority(conn, targetEntityId, actor, nowUtc)
                conn.commit()
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
        return M4ScoreboardSnapshot(
            marginCashTimeline = queryRealizedMarginCashTimeline(targetEntityId, actor, bookId, nowUtc),
            pendingPumeuiQueue = queryPendingPumeuiAndIgnoredQueue(targetEntityId, actor, nowUtc),
            objectReversalEditRates = queryObjectReversalEditRates(targetEntityId, actor, nowUtc),
            comm398PendingQueue = queryComm398PendingQueue(targetEntityId, actor, nowUtc),
            a04ModuleRungStatus = queryA04ModuleRungStatus(targetEntityId, actor, nowUtc),
        )
    }

    /** View 1: Realized margin and cash timeline (integer minor units + integer bps). */
    fun queryRealizedMarginCashTimeline(
        entityId: EntityId,
        caller: ActorRef,
        bookId: String = "STATUTORY",
        nowUtc: Instant = Instant.now(),
    ): List<M4MarginCashRow> {
        verifyAuthorizedCfoCaller(entityId, caller, nowUtc)
        return withScopedReadOnlyViewTx(entityId) { conn ->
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
                        rows.add(
                            M4MarginCashRow(
                                entityId = rs.getString("entity_id"),
                                bookId = rs.getString("book_id"),
                                attributedPeriod = rs.getString("attributed_period"),
                                functionalCurrency = rs.getString("functional_currency"),
                                realizedRevenueMinor = rs.getLong("realized_revenue_minor"),
                                realizedCostMinor = rs.getLong("realized_cost_minor"),
                                realizedMarginMinor = rs.getLong("realized_margin_minor"),
                                realizedMarginBps = rs.getLong("realized_margin_bps"),
                                netCashDeltaMinor = rs.getLong("net_cash_delta_minor"),
                                cumulativeCashMinor = rs.getLong("cumulative_cash_minor"),
                            ),
                        )
                    }
                    rows
                }
            }
        }
    }

    /** View 2: Pending pumeui queue + aggregate ignored-card counts (zero person IDs). */
    fun queryPendingPumeuiAndIgnoredQueue(
        entityId: EntityId,
        caller: ActorRef,
        nowUtc: Instant = Instant.now(),
    ): List<M4PendingPumeuiRow> {
        verifyAuthorizedCfoCaller(entityId, caller, nowUtc)
        return withScopedReadOnlyViewTx(entityId) { conn ->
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
                        rows.add(
                            M4PendingPumeuiRow(
                                entityId = rs.getString("entity_id"),
                                moduleId = rs.getString("module_id"),
                                urgencyTier = rs.getString("urgency_tier"),
                                uiLaneLabel = rs.getString("ui_lane_label"),
                                pendingCount = rs.getInt("pending_count"),
                                pendingExposureMinor = rs.getLong("pending_exposure_minor"),
                                oldestPendingUtc = rs.getTimestamp("oldest_pending_utc")?.toInstant(),
                                aggregateIgnoredCards = rs.getInt("aggregate_ignored_cards"),
                                totalCardsCreated = rs.getInt("total_cards_created"),
                                totalCardsCleared = rs.getInt("total_cards_cleared"),
                            ),
                        )
                    }
                    rows
                }
            }
        }
    }

    /** View 3: Object-level reversal and edit rates (strictly module/record_type level; zero person IDs). */
    fun queryObjectReversalEditRates(
        entityId: EntityId,
        caller: ActorRef,
        nowUtc: Instant = Instant.now(),
    ): List<M4ObjectInterventionRateRow> {
        verifyAuthorizedCfoCaller(entityId, caller, nowUtc)
        return withScopedReadOnlyViewTx(entityId) { conn ->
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
                                totalReversedWonMinor = rs.getLong("total_reversed_won_minor"),
                            ),
                        )
                    }
                    rows
                }
            }
        }
    }

    /** View 4: Commercial Act Art. 398 pending board approval queue. */
    fun queryComm398PendingQueue(
        entityId: EntityId,
        caller: ActorRef,
        nowUtc: Instant = Instant.now(),
    ): List<M4Comm398PendingRow> {
        verifyAuthorizedCfoCaller(entityId, caller, nowUtc)
        return withScopedReadOnlyViewTx(entityId) { conn ->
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
        }
    }

    /** View 5: A-04 module rung status and rolling 30d outcome health. */
    fun queryA04ModuleRungStatus(
        entityId: EntityId,
        caller: ActorRef,
        nowUtc: Instant = Instant.now(),
    ): List<M4A04ModuleRungRow> {
        verifyAuthorizedCfoCaller(entityId, caller, nowUtc)
        return withScopedReadOnlyViewTx(entityId) { conn ->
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
                                reversals30dWonMinor = rs.getLong("reversals_30d_won_minor"),
                                latestFallbackAtUtc = rs.getTimestamp("latest_fallback_at_utc")?.toInstant(),
                                totalFallbackCount = rs.getInt("total_fallback_count"),
                            ),
                        )
                    }
                    rows
                }
            }
        }
    }
}
