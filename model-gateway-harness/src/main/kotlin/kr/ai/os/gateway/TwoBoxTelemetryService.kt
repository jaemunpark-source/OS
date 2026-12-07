package kr.ai.os.gateway

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.TelemetryValidator
import java.math.BigDecimal
import java.net.URI
import java.sql.Connection
import java.sql.Date
import java.sql.Timestamp
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

data class Box2ExportReceipt(
    val exportId: UUID,
    val destinationHost: String,
    val schemaVersion: String,
    val eventKind: String,
    val payloadSha256: String,
    val httpStatus: Int,
)

data class MonthlyAccessLogSummary(
    val entityId: EntityId,
    val windowFromUtc: Instant,
    val windowToUtc: Instant,
    val triageReadsGranted: Long,
    val triageReadsDenied: Long,
    val alertCountsByKind: Map<String, Long>,
)

/**
 * `FB-1.8` 5-Bucket Telemetry + `FB-1.2/2.6` Two-Box Trace Boundary + `WR-05` 100% In-House Monitoring.
 * - **Box 1 (Customer Seoul PG18):** Stores full detailed traces strictly inside Seoul PG18, gated by time-bound
 *   (`<=24h`) customer-granted triage access checked atomically (`FOR SHARE`) with immutable access auditing.
 * - **Box 2 (Central Vendor Store 3):** Closed-set numbers-only metadata envelope; hard-blocks US logging SaaS
 *   (`LangSmith Cloud`, Datadog, Sentry, etc.), prompts, invoice text, file contents, person IDs, and surveillance keys.
 */
class TwoBoxTelemetryService(
    private val writerPool: HikariDataSource,
    enclaveRegion: String = "ap-northeast-2",
    private val store3Proxy: OutboundAuthStrippingProxy? = null,
    private val allowedStore3Hosts: Set<String> = setOf("store3.kr.internal", "store3.ap-northeast-2.internal"),
    private val allowLoopbackStore3ForTest: Boolean = false,
    private val phantomReasoningRatioThreshold: Long = 10L,
    private val phantomReasoningMinTokens: Long = 1_000L,
) {
    private val normalizedEnclaveRegion: String = GatewayPolicyGates.cleanToken(enclaveRegion).lowercase()

    init {
        if (normalizedEnclaveRegion !in GatewayPolicyGates.ALLOWED_SEOUL_REGIONS) {
            throw Layer0Error(
                "ERR_BOX1_NON_SEOUL_ENCLAVE_FORBIDDEN",
                "Box 1 customer trace database must reside strictly in Seoul (ap-northeast-2 / asia-northeast3); got '$enclaveRegion'",
            )
        }
    }

    private val normalizedAllowedStore3HostPorts: Set<Pair<String, Int>> = allowedStore3Hosts.map { raw ->
        val norm = raw.trim().lowercase().trimEnd('.')
        val colonIdx = norm.lastIndexOf(':')
        if (colonIdx > 0 && norm.substring(colonIdx + 1).all { it.isDigit() }) {
            norm.substring(0, colonIdx) to norm.substring(colonIdx + 1).toInt()
        } else {
            norm to 443
        }
    }.toSet()

    // =========================================================================
    // Box 1: Customer Seoul PG18 Full Traces + 5-Bucket Spend + Canaries
    // =========================================================================

    fun persistBox1TraceAndSpend(
        req: GatewayInferenceRequest,
        resp: GatewayInferenceResponse,
        detailedTracePayload: Map<String, Any?>,
        errorCode: String = "NONE",
        reservationId: UUID? = null,
        updateRunBreakerSpend: Boolean = false,
    ): UUID {
        GatewayPolicyGates.assertNoProviderManagedStateFields(detailedTracePayload, "$.detailed_trace")
        CanonicalJson.assertNoFloats(detailedTracePayload, "$.detailed_trace")
        CanonicalJson.assertNoSurveillanceKeys(detailedTracePayload, "$.detailed_trace")

        val traceId = UUID.randomUUID()
        val usageId = UUID.randomUUID()
        val utcDay = req.nowUtc.atOffset(ZoneOffset.UTC).toLocalDate()
        val utcHourBucket = UTC_HOUR_FMT.format(req.nowUtc.atOffset(ZoneOffset.UTC))

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                conn.prepareStatement(
                    """
                    INSERT INTO gateway.box1_enclave_trace (
                        trace_id, call_id, entity_id, work_unit_id, workflow_id, trigger_kind,
                        enclave_region, model_origin, model_snapshot_id, network_state,
                        endpoint_region, cache_mode, thinking_effort, prompt_template_sha256,
                        prompt_prefix_sha256, taint_origin, input_tokens, output_tokens,
                        cache_read_tokens, cache_write_tokens, reasoning_tokens,
                        latency_ms, http_status, error_code, detailed_trace_json, recorded_at_utc
                    ) VALUES (
                        ?, ?, ?, ?, ?, ?,
                        ?, ?, ?, ?,
                        ?, ?, ?, ?,
                        ?, ?, ?, ?,
                        ?, ?, ?,
                        ?, ?, ?, ?::jsonb, ?
                    )
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, traceId)
                    ps.setObject(2, resp.callId)
                    ps.setString(3, req.entityId.value)
                    ps.setString(4, CanonicalJson.normalizeNfc(req.workUnitId))
                    ps.setString(5, CanonicalJson.normalizeNfc(req.workflowId))
                    ps.setString(6, req.triggerKind.name)
                    ps.setString(7, normalizedEnclaveRegion)
                    ps.setString(8, resp.provenance.modelOrigin)
                    ps.setString(9, resp.provenance.modelSnapshotId)
                    ps.setString(10, resp.provenance.networkState.name)
                    ps.setString(11, resp.provenance.endpointRegion)
                    ps.setString(12, resp.provenance.cacheMode)
                    ps.setString(13, resp.provenance.thinkingEffort.name)
                    ps.setString(14, resp.provenance.promptTemplateSha256)
                    ps.setString(15, resp.provenance.promptPrefixSha256)
                    ps.setString(16, req.taintOrigin.name)
                    ps.setLong(17, resp.usage.inputTokens)
                    ps.setLong(18, resp.usage.outputTokens)
                    ps.setLong(19, resp.usage.cacheReadTokens)
                    ps.setLong(20, resp.usage.cacheWriteTokens)
                    ps.setLong(21, resp.usage.reasoningTokens)
                    ps.setLong(22, resp.latencyMs)
                    ps.setInt(23, resp.httpStatus)
                    ps.setString(24, errorCode)
                    ps.setString(25, CanonicalJson.serialize(detailedTracePayload))
                    ps.setTimestamp(26, Timestamp.from(req.nowUtc))
                    ps.executeUpdate()
                }

                conn.prepareStatement(
                    """
                    INSERT INTO gateway.daily_compute_spend (
                        usage_id, entity_id, work_unit_id, workflow_id, trigger_kind,
                        run_id, call_id, utc_day, utc_hour_bucket,
                        model_origin, model_snapshot_id, network_state, thinking_effort,
                        input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, reasoning_tokens,
                        est_cost_won, latency_ms, error_code, recorded_at_utc
                    ) VALUES (
                        ?, ?, ?, ?, ?,
                        ?, ?, ?, ?,
                        ?, ?, ?, ?,
                        ?, ?, ?, ?, ?,
                        ?, ?, ?, ?
                    )
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, usageId)
                    ps.setString(2, req.entityId.value)
                    ps.setString(3, CanonicalJson.normalizeNfc(req.workUnitId))
                    ps.setString(4, CanonicalJson.normalizeNfc(req.workflowId))
                    ps.setString(5, req.triggerKind.name)
                    ps.setObject(6, req.runId)
                    ps.setObject(7, resp.callId)
                    ps.setDate(8, Date.valueOf(utcDay))
                    ps.setString(9, utcHourBucket)
                    ps.setString(10, resp.provenance.modelOrigin)
                    ps.setString(11, resp.provenance.modelSnapshotId)
                    ps.setString(12, resp.provenance.networkState.name)
                    ps.setString(13, resp.provenance.thinkingEffort.name)
                    ps.setLong(14, resp.usage.inputTokens)
                    ps.setLong(15, resp.usage.outputTokens)
                    ps.setLong(16, resp.usage.cacheReadTokens)
                    ps.setLong(17, resp.usage.cacheWriteTokens)
                    ps.setLong(18, resp.usage.reasoningTokens)
                    ps.setLong(19, resp.estimatedCostWon)
                    ps.setLong(20, resp.latencyMs)
                    ps.setString(21, errorCode)
                    ps.setTimestamp(22, Timestamp.from(req.nowUtc))
                    ps.executeUpdate()
                }

                if (reservationId != null) {
                    conn.prepareStatement(
                        """
                        UPDATE gateway.daily_compute_reservation
                        SET status = 'SETTLED', settled_at_utc = ?
                        WHERE reservation_id = ? AND entity_id = ? AND status = 'ACTIVE'
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setTimestamp(1, Timestamp.from(req.nowUtc))
                        ps.setObject(2, reservationId)
                        ps.setString(3, req.entityId.value)
                        ps.executeUpdate()
                    }
                }

                if (updateRunBreakerSpend) {
                    conn.prepareStatement(
                        """
                        UPDATE gateway.run_circuit_breaker_state
                        SET total_cost_won = total_cost_won + ?, updated_at_utc = ?
                        WHERE run_id = ? AND entity_id = ?
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setLong(1, resp.estimatedCostWon)
                        ps.setTimestamp(2, Timestamp.from(req.nowUtc))
                        ps.setObject(3, req.runId)
                        ps.setString(4, req.entityId.value)
                        ps.executeUpdate()
                    }
                }

                detectAndRecordPhantomReasoningCanary(conn, req, resp)
                detectAndRecordHourlyRunawayWonAlert(conn, req, utcHourBucket)
                reconcilePostCallDailyCapHalt(conn, req, utcDay)
                conn.commit()
                return traceId
            } catch (ex: Exception) {
                conn.rollback()
                throw ex
            }
        }
    }

    /**
     * Records a forensic Box 1 trace row when an inference call fails mid-flight (HTTP 5xx, timeout, drift)
     * while releasing any active daily budget reservation (`M-08`).
     */
    fun persistFailedBox1Trace(
        req: GatewayInferenceRequest,
        modelOrigin: String,
        modelSnapshotId: String,
        endpointRegion: String,
        httpStatus: Int,
        errorCode: String,
        errorSummary: String,
        reservationId: UUID? = null,
    ): UUID {
        val traceId = UUID.randomUUID()
        val safeRegion = if (endpointRegion.lowercase() in GatewayPolicyGates.ALLOWED_SEOUL_REGIONS) {
            endpointRegion.lowercase()
        } else {
            normalizedEnclaveRegion
        }
        val details = mapOf(
            "failure_error_code" to errorCode,
            "failure_summary" to CanonicalJson.normalizeNfc(errorSummary).take(512),
            "http_status" to httpStatus,
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                conn.prepareStatement(
                    """
                    INSERT INTO gateway.box1_enclave_trace (
                        trace_id, call_id, entity_id, work_unit_id, workflow_id, trigger_kind,
                        enclave_region, model_origin, model_snapshot_id, network_state,
                        endpoint_region, cache_mode, thinking_effort, prompt_template_sha256,
                        prompt_prefix_sha256, taint_origin, input_tokens, output_tokens,
                        cache_read_tokens, cache_write_tokens, reasoning_tokens,
                        latency_ms, http_status, error_code, detailed_trace_json, recorded_at_utc
                    ) VALUES (
                        ?, ?, ?, ?, ?, ?,
                        ?, ?, ?, ?,
                        ?, 'EPHEMERAL', ?, ?,
                        ?, ?, 0, 0,
                        0, 0, 0,
                        0, ?, ?, ?::jsonb, ?
                    )
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, traceId)
                    ps.setObject(2, req.callId)
                    ps.setString(3, req.entityId.value)
                    ps.setString(4, CanonicalJson.normalizeNfc(req.workUnitId))
                    ps.setString(5, CanonicalJson.normalizeNfc(req.workflowId))
                    ps.setString(6, req.triggerKind.name)
                    ps.setString(7, normalizedEnclaveRegion)
                    ps.setString(8, CanonicalJson.normalizeNfc(modelOrigin))
                    ps.setString(9, CanonicalJson.normalizeNfc(modelSnapshotId))
                    ps.setString(10, req.networkState.name)
                    ps.setString(11, safeRegion)
                    ps.setString(12, req.thinkingEffort.name)
                    ps.setString(13, req.promptTemplateSha256)
                    ps.setString(14, CanonicalJson.sha256Tagged(req.staticZone1Prefix))
                    ps.setString(15, req.taintOrigin.name)
                    ps.setInt(16, httpStatus)
                    ps.setString(17, errorCode)
                    ps.setString(18, CanonicalJson.serialize(details))
                    ps.setTimestamp(19, Timestamp.from(req.nowUtc))
                    ps.executeUpdate()
                }
                if (reservationId != null) {
                    conn.prepareStatement(
                        """
                        UPDATE gateway.daily_compute_reservation
                        SET status = 'RELEASED', settled_at_utc = ?
                        WHERE reservation_id = ? AND entity_id = ? AND status = 'ACTIVE'
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setTimestamp(1, Timestamp.from(req.nowUtc))
                        ps.setObject(2, reservationId)
                        ps.setString(3, req.entityId.value)
                        ps.executeUpdate()
                    }
                }
                conn.commit()
                return traceId
            } catch (ex: Exception) {
                conn.rollback()
                throw ex
            }
        }
    }

    private fun detectAndRecordPhantomReasoningCanary(
        conn: Connection,
        req: GatewayInferenceRequest,
        resp: GatewayInferenceResponse,
    ) {
        val reasoning = resp.usage.reasoningTokens
        val output = resp.usage.outputTokens
        // Overflow-safe division comparison (`M-10`)
        val exceedsRatio = reasoning >= phantomReasoningMinTokens &&
            (reasoning / phantomReasoningRatioThreshold) >= maxOf(1L, output)
        val reason = when {
            reasoning > 0L && output == 0L -> "ZERO_OUTPUT_WITH_REASONING_TOKENS"
            resp.provenance.thinkingEffort == ThinkingEffortLevel.MINIMAL && reasoning > 0L -> "UNREQUESTED_REASONING_ON_MINIMAL_EFFORT"
            exceedsRatio -> "EXCESSIVE_REASONING_TO_OUTPUT_RATIO"
            else -> null
        } ?: return

        insertSecurityAlert(
            conn = conn,
            entityId = req.entityId,
            alertKind = "PHANTOM_REASONING_CANARY",
            severity = "HIGH",
            workflowId = req.workflowId,
            errorCode = "WARN_PHANTOM_REASONING_DETECTED",
            metadata = mapOf(
                "canary_reason" to reason,
                "call_id" to resp.callId.toString(),
                "work_unit_id" to req.workUnitId,
                "model_snapshot_id" to resp.provenance.modelSnapshotId,
                "reasoning_tokens" to reasoning,
                "output_tokens" to output,
                "thinking_effort" to resp.provenance.thinkingEffort.name,
            ),
            nowUtc = req.nowUtc,
        )
    }

    private fun detectAndRecordHourlyRunawayWonAlert(
        conn: Connection,
        req: GatewayInferenceRequest,
        utcHourBucket: String,
    ) {
        val alertCap = conn.prepareStatement(
            "SELECT per_workflow_hourly_won_alert FROM gateway.gateway_entity_policy WHERE entity_id = ?",
        ).use { ps ->
            ps.setString(1, req.entityId.value)
            ps.executeQuery().use { rs -> if (rs.next()) rs.getLong(1) else 50_000L }
        }
        val hourlySum = conn.prepareStatement(
            """
            SELECT COALESCE(SUM(est_cost_won), 0)
            FROM gateway.daily_compute_spend
            WHERE entity_id = ? AND workflow_id = ? AND utc_hour_bucket = ?
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, req.entityId.value)
            ps.setString(2, CanonicalJson.normalizeNfc(req.workflowId))
            ps.setString(3, utcHourBucket)
            ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
        }
        if (hourlySum > alertCap) {
            insertSecurityAlert(
                conn = conn,
                entityId = req.entityId,
                alertKind = "RUNAWAY_HOURLY_WON_ALERT",
                severity = "HIGH",
                workflowId = req.workflowId,
                errorCode = "WARN_RUNAWAY_HOURLY_COMPUTE_WON",
                metadata = mapOf(
                    "utc_hour_bucket" to utcHourBucket,
                    "hourly_won_spent" to hourlySum,
                    "hourly_won_alert_threshold" to alertCap,
                ),
                nowUtc = req.nowUtc,
            )
        }
    }

    private fun reconcilePostCallDailyCapHalt(
        conn: Connection,
        req: GatewayInferenceRequest,
        utcDay: java.time.LocalDate,
    ) {
        val cap = conn.prepareStatement(
            "SELECT daily_compute_won_cap FROM gateway.gateway_entity_policy WHERE entity_id = ?",
        ).use { ps ->
            ps.setString(1, req.entityId.value)
            ps.executeQuery().use { rs -> if (rs.next()) rs.getLong(1) else 500_000L }
        }
        val spent = conn.prepareStatement(
            "SELECT COALESCE(SUM(est_cost_won), 0) FROM gateway.daily_compute_spend WHERE entity_id = ? AND utc_day = ?",
        ).use { ps ->
            ps.setString(1, req.entityId.value)
            ps.setDate(2, Date.valueOf(utcDay))
            ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
        }
        if (spent >= cap) {
            conn.prepareStatement(
                """
                UPDATE gateway.run_circuit_breaker_state
                SET halted = TRUE, halt_reason_code = 'ERR_CIRCUIT_BREAKER_DAILY_WON_CAP', updated_at_utc = ?
                WHERE run_id = ? AND entity_id = ?
                """.trimIndent(),
            ).use { ps ->
                ps.setTimestamp(1, Timestamp.from(req.nowUtc))
                ps.setObject(2, req.runId)
                ps.setString(3, req.entityId.value)
                ps.executeUpdate()
            }
        }
    }

    fun queryFiveBucketRollup(
        entityId: EntityId,
        workUnitId: String? = null,
        workflowId: String? = null,
        triggerKind: TriggerKind? = null,
    ): List<FiveBucketRollup> {
        val sql = StringBuilder(
            """
            SELECT entity_id, work_unit_id, workflow_id, trigger_kind,
                   COUNT(*) AS call_count,
                   COALESCE(SUM(input_tokens), 0) AS input_tokens,
                   COALESCE(SUM(output_tokens), 0) AS output_tokens,
                   COALESCE(SUM(cache_read_tokens), 0) AS cache_read_tokens,
                   COALESCE(SUM(cache_write_tokens), 0) AS cache_write_tokens,
                   COALESCE(SUM(reasoning_tokens), 0) AS reasoning_tokens,
                   COALESCE(SUM(est_cost_won), 0) AS total_est_cost_won
            FROM gateway.daily_compute_spend
            WHERE entity_id = ?
            """.trimIndent(),
        )
        val params = mutableListOf<Any>(entityId.value)
        if (workUnitId != null) {
            sql.append(" AND work_unit_id = ?")
            params.add(CanonicalJson.normalizeNfc(workUnitId))
        }
        if (workflowId != null) {
            sql.append(" AND workflow_id = ?")
            params.add(CanonicalJson.normalizeNfc(workflowId))
        }
        if (triggerKind != null) {
            sql.append(" AND trigger_kind = ?")
            params.add(triggerKind.name)
        }
        sql.append(" GROUP BY entity_id, work_unit_id, workflow_id, trigger_kind ORDER BY work_unit_id, workflow_id, trigger_kind")

        val results = mutableListOf<FiveBucketRollup>()
        writerPool.connection.use { conn ->
            conn.prepareStatement(sql.toString()).use { ps ->
                params.forEachIndexed { idx, p -> ps.setObject(idx + 1, p) }
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        results.add(
                            FiveBucketRollup(
                                entityId = EntityId(rs.getString("entity_id")),
                                workUnitId = rs.getString("work_unit_id"),
                                workflowId = rs.getString("workflow_id"),
                                triggerKind = TriggerKind.valueOf(rs.getString("trigger_kind")),
                                callCount = rs.getLong("call_count"),
                                usage = TokenUsageBuckets(
                                    inputTokens = rs.getLong("input_tokens"),
                                    outputTokens = rs.getLong("output_tokens"),
                                    cacheReadTokens = rs.getLong("cache_read_tokens"),
                                    cacheWriteTokens = rs.getLong("cache_write_tokens"),
                                    reasoningTokens = rs.getLong("reasoning_tokens"),
                                ),
                                totalEstCostWon = rs.getLong("total_est_cost_won"),
                            ),
                        )
                    }
                }
            }
        }
        return results
    }

    // =========================================================================
    // Box 1: Time-Bound Customer-Granted Triage Access (Zero Standing DB Access)
    // =========================================================================

    fun grantTriageAccess(
        entityId: EntityId,
        granteeEngineerId: String,
        grantedByCustomerSeatId: String,
        purposeCode: String,
        customerApprovalActId: UUID,
        duration: Duration,
        nowUtc: Instant = Instant.now(),
    ): Box1TriageGrant {
        if (granteeEngineerId.isBlank() || purposeCode.isBlank() || grantedByCustomerSeatId.isBlank()) {
            throw Layer0Error("ERR_TRIAGE_GRANT_INVALID", "granteeEngineerId, grantedByCustomerSeatId, and purposeCode must not be blank")
        }
        if (grantedByCustomerSeatId.uppercase().startsWith("AI_") || grantedByCustomerSeatId.uppercase().startsWith("AGENT_")) {
            throw Layer0Error("ERR_AGENT_NO_JEONGYEOL", "AI agents cannot grant customer triage access")
        }
        if (duration.isZero || duration.isNegative || duration > Duration.ofHours(24)) {
            throw Layer0Error(
                "ERR_TRIAGE_GRANT_DURATION_EXCEEDED",
                "Customer triage access grant must be strictly between 1s and 24h (WR-05 zero standing access)",
            )
        }

        val grantId = UUID.randomUUID()
        val expiresAt = nowUtc.plus(duration)

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                assertActiveHumanSeat(conn, entityId, grantedByCustomerSeatId)

                // Verify approval act is COMMITTED, authored by HUMAN on matching seat_id in same entity (`M-07`).
                val actValid = conn.prepareStatement(
                    """
                    SELECT 1 FROM t3.sealed_act
                    WHERE act_id = ?
                      AND entity_id = ?
                      AND outcome = 'COMMITTED'
                      AND COALESCE(actor_ref_json ->> 'actor_kind', '') = 'HUMAN'
                      AND COALESCE(actor_ref_json ->> 'seat_id', '') = ?
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, customerApprovalActId)
                    ps.setString(2, entityId.value)
                    ps.setString(3, grantedByCustomerSeatId)
                    ps.executeQuery().use { rs -> rs.next() }
                }
                if (!actValid) {
                    throw Layer0Error(
                        "ERR_TRIAGE_GRANT_INVALID",
                        "customer_approval_act_id must be a COMMITTED HUMAN sealed act from seat '$grantedByCustomerSeatId' in entity '${entityId.value}'",
                    )
                }

                conn.prepareStatement(
                    """
                    INSERT INTO gateway.box1_triage_grant (
                        grant_id, entity_id, grantee_engineer_id, granted_by_customer_seat_id,
                        purpose_code, customer_approval_act_id, granted_at_utc, expires_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, grantId)
                    ps.setString(2, entityId.value)
                    ps.setString(3, CanonicalJson.normalizeNfc(granteeEngineerId))
                    ps.setString(4, grantedByCustomerSeatId)
                    ps.setString(5, CanonicalJson.normalizeNfc(purposeCode))
                    ps.setObject(6, customerApprovalActId)
                    ps.setTimestamp(7, Timestamp.from(nowUtc))
                    ps.setTimestamp(8, Timestamp.from(expiresAt))
                    ps.executeUpdate()
                }
                conn.commit()
            } catch (ex: Exception) {
                conn.rollback()
                throw ex
            }
        }
        return Box1TriageGrant(
            grantId = grantId,
            entityId = entityId,
            granteeEngineerId = granteeEngineerId,
            grantedByCustomerSeatId = grantedByCustomerSeatId,
            purposeCode = purposeCode,
            customerApprovalActId = customerApprovalActId,
            grantedAtUtc = nowUtc,
            expiresAtUtc = expiresAt,
        )
    }

    fun revokeTriageAccess(
        entityId: EntityId,
        grantId: UUID,
        revokedBySeatId: String,
        nowUtc: Instant = Instant.now(),
    ) {
        if (revokedBySeatId.isBlank()) {
            throw Layer0Error("ERR_TRIAGE_GRANT_INVALID", "revokedBySeatId must not be blank")
        }
        if (revokedBySeatId.uppercase().startsWith("AI_") || revokedBySeatId.uppercase().startsWith("AGENT_")) {
            throw Layer0Error("ERR_AGENT_NO_JEONGYEOL", "AI agents cannot mutate customer triage grants")
        }
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                assertActiveHumanSeat(conn, entityId, revokedBySeatId)
                val updated = conn.prepareStatement(
                    """
                    UPDATE gateway.box1_triage_grant
                    SET revoked_at_utc = ?, revoked_by_seat_id = ?
                    WHERE grant_id = ? AND entity_id = ? AND revoked_at_utc IS NULL
                    """.trimIndent(),
                ).use { ps ->
                    ps.setTimestamp(1, Timestamp.from(nowUtc))
                    ps.setString(2, revokedBySeatId)
                    ps.setObject(3, grantId)
                    ps.setString(4, entityId.value)
                    ps.executeUpdate()
                }
                if (updated != 1) {
                    throw Layer0Error("ERR_TRIAGE_GRANT_NOT_FOUND", "Active triage grant '$grantId' not found")
                }
                conn.commit()
            } catch (ex: Exception) {
                conn.rollback()
                throw ex
            }
        }
    }

    /**
     * Atomic single-transaction (`FOR SHARE`) verification + Box 1 trace read + immutable access audit (`M-07`).
     */
    fun readDetailedBox1Trace(
        entityId: EntityId,
        traceId: UUID,
        accessorEngineerId: String,
        grantId: UUID?,
        nowUtc: Instant = Instant.now(),
    ): Box1TraceRecord {
        if (grantId == null) {
            recordTriageAuditAndAlert(entityId, null, accessorEngineerId, traceId, "DENIED", "NO_ACTIVE_GRANT", nowUtc)
            throw Layer0Error("ERR_BOX1_TRIAGE_ACCESS_DENIED", "Box 1 trace access requires a customer-granted triage grant")
        }

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val denial = conn.prepareStatement(
                    """
                    SELECT entity_id, grantee_engineer_id, granted_at_utc, expires_at_utc, revoked_at_utc
                    FROM gateway.box1_triage_grant
                    WHERE grant_id = ?
                    FOR SHARE
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, grantId)
                    ps.executeQuery().use { rs ->
                        if (!rs.next()) {
                            "GRANT_NOT_FOUND" to false
                        } else {
                            val grantEntity = rs.getString("entity_id")
                            val grantee = rs.getString("grantee_engineer_id")
                            val grantedAt = rs.getTimestamp("granted_at_utc").toInstant()
                            val expiresAt = rs.getTimestamp("expires_at_utc").toInstant()
                            val revokedAt = rs.getTimestamp("revoked_at_utc")?.toInstant()
                            when {
                                grantEntity != entityId.value -> "CROSS_TENANT_GRANT_MISMATCH" to false
                                grantee != CanonicalJson.normalizeNfc(accessorEngineerId) -> "GRANTEE_IDENTITY_MISMATCH" to true
                                revokedAt != null -> "GRANT_REVOKED" to true
                                nowUtc.isBefore(grantedAt) -> "GRANT_NOT_YET_EFFECTIVE" to true
                                !nowUtc.isBefore(expiresAt) -> "GRANT_EXPIRED" to true
                                else -> null
                            }
                        }
                    }
                }

                if (denial != null) {
                    val (reasonCode, sameTenantFk) = denial
                    // Never pollute Entity B's audit table with Entity A's grant_id (`M-07`).
                    val auditGrantId = if (sameTenantFk) grantId else null
                    insertTriageAuditRow(conn, entityId, auditGrantId, accessorEngineerId, traceId, "DENIED", reasonCode, nowUtc)
                    insertSecurityAlert(
                        conn = conn,
                        entityId = entityId,
                        alertKind = "BOX1_TRIAGE_DENIED",
                        severity = "HIGH",
                        workflowId = null,
                        errorCode = "ERR_BOX1_TRIAGE_ACCESS_DENIED",
                        metadata = mapOf("reason_code" to reasonCode),
                        nowUtc = nowUtc,
                    )
                    conn.commit()
                    throw Layer0Error(
                        "ERR_BOX1_TRIAGE_ACCESS_DENIED",
                        "Box 1 trace read denied for entity='${entityId.value}' accessor='$accessorEngineerId': $reasonCode",
                    )
                }

                val trace = conn.prepareStatement(
                    """
                    SELECT * FROM gateway.box1_enclave_trace
                    WHERE trace_id = ? AND entity_id = ?
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, traceId)
                    ps.setString(2, entityId.value)
                    ps.executeQuery().use { rs ->
                        if (!rs.next()) null
                        else {
                            @Suppress("UNCHECKED_CAST")
                            val details = CanonicalJson.mapper.readValue(
                                rs.getString("detailed_trace_json"),
                                Map::class.java,
                            ) as Map<String, Any?>
                            Box1TraceRecord(
                                traceId = rs.getObject("trace_id", UUID::class.java),
                                callId = rs.getObject("call_id", UUID::class.java),
                                entityId = EntityId(rs.getString("entity_id")),
                                workUnitId = rs.getString("work_unit_id"),
                                workflowId = rs.getString("workflow_id"),
                                triggerKind = TriggerKind.valueOf(rs.getString("trigger_kind")),
                                enclaveRegion = rs.getString("enclave_region"),
                                modelOrigin = rs.getString("model_origin"),
                                modelSnapshotId = rs.getString("model_snapshot_id"),
                                networkState = NetworkState.valueOf(rs.getString("network_state")),
                                endpointRegion = rs.getString("endpoint_region"),
                                cacheMode = rs.getString("cache_mode"),
                                thinkingEffort = ThinkingEffortLevel.valueOf(rs.getString("thinking_effort")),
                                taintOrigin = OriginTaint.valueOf(rs.getString("taint_origin")),
                                usage = TokenUsageBuckets(
                                    inputTokens = rs.getLong("input_tokens"),
                                    outputTokens = rs.getLong("output_tokens"),
                                    cacheReadTokens = rs.getLong("cache_read_tokens"),
                                    cacheWriteTokens = rs.getLong("cache_write_tokens"),
                                    reasoningTokens = rs.getLong("reasoning_tokens"),
                                ),
                                latencyMs = rs.getLong("latency_ms"),
                                httpStatus = rs.getInt("http_status"),
                                errorCode = rs.getString("error_code"),
                                detailedTraceJson = details,
                                recordedAtUtc = rs.getTimestamp("recorded_at_utc").toInstant(),
                            )
                        }
                    }
                }
                if (trace == null) {
                    insertTriageAuditRow(conn, entityId, grantId, accessorEngineerId, traceId, "DENIED", "TRACE_NOT_FOUND", nowUtc)
                    insertSecurityAlert(
                        conn = conn,
                        entityId = entityId,
                        alertKind = "BOX1_TRIAGE_DENIED",
                        severity = "HIGH",
                        workflowId = null,
                        errorCode = "ERR_BOX1_TRACE_NOT_FOUND",
                        metadata = mapOf("reason_code" to "TRACE_NOT_FOUND"),
                        nowUtc = nowUtc,
                    )
                    conn.commit()
                    throw Layer0Error("ERR_BOX1_TRACE_NOT_FOUND", "Trace '$traceId' not found in entity '${entityId.value}'")
                }

                insertTriageAuditRow(conn, entityId, grantId, accessorEngineerId, traceId, "GRANTED", "TRIAGE_GRANT_VALID", nowUtc)
                conn.commit()
                return trace
            } catch (ex: Layer0Error) {
                throw ex
            } catch (ex: Exception) {
                conn.rollback()
                throw ex
            }
        }
    }

    private fun assertActiveHumanSeat(conn: Connection, entityId: EntityId, seatId: String) {
        val seatActive = conn.prepareStatement(
            """
            SELECT status FROM t1_org_seat
            WHERE entity_id = ? AND seat_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, seatId)
            ps.executeQuery().use { rs -> rs.next() && rs.getString("status") == "ACTIVE" }
        }
        if (!seatActive) {
            throw Layer0Error(
                "ERR_SEAT_ABOLISHED_OR_INACTIVE",
                "Customer seat '$seatId' is not ACTIVE in entity '${entityId.value}'",
            )
        }
    }

    private fun insertTriageAuditRow(
        conn: Connection,
        entityId: EntityId,
        grantId: UUID?,
        accessorId: String,
        traceId: UUID?,
        outcome: String,
        reasonCode: String,
        nowUtc: Instant,
    ) {
        conn.prepareStatement(
            """
            INSERT INTO gateway.box1_triage_access_audit (
                audit_id, entity_id, grant_id, accessor_id, target_trace_id, outcome, reason_code, accessed_at_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setString(2, entityId.value)
            ps.setObject(3, grantId)
            ps.setString(4, CanonicalJson.normalizeNfc(accessorId))
            ps.setObject(5, traceId)
            ps.setString(6, outcome)
            ps.setString(7, reasonCode)
            ps.setTimestamp(8, Timestamp.from(nowUtc))
            ps.executeUpdate()
        }
    }

    private fun recordTriageAuditAndAlert(
        entityId: EntityId,
        grantId: UUID?,
        accessorId: String,
        traceId: UUID?,
        outcome: String,
        reasonCode: String,
        nowUtc: Instant,
    ) {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                insertTriageAuditRow(conn, entityId, grantId, accessorId, traceId, outcome, reasonCode, nowUtc)
                if (outcome == "DENIED") {
                    insertSecurityAlert(
                        conn = conn,
                        entityId = entityId,
                        alertKind = "BOX1_TRIAGE_DENIED",
                        severity = "HIGH",
                        workflowId = null,
                        errorCode = "ERR_BOX1_TRIAGE_ACCESS_DENIED",
                        metadata = mapOf("reason_code" to reasonCode),
                        nowUtc = nowUtc,
                    )
                }
                conn.commit()
            } catch (ex: Exception) {
                conn.rollback()
                throw ex
            }
        }
    }

    // =========================================================================
    // Box 2: Central Vendor Store 3 Closed-Set Numbers-Only Exporter
    // =========================================================================

    fun exportToStore3(
        entityId: EntityId,
        destinationUrl: String,
        envelope: Map<String, Any?>,
        nowUtc: Instant = Instant.now(),
    ): Box2ExportReceipt {
        if (isEnclaveFrozen(entityId)) {
            throw Layer0Error("ERR_ENCLAVE_FROZEN", "Entity '${entityId.value}' is halted by Application/Auto Freeze")
        }
        val uri = validateStore3Destination(entityId, destinationUrl, nowUtc)
        val policy = loadEntityPolicy(entityId)
        validateBox2Envelope(
            payload = envelope,
            counselQ32Cleared = policy.counselQ32Cleared,
            q32InfraOnlyFallback = policy.q32InfraOnlyFallback,
        )

        val proxy = store3Proxy
            ?: throw Layer0Error("ERR_STORE3_PROXY_UNCONFIGURED", "Store 3 outbound proxy is not configured")

        val canonicalBody = CanonicalJson.serialize(envelope)
        val payloadSha = CanonicalJson.sha256Tagged(canonicalBody)
        val proxyResp = proxy.execute(
            ProxyHttpRequest(
                entityId = entityId,
                method = "POST",
                targetUrl = destinationUrl,
                bodyJson = canonicalBody,
                gatewayControlHeaders = mapOf(
                    "X-OS-Telemetry-Boundary" to "BOX2_NUMBERS_ONLY",
                ),
            ),
        )
        if (proxyResp.statusCode !in 200..299) {
            throw Layer0Error("ERR_STORE3_EXPORT_HTTP_FAILURE", "Store 3 endpoint returned HTTP ${proxyResp.statusCode}")
        }

        val exportId = UUID.randomUUID()
        val schemaVersion = envelope["schema_version"].toString()
        val eventKind = envelope["event_kind"].toString()
        val tenantOpaqueHash = envelope["tenant_opaque_hash"].toString()

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                conn.prepareStatement(
                    """
                    INSERT INTO gateway.box2_store3_export_log (
                        export_id, entity_id, tenant_opaque_hash, destination_host,
                        schema_version, event_kind, payload_json, payload_sha256,
                        http_status, exported_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?::jsonb, ?, ?, ?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, exportId)
                    ps.setString(2, entityId.value)
                    ps.setString(3, tenantOpaqueHash)
                    ps.setString(4, uri.host.lowercase().trimEnd('.'))
                    ps.setString(5, schemaVersion)
                    ps.setString(6, eventKind)
                    ps.setString(7, canonicalBody)
                    ps.setString(8, payloadSha)
                    ps.setInt(9, proxyResp.statusCode)
                    ps.setTimestamp(10, Timestamp.from(nowUtc))
                    ps.executeUpdate()
                }
                conn.commit()
            } catch (ex: Exception) {
                conn.rollback()
                throw ex
            }
        }

        return Box2ExportReceipt(
            exportId = exportId,
            destinationHost = uri.host.lowercase().trimEnd('.'),
            schemaVersion = schemaVersion,
            eventKind = eventKind,
            payloadSha256 = payloadSha,
            httpStatus = proxyResp.statusCode,
        )
    }

    fun validateStore3Destination(entityId: EntityId, destinationUrl: String, nowUtc: Instant = Instant.now()): URI {
        val uri = try {
            URI(CanonicalJson.normalizeNfc(destinationUrl).trim())
        } catch (ex: Exception) {
            throw Layer0Error("ERR_INVALID_ENDPOINT_URL", "Malformed Store 3 URL: ${ex.message}")
        }
        val host = uri.host?.lowercase()?.trimEnd('.')
            ?: throw Layer0Error("ERR_INVALID_ENDPOINT_URL", "Store 3 URL missing host: '$destinationUrl'")
        val fullLower = destinationUrl.lowercase()

        if (BANNED_US_LOGGING_SAAS_TOKENS.any { host.contains(it) || fullLower.contains(it) }) {
            recordStandaloneAlert(
                entityId = entityId,
                alertKind = "US_LOGGING_SAAS_BLOCKED",
                severity = "CRITICAL",
                workflowId = null,
                errorCode = "ERR_US_LOGGING_SAAS_FORBIDDEN",
                metadata = mapOf("blocked_host" to host),
                nowUtc = nowUtc,
            )
            throw Layer0Error(
                "ERR_US_LOGGING_SAAS_FORBIDDEN",
                "FB-1.2/2.6 permanently bans exporting telemetry/traces to third-party US logging SaaS '$host'",
            )
        }

        if (BANNED_OUTSOURCED_SOC_TOKENS.any { host.contains(it) || fullLower.contains(it) }) {
            throw Layer0Error(
                "ERR_OUTSOURCED_SOC_FORBIDDEN",
                "WR-05 bans outsourced third-party SOC destinations ('$host'); run 100% in-house monitoring",
            )
        }

        val scheme = uri.scheme?.lowercase() ?: ""
        val isLoopback = host == "127.0.0.1" || host == "localhost"
        if (scheme != "https" && !(allowLoopbackStore3ForTest && scheme == "http" && isLoopback)) {
            throw Layer0Error("ERR_TLS_1_3_REQUIRED", "Store 3 export requires TLS 1.3 HTTPS, got scheme='$scheme' host='$host'")
        }

        val effectivePort = if (uri.port > 0) uri.port else if (scheme == "https") 443 else 80
        if ((host to effectivePort) !in normalizedAllowedStore3HostPorts) {
            recordStandaloneAlert(
                entityId = entityId,
                alertKind = "US_LOGGING_SAAS_BLOCKED",
                severity = "CRITICAL",
                workflowId = null,
                errorCode = "ERR_US_LOGGING_SAAS_FORBIDDEN",
                metadata = mapOf("blocked_host" to "$host:$effectivePort"),
                nowUtc = nowUtc,
            )
            throw Layer0Error(
                "ERR_US_LOGGING_SAAS_FORBIDDEN",
                "Store 3 destination '$host:$effectivePort' is not on the approved Seoul Store 3 allow-list",
            )
        }
        return uri
    }

    // =========================================================================
    // WR-05 In-House Monitoring, Auto-Freeze & Monthly Access-Log Summary
    // =========================================================================

    fun triggerEnclaveFreeze(entityId: EntityId, reasonCode: String, actor: String, nowUtc: Instant = Instant.now()) {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                conn.prepareStatement(
                    """
                    INSERT INTO gateway.enclave_freeze_state (entity_id, frozen, freeze_reason_code, frozen_by_actor, frozen_at_utc, updated_at_utc)
                    VALUES (?, TRUE, ?, ?, ?, ?)
                    ON CONFLICT (entity_id) DO UPDATE SET
                        frozen = TRUE,
                        freeze_reason_code = EXCLUDED.freeze_reason_code,
                        frozen_by_actor = EXCLUDED.frozen_by_actor,
                        frozen_at_utc = EXCLUDED.frozen_at_utc,
                        updated_at_utc = EXCLUDED.updated_at_utc
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, reasonCode)
                    ps.setString(3, actor)
                    ps.setTimestamp(4, Timestamp.from(nowUtc))
                    ps.setTimestamp(5, Timestamp.from(nowUtc))
                    ps.executeUpdate()
                }
                insertSecurityAlert(
                    conn = conn,
                    entityId = entityId,
                    alertKind = "AUTO_FREEZE_TRIGGERED",
                    severity = "CRITICAL",
                    workflowId = null,
                    errorCode = reasonCode,
                    metadata = mapOf("frozen_by_actor" to actor),
                    nowUtc = nowUtc,
                )
                conn.commit()
            } catch (ex: Exception) {
                conn.rollback()
                throw ex
            }
        }
    }

    fun isEnclaveFrozen(entityId: EntityId): Boolean {
        writerPool.connection.use { conn ->
            conn.prepareStatement(
                "SELECT frozen FROM gateway.enclave_freeze_state WHERE entity_id = ?",
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.executeQuery().use { rs ->
                    return rs.next() && rs.getBoolean("frozen")
                }
            }
        }
    }

    fun generateMonthlyAccessLogSummary(
        entityId: EntityId,
        fromUtc: Instant,
        toUtc: Instant,
    ): MonthlyAccessLogSummary {
        var granted = 0L
        var denied = 0L
        val alertCounts = linkedMapOf<String, Long>()
        writerPool.connection.use { conn ->
            conn.prepareStatement(
                """
                SELECT outcome, COUNT(*) AS cnt
                FROM gateway.box1_triage_access_audit
                WHERE entity_id = ? AND accessed_at_utc >= ? AND accessed_at_utc < ?
                GROUP BY outcome
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setTimestamp(2, Timestamp.from(fromUtc))
                ps.setTimestamp(3, Timestamp.from(toUtc))
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        when (rs.getString("outcome")) {
                            "GRANTED" -> granted = rs.getLong("cnt")
                            "DENIED" -> denied = rs.getLong("cnt")
                        }
                    }
                }
            }
            conn.prepareStatement(
                """
                SELECT alert_kind, COUNT(*) AS cnt
                FROM gateway.security_alert_log
                WHERE entity_id = ? AND recorded_at_utc >= ? AND recorded_at_utc < ?
                GROUP BY alert_kind
                ORDER BY alert_kind
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setTimestamp(2, Timestamp.from(fromUtc))
                ps.setTimestamp(3, Timestamp.from(toUtc))
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        alertCounts[rs.getString("alert_kind")] = rs.getLong("cnt")
                    }
                }
            }
        }
        return MonthlyAccessLogSummary(
            entityId = entityId,
            windowFromUtc = fromUtc,
            windowToUtc = toUtc,
            triageReadsGranted = granted,
            triageReadsDenied = denied,
            alertCountsByKind = alertCounts,
        )
    }

    fun recordStandaloneAlert(
        entityId: EntityId,
        alertKind: String,
        severity: String,
        workflowId: String?,
        errorCode: String,
        metadata: Map<String, Any?>,
        nowUtc: Instant = Instant.now(),
    ) {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                insertSecurityAlert(conn, entityId, alertKind, severity, workflowId, errorCode, metadata, nowUtc)
                conn.commit()
            } catch (ex: Exception) {
                conn.rollback()
                throw ex
            }
        }
    }

    fun upsertEntityPolicy(policy: GatewayEntityPolicy, nowUtc: Instant = Instant.now()) {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                conn.prepareStatement(
                    """
                    INSERT INTO gateway.gateway_entity_policy (
                        entity_id, max_steps_per_run, max_retries_per_step,
                        daily_compute_won_cap, per_workflow_hourly_won_alert,
                        vertex_seoul_activation_cleared, counsel_q32_cleared,
                        q32_infra_only_fallback, updated_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (entity_id) DO UPDATE SET
                        max_steps_per_run = EXCLUDED.max_steps_per_run,
                        max_retries_per_step = EXCLUDED.max_retries_per_step,
                        daily_compute_won_cap = EXCLUDED.daily_compute_won_cap,
                        per_workflow_hourly_won_alert = EXCLUDED.per_workflow_hourly_won_alert,
                        vertex_seoul_activation_cleared = EXCLUDED.vertex_seoul_activation_cleared,
                        counsel_q32_cleared = EXCLUDED.counsel_q32_cleared,
                        q32_infra_only_fallback = EXCLUDED.q32_infra_only_fallback,
                        updated_at_utc = EXCLUDED.updated_at_utc
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, policy.entityId.value)
                    ps.setInt(2, policy.maxStepsPerRun)
                    ps.setInt(3, policy.maxRetriesPerStep)
                    ps.setLong(4, policy.dailyComputeWonCap)
                    ps.setLong(5, policy.perWorkflowHourlyWonAlert)
                    ps.setBoolean(6, policy.vertexSeoulActivationCleared)
                    ps.setBoolean(7, policy.counselQ32Cleared)
                    ps.setBoolean(8, policy.q32InfraOnlyFallback)
                    ps.setTimestamp(9, Timestamp.from(nowUtc))
                    ps.executeUpdate()
                }
                conn.commit()
            } catch (ex: Exception) {
                conn.rollback()
                throw ex
            }
        }
    }

    fun loadEntityPolicy(entityId: EntityId): GatewayEntityPolicy {
        writerPool.connection.use { conn ->
            conn.prepareStatement(
                "SELECT * FROM gateway.gateway_entity_policy WHERE entity_id = ?",
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.executeQuery().use { rs ->
                    if (!rs.next()) return GatewayEntityPolicy(entityId = entityId)
                    return GatewayEntityPolicy(
                        entityId = entityId,
                        maxStepsPerRun = rs.getInt("max_steps_per_run"),
                        maxRetriesPerStep = rs.getInt("max_retries_per_step"),
                        dailyComputeWonCap = rs.getLong("daily_compute_won_cap"),
                        perWorkflowHourlyWonAlert = rs.getLong("per_workflow_hourly_won_alert"),
                        vertexSeoulActivationCleared = rs.getBoolean("vertex_seoul_activation_cleared"),
                        counselQ32Cleared = rs.getBoolean("counsel_q32_cleared"),
                        q32InfraOnlyFallback = rs.getBoolean("q32_infra_only_fallback"),
                    )
                }
            }
        }
    }

    companion object {
        private val UTC_HOUR_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH")
        private val WINDOW_UTC_HOUR_RE = Regex("""^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:00:00Z$""")
        private val TENANT_HASH_RE = Regex("""^tnt_[a-f0-9]{16,32}$""")
        private val WORKFLOW_CODE_RE = Regex("""^[A-Z0-9][A-Z0-9_-]{1,47}$""")
        private val HANGUL_RE = Regex("""[\uac00-\ud7a3\u3131-\u318e]""")
        private val PII_OR_SECRET_VALUE_RE = Regex(
            """\b\d{6}-[1-8]\d{6}\b|\b\d{3}-\d{2}-\d{5}\b|\b01[016789]-?\d{3,4}-?\d{4}\b|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}""",
            RegexOption.IGNORE_CASE,
        )

        private val BANNED_US_LOGGING_SAAS_TOKENS: List<String> = listOf(
            "langchain",
            "langsmith",
            "langfuse",
            "helicone",
            "braintrust",
            "wandb",
            "datadog",
            "newrelic",
            "nr-data",
            "sentry",
            "honeycomb",
            "logtail",
            "papertrail",
            "splunk",
            "sumologic",
            "mixpanel",
            "segment",
            "amplitude",
            "posthog",
        )

        private val BANNED_OUTSOURCED_SOC_TOKENS: List<String> = listOf(
            "skshieldus", "shieldus", "ahnlab", "megazone",
        )

        private val ALLOWED_BOX2_KEYS: Set<String> = setOf(
            "schema_version",
            "tenant_opaque_hash",
            "window_utc_hour",
            "event_kind",
            "workflow_code",
            "trigger_kind",
            "pack_clause_code",
            "error_code",
            "run_count",
            "pass_count",
            "fail_count",
            "retry_count",
            "step_latency_ms",
            "p95_latency_ms",
            "input_tokens",
            "output_tokens",
            "cache_read_tokens",
            "cache_write_tokens",
            "reasoning_tokens",
            "firm_daily_card_count",
            "bucket_scope",
            "distinct_approver_bucket",
            "aggregate_edit_rate_bps",
        )

        private val FORBIDDEN_BOX2_KEY_SUBSTRINGS: List<String> = listOf(
            "prompt", "invoice", "file", "content", "body", "message", "response", "text",
            "prose", "memo", "note", "name", "person", "user", "seat", "employee", "party",
            "vendor", "customer", "counterparty", "owner", "ceo", "rrn", "frn", "biz_reg",
            "account", "bank", "phone", "email", "kakao", "sql", "rule_expr",
            "won", "krw", "usd", "amount", "price", "cost", "margin", "rebate", "discount",
            "balance", "tolerance", "threshold",
            "dwell", "review_sec", "click", "scroll", "screen_time", "keystroke", "mouse_move",
            "hours_saved", "time_saved",
        )

        private val ALLOWED_EVENT_KINDS_DAY1: Set<String> = setOf(
            "INFRA_HEALTH",
            "STATUTORY_RULE_COVERAGE",
            "UNMAPPED_STATUTORY_CLASS",
            "REPLAY_STATUS",
            "FIRM_AGGREGATE_CARD_LOAD",
        )

        private val ALLOWED_TRIGGER_KINDS: Set<String> = TriggerKind.entries.map { it.name }.toSet()
        private val ALLOWED_BUCKET_SCOPES: Set<String> = setOf("FIRM_WIDE", "TEAM_K5")

        private val REGISTERED_ERROR_CODES: MutableSet<String> = ConcurrentHashMap.newKeySet<String>().apply {
            addAll(
                listOf(
                    "NONE",
                    "ERR_NON_SEOUL_ENDPOINT_FORBIDDEN",
                    "ERR_CROSS_REGION_INFERENCE_FORBIDDEN",
                    "ERR_CN_MODEL_BANNED",
                    "ERR_PROVIDER_MANAGED_STATE_FORBIDDEN",
                    "ERR_MODEL_SNAPSHOT_NOT_PINNED",
                    "ERR_MODEL_PIN_EXPIRED",
                    "ERR_MODEL_SNAPSHOT_RECALLED",
                    "ERR_CIRCUIT_BREAKER_MAX_STEPS",
                    "ERR_CIRCUIT_BREAKER_MAX_RETRIES",
                    "ERR_CIRCUIT_BREAKER_DAILY_WON_CAP",
                    "ERR_ROOM1_EXTERNAL_MCP_FORBIDDEN",
                    "ERR_TAINTED_SECURITY_RISK_REDACTED",
                    "ERR_THINKING_EFFORT_DOWNGRADE_FORBIDDEN",
                    "ERR_UPSTREAM_TIMEOUT",
                    "ERR_UPSTREAM_5XX",
                    "ERR_UPSTREAM_RATE_LIMITED",
                    "WARN_PHANTOM_REASONING_DETECTED",
                ),
            )
        }

        private val REGISTERED_WORKFLOW_CODES: MutableSet<String> = ConcurrentHashMap.newKeySet<String>().apply {
            addAll(
                listOf(
                    "FN-01", "FN-02", "FN-03", "FN-04", "FN-05",
                    "TX-01", "TX-02", "TX-03A", "TX-05A",
                    "SL-01", "SL-02", "SL-03", "SL-04",
                    "PR-01", "HR-01", "LG-02", "EX-01", "EX-02", "EX-03",
                    "SW00", "SW01", "SW02", "RULE-FACTORY", "STAFF-AI", "GATEWAY-HEALTH",
                ),
            )
        }

        private val REGISTERED_CLAUSE_CODES: MutableSet<String> = ConcurrentHashMap.newKeySet<String>().apply {
            addAll(listOf("KR_VAT_ART70", "KR_SUBCONTRACT_ART13", "KR_COMM_ART398", "KR_WHT_ART129"))
        }

        fun registerAllowedWorkflowCodes(codes: Collection<String>) {
            for (c in codes) {
                if (!WORKFLOW_CODE_RE.matches(c)) {
                    throw Layer0Error("ERR_INVALID_WORKFLOW_CODE", "Invalid Box 2 workflow_code format: '$c'")
                }
                REGISTERED_WORKFLOW_CODES.add(c)
            }
        }

        fun registerAllowedBox2ErrorCodes(codes: Collection<String>) {
            for (c in codes) {
                if (!Regex("""^(?:NONE|ERR_[A-Z0-9_]{3,60}|WARN_[A-Z0-9_]{3,60})$""").matches(c)) {
                    throw Layer0Error("ERR_INVALID_ERROR_CODE", "Invalid Box 2 error code format: '$c'")
                }
                REGISTERED_ERROR_CODES.add(c)
            }
        }

        fun registerAllowedPackClauseCodes(codes: Collection<String>) {
            TelemetryValidator.registerPackClauseCodes(codes)
            REGISTERED_CLAUSE_CODES.addAll(codes)
        }

        /**
         * Fail-closed validator for Box 2 (`Store 3`) closed-set numbers-only telemetry envelopes.
         */
        fun validateBox2Envelope(
            payload: Map<String, Any?>,
            counselQ32Cleared: Boolean = false,
            q32InfraOnlyFallback: Boolean = false,
        ) {
            if (payload.isEmpty()) {
                throw Layer0Error("ERR_BOX2_TELEMETRY_LEAK_BLOCKED", "Empty Box 2 telemetry payload forbidden")
            }

            CanonicalJson.assertNoSurveillanceKeys(payload)
            for (rawKey in payload.keys) {
                val kl = CanonicalJson.normalizeNfc(rawKey).lowercase()
                if (kl.contains("hours_saved") || kl.contains("time_saved")) {
                    throw Layer0Error(
                        "ERR_VAGUE_ROI_METRIC_FORBIDDEN",
                        "FB-1.8 bans vague '$rawKey' ROI metrics; ground ROI solely in settled integer won catches",
                    )
                }
                if (kl.contains("dwell") || kl.contains("review_sec") || kl.contains("click") ||
                    kl.contains("scroll") || kl.contains("screen_time") || kl.contains("keystroke") ||
                    kl.contains("mouse_move")
                ) {
                    throw Layer0Error(
                        "ERR_SURVEILLANCE_KEY_FORBIDDEN",
                        "Forbidden behavioral surveillance key '$rawKey' rejected in Box 2 telemetry",
                    )
                }
            }

            for ((rawKey, value) in payload) {
                val k = CanonicalJson.normalizeNfc(rawKey)
                val kl = k.lowercase()
                if (FORBIDDEN_BOX2_KEY_SUBSTRINGS.any { kl.contains(it) }) {
                    throw Layer0Error(
                        "ERR_BOX2_TELEMETRY_LEAK_BLOCKED",
                        "Forbidden content/PII/commercial key '$k' rejected from Box 2 Store 3 export",
                    )
                }
                if (k !in ALLOWED_BOX2_KEYS) {
                    throw Layer0Error(
                        "ERR_BOX2_TELEMETRY_LEAK_BLOCKED",
                        "Key '$k' is not in closed Box 2 numbers-only allow-list",
                    )
                }
                if (value == null) {
                    throw Layer0Error("ERR_BOX2_TELEMETRY_LEAK_BLOCKED", "Null value forbidden at Box 2 key '$k'")
                }
                if (value is Map<*, *> || value is Iterable<*> || value is Array<*>) {
                    throw Layer0Error("ERR_BOX2_TELEMETRY_LEAK_BLOCKED", "Nested structure forbidden at Box 2 key '$k'")
                }
                if (value is Float || value is Double || value is BigDecimal) {
                    throw Layer0Error("ERR_FLOAT_FORBIDDEN", "Floating-point number forbidden at Box 2 key '$k'")
                }
                if (value is Number && value.toLong() < 0L) {
                    throw Layer0Error("ERR_BOX2_TELEMETRY_LEAK_BLOCKED", "Negative counter forbidden at Box 2 key '$k'")
                }
                if (value is String) {
                    if (value.contains('\n') || value.contains('\r')) {
                        throw Layer0Error("ERR_BOX2_TELEMETRY_LEAK_BLOCKED", "Newline forbidden in Box 2 key '$k'")
                    }
                    if (HANGUL_RE.containsMatchIn(value)) {
                        throw Layer0Error("ERR_BOX2_TELEMETRY_LEAK_BLOCKED", "Korean/free text forbidden in Box 2 key '$k'")
                    }
                    if (PII_OR_SECRET_VALUE_RE.containsMatchIn(value)) {
                        throw Layer0Error("ERR_BOX2_TELEMETRY_LEAK_BLOCKED", "PII/identifier pattern detected in Box 2 key '$k'")
                    }
                }
            }

            val schemaVersion = payload["schema_version"] as? String
            if (schemaVersion != "Store3NumbersOnlyV1" && schemaVersion != "OutboundTelemetryEnvelopeV1") {
                throw Layer0Error("ERR_BOX2_TELEMETRY_LEAK_BLOCKED", "Unsupported Box 2 schema_version: '$schemaVersion'")
            }

            if (schemaVersion == "OutboundTelemetryEnvelopeV1") {
                val coreErrors = TelemetryValidator.validate(
                    payload = payload,
                    counselQ32Cleared = counselQ32Cleared,
                    q32InfraOnlyFallback = q32InfraOnlyFallback,
                )
                if (coreErrors.isNotEmpty()) {
                    throw Layer0Error(
                        "ERR_BOX2_TELEMETRY_LEAK_BLOCKED",
                        "OutboundTelemetryEnvelopeV1 rejected: ${coreErrors.joinToString(", ")}",
                    )
                }
            }

            val tenantHash = payload["tenant_opaque_hash"] as? String
            if (tenantHash == null || !TENANT_HASH_RE.matches(tenantHash)) {
                throw Layer0Error("ERR_BOX2_TELEMETRY_LEAK_BLOCKED", "Invalid tenant_opaque_hash format")
            }

            val windowHour = payload["window_utc_hour"] as? String
            if (windowHour == null || !WINDOW_UTC_HOUR_RE.matches(windowHour)) {
                throw Layer0Error("ERR_BOX2_TELEMETRY_LEAK_BLOCKED", "Invalid window_utc_hour format: '$windowHour'")
            }
            try {
                Instant.parse(windowHour)
            } catch (_: Exception) {
                throw Layer0Error("ERR_BOX2_TELEMETRY_LEAK_BLOCKED", "Invalid calendar timestamp in window_utc_hour: '$windowHour'")
            }

            val eventKind = payload["event_kind"] as? String
                ?: throw Layer0Error("ERR_BOX2_TELEMETRY_LEAK_BLOCKED", "Missing event_kind")
            if (q32InfraOnlyFallback && eventKind != "INFRA_HEALTH") {
                throw Layer0Error(
                    "ERR_Q32_IF_B_INFRA_ONLY_FALLBACK_ACTIVE",
                    "Q3.2 If B fallback restricts Box 2 telemetry strictly to INFRA_HEALTH",
                )
            }
            if (eventKind == "AGGREGATE_MODULE_QUALITY_RATE") {
                if (!counselQ32Cleared) {
                    throw Layer0Error(
                        "ERR_COUNSEL_Q32_REQUIRED_FOR_QUALITY_RATE",
                        "AGGREGATE_MODULE_QUALITY_RATE remains customer-local until Privacy Counsel Q3.2 clears",
                    )
                }
                val scope = payload["bucket_scope"] as? String
                val approvers = (payload["distinct_approver_bucket"] as? Number)?.toLong() ?: 0L
                val bps = (payload["aggregate_edit_rate_bps"] as? Number)?.toLong() ?: -1L
                // Enforce k >= 5 unconditionally across BOTH FIRM_WIDE and TEAM_K5 (`M-11`).
                if (scope !in ALLOWED_BUCKET_SCOPES || approvers < 5L) {
                    throw Layer0Error("ERR_K_ANONYMITY_BELOW_5", "Quality rate requires valid bucket_scope with >=5 distinct approvers")
                }
                if (bps !in 0L..10_000L) {
                    throw Layer0Error("ERR_BOX2_TELEMETRY_LEAK_BLOCKED", "aggregate_edit_rate_bps must be 0..10000")
                }
            } else if (eventKind !in ALLOWED_EVENT_KINDS_DAY1) {
                throw Layer0Error("ERR_BOX2_TELEMETRY_LEAK_BLOCKED", "Unknown Box 2 event_kind: '$eventKind'")
            }

            payload["bucket_scope"]?.let { bs ->
                val bss = bs as? String
                if (bss == null || bss !in ALLOWED_BUCKET_SCOPES) {
                    throw Layer0Error("ERR_BOX2_TELEMETRY_LEAK_BLOCKED", "bucket_scope must be FIRM_WIDE or TEAM_K5")
                }
            }
            payload["workflow_code"]?.let { wf ->
                val wfs = wf as? String
                if (wfs == null || wfs !in REGISTERED_WORKFLOW_CODES) {
                    throw Layer0Error(
                        "ERR_BOX2_TELEMETRY_LEAK_BLOCKED",
                        "Unregistered workflow_code '$wf' forbidden in Box 2 telemetry",
                    )
                }
            }
            payload["trigger_kind"]?.let { tk ->
                val tks = tk as? String
                if (tks == null || tks !in ALLOWED_TRIGGER_KINDS) {
                    throw Layer0Error("ERR_BOX2_TELEMETRY_LEAK_BLOCKED", "Invalid trigger_kind: '$tk'")
                }
            }
            payload["error_code"]?.let { ec ->
                val ecs = ec as? String
                if (ecs == null || ecs !in REGISTERED_ERROR_CODES) {
                    throw Layer0Error(
                        "ERR_BOX2_TELEMETRY_LEAK_BLOCKED",
                        "Unregistered error_code '$ec' forbidden in Box 2 telemetry (blocks free-text smuggling)",
                    )
                }
            }
            payload["pack_clause_code"]?.let { pc ->
                val pcs = pc as? String
                if (pcs == null || pcs !in REGISTERED_CLAUSE_CODES) {
                    throw Layer0Error(
                        "ERR_BOX2_TELEMETRY_LEAK_BLOCKED",
                        "Unregistered pack_clause_code '$pc' forbidden in Box 2 telemetry",
                    )
                }
            }

            val numericKeys = listOf(
                "run_count", "pass_count", "fail_count", "retry_count",
                "step_latency_ms", "p95_latency_ms",
                "input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens", "reasoning_tokens",
                "firm_daily_card_count", "distinct_approver_bucket", "aggregate_edit_rate_bps",
            )
            for (nk in numericKeys) {
                if (payload.containsKey(nk) && payload[nk] !is Int && payload[nk] !is Long) {
                    throw Layer0Error("ERR_BOX2_TELEMETRY_LEAK_BLOCKED", "Numeric Box 2 key '$nk' must be exact integer")
                }
            }
        }

        internal fun insertSecurityAlert(
            conn: Connection,
            entityId: EntityId,
            alertKind: String,
            severity: String,
            workflowId: String?,
            errorCode: String,
            metadata: Map<String, Any?>,
            nowUtc: Instant,
        ) {
            conn.prepareStatement(
                """
                INSERT INTO gateway.security_alert_log (
                    alert_id, entity_id, alert_kind, severity, workflow_id, error_code, metadata_json, recorded_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?::jsonb, ?)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.setString(3, alertKind)
                ps.setString(4, severity)
                ps.setString(5, workflowId)
                ps.setString(6, errorCode)
                ps.setString(7, CanonicalJson.serialize(metadata))
                ps.setTimestamp(8, Timestamp.from(nowUtc))
                ps.executeUpdate()
            }
        }
    }
}
