package kr.ai.os.gateway

import com.fasterxml.jackson.databind.JsonNode
import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import java.net.URI
import java.sql.Timestamp
import java.time.Duration
import java.time.Instant
import java.util.UUID

/**
 * Deterministic in-harness prefix router (`FB-1.4`) preserving prompt-cache prefix hits strictly inside `r8a`/`r8b`
 * without ever delegating routing or state to provider-managed thread/session APIs.
 */
object PromptPrefixRouter {
    fun computePrefixCacheKey(
        entityId: EntityId,
        modelSnapshotId: String,
        staticZone1Prefix: String,
    ): Pair<String, String> {
        val normPrefix = CanonicalJson.normalizeNfc(staticZone1Prefix)
        val prefixSha = CanonicalJson.sha256Tagged(normPrefix)
        val cacheKey = CanonicalJson.sha256Tagged(
            "${entityId.value}|$modelSnapshotId|$prefixSha",
        )
        return prefixSha to cacheKey
    }
}

/**
 * `r8a` Wave-0 Stateless Model Gateway:
 * - Enforces `WR-01` 100% Seoul residency (`ap-northeast-2` / `asia-northeast3`), positive Seoul host allow-list,
 *   cross-region ARN block, ZDR + `EPHEMERAL` cache headers
 * - Enforces `A1` + `FB-1.6` Chinese open-weight & derivative ban (`ERR_CN_MODEL_BANNED`) via `HarnessProfile`
 * - Enforces `FB-1.4` hard ban on provider-managed thread/state/compaction APIs (stateless single-call completions only)
 * - Enforces `WR-01` quarterly live model-version pinning + `F-10` 1-day emergency recall registry + `Lane 5A` deterministic-only lock
 * - Enforces `FB-1.8` thinking-effort default lock (blocks effort downgrade without verified passing `FULL_ACCOUNTING_EVAL_1` receipt)
 * - Stamps `model_origin`, `model_snapshot_id`, and `network_state` on every call
 */
class StatelessModelGateway(
    private val writerPool: HikariDataSource,
    private val profile: HarnessProfile,
    private val outboundProxy: OutboundAuthStrippingProxy,
    private val telemetryService: TelemetryPort,
    private val allowOfflineSyntheticRd: Boolean = false,
) : ModelGatewayPort {
    // =========================================================================
    // WR-01 Quarterly Pinning, F-10 1-Day Emergency Recall & FB-1.8 Eval Receipts
    // =========================================================================

    override fun pinQuarterlyModelVersion(
        entityId: EntityId,
        modelSlot: ModelSlot,
        provider: CloudProvider,
        endpointRegion: String,
        modelOrigin: String,
        modelSnapshotId: String,
        quarterTag: String,
        pinnedFromUtc: Instant,
        pinnedUntilUtc: Instant,
        approvalActId: UUID?,
    ): ModelVersionPinRecord {
        val cleanRegion = GatewayPolicyGates.cleanToken(endpointRegion).lowercase()
        val cleanOrigin = GatewayPolicyGates.cleanToken(modelOrigin)
        val cleanSnap = GatewayPolicyGates.cleanToken(modelSnapshotId)

        GatewayPolicyGates.assertSeoulRegion(cleanRegion, provider)
        GatewayPolicyGates.assertNoCrossRegionProfile(cleanSnap)
        GatewayPolicyGates.assertNotFloatingAlias(cleanSnap)
        GatewayPolicyGates.assertModelProvenanceAllowed(
            modelOrigin = cleanOrigin,
            modelSnapshotId = cleanSnap,
            workloadClassification = WorkloadClassification.LIVE_CUSTOMER,
        )
        if (!QUARTER_TAG_RE.matches(quarterTag)) {
            throw Layer0Error("ERR_INVALID_QUARTER_TAG", "quarterTag must match YYYY-Q[1-4], got '$quarterTag'")
        }
        val span = Duration.between(pinnedFromUtc, pinnedUntilUtc)
        if (span.isZero || span.isNegative || span > Duration.ofDays(95)) {
            throw Layer0Error(
                "ERR_QUARTER_PIN_WINDOW_INVALID",
                "WR-01 quarterly model pin duration must be >0 and <=95 days",
            )
        }

        // Prevent pinning an already-recalled snapshot (`m-02`).
        assertSnapshotNotRecalled(entityId, cleanSnap, workflowId = "MODEL-PIN", nowUtc = pinnedFromUtc)

        val pinId = UUID.randomUUID()
        var validFromSeq = 1L
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                if (approvalActId != null) {
                    val actOk = conn.prepareStatement(
                        "SELECT 1 FROM t3.sealed_act WHERE act_id = ? AND entity_id = ? AND outcome = 'COMMITTED'",
                    ).use { ps ->
                        ps.setObject(1, approvalActId)
                        ps.setString(2, entityId.value)
                        ps.executeQuery().use { rs -> rs.next() }
                    }
                    if (!actOk) {
                        throw Layer0Error(
                            "ERR_INVALID_APPROVAL_ACT",
                            "approvalActId does not belong to committed act in entity '${entityId.value}'",
                        )
                    }
                }

                val prevSeq = conn.prepareStatement(
                    """
                    SELECT pin_id, valid_from_seq FROM gateway.model_version_pin
                    WHERE entity_id = ? AND model_slot = ? AND valid_to_seq IS NULL
                    FOR UPDATE
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, modelSlot.name)
                    ps.executeQuery().use { rs ->
                        if (rs.next()) rs.getObject("pin_id", UUID::class.java) to rs.getLong("valid_from_seq") else null
                    }
                }
                if (prevSeq != null) {
                    val closeSeq = prevSeq.second + 1L
                    validFromSeq = closeSeq
                    conn.prepareStatement(
                        "UPDATE gateway.model_version_pin SET valid_to_seq = ? WHERE pin_id = ?",
                    ).use { ps ->
                        ps.setLong(1, closeSeq)
                        ps.setObject(2, prevSeq.first)
                        ps.executeUpdate()
                    }
                }

                conn.prepareStatement(
                    """
                    INSERT INTO gateway.model_version_pin (
                        pin_id, entity_id, model_slot, provider, endpoint_region,
                        model_origin, model_snapshot_id, quarter_tag,
                        pinned_from_utc, pinned_until_utc, approval_act_id, valid_from_seq
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, pinId)
                    ps.setString(2, entityId.value)
                    ps.setString(3, modelSlot.name)
                    ps.setString(4, provider.name)
                    ps.setString(5, cleanRegion)
                    ps.setString(6, cleanOrigin)
                    ps.setString(7, cleanSnap)
                    ps.setString(8, quarterTag)
                    ps.setTimestamp(9, Timestamp.from(pinnedFromUtc))
                    ps.setTimestamp(10, Timestamp.from(pinnedUntilUtc))
                    ps.setObject(11, approvalActId)
                    ps.setLong(12, validFromSeq)
                    ps.executeUpdate()
                }
                conn.commit()
            } catch (ex: Exception) {
                conn.rollback()
                throw ex
            }
        }
        return ModelVersionPinRecord(
            pinId = pinId,
            entityId = entityId,
            modelSlot = modelSlot,
            provider = provider,
            endpointRegion = cleanRegion,
            modelOrigin = cleanOrigin,
            modelSnapshotId = cleanSnap,
            quarterTag = quarterTag,
            pinnedFromUtc = pinnedFromUtc,
            pinnedUntilUtc = pinnedUntilUtc,
            approvalActId = approvalActId,
            validFromSeq = validFromSeq,
        )
    }

    /**
     * `F-10` / `WR-01` 1-day emergency model recall registry.
     * Immediately blocks all live calls targeting `modelSnapshotId` (global `entityScope = "*"` or tenant-specific).
     */
    override fun issueEmergencyRecall(
        entityScope: String,
        modelSnapshotId: String,
        reasonCode: String,
        recalledByActor: String,
        recalledAtUtc: Instant,
        recallDeadlineUtc: Instant,
        replacementSnapshotId: String?,
        approvalActId: UUID?,
    ): ModelEmergencyRecallRecord {
        val cleanScope = GatewayPolicyGates.cleanToken(entityScope)
        val cleanSnap = GatewayPolicyGates.cleanToken(modelSnapshotId)
        val cleanReason = GatewayPolicyGates.cleanToken(reasonCode)
        val cleanActor = GatewayPolicyGates.cleanToken(recalledByActor)
        if (cleanScope.isBlank() || cleanSnap.isBlank() || cleanReason.isBlank() || cleanActor.isBlank()) {
            throw Layer0Error("ERR_RECALL_INVALID", "entityScope, modelSnapshotId, reasonCode, and recalledByActor must not be blank")
        }
        val sla = Duration.between(recalledAtUtc, recallDeadlineUtc)
        if (sla.isNegative || sla > Duration.ofHours(24)) {
            throw Layer0Error(
                "ERR_RECALL_SLA_EXCEEDED",
                "F-10 emergency model recall deadline must be within 24 hours (1 day)",
            )
        }
        val cleanReplacement = replacementSnapshotId?.let { GatewayPolicyGates.cleanToken(it) }
        if (cleanReplacement != null) {
            GatewayPolicyGates.assertModelProvenanceAllowed("US_ANTHROPIC_BEDROCK_SEOUL", cleanReplacement)
            GatewayPolicyGates.assertNoCrossRegionProfile(cleanReplacement)
            GatewayPolicyGates.assertNotFloatingAlias(cleanReplacement)
        }

        val recallId = UUID.randomUUID()
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                conn.prepareStatement(
                    """
                    INSERT INTO gateway.model_emergency_recall (
                        recall_id, entity_id, model_snapshot_id, reason_code,
                        recalled_by_actor, recalled_at_utc, recall_deadline_utc,
                        replacement_snapshot_id, approval_act_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, recallId)
                    ps.setString(2, cleanScope)
                    ps.setString(3, cleanSnap)
                    ps.setString(4, cleanReason)
                    ps.setString(5, cleanActor)
                    ps.setTimestamp(6, Timestamp.from(recalledAtUtc))
                    ps.setTimestamp(7, Timestamp.from(recallDeadlineUtc))
                    ps.setString(8, cleanReplacement)
                    ps.setObject(9, approvalActId)
                    ps.executeUpdate()
                }
                conn.commit()
            } catch (ex: Exception) {
                conn.rollback()
                throw ex
            }
        }
        return ModelEmergencyRecallRecord(
            recallId = recallId,
            entityId = cleanScope,
            modelSnapshotId = cleanSnap,
            reasonCode = cleanReason,
            recalledByActor = cleanActor,
            recalledAtUtc = recalledAtUtc,
            recallDeadlineUtc = recallDeadlineUtc,
            replacementSnapshotId = cleanReplacement,
            approvalActId = approvalActId,
        )
    }

    override fun registerEvalGateReceipt(
        entityId: EntityId,
        modelSnapshotId: String,
        approvedEffortLevel: ThinkingEffortLevel,
        allMustPassed: Boolean,
        behaviorSpecsPassed: Boolean,
        shadowChecksPassed: Boolean,
        evalSuiteSha256: String,
        issuedAtUtc: Instant,
        expiresAtUtc: Instant,
    ): EvalGateReceipt {
        val cleanSnap = GatewayPolicyGates.cleanToken(modelSnapshotId)
        val cleanSuiteSha = GatewayPolicyGates.cleanToken(evalSuiteSha256)
        GatewayPolicyGates.assertModelProvenanceAllowed(HarnessProfile.BEDROCK_SEOUL_ORIGIN, cleanSnap)
        GatewayPolicyGates.assertNotFloatingAlias(cleanSnap)
        if (!SHA256_TAGGED_RE.matches(cleanSuiteSha)) {
            throw Layer0Error("ERR_EVAL_GATE_RECEIPT_INVALID", "evalSuiteSha256 must match ^sha256:[0-9a-f]{64}$")
        }
        // Truncate to PostgreSQL TIMESTAMPTZ microsecond resolution prior to hashing & storage (`M-04`).
        val issuedMicros = EvalGateReceipt.truncateMicros(issuedAtUtc)
        val expiresMicros = EvalGateReceipt.truncateMicros(expiresAtUtc)
        if (!expiresMicros.isAfter(issuedMicros)) {
            throw Layer0Error("ERR_EVAL_GATE_RECEIPT_INVALID", "expiresAtUtc must be strictly after issuedAtUtc")
        }
        if (approvedEffortLevel != ThinkingEffortLevel.HIGH &&
            (!allMustPassed || !behaviorSpecsPassed || !shadowChecksPassed)
        ) {
            throw Layer0Error(
                "ERR_THINKING_EFFORT_DOWNGRADE_FORBIDDEN",
                "FB-1.1/FB-1.8 require all-MUST + Behavior Specs + shadow checks PASS before lowering thinking effort",
            )
        }
        val receiptId = UUID.randomUUID()
        val suiteKind = "FULL_ACCOUNTING_EVAL_1"
        val receiptSha = EvalGateReceipt.computeReceiptSha256(
            entityId = entityId,
            modelSnapshotId = cleanSnap,
            evalSuiteKind = suiteKind,
            approvedEffortLevel = approvedEffortLevel,
            allMustPassed = allMustPassed,
            behaviorSpecsPassed = behaviorSpecsPassed,
            shadowChecksPassed = shadowChecksPassed,
            evalSuiteSha256 = cleanSuiteSha,
            issuedAtUtc = issuedMicros,
            expiresAtUtc = expiresMicros,
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                conn.prepareStatement(
                    """
                    INSERT INTO gateway.eval_gate_receipt (
                        receipt_id, entity_id, model_snapshot_id, eval_suite_kind,
                        approved_effort_level, all_must_passed, behavior_specs_passed,
                        shadow_checks_passed, eval_suite_sha256, receipt_sha256,
                        issued_at_utc, expires_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, receiptId)
                    ps.setString(2, entityId.value)
                    ps.setString(3, cleanSnap)
                    ps.setString(4, suiteKind)
                    ps.setString(5, approvedEffortLevel.name)
                    ps.setBoolean(6, allMustPassed)
                    ps.setBoolean(7, behaviorSpecsPassed)
                    ps.setBoolean(8, shadowChecksPassed)
                    ps.setString(9, cleanSuiteSha)
                    ps.setString(10, receiptSha)
                    ps.setTimestamp(11, Timestamp.from(issuedMicros))
                    ps.setTimestamp(12, Timestamp.from(expiresMicros))
                    ps.executeUpdate()
                }
                conn.commit()
            } catch (ex: Exception) {
                conn.rollback()
                throw ex
            }
        }
        return EvalGateReceipt(
            receiptId = receiptId,
            entityId = entityId,
            modelSnapshotId = cleanSnap,
            evalSuiteKind = suiteKind,
            approvedEffortLevel = approvedEffortLevel,
            allMustPassed = allMustPassed,
            behaviorSpecsPassed = behaviorSpecsPassed,
            shadowChecksPassed = shadowChecksPassed,
            evalSuiteSha256 = cleanSuiteSha,
            receiptSha256 = receiptSha,
            issuedAtUtc = issuedMicros,
            expiresAtUtc = expiresMicros,
        )
    }

    // =========================================================================
    // Stateless Single-Call Inference Execution
    // =========================================================================

    override fun invokeStateless(req: GatewayInferenceRequest): GatewayInferenceResponse {
        if (telemetryService.isEnclaveFrozen(req.entityId)) {
            throw Layer0Error("ERR_ENCLAVE_FROZEN", "Entity '${req.entityId.value}' is halted by Application/Auto Freeze")
        }

        // M-05: Live customer enclave cannot be switched to OFFLINE_SYNTHETIC_RD by a request flag.
        if (!allowOfflineSyntheticRd && req.workloadClassification != WorkloadClassification.LIVE_CUSTOMER) {
            throw Layer0Error(
                "ERR_SYNTHETIC_WORKLOAD_ON_LIVE_ENCLAVE_FORBIDDEN",
                "WR-01 restricts live customer enclave strictly to LIVE_CUSTOMER Seoul policy (offline synthetic R&D disabled)",
            )
        }

        // WR-01: Deterministic-only Lane 5A matches never call an LLM.
        if (req.isDeterministicLane5AMatch) {
            throw Layer0Error(
                "ERR_LANE_5A_DETERMINISTIC_ONLY",
                "WR-01 preserves deterministic-only Lane 5A matches; LLM invocation forbidden",
            )
        }

        // Spec 4A S-18: Class-3 Core Tech fence tags cannot enter cloud inference.
        GatewayPolicyGates.assertClass3FencePermittedInSeoulCloud(req.securityFenceTags)

        val slotSpec = profile.slotFor(req.modelSlot)
        val targetRegion = GatewayPolicyGates.cleanToken(req.regionOverride ?: slotSpec.endpointRegion).lowercase()
        val targetSnapshot = GatewayPolicyGates.cleanToken(req.modelSnapshotOverride ?: slotSpec.modelSnapshotId)
        val targetOrigin = GatewayPolicyGates.cleanToken(req.modelOriginOverride ?: slotSpec.modelOrigin)
        // 1. WR-01 Seoul region + cross-region profile check on declared snapshot.
        GatewayPolicyGates.assertSeoulRegion(targetRegion)
        GatewayPolicyGates.assertNoCrossRegionProfile(targetSnapshot)

        // 2. A1 + FB-1.6 model provenance gate on declared origin/snapshot BEFORE URL derivation
        //    so obfuscated names containing whitespace (e.g. "J O E Y - 1") fail with ERR_CN_MODEL_BANNED.
        try {
            GatewayPolicyGates.assertModelProvenanceAllowed(
                modelOrigin = targetOrigin,
                modelSnapshotId = targetSnapshot,
                baseLineage = slotSpec.baseLineage,
                workloadClassification = req.workloadClassification,
                isWonBearingDraft = req.isWonBearingDraft,
            )
        } catch (ex: Layer0Error) {
            if (ex.code == "ERR_CN_MODEL_BANNED") {
                telemetryService.recordStandaloneAlert(
                    entityId = req.entityId,
                    alertKind = "CN_MODEL_ATTEMPT",
                    severity = "CRITICAL",
                    workflowId = req.workflowId,
                    errorCode = ex.code,
                    metadata = mapOf("model_origin" to targetOrigin, "model_snapshot_id" to targetSnapshot),
                    nowUtc = req.nowUtc,
                )
            }
            throw ex
        }

        // B-02: Derive URL strictly from verified targetSnapshot, never stale slotSpec.modelSnapshotId.
        val derivedUrl = slotSpec.resolveInvokeUrl(targetSnapshot)
        val targetUrl = req.endpointUrlOverride?.let { GatewayPolicyGates.cleanToken(it) } ?: derivedUrl

        // 3. WR-01 positive Seoul host allow-list + Vertex Seoul activation gate.
        GatewayPolicyGates.assertEndpointUrlInSeoul(
            url = targetUrl,
            declaredRegion = targetRegion,
            expectedProvider = if (targetRegion == "asia-northeast3") CloudProvider.GCP_VERTEX_SEOUL else CloudProvider.AWS_BEDROCK_SEOUL,
            allowLoopbackForTest = slotSpec.allowLoopbackEndpointForTest,
        )
        if (targetRegion == "asia-northeast3" || slotSpec.provider == CloudProvider.GCP_VERTEX_SEOUL) {
            val policy = telemetryService.loadEntityPolicy(req.entityId)
            if (!profile.secondaryVertexSeoulEnabled || !policy.vertexSeoulActivationCleared) {
                throw Layer0Error(
                    "ERR_VERTEX_SEOUL_NOT_ACTIVATED",
                    "GCP Vertex Seoul (asia-northeast3) stays OFF until regional GA + EPHEMERAL + CMA gate clears (Spec 4A §6.3 / M3)",
                )
            }
        }

        // B-01: Validate decoded endpointUrlOverride path/query against provenance, cross-region, stateless & exact canonical path binding.
        if (req.endpointUrlOverride != null) {
            try {
                validateOverrideUrlModelBinding(targetUrl, derivedUrl, targetSnapshot, targetOrigin, req)
            } catch (ex: Layer0Error) {
                if (ex.code == "ERR_CN_MODEL_BANNED") {
                    telemetryService.recordStandaloneAlert(
                        entityId = req.entityId,
                        alertKind = "CN_MODEL_ATTEMPT",
                        severity = "CRITICAL",
                        workflowId = req.workflowId,
                        errorCode = ex.code,
                        metadata = mapOf("model_origin" to targetOrigin, "model_snapshot_id" to targetSnapshot),
                        nowUtc = req.nowUtc,
                    )
                } else if (ex.code == "ERR_PROVIDER_MANAGED_STATE_FORBIDDEN") {
                    telemetryService.recordStandaloneAlert(
                        entityId = req.entityId,
                        alertKind = "STATEFUL_API_BLOCKED",
                        severity = "HIGH",
                        workflowId = req.workflowId,
                        errorCode = ex.code,
                        metadata = mapOf("target_url" to targetUrl),
                        nowUtc = req.nowUtc,
                    )
                }
                throw ex
            }
        }
        GatewayPolicyGates.assertNotFloatingAlias(targetSnapshot)

        // 3. F-10 ZDR + EPHEMERAL cache enforcement.
        GatewayPolicyGates.assertZdrAndEphemeralCache(req.zeroDataRetention, req.cacheMode, req.allowTraining)

        // 4. FB-1.4 hard ban on provider-managed thread/state/compaction endpoints, headers & payload keys + B-03 extra field fence.
        try {
            GatewayPolicyGates.assertStatelessEndpointPath(targetUrl)
            GatewayPolicyGates.assertNoProviderManagedStateHeaders(req.callerHeaders)
            GatewayPolicyGates.assertNoProviderManagedStateFields(req.dynamicZone2Body, "$.zone2")
            GatewayPolicyGates.assertNoProviderManagedStateFields(req.extraRequestFields, "$.extra")
        } catch (ex: Layer0Error) {
            if (ex.code == "ERR_PROVIDER_MANAGED_STATE_FORBIDDEN") {
                telemetryService.recordStandaloneAlert(
                    entityId = req.entityId,
                    alertKind = "STATEFUL_API_BLOCKED",
                    severity = "HIGH",
                    workflowId = req.workflowId,
                    errorCode = ex.code,
                    metadata = mapOf("target_url" to targetUrl),
                    nowUtc = req.nowUtc,
                )
            }
            throw ex
        }
        GatewayPolicyGates.assertAllowedExtraRequestFields(req.extraRequestFields)

        // 5. WR-01 quarterly live model-version pin + F-10 1-day emergency recall check in PG18.
        val activePin = verifyActiveQuarterlyPin(req.entityId, req.modelSlot, targetSnapshot, targetOrigin, targetRegion, req.nowUtc)
        assertSnapshotNotRecalled(req.entityId, targetSnapshot, req.workflowId, req.nowUtc)

        // 6. FB-1.8 thinking-effort guard: default HIGH; dialing down requires verified FULL_ACCOUNTING_EVAL_1 receipt.
        verifyThinkingEffortPolicy(req.entityId, targetSnapshot, req.thinkingEffort, req.evalGateReceiptId, req.nowUtc)

        // 7. BT-04 prompt-cache boundary: measure uncached first; cache ONLY zero-customer-data prefixes
        //    until AWS Bedrock Seoul ZDR contract explicitly covers ephemeral caches.
        val normalizedStaticPrefix = CanonicalJson.normalizeNfc(req.staticZone1Prefix)
        val kvPrefixCacheEnabled = when (req.promptCachePolicy) {
            PromptCachePolicy.UNCACHED_BASELINE_FIRST -> false
            PromptCachePolicy.ZERO_CUSTOMER_DATA_STATIC_PREFIX_ONLY -> {
                if (req.zone1ContainsCustomerData || BT04_CUSTOMER_DATA_IN_PREFIX_RE.containsMatchIn(normalizedStaticPrefix)) {
                    throw Layer0Error(
                        "ERR_BT04_CUSTOMER_DATA_IN_KV_PREFIX_FORBIDDEN",
                        "BT-04 forbids KV prefix caching when Zone-1 static prefix contains customer data or raw PII",
                    )
                }
                true
            }
            PromptCachePolicy.LIVE_CUSTOMER_EPHEMERAL_ZDR_CONTRACT_VERIFIED -> {
                if (!req.bedrockSeoulZdrCoversEphemeralCache) {
                    throw Layer0Error(
                        "ERR_BT04_SEOUL_ZDR_CACHE_CONTRACT_REQUIRED",
                        "BT-04 blocks customer-data ephemeral KV prefix caching until Seoul ZDR explicitly covers ephemeral caches",
                    )
                }
                true
            }
        }
        val (prefixSha, prefixCacheKey) = PromptPrefixRouter.computePrefixCacheKey(
            entityId = req.entityId,
            modelSnapshotId = targetSnapshot,
            staticZone1Prefix = normalizedStaticPrefix,
        )

        // Merge allow-listed extraRequestFields FIRST, then stamp immutable gateway-locked controls (B-03).
        val wirePayload = linkedMapOf<String, Any?>()
        for ((k, v) in req.extraRequestFields) {
            wirePayload[GatewayPolicyGates.cleanToken(k).lowercase()] = v
        }
        wirePayload["transport_mode"] = "STATELESS_SINGLE_CALL"
        wirePayload["model_snapshot_id"] = targetSnapshot
        wirePayload["endpoint_region"] = targetRegion
        wirePayload["zero_data_retention"] = true
        wirePayload["cache_config"] = mapOf(
            "retention_type" to "EPHEMERAL",
            "bt04_policy" to req.promptCachePolicy.name,
            "kv_prefix_cache_enabled" to kvPrefixCacheEnabled,
            "prefix_cache_key" to prefixCacheKey,
            "zone1_prefix_sha256" to prefixSha,
        )
        wirePayload["thinking_effort"] = req.thinkingEffort.name
        wirePayload["zone1_static_prefix"] = normalizedStaticPrefix
        wirePayload["zone2_dynamic_seed"] = req.dynamicZone2Body

        CanonicalJson.assertNoFloats(wirePayload, "$.wire_payload")
        CanonicalJson.assertNoSurveillanceKeys(wirePayload, "$.wire_payload")

        val bodyJson = CanonicalJson.serialize(wirePayload)
        val startNanos = System.nanoTime()
        val proxyResp = outboundProxy.execute(
            ProxyHttpRequest(
                entityId = req.entityId,
                method = "POST",
                targetUrl = targetUrl,
                bodyJson = bodyJson,
                callerHeaders = req.callerHeaders,
                gatewayControlHeaders = mapOf(
                    "X-Amzn-Bedrock-Zero-Data-Retention" to "true",
                    "X-OS-Cache-Retention" to "EPHEMERAL",
                    "X-OS-KV-Prefix-Cache" to if (kvPrefixCacheEnabled) req.promptCachePolicy.name else "DISABLED_UNCACHED_FIRST",
                    "X-OS-Endpoint-Region" to targetRegion,
                    "X-OS-Transport-Mode" to "STATELESS_SINGLE_CALL",
                    "X-OS-Prefix-Cache-Key" to prefixCacheKey,
                ),
            ),
        )
        val latencyMs = maxOf(0L, (System.nanoTime() - startNanos) / 1_000_000L)

        if (proxyResp.statusCode !in 200..299) {
            throw Layer0Error("ERR_UPSTREAM_MODEL_HTTP_FAILURE", "Upstream model endpoint returned HTTP ${proxyResp.statusCode}")
        }

        // M-01: Reject upstream responses smuggling provider-managed state headers.
        GatewayPolicyGates.assertNoProviderManagedStateResponseHeaders(proxyResp.responseHeaders)

        // Spec 4A §6.3 upstream ZDR / EPHEMERAL cache retention drift check.
        val upstreamCacheHeader = firstHeaderIgnoreCase(proxyResp.responseHeaders, "X-Cache-Retention").orEmpty()
        val upstreamZdrHeader = firstHeaderIgnoreCase(proxyResp.responseHeaders, "X-ZDR-Enforced").orEmpty()
        if (!upstreamCacheHeader.equals("EPHEMERAL", ignoreCase = true) ||
            !upstreamZdrHeader.equals("true", ignoreCase = true)
        ) {
            throw Layer0Error(
                "ERR_UPSTREAM_CACHE_RETENTION_DRIFT",
                "Upstream failed ZDR/EPHEMERAL confirmation: X-Cache-Retention='$upstreamCacheHeader' X-ZDR-Enforced='$upstreamZdrHeader'",
            )
        }

        val parsedRoot = try {
            CanonicalJson.mapper.readTree(proxyResp.body)
        } catch (ex: Exception) {
            throw Layer0Error("ERR_INVALID_UPSTREAM_JSON", "Upstream returned malformed JSON: ${ex.message}")
        }
        if (parsedRoot == null || !parsedRoot.isObject) {
            throw Layer0Error("ERR_INVALID_UPSTREAM_JSON", "Upstream response root must be a JSON object")
        }

        val responseMap = jsonNodeToMap(parsedRoot)
        GatewayPolicyGates.assertNoProviderManagedStateFields(responseMap, "$.upstream_response")

        val usageNode = parsedRoot.path("usage")
        val usage = TokenUsageBuckets(
            inputTokens = readRequiredLong(usageNode, "input_tokens"),
            outputTokens = readRequiredLong(usageNode, "output_tokens"),
            cacheReadTokens = readRequiredLong(usageNode, "cache_read_tokens"),
            cacheWriteTokens = readRequiredLong(usageNode, "cache_write_tokens"),
            reasoningTokens = readRequiredLong(usageNode, "reasoning_tokens"),
        )
        val estCostWon = slotSpec.pricing.estimateCostWon(usage)
        val rawOutput = parsedRoot.path("output_text").asText("")
        @Suppress("UNCHECKED_CAST")
        val structuredOutput = (responseMap["structured_output"] as? Map<String, Any?>) ?: emptyMap()
        CanonicalJson.assertNoFloats(structuredOutput, "$.structured_output")

        val provenance = ModelProvenanceStamp(
            callId = req.callId,
            modelOrigin = targetOrigin,
            modelSnapshotId = targetSnapshot,
            networkState = req.networkState,
            endpointRegion = targetRegion,
            cacheMode = "EPHEMERAL",
            promptTemplateSha256 = req.promptTemplateSha256,
            promptPrefixSha256 = prefixSha,
            quarterPinId = activePin.pinId,
            thinkingEffort = req.thinkingEffort,
        )

        return GatewayInferenceResponse(
            callId = req.callId,
            httpStatus = proxyResp.statusCode,
            rawOutputText = CanonicalJson.normalizeNfc(rawOutput),
            structuredOutput = structuredOutput,
            usage = usage,
            estimatedCostWon = estCostWon,
            latencyMs = latencyMs,
            provenance = provenance,
            proxyReceipt = proxyResp.auditReceipt,
            upstreamCacheRetentionHeader = upstreamCacheHeader,
            upstreamZdrHeader = upstreamZdrHeader,
            prefixCacheKey = prefixCacheKey,
            kvPrefixCacheEnabled = kvPrefixCacheEnabled,
        )
    }

    /**
     * Prevents `endpointUrlOverride` from routing to a banned, floating, cross-region, or different model than
     * the verified pinned `targetSnapshot` (`B-01`).
     */
    private fun validateOverrideUrlModelBinding(
        targetUrl: String,
        derivedUrl: String,
        targetSnapshot: String,
        targetOrigin: String,
        req: GatewayInferenceRequest,
    ) {
        val uri = URI(targetUrl)
        val expectedUri = URI(derivedUrl)
        val rawPath = uri.rawPath.orEmpty()
        val decodedPath = GatewayPolicyGates.decodeUrlComponent(rawPath)
        val decodedQuery = GatewayPolicyGates.decodeUrlComponent(uri.rawQuery.orEmpty())

        // Always reject banned model tokens or floating aliases inside the override URL path/query.
        GatewayPolicyGates.assertModelProvenanceAllowed(
            modelOrigin = targetOrigin,
            modelSnapshotId = "$decodedPath $decodedQuery",
            workloadClassification = req.workloadClassification,
            isWonBearingDraft = req.isWonBearingDraft,
        )
        GatewayPolicyGates.assertNoCrossRegionProfile(decodedPath)
        GatewayPolicyGates.assertStatelessEndpointPath(targetUrl)

        if (MODEL_PATH_FLOATING_RE.containsMatchIn(decodedPath)) {
            throw Layer0Error("ERR_MODEL_SNAPSHOT_NOT_PINNED", "Override URL contains floating model alias: '$decodedPath'")
        }

        // B-01: Reject any traversal segment (., ..), double-slash, backslash, query, or fragment, and require
        // exact canonical path equality with derivedUrl (never substring .contains()).
        val hasTraversalOrMalformed = rawPath.contains("//") ||
            decodedPath.contains("//") ||
            rawPath.contains('\\') ||
            decodedPath.contains('\\') ||
            rawPath.split('/').any { it == "." || it == ".." } ||
            decodedPath.split('/').any { it == "." || it == ".." } ||
            !uri.rawQuery.isNullOrEmpty() ||
            !uri.rawFragment.isNullOrEmpty()

        val expectedRawPath = expectedUri.rawPath.orEmpty()
        val expectedPath = expectedUri.path.orEmpty()
        if (hasTraversalOrMalformed || rawPath != expectedRawPath || decodedPath != expectedPath) {
            throw Layer0Error(
                "ERR_ENDPOINT_MODEL_MISMATCH",
                "endpointUrlOverride path '$rawPath' does not exactly match canonical path '$expectedRawPath' for pinned model_snapshot_id '$targetSnapshot'",
            )
        }
    }

    private fun verifyActiveQuarterlyPin(
        entityId: EntityId,
        slot: ModelSlot,
        snapshotId: String,
        modelOrigin: String,
        region: String,
        nowUtc: Instant,
    ): ModelVersionPinRecord {
        writerPool.connection.use { conn ->
            conn.prepareStatement(
                """
                SELECT * FROM gateway.model_version_pin
                WHERE entity_id = ? AND model_slot = ? AND valid_to_seq IS NULL
                LIMIT 1
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, slot.name)
                ps.executeQuery().use { rs ->
                    if (!rs.next()) {
                        throw Layer0Error(
                            "ERR_MODEL_SNAPSHOT_NOT_PINNED",
                            "No active WR-01 quarterly model pin for entity='${entityId.value}' slot=$slot",
                        )
                    }
                    val pinnedSnap = rs.getString("model_snapshot_id")
                    val pinnedOrigin = rs.getString("model_origin")
                    val pinnedRegion = rs.getString("endpoint_region")
                    val fromUtc = rs.getTimestamp("pinned_from_utc").toInstant()
                    val untilUtc = rs.getTimestamp("pinned_until_utc").toInstant()
                    if (pinnedSnap != snapshotId || pinnedOrigin != modelOrigin || pinnedRegion != region) {
                        throw Layer0Error(
                            "ERR_MODEL_SNAPSHOT_NOT_PINNED",
                            "Requested ($modelOrigin, $snapshotId, $region) does not match pinned ($pinnedOrigin, $pinnedSnap, $pinnedRegion)",
                        )
                    }
                    if (nowUtc.isBefore(fromUtc) || !nowUtc.isBefore(untilUtc)) {
                        throw Layer0Error(
                            "ERR_MODEL_PIN_EXPIRED",
                            "WR-01 quarterly model pin for '$snapshotId' is outside [$fromUtc, $untilUtc) at $nowUtc",
                        )
                    }
                    return ModelVersionPinRecord(
                        pinId = rs.getObject("pin_id", UUID::class.java),
                        entityId = entityId,
                        modelSlot = slot,
                        provider = CloudProvider.valueOf(rs.getString("provider")),
                        endpointRegion = pinnedRegion,
                        modelOrigin = pinnedOrigin,
                        modelSnapshotId = pinnedSnap,
                        quarterTag = rs.getString("quarter_tag"),
                        pinnedFromUtc = fromUtc,
                        pinnedUntilUtc = untilUtc,
                        approvalActId = rs.getObject("approval_act_id", UUID::class.java),
                        validFromSeq = rs.getLong("valid_from_seq"),
                    )
                }
            }
        }
    }

    private fun assertSnapshotNotRecalled(
        entityId: EntityId,
        snapshotId: String,
        workflowId: String,
        nowUtc: Instant,
    ) {
        val cleanSnap = GatewayPolicyGates.cleanToken(snapshotId)
        val recallInfo = writerPool.connection.use { conn ->
            conn.prepareStatement(
                """
                SELECT recall_id, reason_code, replacement_snapshot_id
                FROM gateway.model_emergency_recall
                WHERE model_snapshot_id = ?
                  AND entity_id IN ('*', ?)
                  AND recalled_at_utc <= GREATEST(?, clock_timestamp())
                ORDER BY recalled_at_utc DESC
                LIMIT 1
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, cleanSnap)
                ps.setString(2, entityId.value)
                ps.setTimestamp(3, Timestamp.from(nowUtc))
                ps.executeQuery().use { rs ->
                    if (rs.next()) {
                        Triple(
                            rs.getObject("recall_id", UUID::class.java),
                            rs.getString("reason_code"),
                            rs.getString("replacement_snapshot_id"),
                        )
                    } else {
                        null
                    }
                }
            }
        }
        if (recallInfo != null) {
            telemetryService.recordStandaloneAlert(
                entityId = entityId,
                alertKind = "MODEL_RECALLED_BLOCKED",
                severity = "CRITICAL",
                workflowId = workflowId,
                errorCode = "ERR_MODEL_SNAPSHOT_RECALLED",
                metadata = mapOf(
                    "recall_id" to recallInfo.first.toString(),
                    "model_snapshot_id" to cleanSnap,
                    "reason_code" to recallInfo.second,
                    "replacement_snapshot_id" to (recallInfo.third ?: "NONE"),
                ),
                nowUtc = nowUtc,
            )
            throw Layer0Error(
                "ERR_MODEL_SNAPSHOT_RECALLED",
                "F-10 emergency recall active for '$cleanSnap' (reason=${recallInfo.second}, replacement=${recallInfo.third ?: "NONE"})",
            )
        }
    }

    private fun verifyThinkingEffortPolicy(
        entityId: EntityId,
        modelSnapshotId: String,
        requestedEffort: ThinkingEffortLevel,
        evalGateReceiptId: UUID?,
        nowUtc: Instant,
    ) {
        if (requestedEffort == ThinkingEffortLevel.HIGH) return
        if (evalGateReceiptId == null) {
            throw Layer0Error(
                "ERR_THINKING_EFFORT_DOWNGRADE_FORBIDDEN",
                "FB-1.8 forbids dialing down thinking effort to $requestedEffort without an attached FULL_ACCOUNTING_EVAL_1 receipt",
            )
        }
        writerPool.connection.use { conn ->
            conn.prepareStatement(
                """
                SELECT * FROM gateway.eval_gate_receipt
                WHERE receipt_id = ? AND entity_id = ?
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, evalGateReceiptId)
                ps.setString(2, entityId.value)
                ps.executeQuery().use { rs ->
                    if (!rs.next()) {
                        throw Layer0Error(
                            "ERR_EVAL_GATE_RECEIPT_INVALID",
                            "Eval gate receipt '$evalGateReceiptId' not found for entity '${entityId.value}'",
                        )
                    }
                    val snap = rs.getString("model_snapshot_id")
                    val suiteKind = rs.getString("eval_suite_kind")
                    val approvedEffort = ThinkingEffortLevel.valueOf(rs.getString("approved_effort_level"))
                    val allMust = rs.getBoolean("all_must_passed")
                    val behavior = rs.getBoolean("behavior_specs_passed")
                    val shadow = rs.getBoolean("shadow_checks_passed")
                    val suiteSha = rs.getString("eval_suite_sha256")
                    val storedSha = rs.getString("receipt_sha256")
                    val issuedAt = EvalGateReceipt.truncateMicros(rs.getTimestamp("issued_at_utc").toInstant())
                    val expiresAt = EvalGateReceipt.truncateMicros(rs.getTimestamp("expires_at_utc").toInstant())

                    val recomputedSha = EvalGateReceipt.computeReceiptSha256(
                        entityId = entityId,
                        modelSnapshotId = snap,
                        evalSuiteKind = suiteKind,
                        approvedEffortLevel = approvedEffort,
                        allMustPassed = allMust,
                        behaviorSpecsPassed = behavior,
                        shadowChecksPassed = shadow,
                        evalSuiteSha256 = suiteSha,
                        issuedAtUtc = issuedAt,
                        expiresAtUtc = expiresAt,
                    )
                    if (recomputedSha != storedSha) {
                        throw Layer0Error("ERR_EVAL_GATE_RECEIPT_INVALID", "Eval gate receipt digest tampered")
                    }
                    if (snap != modelSnapshotId) {
                        throw Layer0Error(
                            "ERR_EVAL_GATE_RECEIPT_INVALID",
                            "Eval receipt is bound to '$snap', cannot authorize '$modelSnapshotId'",
                        )
                    }
                    if (approvedEffort != requestedEffort) {
                        throw Layer0Error(
                            "ERR_EVAL_GATE_RECEIPT_INVALID",
                            "Eval receipt authorizes $approvedEffort, not $requestedEffort",
                        )
                    }
                    if (!allMust || !behavior || !shadow) {
                        throw Layer0Error(
                            "ERR_THINKING_EFFORT_DOWNGRADE_FORBIDDEN",
                            "Eval receipt did not pass all-MUST + Behavior Specs + shadow checks",
                        )
                    }
                    if (nowUtc.isBefore(issuedAt) || !nowUtc.isBefore(expiresAt)) {
                        throw Layer0Error("ERR_EVAL_GATE_RECEIPT_INVALID", "Eval gate receipt is expired or not yet active")
                    }
                }
            }
        }
    }

    private fun firstHeaderIgnoreCase(headers: Map<String, List<String>>, target: String): String? =
        headers.entries.firstOrNull { it.key.equals(target, ignoreCase = true) }?.value?.firstOrNull()

    private fun readRequiredLong(node: JsonNode, field: String): Long {
        val child = node.path(field)
        if (child.isMissingNode || child.isNull || !child.isIntegralNumber) {
            throw Layer0Error("ERR_INVALID_USAGE_PAYLOAD", "Upstream usage missing exact integer '$field'")
        }
        return child.asLong()
    }

    @Suppress("UNCHECKED_CAST")
    private fun jsonNodeToMap(node: JsonNode): Map<String, Any?> =
        if (node.isObject) CanonicalJson.mapper.convertValue(node, Map::class.java) as Map<String, Any?> else emptyMap()

    companion object {
        private val QUARTER_TAG_RE = Regex("""^[0-9]{4}-Q[1-4]$""")
        private val SHA256_TAGGED_RE = Regex("""^sha256:[0-9a-f]{64}$""")
        private val MODEL_PATH_FLOATING_RE = Regex("""(?:^|[:/._-])(?:latest|auto|default|rolling)(?:$|[/;:.?])""", RegexOption.IGNORE_CASE)
        private val BT04_CUSTOMER_DATA_IN_PREFIX_RE = Regex(
            """\b\d{6}-[1-8]\d{6}\b|\b\d{3}-\d{2}-\d{5}\b|\b01[016789]-?\d{3,4}-?\d{4}\b|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}""",
            RegexOption.IGNORE_CASE,
        )
    }
}
