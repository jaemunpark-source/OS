package kr.ai.os.gateway

import com.fasterxml.jackson.databind.JsonNode
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import java.net.URI
import java.time.Duration
import java.util.UUID

enum class FrontierApiDialect {
    ANTHROPIC_MESSAGES,
    OPENAI_CHAT_COMPLETIONS,
    GEMINI_GENERATE_CONTENT,
    BEDROCK_CONVERSE,
}

/**
 * Environment-configured offline synthetic/public-law R&D endpoint configuration (`BT-13`, `BT-16`).
 * Non-Seoul regions and URLs are injected strictly via environment variables or runtime configuration;
 * live customer workloads are permanently blocked from this client.
 */
data class OfflineRdClientConfig(
    val endpointUrl: String,
    val endpointRegion: String,
    val modelOrigin: String,
    val modelSnapshotId: String,
    val dialect: FrontierApiDialect,
    val apiKey: String? = null,
    val allowOfflineSyntheticRd: Boolean = false,
    val allowLoopbackForTest: Boolean = false,
    val pricing: TokenWonPricing = TokenWonPricing(),
    val timeout: Duration = Duration.ofSeconds(45),
) {
    companion object {
        fun fromEnv(
            env: Map<String, String> = System.getenv(),
            allowOfflineSyntheticRd: Boolean = false,
        ): OfflineRdClientConfig {
            val url = env["OS_OFFLINE_RD_ENDPOINT_URL"]?.trim().orEmpty()
            val region = env["OS_OFFLINE_RD_REGION"]?.trim().orEmpty()
            val origin = env["OS_OFFLINE_RD_MODEL_ORIGIN"]?.trim().orEmpty().ifEmpty { "US_FRONTIER_OFFLINE_RD" }
            val model = env["OS_OFFLINE_RD_MODEL_ID"]?.trim().orEmpty()
            val dialectRaw = env["OS_OFFLINE_RD_API_DIALECT"]?.trim().orEmpty().ifEmpty { "ANTHROPIC_MESSAGES" }
            if (url.isBlank() || region.isBlank() || model.isBlank()) {
                throw Layer0Error(
                    "ERR_OFFLINE_RD_CONFIG_MISSING",
                    "Missing OS_OFFLINE_RD_{ENDPOINT_URL,REGION,MODEL_ID} environment variables",
                )
            }
            val dialect = try {
                FrontierApiDialect.valueOf(dialectRaw.uppercase())
            } catch (_: IllegalArgumentException) {
                throw Layer0Error("ERR_OFFLINE_RD_CONFIG_INVALID", "Unsupported offline R&D dialect '$dialectRaw'")
            }
            return OfflineRdClientConfig(
                endpointUrl = url,
                endpointRegion = region,
                modelOrigin = origin,
                modelSnapshotId = model,
                dialect = dialect,
                apiKey = env["OS_OFFLINE_RD_API_KEY"]?.trim()?.takeIf { it.isNotEmpty() },
                allowOfflineSyntheticRd = allowOfflineSyntheticRd,
            )
        }
    }
}

data class OfflineFrontierRequest(
    val callId: UUID = UUID.randomUUID(),
    val entityId: EntityId = EntityId("SYNTHETIC_RD_ONLY"),
    val workloadClassification: WorkloadClassification = WorkloadClassification.OFFLINE_SYNTHETIC_RD,
    val containsCustomerData: Boolean = false,
    val staticSystemPrefix: String,
    val userPrompt: String,
    val promptCachePolicy: PromptCachePolicy = PromptCachePolicy.UNCACHED_BASELINE_FIRST,
    val thinkingEffort: ThinkingEffortLevel = ThinkingEffortLevel.HIGH,
    val maxTokens: Int = 2048,
    val extraHeaders: Map<String, String> = emptyMap(),
    val extraFields: Map<String, Any?> = emptyMap(),
)

data class OfflineFrontierResponse(
    val callId: UUID,
    val modelSnapshotId: String,
    val endpointRegion: String,
    val dialect: FrontierApiDialect,
    val outputText: String,
    val usage: TokenUsageBuckets,
    val estimatedCostWon: Long,
    val latencyMs: Long,
    val transportMode: String,
    val fixtureKey: String?,
    val kvPrefixCacheEnabled: Boolean,
)

/**
 * Live HTTPS stateless frontier LLM client strictly scoped to **offline synthetic & public-law R&D**
 * (`BT-13`, `BT-16`, `WR-01`).
 * - Hard-blocks `LIVE_CUSTOMER` workloads and any customer data / raw Korean PII.
 * - Enforces `A1`/`FB-1.6` Chinese/Upstage model ban, `FB-1.4` stateless single-call only,
 *   `FB-1.5` TLS 1.3 HTTPS, `FB-1.8` 5-bucket usage & default `HIGH` effort, and `BT-04` uncached-first rules.
 * - Runs deterministically over `WireReplayTransport` in PR CI and live HTTPS in nightly/R&D runs.
 */
class OfflineFrontierLlmClient(
    private val config: OfflineRdClientConfig,
    private val transport: HttpWireTransport = LiveTls13WireTransport(),
) {
    init {
        if (!config.allowOfflineSyntheticRd) {
            throw Layer0Error(
                "ERR_OFFLINE_RD_MODE_REQUIRED",
                "OfflineFrontierLlmClient requires explicit allowOfflineSyntheticRd=true (BT-16 / WR-01)",
            )
        }
        validateConfig(config)
    }

    fun invokeOfflineSynthetic(req: OfflineFrontierRequest): OfflineFrontierResponse {
        if (req.workloadClassification != WorkloadClassification.OFFLINE_SYNTHETIC_RD) {
            throw Layer0Error(
                "ERR_LIVE_CUSTOMER_OFFLINE_CLIENT_FORBIDDEN",
                "LIVE_CUSTOMER workloads are hard-locked to Seoul StatelessModelGateway and forbidden on OfflineFrontierLlmClient",
            )
        }
        if (req.containsCustomerData) {
            throw Layer0Error(
                "ERR_CUSTOMER_DATA_IN_OFFLINE_RD_FORBIDDEN",
                "Customer data is permanently forbidden on offline non-Seoul R&D frontier client (WR-01 / BT-16)",
            )
        }
        val normPrefix = CanonicalJson.normalizeNfc(req.staticSystemPrefix)
        val normPrompt = CanonicalJson.normalizeNfc(req.userPrompt)
        if (RAW_CUSTOMER_PII_RE.containsMatchIn(normPrefix) || RAW_CUSTOMER_PII_RE.containsMatchIn(normPrompt)) {
            throw Layer0Error(
                "ERR_CUSTOMER_DATA_IN_OFFLINE_RD_FORBIDDEN",
                "Detected raw Korean PII / taxpayer identifier in offline R&D prompt; blocked fail-closed",
            )
        }
        if (req.promptCachePolicy == PromptCachePolicy.LIVE_CUSTOMER_EPHEMERAL_ZDR_CONTRACT_VERIFIED) {
            throw Layer0Error(
                "ERR_LIVE_CUSTOMER_OFFLINE_CLIENT_FORBIDDEN",
                "LIVE_CUSTOMER cache policy is invalid on offline synthetic R&D client",
            )
        }

        GatewayPolicyGates.assertNoProviderManagedStateHeaders(req.extraHeaders)
        GatewayPolicyGates.assertNoProviderManagedStateFields(req.extraFields, "$.offline_extra")
        GatewayPolicyGates.assertAllowedExtraRequestFields(req.extraFields)
        CanonicalJson.assertNoFloats(req.extraFields, "$.offline_extra")
        CanonicalJson.assertNoSurveillanceKeys(req.extraFields, "$.offline_extra")

        val kvCacheEnabled = req.promptCachePolicy == PromptCachePolicy.ZERO_CUSTOMER_DATA_STATIC_PREFIX_ONLY
        val payloadMap = LinkedHashMap(buildDialectPayload(normPrefix, normPrompt, req, kvCacheEnabled))
        for ((k, v) in req.extraFields) {
            if (!payloadMap.containsKey(k)) {
                payloadMap[k] = v
            }
        }
        val headers = buildDialectHeaders(req)

        val startNanos = System.nanoTime()
        val wireResp = transport.send(
            WireHttpRequest(
                method = "POST",
                url = config.endpointUrl,
                headers = headers,
                bodyJson = CanonicalJson.serialize(payloadMap),
                timeout = config.timeout,
            ),
        )
        val latencyMs = maxOf(0L, (System.nanoTime() - startNanos) / 1_000_000L)
        if (wireResp.statusCode !in 200..299) {
            throw Layer0Error(
                "ERR_UPSTREAM_MODEL_HTTP_FAILURE",
                "Offline frontier endpoint returned HTTP ${wireResp.statusCode}",
            )
        }
        GatewayPolicyGates.assertNoProviderManagedStateResponseHeaders(wireResp.headers)

        val root = try {
            CanonicalJson.mapper.readTree(wireResp.body)
        } catch (ex: Exception) {
            throw Layer0Error("ERR_INVALID_UPSTREAM_JSON", "Malformed frontier response JSON: ${ex.message}")
        }
        if (root == null || !root.isObject) {
            throw Layer0Error("ERR_INVALID_UPSTREAM_JSON", "Frontier response root must be a JSON object")
        }
        @Suppress("UNCHECKED_CAST")
        val asMap = CanonicalJson.mapper.convertValue(root, Map::class.java) as Map<String, Any?>
        GatewayPolicyGates.assertNoProviderManagedStateFields(asMap, "$.offline_response")

        val (outputText, usage) = parseDialectResponse(root)
        return OfflineFrontierResponse(
            callId = req.callId,
            modelSnapshotId = config.modelSnapshotId,
            endpointRegion = config.endpointRegion,
            dialect = config.dialect,
            outputText = CanonicalJson.normalizeNfc(outputText),
            usage = usage,
            estimatedCostWon = config.pricing.estimateCostWon(usage),
            latencyMs = latencyMs,
            transportMode = wireResp.transportMode,
            fixtureKey = wireResp.fixtureKey,
            kvPrefixCacheEnabled = kvCacheEnabled,
        )
    }

    private fun buildDialectHeaders(req: OfflineFrontierRequest): Map<String, String> {
        val headers = linkedMapOf<String, String>()
        for ((k, v) in req.extraHeaders) {
            if (!OutboundAuthStrippingProxy.isAuthOrCredentialHeader(k)) {
                headers[k] = CanonicalJson.normalizeNfc(v)
            }
        }
        headers["X-OS-Workload-Class"] = WorkloadClassification.OFFLINE_SYNTHETIC_RD.name
        headers["X-OS-Transport-Mode"] = "STATELESS_SINGLE_CALL"
        when (config.dialect) {
            FrontierApiDialect.ANTHROPIC_MESSAGES -> {
                headers["anthropic-version"] = "2023-06-01"
                config.apiKey?.let { headers["x-api-key"] = it }
            }
            FrontierApiDialect.OPENAI_CHAT_COMPLETIONS -> {
                config.apiKey?.let { headers["Authorization"] = "Bearer $it" }
            }
            FrontierApiDialect.GEMINI_GENERATE_CONTENT -> {
                config.apiKey?.let { headers["x-goog-api-key"] = it }
            }
            FrontierApiDialect.BEDROCK_CONVERSE -> {
                headers["X-Amzn-Bedrock-Zero-Data-Retention"] = "true"
                config.apiKey?.let { headers["X-Amz-Security-Token"] = it }
            }
        }
        return headers
    }

    private fun buildDialectPayload(
        normPrefix: String,
        normPrompt: String,
        req: OfflineFrontierRequest,
        kvCacheEnabled: Boolean,
    ): Map<String, Any?> = when (config.dialect) {
        FrontierApiDialect.ANTHROPIC_MESSAGES -> {
            val sysBlock = linkedMapOf<String, Any?>("type" to "text", "text" to normPrefix)
            if (kvCacheEnabled) {
                sysBlock["cache_control"] = mapOf("type" to "ephemeral")
            }
            val (thinkingBlock, effortStr) = when (req.thinkingEffort) {
                ThinkingEffortLevel.HIGH -> mapOf("type" to "adaptive") to "high"
                ThinkingEffortLevel.MEDIUM -> mapOf("type" to "adaptive") to "medium"
                ThinkingEffortLevel.LOW -> mapOf("type" to "adaptive") to "low"
                ThinkingEffortLevel.MINIMAL -> mapOf("type" to "disabled") to "low"
            }
            linkedMapOf(
                "model" to config.modelSnapshotId,
                "max_tokens" to req.maxTokens,
                "system" to listOf(sysBlock),
                "messages" to listOf(mapOf("role" to "user", "content" to normPrompt)),
                "thinking" to thinkingBlock,
                "output_config" to mapOf("effort" to effortStr),
            )
        }
        FrontierApiDialect.OPENAI_CHAT_COMPLETIONS -> linkedMapOf(
            "model" to config.modelSnapshotId,
            "store" to false,
            "max_completion_tokens" to req.maxTokens,
            "reasoning_effort" to req.thinkingEffort.name.lowercase(),
            "messages" to listOf(
                mapOf("role" to "system", "content" to normPrefix),
                mapOf("role" to "user", "content" to normPrompt),
            ),
        )
        FrontierApiDialect.GEMINI_GENERATE_CONTENT -> linkedMapOf(
            "systemInstruction" to mapOf("parts" to listOf(mapOf("text" to normPrefix))),
            "contents" to listOf(mapOf("role" to "user", "parts" to listOf(mapOf("text" to normPrompt)))),
            "generationConfig" to mapOf("maxOutputTokens" to req.maxTokens),
        )
        FrontierApiDialect.BEDROCK_CONVERSE -> linkedMapOf(
            "transport_mode" to "STATELESS_SINGLE_CALL",
            "model_snapshot_id" to config.modelSnapshotId,
            "thinking_effort" to req.thinkingEffort.name,
            "cache_config" to mapOf(
                "retention_type" to "EPHEMERAL",
                "kv_prefix_cache_enabled" to kvCacheEnabled,
            ),
            "zone1_static_prefix" to normPrefix,
            "zone2_dynamic_seed" to mapOf("user_prompt" to normPrompt),
        )
    }

    private fun parseDialectResponse(root: JsonNode): Pair<String, TokenUsageBuckets> = when (config.dialect) {
        FrontierApiDialect.ANTHROPIC_MESSAGES -> {
            val content = root.path("content")
            val text = if (content.isArray) {
                content.filter { it.path("type").asText() == "text" }.joinToString("\n") { it.path("text").asText("") }
            } else {
                root.path("output_text").asText("")
            }
            val u = root.path("usage")
            val usage = TokenUsageBuckets(
                inputTokens = u.path("input_tokens").asLong(0L),
                outputTokens = u.path("output_tokens").asLong(0L),
                cacheReadTokens = u.path("cache_read_input_tokens").asLong(0L),
                cacheWriteTokens = u.path("cache_creation_input_tokens").asLong(0L),
                reasoningTokens = u.path("thinking_tokens").asLong(u.path("reasoning_tokens").asLong(0L)),
            )
            text to usage
        }
        FrontierApiDialect.OPENAI_CHAT_COMPLETIONS -> {
            val text = root.path("choices").path(0).path("message").path("content").asText("")
            val u = root.path("usage")
            val usage = TokenUsageBuckets(
                inputTokens = u.path("prompt_tokens").asLong(0L),
                outputTokens = u.path("completion_tokens").asLong(0L),
                cacheReadTokens = u.path("prompt_tokens_details").path("cached_tokens").asLong(0L),
                cacheWriteTokens = u.path("cache_write_tokens").asLong(0L),
                reasoningTokens = u.path("completion_tokens_details").path("reasoning_tokens").asLong(0L),
            )
            text to usage
        }
        FrontierApiDialect.GEMINI_GENERATE_CONTENT -> {
            val parts = root.path("candidates").path(0).path("content").path("parts")
            val text = if (parts.isArray) parts.joinToString("\n") { it.path("text").asText("") } else ""
            val u = root.path("usageMetadata")
            val usage = TokenUsageBuckets(
                inputTokens = u.path("promptTokenCount").asLong(0L),
                outputTokens = u.path("candidatesTokenCount").asLong(0L),
                cacheReadTokens = u.path("cachedContentTokenCount").asLong(0L),
                cacheWriteTokens = 0L,
                reasoningTokens = u.path("thoughtsTokenCount").asLong(0L),
            )
            text to usage
        }
        FrontierApiDialect.BEDROCK_CONVERSE -> {
            val text = root.path("output_text").asText("")
            val u = root.path("usage")
            val usage = TokenUsageBuckets(
                inputTokens = u.path("input_tokens").asLong(0L),
                outputTokens = u.path("output_tokens").asLong(0L),
                cacheReadTokens = u.path("cache_read_tokens").asLong(0L),
                cacheWriteTokens = u.path("cache_write_tokens").asLong(0L),
                reasoningTokens = u.path("reasoning_tokens").asLong(0L),
            )
            text to usage
        }
    }

    companion object {
        private val RAW_CUSTOMER_PII_RE = Regex(
            """\b\d{6}-[1-8]\d{6}\b|\b\d{3}-\d{2}-\d{5}\b|\b01[016789]-?\d{3,4}-?\d{4}\b|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}""",
        )

        private fun isForbiddenMetadataHost(host: String): Boolean {
            val bare = host.removePrefix("[").removeSuffix("]")
            return bare == "169.254.169.254" ||
                bare.startsWith("169.254.") ||
                bare == "fd00:ec2::254" ||
                bare.startsWith("fe80:") ||
                bare == "metadata.google.internal" ||
                bare.endsWith(".metadata.google.internal") ||
                bare == "metadata.goog" ||
                bare == "100.100.100.200"
        }

        private fun validateConfig(cfg: OfflineRdClientConfig) {
            GatewayPolicyGates.assertModelProvenanceAllowed(
                modelOrigin = cfg.modelOrigin,
                modelSnapshotId = cfg.modelSnapshotId,
                workloadClassification = WorkloadClassification.OFFLINE_SYNTHETIC_RD,
            )
            GatewayPolicyGates.assertNotFloatingAlias(cfg.modelSnapshotId)
            GatewayPolicyGates.assertStatelessEndpointPath(cfg.endpointUrl)
            val uri = try {
                URI(GatewayPolicyGates.cleanToken(cfg.endpointUrl))
            } catch (ex: Exception) {
                throw Layer0Error("ERR_INVALID_ENDPOINT_URL", "Malformed offline R&D URL: ${ex.message}")
            }
            if (uri.rawUserInfo != null || uri.userInfo != null || uri.rawAuthority?.contains('@') == true) {
                throw Layer0Error("ERR_INVALID_ENDPOINT_URL", "Offline R&D URL must not contain userInfo credentials")
            }
            val scheme = uri.scheme?.lowercase().orEmpty()
            val host = uri.host?.lowercase()?.trimEnd('.').orEmpty()
            if (host.isBlank()) {
                throw Layer0Error("ERR_INVALID_ENDPOINT_URL", "Offline R&D URL missing host")
            }
            if (isForbiddenMetadataHost(host)) {
                throw Layer0Error("ERR_INVALID_ENDPOINT_URL", "Offline R&D URL targets forbidden cloud metadata/link-local host '$host'")
            }
            val isLoopback = host == "127.0.0.1" || host == "localhost"
            if (scheme != "https" && !(cfg.allowLoopbackForTest && scheme == "http" && isLoopback)) {
                throw Layer0Error("ERR_TLS_1_3_REQUIRED", "Offline R&D frontier client requires TLS 1.3 HTTPS")
            }
        }
    }
}
