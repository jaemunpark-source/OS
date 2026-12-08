package kr.ai.os.memory

import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.Layer0Error
import java.io.ByteArrayOutputStream
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.time.Duration
import java.util.concurrent.CopyOnWriteArrayList
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters

enum class EmbeddingWorkloadScope {
    LIVE_CUSTOMER,
    OFFLINE_SYNTHETIC_RD,
}

enum class EmbeddingApiDialect {
    OPENAI_EMBEDDINGS,
    BEDROCK_TITAN_EMBED,
    GEMINI_EMBED_CONTENT,
}

data class EmbeddingWireRequest(
    val url: String,
    val headers: Map<String, String>,
    val bodyJson: String,
    val timeout: Duration = Duration.ofSeconds(20),
)

data class EmbeddingWireResponse(
    val statusCode: Int,
    val body: String,
    val transportMode: String,
)

interface EmbeddingWireTransport {
    fun post(request: EmbeddingWireRequest): EmbeddingWireResponse
}

/**
 * Live HTTPS TLS 1.3 transport for embedding API calls (offline synthetic R&D or Seoul live endpoints).
 */
class LiveTls13EmbeddingTransport(
    private val maxResponseBytes: Int = 8 * 1024 * 1024,
) : EmbeddingWireTransport {
    private val httpClient: HttpClient = run {
        val sslContext = SSLContext.getInstance("TLSv1.3").apply { init(null, null, null) }
        val sslParams = SSLParameters().apply { protocols = arrayOf("TLSv1.3") }
        HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .sslContext(sslContext)
            .sslParameters(sslParams)
            .build()
    }

    override fun post(request: EmbeddingWireRequest): EmbeddingWireResponse {
        val builder = HttpRequest.newBuilder()
            .uri(URI(request.url))
            .timeout(request.timeout)
            .header("Content-Type", "application/json; charset=utf-8")
            .POST(HttpRequest.BodyPublishers.ofString(request.bodyJson, StandardCharsets.UTF_8))
        for ((k, v) in request.headers) {
            builder.setHeader(k, v)
        }
        val resp = httpClient.send(builder.build(), HttpResponse.BodyHandlers.ofInputStream())
        val bodyStr = resp.body().use { input ->
            if (resp.statusCode() in 300..399) {
                throw Layer0Error("ERR_EMBEDDING_REDIRECT_FORBIDDEN", "Embedding client blocks HTTP redirects (${resp.statusCode()})")
            }
            val baos = ByteArrayOutputStream()
            val buf = ByteArray(8192)
            var len = 0
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                len += n
                if (len > maxResponseBytes) {
                    throw Layer0Error("ERR_EMBEDDING_RESPONSE_TOO_LARGE", "Embedding response exceeded $maxResponseBytes bytes")
                }
                baos.write(buf, 0, n)
            }
            baos.toString(StandardCharsets.UTF_8)
        }
        return EmbeddingWireResponse(resp.statusCode(), bodyStr, "LIVE_TLS13_HTTPS")
    }
}

data class EmbeddingReplayFixture(
    val matchInputContains: String? = null,
    val matchModelId: String? = null,
    val statusCode: Int = 200,
    val responseBody: String,
)

/**
 * Deterministic recorded HTTP wire-replay transport for offline PR CI verification (BT-13).
 */
class WireReplayEmbeddingTransport(
    private val fixtures: List<EmbeddingReplayFixture>,
) : EmbeddingWireTransport {
    val recordedRequests: MutableList<EmbeddingWireRequest> = CopyOnWriteArrayList()

    override fun post(request: EmbeddingWireRequest): EmbeddingWireResponse {
        recordedRequests.add(request)
        val matched = fixtures.firstOrNull { f ->
            val modelOk = f.matchModelId == null || request.bodyJson.contains(f.matchModelId) || request.url.contains(f.matchModelId)
            val inputOk = f.matchInputContains == null || request.bodyJson.contains(f.matchInputContains)
            modelOk && inputOk
        } ?: throw Layer0Error(
            "ERR_WIRE_REPLAY_FIXTURE_MISS",
            "No recorded embedding wire-replay fixture matched url='${request.url}'",
        )
        return EmbeddingWireResponse(matched.statusCode, matched.responseBody, "WIRE_REPLAY_FIXTURE")
    }
}

data class RemoteEmbeddingClientConfig(
    val endpointUrl: String,
    val endpointRegion: String,
    val modelOrigin: String,
    val modelId: String,
    val dimension: Int,
    val dialect: EmbeddingApiDialect,
    val apiKey: String? = null,
    val workloadScope: EmbeddingWorkloadScope = EmbeddingWorkloadScope.OFFLINE_SYNTHETIC_RD,
    val allowOfflineSyntheticRd: Boolean = false,
    val allowLoopbackForTest: Boolean = false,
) {
    companion object {
        private val ALLOWED_SEOUL_REGIONS = setOf("ap-northeast-2", "asia-northeast3")

        fun fromEnv(
            env: Map<String, String> = System.getenv(),
            allowOfflineSyntheticRd: Boolean = false,
        ): RemoteEmbeddingClientConfig {
            val url = env["OS_OFFLINE_RD_EMBED_URL"]?.trim().orEmpty()
            val region = env["OS_OFFLINE_RD_EMBED_REGION"]?.trim().orEmpty()
            val origin = env["OS_OFFLINE_RD_EMBED_ORIGIN"]?.trim().orEmpty().ifEmpty { "US_OFFLINE_RD_EMBEDDING" }
            val model = env["OS_OFFLINE_RD_EMBED_MODEL_ID"]?.trim().orEmpty()
            val dim = env["OS_OFFLINE_RD_EMBED_DIM"]?.trim()?.toIntOrNull() ?: 0
            val dialectRaw = env["OS_OFFLINE_RD_EMBED_DIALECT"]?.trim().orEmpty().ifEmpty { "OPENAI_EMBEDDINGS" }
            if (url.isBlank() || region.isBlank() || model.isBlank() || dim <= 0) {
                throw Layer0Error(
                    "ERR_EMBEDDING_CONFIG_MISSING",
                    "Missing OS_OFFLINE_RD_EMBED_{URL,REGION,MODEL_ID,DIM} environment configuration",
                )
            }
            val dialect = try {
                EmbeddingApiDialect.valueOf(dialectRaw.uppercase())
            } catch (_: IllegalArgumentException) {
                throw Layer0Error("ERR_EMBEDDING_CONFIG_INVALID", "Unsupported embedding API dialect '$dialectRaw'")
            }
            return RemoteEmbeddingClientConfig(
                endpointUrl = url,
                endpointRegion = region,
                modelOrigin = origin,
                modelId = model,
                dimension = dim,
                dialect = dialect,
                apiKey = env["OS_OFFLINE_RD_EMBED_API_KEY"]?.trim()?.takeIf { it.isNotEmpty() },
                workloadScope = EmbeddingWorkloadScope.OFFLINE_SYNTHETIC_RD,
                allowOfflineSyntheticRd = allowOfflineSyntheticRd,
            )
        }

        internal fun isSeoulRegion(region: String): Boolean = region.trim().lowercase() in ALLOWED_SEOUL_REGIONS
    }
}

/**
 * Real HTTPS embedding client implementing `EmbeddingProvider` for:
 * - Offline synthetic & public-law R&D (`allowOfflineSyntheticRd = true`, non-Seoul endpoints via env config)
 * - Live Seoul endpoints (`LIVE_CUSTOMER` hard-locked to `ap-northeast-2` / `asia-northeast3`)
 * Supports live TLS 1.3 HTTPS execution and deterministic `WireReplayEmbeddingTransport` fixtures (`BT-13`).
 */
class RemoteEmbeddingClient(
    private val config: RemoteEmbeddingClientConfig,
    private val transport: EmbeddingWireTransport = LiveTls13EmbeddingTransport(),
) : EmbeddingProvider {
    override val modelId: String = config.modelId
    override val dimension: Int = config.dimension

    init {
        if (config.dimension !in 8..2000) {
            throw Layer0Error("ERR_INVALID_EMBEDDING_DIMENSION", "Embedding dimension must be in 8..2000, got ${config.dimension}")
        }
        ModelProvenanceGuard.assertAllowedModel(config.modelOrigin, config.modelId)
        validateEndpointPolicy(config)
    }

    override fun embed(text: String): DoubleArray {
        val normText = CanonicalJson.normalizeNfc(text).trim()
        if (config.workloadScope == EmbeddingWorkloadScope.OFFLINE_SYNTHETIC_RD) {
            RawPiiGuard.assertNoOfflineCustomerPii(normText, "offline_embedding.input")
        }
        val payloadMap: Map<String, Any?> = when (config.dialect) {
            EmbeddingApiDialect.OPENAI_EMBEDDINGS -> linkedMapOf(
                "model" to config.modelId,
                "input" to normText,
                "dimensions" to config.dimension,
                "encoding_format" to "float",
            )
            EmbeddingApiDialect.BEDROCK_TITAN_EMBED -> linkedMapOf(
                "inputText" to normText,
                "dimensions" to config.dimension,
                "normalize" to true,
            )
            EmbeddingApiDialect.GEMINI_EMBED_CONTENT -> linkedMapOf(
                "model" to config.modelId,
                "content" to mapOf("parts" to listOf(mapOf("text" to normText))),
                "outputDimensionality" to config.dimension,
            )
        }
        val headers = linkedMapOf<String, String>()
        config.apiKey?.let { key ->
            when (config.dialect) {
                EmbeddingApiDialect.OPENAI_EMBEDDINGS -> headers["Authorization"] = "Bearer $key"
                EmbeddingApiDialect.BEDROCK_TITAN_EMBED -> headers["X-Amz-Security-Token"] = key
                EmbeddingApiDialect.GEMINI_EMBED_CONTENT -> headers["x-goog-api-key"] = key
            }
        }
        val wireResp = transport.post(
            EmbeddingWireRequest(
                url = config.endpointUrl,
                headers = headers,
                bodyJson = CanonicalJson.serialize(payloadMap),
            ),
        )
        if (wireResp.statusCode !in 200..299) {
            throw Layer0Error(
                "ERR_EMBEDDING_UPSTREAM_FAILURE",
                "Embedding endpoint returned HTTP ${wireResp.statusCode}",
            )
        }
        return parseAndNormalizeEmbedding(wireResp.body)
    }

    private fun parseAndNormalizeEmbedding(responseBody: String): DoubleArray {
        val root = try {
            CanonicalJson.mapper.readTree(responseBody)
        } catch (ex: Exception) {
            throw Layer0Error("ERR_EMBEDDING_INVALID_JSON", "Malformed embedding response JSON: ${ex.message}")
        }
        val arrNode = when (config.dialect) {
            EmbeddingApiDialect.OPENAI_EMBEDDINGS -> root.path("data").path(0).path("embedding")
            EmbeddingApiDialect.BEDROCK_TITAN_EMBED -> root.path("embedding")
            EmbeddingApiDialect.GEMINI_EMBED_CONTENT -> root.path("embedding").path("values")
        }
        if (!arrNode.isArray || arrNode.size() != config.dimension) {
            throw Layer0Error(
                "ERR_EMBEDDING_DIMENSION_MISMATCH",
                "Expected ${config.dimension} embedding elements, got ${if (arrNode.isArray) arrNode.size() else -1}",
            )
        }
        val rawVec = DoubleArray(config.dimension) { i ->
            val elem = arrNode[i]
            if (elem == null || !elem.isNumber) {
                throw Layer0Error("ERR_EMBEDDING_INVALID_JSON", "Non-numeric embedding component at index $i")
            }
            val parsed = elem.asDouble()
            if (!parsed.isFinite()) {
                throw Layer0Error("ERR_EMBEDDING_INVALID_JSON", "Non-finite embedding component at index $i")
            }
            parsed
        }
        return DeterministicHashEmbeddingProvider.l2Normalize(rawVec)
    }

    companion object {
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

        private fun validateEndpointPolicy(cfg: RemoteEmbeddingClientConfig) {
            val uri = try {
                URI(CanonicalJson.normalizeNfc(cfg.endpointUrl).trim())
            } catch (ex: Exception) {
                throw Layer0Error("ERR_INVALID_ENDPOINT_URL", "Malformed embedding endpoint URL: ${ex.message}")
            }
            val scheme = uri.scheme?.lowercase().orEmpty()
            val host = uri.host?.lowercase()?.trimEnd('.').orEmpty()
            val isLoopback = host == "127.0.0.1" || host == "localhost"
            if (host.isBlank() || uri.rawUserInfo != null || uri.userInfo != null || uri.rawAuthority?.contains('@') == true) {
                throw Layer0Error("ERR_INVALID_ENDPOINT_URL", "Embedding endpoint URL missing host or contains forbidden userInfo")
            }
            if (isForbiddenMetadataHost(host)) {
                throw Layer0Error("ERR_INVALID_ENDPOINT_URL", "Embedding endpoint URL targets forbidden cloud metadata/link-local host '$host'")
            }
            if (scheme != "https" && !(cfg.allowLoopbackForTest && scheme == "http" && isLoopback)) {
                throw Layer0Error("ERR_TLS_1_3_REQUIRED", "Embedding client requires TLS 1.3 HTTPS")
            }
            val regionLower = cfg.endpointRegion.trim().lowercase()
            if (regionLower.isBlank()) {
                throw Layer0Error("ERR_NON_SEOUL_ENDPOINT_FORBIDDEN", "Embedding endpointRegion must not be blank")
            }
            when (cfg.workloadScope) {
                EmbeddingWorkloadScope.LIVE_CUSTOMER -> {
                    if (!RemoteEmbeddingClientConfig.isSeoulRegion(regionLower)) {
                        throw Layer0Error(
                            "ERR_NON_SEOUL_ENDPOINT_FORBIDDEN",
                            "LIVE_CUSTOMER embedding workloads are hard-locked to Seoul (ap-northeast-2 / asia-northeast3); got '${cfg.endpointRegion}'",
                        )
                    }
                    val approvedSeoulHost = host == "bedrock-runtime.ap-northeast-2.amazonaws.com" ||
                        host.endsWith(".bedrock-runtime.ap-northeast-2.vpce.amazonaws.com") ||
                        host == "asia-northeast3-aiplatform.googleapis.com" ||
                        (cfg.allowLoopbackForTest && isLoopback)
                    if (!approvedSeoulHost) {
                        throw Layer0Error(
                            "ERR_NON_SEOUL_ENDPOINT_FORBIDDEN",
                            "LIVE_CUSTOMER embedding host '$host' is not an approved Seoul endpoint",
                        )
                    }
                }
                EmbeddingWorkloadScope.OFFLINE_SYNTHETIC_RD -> {
                    if (!cfg.allowOfflineSyntheticRd) {
                        throw Layer0Error(
                            "ERR_OFFLINE_RD_MODE_REQUIRED",
                            "Offline non-Seoul embedding client requires explicit allowOfflineSyntheticRd=true",
                        )
                    }
                }
            }
        }
    }
}
