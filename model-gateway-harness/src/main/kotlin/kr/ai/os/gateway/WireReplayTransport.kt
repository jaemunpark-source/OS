package kr.ai.os.gateway

import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.Layer0Error
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.time.Duration
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters

data class WireHttpRequest(
    val method: String,
    val url: String,
    val headers: Map<String, String>,
    val bodyJson: String?,
    val timeout: Duration = Duration.ofSeconds(30),
)

data class WireHttpResponse(
    val statusCode: Int,
    val body: String,
    val headers: Map<String, List<String>>,
    val transportMode: String,
    val fixtureKey: String? = null,
)

interface HttpWireTransport {
    fun send(request: WireHttpRequest): WireHttpResponse
}

/**
 * Production TLS 1.3 HTTPS transport (`FB-1.5`, `Redirect.NEVER`, bounded response size).
 */
class LiveTls13WireTransport(
    private val maxResponseBytes: Int = 10 * 1024 * 1024,
) : HttpWireTransport {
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

    override fun send(request: WireHttpRequest): WireHttpResponse {
        val uri = URI(request.url)
        val builder = HttpRequest.newBuilder()
            .uri(uri)
            .timeout(request.timeout)
        for ((k, v) in request.headers) {
            builder.setHeader(k, v)
        }
        val bodyPub = if (request.bodyJson != null) {
            builder.setHeader("Content-Type", "application/json; charset=utf-8")
            HttpRequest.BodyPublishers.ofString(request.bodyJson, StandardCharsets.UTF_8)
        } else {
            HttpRequest.BodyPublishers.noBody()
        }
        when (request.method.uppercase()) {
            "GET" -> builder.GET()
            "POST" -> builder.POST(bodyPub)
            else -> throw Layer0Error("ERR_PROXY_METHOD_FORBIDDEN", "Transport supports GET/POST only, got '${request.method}'")
        }
        val resp = httpClient.send(builder.build(), HttpResponse.BodyHandlers.ofInputStream())
        val bodyStr = resp.body().use { input ->
            OutboundAuthStrippingProxy.readBoundedUtf8(input, maxResponseBytes, "ERR_PROXY_RESPONSE_TOO_LARGE")
        }
        if (resp.statusCode() in 300..399) {
            throw Layer0Error("ERR_PROXY_REDIRECT_FORBIDDEN", "Transport blocks HTTP redirects (status=${resp.statusCode()})")
        }
        return WireHttpResponse(
            statusCode = resp.statusCode(),
            body = bodyStr,
            headers = resp.headers().map(),
            transportMode = if (uri.scheme.equals("https", ignoreCase = true)) "LIVE_TLS13_HTTPS" else "LOOPBACK_TEST_HTTP",
        )
    }
}

data class WireReplayFixture(
    val fixtureKey: String,
    val expectedMethod: String = "POST",
    val expectedUrlContains: String? = null,
    val expectedBodyContains: String? = null,
    val statusCode: Int = 200,
    val responseHeaders: Map<String, List<String>> = emptyMap(),
    val responseBody: String,
)

/**
 * Deterministic recorded HTTP wire-replay transport for PR CI verification (`BT-13`).
 * Matches requests deterministically by exact `fixtureKey` SHA-256 or explicit predicate
 * and fails closed (`ERR_WIRE_REPLAY_FIXTURE_MISS`) when an unexpected wire call occurs.
 */
class WireReplayTransport(
    fixtures: List<WireReplayFixture>,
    private val consumeSequentially: Boolean = false,
) : HttpWireTransport {
    private val fixtureList: List<WireReplayFixture> = fixtures.toList()
    private val cursor = AtomicInteger(0)
    val recordedRequests: MutableList<WireHttpRequest> = CopyOnWriteArrayList()

    override fun send(request: WireHttpRequest): WireHttpResponse {
        recordedRequests.add(request)
        val reqDigest = computeRequestFingerprint(request.method, request.url, request.bodyJson.orEmpty())
        val matched = if (consumeSequentially) {
            val idx = cursor.getAndIncrement()
            fixtureList.getOrNull(idx)?.takeIf { matchesFixture(it, request, reqDigest) }
        } else {
            fixtureList.firstOrNull { it.fixtureKey == reqDigest }
                ?: fixtureList.firstOrNull { matchesFixture(it, request, reqDigest) }
        } ?: throw Layer0Error(
            "ERR_WIRE_REPLAY_FIXTURE_MISS",
            "No recorded wire-replay fixture matched ${request.method} ${request.url} (fingerprint=$reqDigest)",
        )
        return WireHttpResponse(
            statusCode = matched.statusCode,
            body = matched.responseBody,
            headers = matched.responseHeaders,
            transportMode = "WIRE_REPLAY_FIXTURE",
            fixtureKey = matched.fixtureKey,
        )
    }

    private fun matchesFixture(f: WireReplayFixture, req: WireHttpRequest, reqDigest: String): Boolean {
        if (f.fixtureKey == reqDigest) return true
        if (!f.expectedMethod.equals(req.method, ignoreCase = true)) return false
        if (f.expectedUrlContains != null && !req.url.contains(f.expectedUrlContains)) return false
        if (f.expectedBodyContains != null && !req.bodyJson.orEmpty().contains(f.expectedBodyContains)) return false
        return true
    }

    companion object {
        fun computeRequestFingerprint(method: String, url: String, bodyJson: String): String =
            CanonicalJson.sha256Tagged("${method.uppercase()}|$url|$bodyJson")
    }
}
