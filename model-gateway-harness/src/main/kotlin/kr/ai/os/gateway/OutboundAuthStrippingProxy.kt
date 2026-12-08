package kr.ai.os.gateway

import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.Inet6Address
import java.net.InetAddress
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.time.Duration
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters

/**
 * Single-tenant vault credential record injected solely by `OutboundAuthStrippingProxy`.
 * Vault credentials are keyed strictly per `(entityId, targetHost[:port])` — never shared cross-tenant.
 */
data class VaultInjectedCredential(
    val vaultKeyRef: String,
    val headerName: String,
    val headerValue: String,
)

interface TenantCredentialVault {
    fun resolveCredential(entityId: EntityId, targetHost: String): VaultInjectedCredential?
}

class InMemoryTenantCredentialVault : TenantCredentialVault {
    private val entries = LinkedHashMap<Pair<String, String>, VaultInjectedCredential>()

    @Synchronized
    fun register(entityId: EntityId, targetHost: String, credential: VaultInjectedCredential) {
        entries[entityId.value to targetHost.trim().lowercase()] = credential
    }

    @Synchronized
    override fun resolveCredential(entityId: EntityId, targetHost: String): VaultInjectedCredential? {
        val norm = targetHost.trim().lowercase()
        return entries[entityId.value to norm]
            ?: entries[entityId.value to norm.substringBefore(":")]
    }
}

data class ProxyHttpRequest(
    val entityId: EntityId,
    val method: String = "POST",
    val targetUrl: String,
    val bodyJson: String? = null,
    val callerHeaders: Map<String, String> = emptyMap(),
    val gatewayControlHeaders: Map<String, String> = emptyMap(),
    val timeout: Duration = Duration.ofSeconds(10),
)

data class ProxyHttpResponse(
    val statusCode: Int,
    val body: String,
    val responseHeaders: Map<String, List<String>>,
    val auditReceipt: ProxyAuditReceipt,
)

/**
 * `FB-1.2` Outbound Auth-Stripping Proxy:
 * - Enforces strict `(host, effectivePort)` allow-list + SSRF/IPv6/hex/cloud-metadata IP blocks + `Redirect.NEVER`.
 * - Enforces `TLSv1.3` only (`FB-1.5`) on HTTPS; rejects plaintext `http://` to any non-loopback host.
 * - Unconditionally strips all caller-supplied auth/credential headers (case-insensitively and separator-normalized)
 *   and prevents caller headers from colliding with or overwriting gateway control headers (`B-04`).
 * - Blocks URL-encoded and semicolon-delimited credential query parameters (`M-02`).
 * - Injects single-tenant vault credentials strictly to allow-listed hosts and bounds upstream response size (`m-03`).
 */
class OutboundAuthStrippingProxy(
    private val allowedHosts: Set<String>,
    private val credentialVault: TenantCredentialVault,
    private val allowLoopbackHttpForTest: Boolean = false,
    private val maxResponseBytes: Int = 10 * 1024 * 1024,
    private val wireTransport: HttpWireTransport? = null,
) {
    private val allowedHostPorts: Set<Pair<String, Int>> = allowedHosts.map { raw ->
        val norm = raw.trim().lowercase().trimEnd('.')
        val colonIdx = norm.lastIndexOf(':')
        if (colonIdx > 0 && norm.substring(colonIdx + 1).all { it.isDigit() }) {
            norm.substring(0, colonIdx) to norm.substring(colonIdx + 1).toInt()
        } else {
            norm to 443
        }
    }.toSet()

    private val httpClient: HttpClient = buildTls13HttpClient()

    private fun buildTls13HttpClient(): HttpClient {
        val sslContext = SSLContext.getInstance("TLSv1.3").apply { init(null, null, null) }
        val sslParams = SSLParameters().apply {
            protocols = arrayOf("TLSv1.3")
        }
        return HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .sslContext(sslContext)
            .sslParameters(sslParams)
            .build()
    }

    fun execute(req: ProxyHttpRequest): ProxyHttpResponse {
        val uri = parseAndValidateDestination(req.targetUrl)
        val host = uri.host.lowercase().trimEnd('.')
        val effectivePort = effectivePort(uri)
        val hostPortKey = "$host:$effectivePort"

        val credential = credentialVault.resolveCredential(req.entityId, hostPortKey)
            ?: throw Layer0Error(
                "ERR_TENANT_VAULT_CREDENTIAL_MISSING",
                "No single-tenant vault credential bound for entity='${req.entityId.value}' host='$hostPortKey'",
            )

        val reservedLower = buildSet {
            add("host")
            add("content-length")
            add("transfer-encoding")
            add("connection")
            add("content-type")
            add("x-forwarded-for")
            add("x-forwarded-host")
            add(credential.headerName.trim().lowercase())
            req.gatewayControlHeaders.keys.forEach { add(it.trim().lowercase()) }
        }

        val strippedHeaders = mutableListOf<String>()
        // Key by lowercase header name so mixed-case caller headers can NEVER collide or overwrite gateway headers (B-04).
        val sanitizedByLower = linkedMapOf<String, Pair<String, String>>()

        for ((rawName, rawValue) in req.callerHeaders) {
            val name = CanonicalJson.normalizeNfc(rawName).trim()
            if (name.isEmpty()) continue
            val lower = name.lowercase()
            if (isAuthOrCredentialHeader(name) || lower in reservedLower) {
                strippedHeaders.add(name)
                continue
            }
            sanitizedByLower[lower] = name to CanonicalJson.normalizeNfc(rawValue)
        }

        for ((k, v) in req.gatewayControlHeaders) {
            val cleanKey = CanonicalJson.normalizeNfc(k).trim()
            sanitizedByLower[cleanKey.lowercase()] = cleanKey to v
        }

        val methodUpper = req.method.uppercase()
        if (methodUpper != "GET" && methodUpper != "POST") {
            throw Layer0Error(
                "ERR_PROXY_METHOD_FORBIDDEN",
                "Outbound proxy supports strictly GET/POST, got '${req.method}'",
            )
        }

        val tlsLabel = if (uri.scheme.equals("https", ignoreCase = true)) "TLSv1.3" else "LOOPBACK_TEST_HTTP"

        if (wireTransport != null) {
            val outgoingHeaders = linkedMapOf<String, String>()
            for ((_, pair) in sanitizedByLower) {
                outgoingHeaders[pair.first] = pair.second
            }
            outgoingHeaders[credential.headerName] = credential.headerValue
            if (req.bodyJson != null) {
                outgoingHeaders["Content-Type"] = "application/json; charset=utf-8"
            }
            val wireResp = wireTransport.send(
                WireHttpRequest(
                    method = methodUpper,
                    url = uri.toString(),
                    headers = outgoingHeaders,
                    bodyJson = req.bodyJson,
                    timeout = req.timeout,
                ),
            )
            if (wireResp.body.toByteArray(StandardCharsets.UTF_8).size > maxResponseBytes) {
                throw Layer0Error("ERR_PROXY_RESPONSE_TOO_LARGE", "Payload exceeded strict limit of $maxResponseBytes bytes")
            }
            if (wireResp.statusCode in 300..399) {
                throw Layer0Error(
                    "ERR_PROXY_REDIRECT_FORBIDDEN",
                    "Outbound proxy blocks HTTP redirects (status=${wireResp.statusCode})",
                )
            }
            val receipt = ProxyAuditReceipt(
                targetHost = host,
                targetPath = uri.rawPath.orEmpty(),
                strippedHeaderNames = strippedHeaders.distinct().sorted(),
                injectedVaultKeyRef = credential.vaultKeyRef,
                tlsVersionEnforced = tlsLabel,
                httpStatus = wireResp.statusCode,
            )
            return ProxyHttpResponse(
                statusCode = wireResp.statusCode,
                body = wireResp.body,
                responseHeaders = wireResp.headers,
                auditReceipt = receipt,
            )
        }

        val builder = HttpRequest.newBuilder()
            .uri(uri)
            .timeout(req.timeout)

        for ((_, pair) in sanitizedByLower) {
            builder.setHeader(pair.first, pair.second)
        }
        builder.setHeader(credential.headerName, credential.headerValue)

        val bodyPublisher = if (req.bodyJson != null) {
            builder.setHeader("Content-Type", "application/json; charset=utf-8")
            HttpRequest.BodyPublishers.ofString(req.bodyJson, StandardCharsets.UTF_8)
        } else {
            HttpRequest.BodyPublishers.noBody()
        }

        when (methodUpper) {
            "GET" -> builder.GET()
            "POST" -> builder.POST(bodyPublisher)
        }

        val response = httpClient.send(builder.build(), HttpResponse.BodyHandlers.ofInputStream())
        val bodyStr = response.body().use { readBoundedUtf8(it, maxResponseBytes, "ERR_PROXY_RESPONSE_TOO_LARGE") }

        if (response.statusCode() in 300..399) {
            throw Layer0Error(
                "ERR_PROXY_REDIRECT_FORBIDDEN",
                "Outbound proxy blocks HTTP redirects (status=${response.statusCode()})",
            )
        }

        val receipt = ProxyAuditReceipt(
            targetHost = host,
            targetPath = uri.rawPath.orEmpty(),
            strippedHeaderNames = strippedHeaders.distinct().sorted(),
            injectedVaultKeyRef = credential.vaultKeyRef,
            tlsVersionEnforced = tlsLabel,
            httpStatus = response.statusCode(),
        )
        return ProxyHttpResponse(
            statusCode = response.statusCode(),
            body = bodyStr,
            responseHeaders = response.headers().map(),
            auditReceipt = receipt,
        )
    }

    fun parseAndValidateDestination(targetUrl: String): URI {
        val uri = try {
            URI(CanonicalJson.normalizeNfc(targetUrl).trim())
        } catch (ex: Exception) {
            throw Layer0Error("ERR_INVALID_ENDPOINT_URL", "Malformed proxy destination URL: ${ex.message}")
        }
        val scheme = uri.scheme?.lowercase()
            ?: throw Layer0Error("ERR_INVALID_ENDPOINT_URL", "Missing URL scheme: '$targetUrl'")
        if (!uri.rawUserInfo.isNullOrEmpty() || uri.rawAuthority?.contains('@') == true) {
            throw Layer0Error("ERR_PROXY_USERINFO_FORBIDDEN", "Embedded URL userinfo credentials forbidden")
        }
        val rawHost = uri.host?.lowercase() ?: run {
            val authority = uri.rawAuthority?.trim().orEmpty()
            val candidateHost = if (authority.startsWith("[")) {
                authority.substringBefore(']') + "]"
            } else {
                authority.substringBefore(':')
            }.lowercase().trimEnd('.')
            if (candidateHost.isNotBlank() && isMetadataOrLinkLocalHost(candidateHost)) {
                throw Layer0Error("ERR_PROXY_SSRF_BLOCKED", "Cloud metadata, obfuscated IP, or link-local destination blocked: '$candidateHost'")
            }
            throw Layer0Error("ERR_INVALID_ENDPOINT_URL", "Missing host in URL: '$targetUrl'")
        }
        val host = rawHost.trimEnd('.')

        if (isMetadataOrLinkLocalHost(host)) {
            throw Layer0Error("ERR_PROXY_SSRF_BLOCKED", "Cloud metadata, obfuscated IP, or link-local destination blocked: '$host'")
        }

        val isLoopback = host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]"
        when (scheme) {
            "https" -> Unit
            "http" -> {
                if (!allowLoopbackHttpForTest || !isLoopback) {
                    throw Layer0Error(
                        "ERR_TLS_1_3_REQUIRED",
                        "FB-1.5 requires TLS 1.3 HTTPS for outbound calls; plaintext HTTP blocked for '$host'",
                    )
                }
            }
            else -> throw Layer0Error("ERR_TLS_1_3_REQUIRED", "Unsupported URI scheme '$scheme'")
        }

        val port = effectivePort(uri)
        if ((host to port) !in allowedHostPorts) {
            throw Layer0Error(
                "ERR_PROXY_HOST_NOT_ALLOWLISTED",
                "Destination '$host:$port' is not on the outbound proxy (host, port) allow-list",
            )
        }

        val rawQuery = uri.rawQuery
        if (!rawQuery.isNullOrBlank()) {
            for (pair in rawQuery.split('&', ';')) {
                if (pair.isBlank()) continue
                val decodedKey = GatewayPolicyGates.decodeUrlComponent(pair.substringBefore("="))
                val compactKey = GatewayPolicyGates.compactAlnum(decodedKey)
                if (compactKey in FORBIDDEN_QUERY_COMPACT_EXACT ||
                    FORBIDDEN_QUERY_COMPACT_SUBSTRINGS.any { compactKey.contains(it) }
                ) {
                    throw Layer0Error(
                        "ERR_CALLER_AUTH_IN_QUERY_FORBIDDEN",
                        "Caller-supplied credential query parameter '$decodedKey' is forbidden",
                    )
                }
            }
        }
        return uri
    }

    private fun effectivePort(uri: URI): Int = when {
        uri.port > 0 -> uri.port
        uri.scheme.equals("https", ignoreCase = true) -> 443
        else -> 80
    }

    companion object {
        private val AUTH_HEADER_COMPACT_EXACT: Set<String> = setOf(
            "authorization", "proxyauthorization", "cookie", "setcookie",
            "xapikey", "apikey", "xauthtoken", "xaccesstoken", "xaccesskey",
            "xjwt", "xbearer", "xvaulttoken", "ocpapimsubscriptionkey",
            "xamzsecuritytoken", "xamzcredential", "xamzsignature",
            "xamzdate", "xamzcontentsha256", "xgoogapikey",
        )

        private val AUTH_HEADER_COMPACT_SUBSTRINGS: List<String> = listOf(
            "auth", "token", "secret", "apikey", "accesskey", "credential",
            "signature", "cookie", "passwd", "password", "bearer", "jwt",
            "session", "subscriptionkey", "xamz", "xgoog",
        )

        private val FORBIDDEN_QUERY_COMPACT_EXACT: Set<String> = setOf(
            "key", "sig", "jwt", "auth", "bearer",
        )

        private val FORBIDDEN_QUERY_COMPACT_SUBSTRINGS: List<String> = listOf(
            "apikey", "accesskey", "token", "secret", "auth", "credential",
            "signature", "passwd", "password", "session", "bearer", "jwt",
        )

        private val DECIMAL_OR_HEX_OBFUSCATED_IP_RE = Regex(
            """^(?:0x[0-9a-f]+(?:\.[0-9a-fx]+)*|\d+|0[0-7]+\..*|\d+\.0[0-7].*|\d+\.0x.*)$""",
            RegexOption.IGNORE_CASE,
        )

        fun isAuthOrCredentialHeader(headerName: String): Boolean {
            val compact = GatewayPolicyGates.compactAlnum(headerName)
            return compact in AUTH_HEADER_COMPACT_EXACT ||
                AUTH_HEADER_COMPACT_SUBSTRINGS.any { compact.contains(it) }
        }

        private fun isMetadataOrLinkLocalHost(host: String): Boolean {
            val clean = host.lowercase().trimEnd('.')
            if (clean == "169.254.169.254" ||
                clean == "metadata.google.internal" ||
                clean == "metadata" ||
                clean == "100.100.100.200"
            ) {
                return true
            }
            val bare = clean.removePrefix("[").removeSuffix("]")
            if (DECIMAL_OR_HEX_OBFUSCATED_IP_RE.matches(bare)) {
                return true
            }
            val isIpLiteral = bare.all { it.isDigit() || it == '.' } || bare.contains(':')
            if (!isIpLiteral) return false
            val addr = runCatching { InetAddress.getByName(bare) }.getOrNull() ?: return true
            if (addr.isLinkLocalAddress || addr.isAnyLocalAddress || addr.isMulticastAddress) {
                return true
            }
            val bytes = addr.address
            // AWS IMDSv2 IPv6 range fd00:ec2::/32 (including expanded forms like fd00:0ec2:0:0:0:0:0:254)
            if (addr is Inet6Address && bytes.size == 16 &&
                bytes[0] == 0xfd.toByte() && bytes[1] == 0x00.toByte() &&
                bytes[2] == 0x0e.toByte() && bytes[3] == 0xc2.toByte()
            ) {
                return true
            }
            // Alibaba/shared metadata 100.100.100.200 or link-local 169.254.0.0/16
            if (bytes.size == 4 &&
                ((bytes[0] == 169.toByte() && bytes[1] == 254.toByte()) ||
                    (bytes[0] == 100.toByte() && bytes[1] == 100.toByte() && bytes[2] == 100.toByte() && bytes[3] == 200.toByte()))
            ) {
                return true
            }
            return false
        }

        internal fun readBoundedUtf8(input: InputStream, maxBytes: Int, errCode: String): String {
            val baos = ByteArrayOutputStream()
            val buf = ByteArray(8192)
            var total = 0
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                total += n
                if (total > maxBytes) {
                    throw Layer0Error(errCode, "Payload exceeded strict limit of $maxBytes bytes")
                }
                baos.write(buf, 0, n)
            }
            return baos.toString(StandardCharsets.UTF_8)
        }
    }
}

/**
 * `FB-1.2` Symlink Canonicalization Pre-Check & Non-AI Deterministic Kotlin Workspace Reader.
 * Walks raw path segments without `relativize()`, verifies canonical target against workspace root,
 * and reads directly from a bounded `NOFOLLOW_LINKS` InputStream to eliminate size-vs-read TOCTOU.
 */
object WorkspacePathGuard {
    data class CanonicalWorkspaceFile(
        val canonicalRoot: Path,
        val canonicalFile: Path,
        val relativePath: String,
    )

    fun resolveSafeWorkspaceFile(
        workspaceRoot: Path,
        requestedPath: Path,
        rejectAllSymlinks: Boolean = false,
    ): CanonicalWorkspaceFile {
        val rawStr = requestedPath.toString()
        if (rawStr.contains('\u0000')) {
            throw Layer0Error("ERR_PATH_TRAVERSAL_FORBIDDEN", "Null byte forbidden in workspace path")
        }
        if (!Files.exists(workspaceRoot) || !Files.isDirectory(workspaceRoot)) {
            throw Layer0Error("ERR_WORKSPACE_ROOT_INVALID", "Workspace root does not exist or is not a directory")
        }

        val canonicalRoot = workspaceRoot.toRealPath()

        val rawSegments: List<Path> = if (!requestedPath.isAbsolute) {
            (0 until requestedPath.nameCount).map { requestedPath.getName(it) }
        } else {
            if (!requestedPath.startsWith(canonicalRoot)) {
                throw Layer0Error(
                    "ERR_PATH_TRAVERSAL_FORBIDDEN",
                    "Absolute path does not reside under canonical workspace root",
                )
            }
            (canonicalRoot.nameCount until requestedPath.nameCount).map { requestedPath.getName(it) }
        }

        var cursor = canonicalRoot
        for (segment in rawSegments) {
            val segStr = segment.toString()
            if (segStr == "..") {
                throw Layer0Error(
                    "ERR_PATH_TRAVERSAL_FORBIDDEN",
                    "Parent directory traversal ('..') forbidden in workspace read path",
                )
            }
            if (segStr == "." || segStr.isEmpty()) continue
            cursor = cursor.resolve(segment)
            if (Files.isSymbolicLink(cursor)) {
                if (rejectAllSymlinks) {
                    throw Layer0Error(
                        "ERR_SYMLINK_ESCAPE_FORBIDDEN",
                        "Symlink read rejected by strict workspace policy at segment '$segment'",
                    )
                }
                val resolvedLink = try {
                    cursor.toRealPath()
                } catch (_: Exception) {
                    throw Layer0Error(
                        "ERR_SYMLINK_ESCAPE_FORBIDDEN",
                        "Broken or unreadable symlink rejected at segment '$segment'",
                    )
                }
                if (!resolvedLink.startsWith(canonicalRoot)) {
                    throw Layer0Error(
                        "ERR_SYMLINK_ESCAPE_FORBIDDEN",
                        "Symlink at segment '$segment' escapes workspace boundary",
                    )
                }
            }
        }

        val combined = cursor.normalize()
        if (!combined.startsWith(canonicalRoot)) {
            throw Layer0Error(
                "ERR_PATH_TRAVERSAL_FORBIDDEN",
                "Requested path escapes workspace root prior to canonicalization",
            )
        }

        if (!Files.exists(combined, LinkOption.NOFOLLOW_LINKS) && !Files.exists(combined)) {
            throw Layer0Error("ERR_WORKSPACE_FILE_NOT_FOUND", "Workspace file does not exist")
        }

        val canonicalTarget = try {
            combined.toRealPath()
        } catch (_: Exception) {
            throw Layer0Error("ERR_SYMLINK_ESCAPE_FORBIDDEN", "Failed to canonicalize target path")
        }

        if (!canonicalTarget.startsWith(canonicalRoot)) {
            throw Layer0Error(
                "ERR_SYMLINK_ESCAPE_FORBIDDEN",
                "Canonicalized target escapes workspace boundary",
            )
        }
        if (!Files.isRegularFile(canonicalTarget, LinkOption.NOFOLLOW_LINKS)) {
            throw Layer0Error("ERR_WORKSPACE_FILE_NOT_REGULAR", "Target path is not a regular file")
        }

        return CanonicalWorkspaceFile(
            canonicalRoot = canonicalRoot,
            canonicalFile = canonicalTarget,
            relativePath = canonicalRoot.relativize(canonicalTarget).toString().replace('\\', '/'),
        )
    }

    /**
     * Deterministic non-AI Kotlin UTF-8 + Unicode NFC workspace file read (`FB-1.2`) using bounded NOFOLLOW stream.
     */
    fun readUtf8Nfc(
        workspaceRoot: Path,
        requestedPath: Path,
        maxBytes: Int = 2 * 1024 * 1024,
        rejectAllSymlinks: Boolean = false,
    ): Pair<CanonicalWorkspaceFile, String> {
        val safe = resolveSafeWorkspaceFile(workspaceRoot, requestedPath, rejectAllSymlinks)
        val rawText = Files.newInputStream(safe.canonicalFile, LinkOption.NOFOLLOW_LINKS).use { input ->
            OutboundAuthStrippingProxy.readBoundedUtf8(input, maxBytes, "ERR_WORKSPACE_FILE_TOO_LARGE")
        }
        return safe to CanonicalJson.normalizeNfc(rawText)
    }
}
