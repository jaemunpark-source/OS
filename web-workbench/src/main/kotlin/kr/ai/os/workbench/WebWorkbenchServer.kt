package kr.ai.os.workbench

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.onboarding.DisabledBranchId
import kr.ai.os.onboarding.Firm1ShadowScopeConfig
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.net.InetSocketAddress
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

/**
 * Server-side authenticated workbench session bound to an active verified human [ActorRef]
 * and an opaque per-session CSRF token (`BL-03`).
 */
data class WorkbenchSession(
    val sessionId: String,
    val actor: ActorRef,
    val entityId: EntityId,
    val csrfToken: String,
    val expiresAtUtc: Instant,
)

class WorkbenchSessionRegistry(
    private val clock: () -> Instant = { Instant.now() },
) {
    private val sessionsByToken = ConcurrentHashMap<String, WorkbenchSession>()
    private val rng = SecureRandom()

    fun issueSession(
        actor: ActorRef,
        entityId: EntityId,
        ttlSeconds: Long = 3_600L,
    ): WorkbenchSession {
        val sessionId = randomHexToken(32)
        val csrfToken = randomHexToken(32)
        val session = WorkbenchSession(
            sessionId = sessionId,
            actor = actor,
            entityId = entityId,
            csrfToken = csrfToken,
            expiresAtUtc = clock().plusSeconds(ttlSeconds),
        )
        sessionsByToken[sessionId] = session
        return session
    }

    fun resolveActive(token: String?): WorkbenchSession? {
        if (token.isNullOrBlank()) return null
        val session = sessionsByToken[token] ?: return null
        if (!session.expiresAtUtc.isAfter(clock())) {
            sessionsByToken.remove(token, session)
            return null
        }
        return session
    }

    fun revoke(sessionId: String) {
        sessionsByToken.remove(sessionId)
    }

    private fun randomHexToken(numBytes: Int): String {
        val bytes = ByteArray(numBytes)
        rng.nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }
}

/**
 * Thin Week-1 HTTP Workbench server built strictly on JDK built-in `com.sun.net.httpserver.HttpServer`
 * (zero external HTTP server POM dependencies, zero `.js`/`.ts`/`.py` assets).
 * Enforces mandatory session/bearer authentication, strict same-origin `Origin`/`Sec-Fetch-Site` validation,
 * and constant-time per-session CSRF token verification on all state-mutating endpoints (`BL-03`).
 */
class WebWorkbenchServer(
    private val service: WebWorkbenchService,
    private val sessionRegistry: WorkbenchSessionRegistry,
    port: Int = 0,
    private val maxUploadBodyBytes: Long = MAX_UPLOAD_BODY_BYTES,
    private val maxFormBodyBytes: Long = MAX_FORM_BODY_BYTES,
) : Closeable {
    private val server: HttpServer = HttpServer.create(InetSocketAddress("127.0.0.1", port), 0)
    private val executor = Executors.newFixedThreadPool(8)

    init {
        server.executor = executor
        server.createContext("/") { ex -> handleSafely(ex, ::routeRequest) }
    }

    fun start(): Int {
        server.start()
        return server.address.port
    }

    fun boundPort(): Int = server.address.port

    override fun close() {
        server.stop(0)
        executor.shutdownNow()
    }

    private fun routeRequest(ex: HttpExchange, auth: AuthenticatedRequest) {
        val session = auth.session
        val method = ex.requestMethod.uppercase()
        val path = ex.requestURI.path.trimEnd('/').ifEmpty { "/" }

        if (method != "GET" && method != "HEAD") {
            enforceSameOrigin(ex, viaCookie = auth.viaCookie)
        }

        // Wired server-side fail-closed DISABLED_VERIFIED endpoints (`0` DB rows, `0` model calls).
        if (path.startsWith("/api/disabled/")) {
            if (method != "GET" && method != "HEAD") {
                val form = if (isFormUrlEncoded(ex)) {
                    parseFormUrlEncoded(String(readBoundedBody(ex, maxFormBodyBytes), StandardCharsets.UTF_8))
                } else {
                    emptyMap()
                }
                verifyCsrfToken(ex, session, form["_csrf"])
            }
            val branch = when (path) {
                "/api/disabled/ocr-intake" -> DisabledBranchId.BT02_OCR_IMAGE_PDF_INTAKE
                "/api/disabled/fixed-assets" -> DisabledBranchId.BT05_FIXED_ASSETS_20XX_8180
                "/api/disabled/consolidation" -> DisabledBranchId.BT05_MULTI_ENTITY_CONSOLIDATION
                "/api/disabled/tx03b-plant-costing" -> DisabledBranchId.BT05_TX03B_PLANT_STANDARD_COSTING
                "/api/disabled/hr03-payroll" -> DisabledBranchId.BT05_HR03_PAYROLL
                "/api/disabled/staff-ai" -> DisabledBranchId.M4_STAFF_AI_PRE_CUTOVER
                "/api/disabled/lane5a-live-autopost" -> DisabledBranchId.BT01_LANE5A_LIVE_AUTOPOST
                "/api/disabled/daily-double-approval" -> DisabledBranchId.BT03_DAILY_DOUBLE_APPROVAL
                else -> throw WebWorkbenchError("ERR_WORKBENCH_NOT_FOUND", "Unknown disabled route '$path'", 404)
            }
            service.refuseDisabledBranch(branch, "route=$path")
        }

        if (method == "GET" && path == "/") {
            val html = WorkbenchHtmlRenderer.renderDashboard(
                scope = service.scopeConfig,
                cases = service.listCases(),
                isolatedScreens = service.listIsolatedCustomerScreens(),
                csrfToken = session.csrfToken,
            )
            sendHtml(ex, 200, html)
            return
        }

        if (method == "POST" && path == "/cases/upload") {
            val formEncoded = isFormUrlEncoded(ex)
            if (!formEncoded) {
                verifyCsrfToken(ex, session, null)
            }
            val bodyBytes = readBoundedBody(ex, maxUploadBodyBytes)
            val (entityIdStr, fileName, workflowCode, payloadBytes) = if (formEncoded) {
                val form = parseFormUrlEncoded(String(bodyBytes, StandardCharsets.UTF_8))
                verifyCsrfToken(ex, session, form["_csrf"])
                val eid = form["entity_id"]?.ifBlank { null } ?: service.scopeConfig.allowedEntityId.value
                val fname = form["file_name"]?.ifBlank { null } ?: "upload.csv"
                val wf = form["workflow_code"]?.ifBlank { null } ?: Firm1ShadowScopeConfig.P2P_SHADOW_WORKFLOW_CODE
                val csv = form["csv_payload"].orEmpty().toByteArray(StandardCharsets.UTF_8)
                Quad(eid, fname, wf, csv)
            } else {
                val eid = ex.requestHeaders.getFirst("X-Entity-Id")?.ifBlank { null } ?: service.scopeConfig.allowedEntityId.value
                val fname = ex.requestHeaders.getFirst("X-File-Name")?.ifBlank { null } ?: "upload.csv"
                val wf = ex.requestHeaders.getFirst("X-Workflow-Code")?.ifBlank { null } ?: Firm1ShadowScopeConfig.P2P_SHADOW_WORKFLOW_CODE
                Quad(eid, fname, wf, bodyBytes)
            }

            val created = service.stage1UploadSourceDoc(
                entityId = EntityId(entityIdStr),
                fileName = fileName,
                contentBytes = payloadBytes,
                workflowCode = workflowCode,
                actorLabel = "${session.actor.actorId}:${session.actor.seatId ?: "NO_SEAT"}",
            )
            if (wantsJson(ex)) {
                sendJson(ex, 201, mapOf("case_id" to created.caseId.toString(), "stage" to created.stage.name))
            } else {
                sendRedirect(ex, "/cases/${created.caseId}")
            }
            return
        }

        val caseSegments = path.removePrefix("/").split("/")
        if (caseSegments.size >= 2 && caseSegments[0] == "cases") {
            val caseId = parseUuidOrThrow(caseSegments[1])
            when {
                method == "GET" && caseSegments.size == 2 -> {
                    val view = service.loadCaseOrThrow(caseId)
                    sendHtml(
                        ex,
                        200,
                        WorkbenchHtmlRenderer.renderCaseDetail(
                            scope = service.scopeConfig,
                            c = view,
                            csrfToken = session.csrfToken,
                        ),
                    )
                    return
                }
                method == "POST" && caseSegments.size == 3 && caseSegments[2] == "draft" -> {
                    val form = parseFormUrlEncoded(String(readBoundedBody(ex, maxFormBodyBytes), StandardCharsets.UTF_8))
                    verifyCsrfToken(ex, session, form["_csrf"])
                    val reqLive = form["lane5a_live_autopost"].equals("true", ignoreCase = true)
                    val updated = service.stage2GenerateDraft(
                        caseId = caseId,
                        requestLane5aLiveAutoPost = reqLive,
                        actorLabel = "${session.actor.actorId}:${session.actor.seatId ?: "NO_SEAT"}",
                    )
                    if (wantsJson(ex)) {
                        sendJson(ex, 200, mapOf("case_id" to updated.caseId.toString(), "stage" to updated.stage.name, "lane5a_mode" to updated.lane5aMode))
                    } else {
                        sendRedirect(ex, "/cases/$caseId")
                    }
                    return
                }
                method == "POST" && caseSegments.size == 3 && caseSegments[2] == "diff" -> {
                    val form = parseFormUrlEncoded(String(readBoundedBody(ex, maxUploadBodyBytes), StandardCharsets.UTF_8))
                    verifyCsrfToken(ex, session, form["_csrf"])
                    val incCsv = form["incumbent_csv"].orEmpty().toByteArray(StandardCharsets.UTF_8)
                    val updated = service.stage3ComputeIncumbentDiff(
                        caseId = caseId,
                        incumbentErpCsvBytes = incCsv,
                        actorLabel = "${session.actor.actorId}:${session.actor.seatId ?: "NO_SEAT"}",
                    )
                    if (wantsJson(ex)) {
                        sendJson(
                            ex,
                            200,
                            mapOf(
                                "case_id" to updated.caseId.toString(),
                                "stage" to updated.stage.name,
                                "diff_exception_count" to updated.diffExceptionCount,
                            ),
                        )
                    } else {
                        sendRedirect(ex, "/cases/$caseId")
                    }
                    return
                }
                method == "POST" && caseSegments.size == 3 && caseSegments[2] == "review" -> {
                    val form = parseFormUrlEncoded(String(readBoundedBody(ex, maxFormBodyBytes), StandardCharsets.UTF_8))
                    verifyCsrfToken(ex, session, form["_csrf"])
                    requireVerifiedHumanReviewer(session.actor)
                    val decStr = form["decision"]?.ifBlank { null } ?: ReviewerDecisionKind.ACCEPT_OS_DRAFT.name
                    val decision = ReviewerDecisionKind.entries.firstOrNull { it.name == decStr }
                        ?: throw WebWorkbenchError("ERR_WORKBENCH_INVALID_DECISION", "Invalid reviewer decision '$decStr'", 400)
                    val rationale = form["rationale"].orEmpty()
                    val reqDouble = form["daily_double_approval"].equals("true", ignoreCase = true)
                    val updated = service.stage4SubmitReviewerDecision(
                        caseId = caseId,
                        reviewerActor = session.actor,
                        decision = decision,
                        rationaleNote = rationale,
                        requestDailyDoubleApproval = reqDouble,
                    )
                    if (wantsJson(ex)) {
                        sendJson(
                            ex,
                            200,
                            mapOf(
                                "case_id" to updated.caseId.toString(),
                                "stage" to updated.stage.name,
                                "signed_t3_ref" to updated.signedT3Ref.toString(),
                                "signed_b1_ref" to updated.signedB1Ref.toString(),
                            ),
                        )
                    } else {
                        sendRedirect(ex, "/cases/$caseId")
                    }
                    return
                }
                method == "POST" && caseSegments.size == 3 && caseSegments[2] == "verify-sw01" -> {
                    val form = parseFormUrlEncoded(String(readBoundedBody(ex, maxFormBodyBytes), StandardCharsets.UTF_8))
                    verifyCsrfToken(ex, session, form["_csrf"])
                    val (updated, report) = service.stage5VerifySw01Receipt(caseId)
                    if (wantsJson(ex)) {
                        sendJson(ex, 200, report.toCanonicalMap())
                    } else {
                        sendRedirect(ex, "/cases/${updated.caseId}")
                    }
                    return
                }
                method == "GET" && caseSegments.size == 3 && caseSegments[2] == "receipt" -> {
                    val view = service.loadCaseOrThrow(caseId)
                    if (wantsJson(ex)) {
                        sendJson(
                            ex,
                            200,
                            linkedMapOf(
                                "case_id" to view.caseId.toString(),
                                "entity_id" to view.entityId,
                                "stage" to view.stage.name,
                                "signed_t3_ref" to view.signedT3Ref?.toString(),
                                "signed_b1_ref" to view.signedB1Ref?.toString(),
                                "sw01_verdict" to view.sw01Verdict,
                                "sw01_manifest_sha256" to view.sw01ManifestSha256,
                                "sw01_checks_passed" to view.sw01ChecksPassed,
                                "sw01_checks_total" to view.sw01ChecksTotal,
                            ),
                        )
                    } else {
                        sendHtml(ex, 200, WorkbenchHtmlRenderer.renderSw01ReceiptHtml(service.scopeConfig, view))
                    }
                    return
                }
            }
        }

        throw WebWorkbenchError("ERR_WORKBENCH_NOT_FOUND", "No route for $method $path", 404)
    }

    private data class AuthenticatedRequest(
        val session: WorkbenchSession,
        val viaCookie: Boolean,
    )

    private fun authenticateRequest(ex: HttpExchange): AuthenticatedRequest {
        val (token, viaCookie) = extractSessionToken(ex)
        val session = sessionRegistry.resolveActive(token)
            ?: throw WebWorkbenchError(
                "ERR_WORKBENCH_UNAUTHORIZED",
                "Valid authenticated workbench session cookie or bearer token required",
                httpStatus = 401,
            )
        if (session.entityId != service.scopeConfig.allowedEntityId) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_UNAUTHORIZED",
                "Authenticated session entity '${session.entityId.value}' does not match scoped tenant",
                httpStatus = 401,
            )
        }
        return AuthenticatedRequest(session = session, viaCookie = viaCookie)
    }

    private fun extractSessionToken(ex: HttpExchange): Pair<String?, Boolean> {
        val authHeaders = ex.requestHeaders["Authorization"].orEmpty()
        if (authHeaders.size > 1) {
            throw WebWorkbenchError("ERR_WORKBENCH_UNAUTHORIZED", "Duplicate Authorization headers rejected", 401)
        }
        val authHeader = authHeaders.firstOrNull()?.trim()
        if (!authHeader.isNullOrBlank() && authHeader.length > 7 && authHeader.substring(0, 7).equals("Bearer ", ignoreCase = true)) {
            val tok = authHeader.substring(7).trim()
            if (tok.isNotEmpty()) return tok to false
        }
        val cookieHeaders = ex.requestHeaders["Cookie"] ?: return null to false
        for (rawCookieHeader in cookieHeaders) {
            for (part in rawCookieHeader.split(';')) {
                val eq = part.indexOf('=')
                if (eq <= 0) continue
                val name = part.substring(0, eq).trim()
                if (name == SESSION_COOKIE_NAME) {
                    val value = part.substring(eq + 1).trim()
                    if (value.isNotEmpty()) return value to true
                }
            }
        }
        return null to false
    }

    private fun validateSameOriginUri(rawValue: String, headerName: String, expectedHost: String, expectedPort: Int) {
        if (rawValue.isBlank() ||
            rawValue.equals("null", ignoreCase = true) ||
            rawValue.contains(',') ||
            rawValue.any { it.isWhitespace() }
        ) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH",
                "Invalid or smuggled $headerName header '$rawValue'",
                httpStatus = 403,
            )
        }
        val parsed = runCatching { URI.create(rawValue) }.getOrNull()
            ?: throw WebWorkbenchError("ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH", "Malformed $headerName header", 403)
        if (parsed.rawUserInfo != null) {
            throw WebWorkbenchError("ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH", "Userinfo forbidden in $headerName header", 403)
        }
        if (headerName == "Origin" && (!parsed.rawPath.isNullOrEmpty() || parsed.rawQuery != null || parsed.rawFragment != null)) {
            throw WebWorkbenchError("ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH", "Non-origin components forbidden in Origin header", 403)
        }
        val port = if (parsed.port >= 0) parsed.port else if (parsed.scheme.equals("https", ignoreCase = true)) 443 else 80
        val hostOk = parsed.host.equals(expectedHost, ignoreCase = true) || parsed.host.equals("localhost", ignoreCase = true)
        if (!parsed.scheme.equals("http", ignoreCase = true) || !hostOk || port != expectedPort) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH",
                "Cross-origin $headerName='$rawValue' does not match workbench origin http://$expectedHost:$expectedPort",
                httpStatus = 403,
            )
        }
    }

    private fun enforceSameOrigin(ex: HttpExchange, viaCookie: Boolean) {
        val rawSecFetch = ex.requestHeaders["Sec-Fetch-Site"].orEmpty()
        val rawOrigin = ex.requestHeaders["Origin"].orEmpty()
        val rawReferer = ex.requestHeaders["Referer"].orEmpty()

        // MAJOR-1: Reject duplicate security headers to eliminate first-header smuggling.
        if (rawSecFetch.size > 1) {
            throw WebWorkbenchError("ERR_WORKBENCH_CSRF_CROSS_SITE", "Duplicate Sec-Fetch-Site headers rejected", 403)
        }
        if (rawOrigin.size > 1) {
            throw WebWorkbenchError("ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH", "Duplicate Origin headers rejected", 403)
        }
        if (rawReferer.size > 1) {
            throw WebWorkbenchError("ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH", "Duplicate Referer headers rejected", 403)
        }

        var hasSameOriginFetchSite = false
        if (rawSecFetch.isNotEmpty()) {
            val secFetchSite = rawSecFetch.single().trim().lowercase()
            if (secFetchSite != "same-origin" && secFetchSite != "none") {
                throw WebWorkbenchError(
                    "ERR_WORKBENCH_CSRF_CROSS_SITE",
                    "Cross-site request blocked by Sec-Fetch-Site='$secFetchSite'",
                    httpStatus = 403,
                )
            }
            if (secFetchSite == "same-origin") {
                hasSameOriginFetchSite = true
            }
        }

        val expectedHost = "127.0.0.1"
        val expectedPort = boundPort()

        var hasValidOrigin = false
        if (rawOrigin.isNotEmpty()) {
            validateSameOriginUri(rawOrigin.single().trim(), "Origin", expectedHost, expectedPort)
            hasValidOrigin = true
        }

        var hasValidReferer = false
        if (rawReferer.isNotEmpty()) {
            validateSameOriginUri(rawReferer.single().trim(), "Referer", expectedHost, expectedPort)
            hasValidReferer = true
        }

        val hasCookieHeader = !ex.requestHeaders["Cookie"].isNullOrEmpty()
        if ((viaCookie || hasCookieHeader) && !hasValidOrigin && !hasValidReferer && !hasSameOriginFetchSite) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_CSRF_ORIGIN_REQUIRED",
                "Cookie-authenticated mutating requests require same-origin Origin, Referer, or Sec-Fetch-Site header",
                httpStatus = 403,
            )
        }
    }

    private fun verifyCsrfToken(ex: HttpExchange, session: WorkbenchSession, formCsrf: String?) {
        val headerCsrfValues = ex.requestHeaders[CSRF_HEADER_NAME].orEmpty()
        if (headerCsrfValues.size > 1) {
            throw WebWorkbenchError("ERR_WORKBENCH_CSRF_TOKEN_INVALID", "Duplicate $CSRF_HEADER_NAME headers rejected", 403)
        }
        val headerCsrf = headerCsrfValues.firstOrNull()?.trim()?.ifBlank { null }
        val formClean = formCsrf?.trim()?.ifBlank { null }
        if (formClean != null && headerCsrf != null && !MessageDigest.isEqual(
                formClean.toByteArray(StandardCharsets.UTF_8),
                headerCsrf.toByteArray(StandardCharsets.UTF_8),
            )
        ) {
            throw WebWorkbenchError("ERR_WORKBENCH_CSRF_TOKEN_INVALID", "Conflicting _csrf form and $CSRF_HEADER_NAME header tokens", 403)
        }
        val provided = formClean ?: headerCsrf
        if (provided.isNullOrBlank()) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_CSRF_TOKEN_INVALID",
                "Missing per-session CSRF token (_csrf form field or $CSRF_HEADER_NAME header)",
                httpStatus = 403,
            )
        }
        val expectedBytes = session.csrfToken.toByteArray(StandardCharsets.UTF_8)
        val providedBytes = provided.toByteArray(StandardCharsets.UTF_8)
        if (!MessageDigest.isEqual(expectedBytes, providedBytes)) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_CSRF_TOKEN_INVALID",
                "Per-session CSRF token mismatch",
                httpStatus = 403,
            )
        }
    }

    private fun requireVerifiedHumanReviewer(actor: ActorRef) {
        if (actor.actorKind != ActorKind.HUMAN ||
            actor.seatId.isNullOrBlank() ||
            actor.seatId!!.uppercase().startsWith("AI_") ||
            actor.seatId!!.uppercase().startsWith("AGENT_")
        ) {
            throw WebWorkbenchError("ERR_AGENT_NO_JEONGYEOL", "Authenticated human active seat required for /review", 403)
        }
        if (!actor.hw2faVerified) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_REVIEWER_2FA_REQUIRED",
                "Hardware 2FA verification required for /review legal-act signing",
                httpStatus = 403,
            )
        }
    }

    private fun handleSafely(ex: HttpExchange, handler: (HttpExchange, AuthenticatedRequest) -> Unit) {
        var authedSession: WorkbenchSession? = null
        try {
            val auth = authenticateRequest(ex)
            authedSession = auth.session
            handler(ex, auth)
        } catch (err: WebWorkbenchError) {
            if (wantsJson(ex) || ex.requestURI.path.startsWith("/api/") || err.httpStatus == 401 || err.code.startsWith("ERR_WORKBENCH_CSRF_") || authedSession == null) {
                return sendJson(
                    ex,
                    err.httpStatus,
                    linkedMapOf(
                        "status" to "REFUSED",
                        "error_code" to err.code,
                        "message" to err.message,
                        "disabled_verified" to err.code.contains("DISABLED_VERIFIED"),
                    ),
                )
            } else {
                val html = WorkbenchHtmlRenderer.renderDashboard(
                    scope = service.scopeConfig,
                    cases = service.listCases(),
                    isolatedScreens = service.listIsolatedCustomerScreens(),
                    bannerError = "${err.code}: ${err.message}",
                    csrfToken = authedSession.csrfToken,
                )
                return sendHtml(ex, err.httpStatus, html)
            }
        } catch (err: kr.ai.os.core.Layer0Error) {
            val status = if (err.code.contains("FORBIDDEN") || err.code.contains("NOT_LIVE") || err.code.contains("ABOLISHED")) 403 else 400
            return sendJson(
                ex,
                status,
                linkedMapOf(
                    "status" to "REFUSED",
                    "error_code" to err.code,
                    "message" to err.message,
                ),
            )
        } catch (e: Exception) {
            return sendJson(
                ex,
                500,
                linkedMapOf(
                    "status" to "ERROR",
                    "error_code" to "ERR_WORKBENCH_INTERNAL",
                    "message" to (e.message ?: e.javaClass.simpleName),
                ),
            )
        } finally {
            ex.close()
        }
    }

    private fun isFormUrlEncoded(ex: HttpExchange): Boolean =
        ex.requestHeaders.getFirst("Content-Type")?.lowercase()?.contains("application/x-www-form-urlencoded") == true

    private fun readBoundedBody(ex: HttpExchange, maxBytes: Long): ByteArray {
        val declaredLen = ex.requestHeaders.getFirst("Content-Length")?.trim()?.toLongOrNull()
        if (declaredLen != null && declaredLen > maxBytes) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_PAYLOAD_TOO_LARGE",
                "Request Content-Length ($declaredLen bytes) exceeds limit ($maxBytes bytes)",
                httpStatus = 413,
            )
        }
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0L
        ex.requestBody.use { stream ->
            while (true) {
                val n = stream.read(buf)
                if (n < 0) break
                total += n
                if (total > maxBytes) {
                    throw WebWorkbenchError(
                        "ERR_WORKBENCH_PAYLOAD_TOO_LARGE",
                        "Request body exceeded limit ($maxBytes bytes)",
                        httpStatus = 413,
                    )
                }
                out.write(buf, 0, n)
            }
        }
        return out.toByteArray()
    }

    private fun addSecurityHeaders(ex: HttpExchange) {
        ex.responseHeaders.set(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
        )
        ex.responseHeaders.set("X-Content-Type-Options", "nosniff")
        ex.responseHeaders.set("X-Frame-Options", "DENY")
        ex.responseHeaders.set("Cache-Control", "no-store")
    }

    private fun sendHtml(ex: HttpExchange, status: Int, html: String) {
        val bytes = html.toByteArray(StandardCharsets.UTF_8)
        addSecurityHeaders(ex)
        ex.responseHeaders.set("Content-Type", "text/html; charset=utf-8")
        ex.sendResponseHeaders(status, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
    }

    private fun sendJson(ex: HttpExchange, status: Int, payload: Map<String, Any?>) {
        val bytes = CanonicalJson.serialize(payload).toByteArray(StandardCharsets.UTF_8)
        addSecurityHeaders(ex)
        ex.responseHeaders.set("Content-Type", "application/json; charset=utf-8")
        ex.sendResponseHeaders(status, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
    }

    private fun sendRedirect(ex: HttpExchange, location: String) {
        addSecurityHeaders(ex)
        ex.responseHeaders.set("Location", location)
        ex.sendResponseHeaders(303, -1L)
    }

    private fun wantsJson(ex: HttpExchange): Boolean =
        ex.requestHeaders.getFirst("Accept")?.contains("application/json", ignoreCase = true) == true

    private fun parseUuidOrThrow(raw: String): UUID =
        runCatching { UUID.fromString(raw) }.getOrElse {
            throw WebWorkbenchError("ERR_WORKBENCH_INVALID_CASE_ID", "Invalid case UUID '$raw'", 400)
        }

    private fun parseFormUrlEncoded(body: String): Map<String, String> {
        if (body.isBlank()) return emptyMap()
        val out = linkedMapOf<String, String>()
        for (pair in body.split("&")) {
            if (pair.isBlank()) continue
            val eqIdx = pair.indexOf('=')
            val key = URLDecoder.decode(if (eqIdx >= 0) pair.substring(0, eqIdx) else pair, StandardCharsets.UTF_8)
            val value = URLDecoder.decode(if (eqIdx >= 0) pair.substring(eqIdx + 1) else "", StandardCharsets.UTF_8)
            out[key] = value
        }
        return out
    }

    private data class Quad<A, B, C, D>(val a: A, val b: B, val c: C, val d: D)

    companion object {
        const val SESSION_COOKIE_NAME: String = "wb_session"
        const val CSRF_HEADER_NAME: String = "X-CSRF-Token"
        const val MAX_UPLOAD_BODY_BYTES: Long = 50L * 1024L * 1024L
        const val MAX_FORM_BODY_BYTES: Long = 1L * 1024L * 1024L
    }
}
