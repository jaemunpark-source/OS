package kr.ai.os.workbench

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.onboarding.DisabledBranchId
import kr.ai.os.onboarding.Firm1ShadowScopeConfig
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.net.InetSocketAddress
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.util.UUID
import java.util.concurrent.Executors

/**
 * Thin Week-1 HTTP Workbench server built strictly on JDK built-in `com.sun.net.httpserver.HttpServer`
 * (zero external HTTP server POM dependencies, zero `.js`/`.ts`/`.py` assets).
 */
class WebWorkbenchServer(
    private val service: WebWorkbenchService,
    private val defaultReviewerActor: ActorRef,
    port: Int = 0,
    private val maxUploadBodyBytes: Long = MAX_UPLOAD_BODY_BYTES,
    private val maxFormBodyBytes: Long = MAX_FORM_BODY_BYTES,
) : Closeable {
    private val server: HttpServer = HttpServer.create(InetSocketAddress("127.0.0.1", port), 0)
    private val executor = Executors.newFixedThreadPool(4)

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

    private fun routeRequest(ex: HttpExchange) {
        val method = ex.requestMethod.uppercase()
        val path = ex.requestURI.path.trimEnd('/').ifEmpty { "/" }

        // Wired server-side fail-closed DISABLED_VERIFIED endpoints (`0` DB rows, `0` model calls).
        if (path.startsWith("/api/disabled/")) {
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
            )
            sendHtml(ex, 200, html)
            return
        }

        if (method == "POST" && path == "/cases/upload") {
            val contentType = ex.requestHeaders.getFirst("Content-Type")?.lowercase().orEmpty()
            val bodyBytes = readBoundedBody(ex, maxUploadBodyBytes)
            val (entityIdStr, fileName, workflowCode, payloadBytes) = if (contentType.contains("application/x-www-form-urlencoded")) {
                val form = parseFormUrlEncoded(String(bodyBytes, StandardCharsets.UTF_8))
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
                    sendHtml(ex, 200, WorkbenchHtmlRenderer.renderCaseDetail(service.scopeConfig, view))
                    return
                }
                method == "POST" && caseSegments.size == 3 && caseSegments[2] == "draft" -> {
                    val form = parseFormUrlEncoded(String(readBoundedBody(ex, maxFormBodyBytes), StandardCharsets.UTF_8))
                    val reqLive = form["lane5a_live_autopost"].equals("true", ignoreCase = true)
                    val updated = service.stage2GenerateDraft(caseId, requestLane5aLiveAutoPost = reqLive)
                    if (wantsJson(ex)) {
                        sendJson(ex, 200, mapOf("case_id" to updated.caseId.toString(), "stage" to updated.stage.name, "lane5a_mode" to updated.lane5aMode))
                    } else {
                        sendRedirect(ex, "/cases/$caseId")
                    }
                    return
                }
                method == "POST" && caseSegments.size == 3 && caseSegments[2] == "diff" -> {
                    val form = parseFormUrlEncoded(String(readBoundedBody(ex, maxUploadBodyBytes), StandardCharsets.UTF_8))
                    val incCsv = form["incumbent_csv"].orEmpty().toByteArray(StandardCharsets.UTF_8)
                    val updated = service.stage3ComputeIncumbentDiff(caseId, incCsv)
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
                    val decStr = form["decision"]?.ifBlank { null } ?: ReviewerDecisionKind.ACCEPT_OS_DRAFT.name
                    val decision = ReviewerDecisionKind.entries.firstOrNull { it.name == decStr }
                        ?: throw WebWorkbenchError("ERR_WORKBENCH_INVALID_DECISION", "Invalid reviewer decision '$decStr'", 400)
                    val rationale = form["rationale"].orEmpty()
                    val reqDouble = form["daily_double_approval"].equals("true", ignoreCase = true)
                    val updated = service.stage4SubmitReviewerDecision(
                        caseId = caseId,
                        reviewerActor = defaultReviewerActor,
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

    private fun handleSafely(ex: HttpExchange, handler: (HttpExchange) -> Unit) {
        try {
            handler(ex)
        } catch (err: WebWorkbenchError) {
            if (wantsJson(ex) || ex.requestURI.path.startsWith("/api/")) {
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
        const val MAX_UPLOAD_BODY_BYTES: Long = 50L * 1024L * 1024L
        const val MAX_FORM_BODY_BYTES: Long = 1L * 1024L * 1024L
    }
}
