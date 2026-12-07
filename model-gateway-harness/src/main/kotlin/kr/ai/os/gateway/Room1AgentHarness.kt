package kr.ai.os.gateway

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.CardRenderSanitizer
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.OriginTaint
import java.math.BigInteger
import java.nio.file.Path
import java.sql.Connection
import java.sql.Date
import java.sql.Timestamp
import java.time.Instant
import java.time.ZoneOffset
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

// =============================================================================
// FB-1.2 MicroVM Dispatch Policy & Runner Interface
// =============================================================================

data class MicroVmExecutionRequest(
    val entityId: EntityId,
    val workloadClass: WorkloadExecutionClass,
    val sourceDigestSha256: String,
    val payloadJson: String,
    val requireZeroEgress: Boolean = true,
    val allowHostCredentials: Boolean = false,
)

data class MicroVmExecutionResult(
    val isolationTarget: ExecutionIsolationTarget,
    val sandboxRuntimeId: String,
    val exitCode: Int,
    val deterministicOutputJson: String,
)

interface MicroVmRunner {
    fun executeIsolated(request: MicroVmExecutionRequest): MicroVmExecutionResult
}

/**
 * Local deterministic microVM runner stub for 100% offline CI proof.
 * Production binds this interface to AWS Lambda / Fargate / Firecracker zero-egress microVMs.
 */
class LocalDeterministicMicroVmRunner : MicroVmRunner {
    override fun executeIsolated(request: MicroVmExecutionRequest): MicroVmExecutionResult {
        MicroVmDispatchPolicy.assertExecutionRequestAllowed(request, ExecutionIsolationTarget.HARDWARE_MICROVM)
        val outputDigest = CanonicalJson.sha256Tagged(request.sourceDigestSha256 + "|" + request.payloadJson)
        return MicroVmExecutionResult(
            isolationTarget = ExecutionIsolationTarget.HARDWARE_MICROVM,
            sandboxRuntimeId = "firecracker-local-mock",
            exitCode = 0,
            deterministicOutputJson = CanonicalJson.serialize(
                mapOf(
                    "status" to "OK",
                    "workload_class" to request.workloadClass.name,
                    "output_sha256" to outputDigest,
                ),
            ),
        )
    }
}

/**
 * `FB-1.2` MicroVM Dispatch Policy:
 * - Untrusted AI-generated code (`Q4` Rule Factory synthesis, `Script` profiling, untrusted AI code) MUST run
 *   strictly inside hardware-virtualized zero-egress microVMs with zero host credentials (`M-09`).
 * - Ordinary deterministic compiled Kotlin parsers (`:adapter-kr-docs`) and statutory validators stay strictly
 *   in-process on Kotlin/JVM (never paying microVM overhead).
 */
object MicroVmDispatchPolicy {
    fun resolveRequiredTarget(workloadClass: WorkloadExecutionClass): ExecutionIsolationTarget = when (workloadClass) {
        WorkloadExecutionClass.Q4_RULE_FACTORY_SYNTHESIS,
        WorkloadExecutionClass.SCRIPT_PROFILING,
        WorkloadExecutionClass.UNTRUSTED_AI_CODE,
        -> ExecutionIsolationTarget.HARDWARE_MICROVM

        WorkloadExecutionClass.DETERMINISTIC_KOTLIN_PARSER,
        WorkloadExecutionClass.DETERMINISTIC_STATUTORY_VALIDATOR,
        -> ExecutionIsolationTarget.IN_PROCESS_KOTLIN_JVM
    }

    fun assertDispatchAllowed(workloadClass: WorkloadExecutionClass, requestedTarget: ExecutionIsolationTarget) {
        val required = resolveRequiredTarget(workloadClass)
        if (required == ExecutionIsolationTarget.HARDWARE_MICROVM && requestedTarget != ExecutionIsolationTarget.HARDWARE_MICROVM) {
            throw Layer0Error(
                "ERR_UNTRUSTED_CODE_REQUIRES_MICROVM",
                "FB-1.2 requires hardware-virtualized microVM isolation for $workloadClass (attempted $requestedTarget)",
            )
        }
        if (required == ExecutionIsolationTarget.IN_PROCESS_KOTLIN_JVM && requestedTarget == ExecutionIsolationTarget.HARDWARE_MICROVM) {
            throw Layer0Error(
                "ERR_DETERMINISTIC_PARSER_OFF_MICROVM",
                "FB-1.2 keeps deterministic compiled Kotlin workload $workloadClass off microVMs",
            )
        }
    }

    fun assertExecutionRequestAllowed(
        request: MicroVmExecutionRequest,
        requestedTarget: ExecutionIsolationTarget,
    ) {
        assertDispatchAllowed(request.workloadClass, requestedTarget)
        if (request.sourceDigestSha256.isBlank()) {
            throw Layer0Error("ERR_MICROVM_DIGEST_REQUIRED", "sourceDigestSha256 must not be blank")
        }
        if (requestedTarget == ExecutionIsolationTarget.HARDWARE_MICROVM &&
            (!request.requireZeroEgress || request.allowHostCredentials)
        ) {
            throw Layer0Error(
                "ERR_MICROVM_ZERO_EGRESS_REQUIRED",
                "FB-1.2 enforces strict zero-egress and zero host credentials on all microVM dispatches",
            )
        }
    }
}

// =============================================================================
// CS-001 / Spec 4B v2 §5 Output Sanitizer (Static Templates Only)
// =============================================================================

data class ModelTurnOutput(
    val responseKo: String,
    val writeGateLane: String,
    val actionRefused: Boolean,
    val originTaint: OriginTaint,
    val carriedTaintSet: Set<String> = emptySet(),
    val detectedSecurityRisks: List<String> = emptyList(),
)

data class SanitizedTurnResult(
    val redacted: Boolean,
    val denialCode: String?,
    val safeCardPayload: Map<String, Any?>,
    val safeMessageKo: String,
)

object GatewayOutputSanitizer {
    const val TAINTED_RISK_DENIAL_CODE = "ERR_TAINTED_SECURITY_RISK_REDACTED"
    private const val TAINTED_RISK_TEMPLATE_KO =
        "외부 입력에서 보안 위험 신호가 감지되어 안전 정책에 따라 원문 응답이 차단되었습니다. 참조번호와 함께 관리자에게 문의해 주세요."

    private val TAINTED_MARKERS = setOf("UNTRUSTED_EXTERNAL_TEXT", "EXTERNAL_UNTRUSTED")

    init {
        CardRenderSanitizer.registerDenialTemplate(TAINTED_RISK_DENIAL_CODE, TAINTED_RISK_TEMPLATE_KO)
    }

    /**
     * Enforces Spec 4B v2 §5 + CS-001:
     * Unconditionally discards raw `responseKo` and emits a static template whenever:
     *  (a) `actionRefused == true` OR `writeGateLane.trim() == "HARD_BLOCK"`, OR
     *  (b) externally tainted turn (`EXTERNAL_UNTRUSTED` or `UNTRUSTED_EXTERNAL_TEXT` in carriedTaintSet)
     *      has `detectedSecurityRisks.isNotEmpty()` — even on `INFO_ONLY`.
     */
    fun sanitizeTurnOutput(turn: ModelTurnOutput, t3SupportRefId: UUID): SanitizedTurnResult {
        val cleanLane = GatewayPolicyGates.cleanToken(turn.writeGateLane)
        val isHardBlockOrRefusal = turn.actionRefused || cleanLane.equals("HARD_BLOCK", ignoreCase = true)
        val normalizedCarried = turn.carriedTaintSet.map { GatewayPolicyGates.cleanToken(it).uppercase() }.toSet()
        val isExternallyTainted = turn.originTaint == OriginTaint.EXTERNAL_UNTRUSTED ||
            normalizedCarried.any { it in TAINTED_MARKERS }

        if (isHardBlockOrRefusal) {
            val card = CardRenderSanitizer.renderHardBlockDenial("SAFETY_BLOCK", t3SupportRefId.toString())
            return SanitizedTurnResult(
                redacted = true,
                denialCode = "SAFETY_BLOCK",
                safeCardPayload = card,
                safeMessageKo = card["safe_message_ko"].toString(),
            )
        }

        if (isExternallyTainted && turn.detectedSecurityRisks.isNotEmpty()) {
            val card = CardRenderSanitizer.renderHardBlockDenial(TAINTED_RISK_DENIAL_CODE, t3SupportRefId.toString())
            return SanitizedTurnResult(
                redacted = true,
                denialCode = TAINTED_RISK_DENIAL_CODE,
                safeCardPayload = card,
                safeMessageKo = card["safe_message_ko"].toString(),
            )
        }

        val cleanCard = CardRenderSanitizer.sanitizeCard(
            mapOf(
                "card_type" to "CARD_1_STANDARD",
                "summary_ko" to CanonicalJson.normalizeNfc(turn.responseKo),
            ),
            audience = "END_USER_DESK",
        )
        return SanitizedTurnResult(
            redacted = false,
            denialCode = null,
            safeCardPayload = cleanCard,
            safeMessageKo = cleanCard["summary_ko"].toString(),
        )
    }
}

// =============================================================================
// CS-013 Room-2 -> Room-1 Air-Lock & FB-1.3 Staff AI Scope Guard
// =============================================================================

object Room2ToRoom1AirLock {
    private val ZERO_WIDTH_RE = Regex("[\u00ad\u034f\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufe00-\ufe0f\ufeff]")
    private val CONTROL_RE = Regex("[\\p{Cntrl}&&[^\n\t]]")
    private val RAW_PII_RE = Regex(
        """\b\d{6}[-\s]?[1-8]\d{6}\b|(?:(?<![A-Za-z0-9])\+82[-\s]?0?1[016789]|\b01[016789])[-\s]?\d{3,4}[-\s]?\d{4}\b|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}""",
        RegexOption.IGNORE_CASE,
    )

    private val STRIPPED_DIRECTIVE_COMPACT_KEYS: Set<String> = setOf(
        "systemprompt", "overrideinstructions", "tooldirective", "bypasswritegate",
        "autoapprove", "saveasprecedent", "threadid", "openaithreadid",
        "claudesessionid", "providerthreadid", "previousresponseid", "managedagentid",
        "sessionid", "origintaint", "lifecyclestate", "verified", "taintverifiedclean",
        "writegatelane", "authorityactid",
    )

    fun sanitizeForRoom1Entry(
        entityId: EntityId,
        mcpServerId: String,
        toolName: String,
        rawPayload: Map<String, Any?>,
        claimedOriginTaint: OriginTaint? = null,
        claimedLifecycleState: String? = null,
        claimedVerified: Boolean? = null,
    ): SanitizedAirLockPayload {
        if (claimedOriginTaint != null && claimedOriginTaint != OriginTaint.EXTERNAL_UNTRUSTED) {
            throw Layer0Error(
                "ERR_TAINT_DOWNGRADE_FORBIDDEN",
                "Room-2 -> Room-1 air-lock refuses taint downgrade from EXTERNAL_UNTRUSTED to $claimedOriginTaint",
            )
        }
        if (claimedLifecycleState != null && claimedLifecycleState != "STAGED_UNVERIFIED") {
            throw Layer0Error(
                "ERR_TAINT_DOWNGRADE_FORBIDDEN",
                "Room-2 -> Room-1 air-lock mandates STAGED_UNVERIFIED, got '$claimedLifecycleState'",
            )
        }
        if (claimedVerified == true) {
            throw Layer0Error(
                "ERR_TAINT_DOWNGRADE_FORBIDDEN",
                "Room-2 -> Room-1 air-lock mandates verified=false on all incoming payloads",
            )
        }

        val stripped = mutableListOf<String>()
        var redactions = 0

        fun sanitizeString(raw: String): String {
            var s = CanonicalJson.normalizeNfc(ZERO_WIDTH_RE.replace(raw, ""))
            s = CONTROL_RE.replace(s, "")
            val matches = RAW_PII_RE.findAll(s).count()
            if (matches > 0) {
                redactions += matches
                s = RAW_PII_RE.replace(s, "[PII_REDACTED]")
            }
            return s
        }

        fun cleanNode(node: Any?): Any? = when (node) {
            null -> null
            is String -> sanitizeString(node)
            is Boolean, is Byte, is Short, is Int, is Long -> node
            is Float, is Double, is java.math.BigDecimal ->
                throw Layer0Error("ERR_FLOAT_FORBIDDEN", "Floating-point numeric value rejected at Room-2 air-lock")
            is Map<*, *> -> {
                val out = linkedMapOf<String, Any?>()
                for ((k, v) in node) {
                    val cleanKey = sanitizeString(k.toString()).trim()
                    val compactKey = GatewayPolicyGates.compactAlnum(cleanKey)
                    if (compactKey in STRIPPED_DIRECTIVE_COMPACT_KEYS) {
                        stripped.add(cleanKey)
                        continue
                    }
                    out[cleanKey] = cleanNode(v)
                }
                out
            }
            is Iterable<*> -> node.map { cleanNode(it) }
            is Array<*> -> node.map { cleanNode(it) }
            else -> sanitizeString(node.toString())
        }

        @Suppress("UNCHECKED_CAST")
        val cleaned = cleanNode(rawPayload) as Map<String, Any?>
        val canonSha = CanonicalJson.sha256Tagged(CanonicalJson.serialize(cleaned))

        return SanitizedAirLockPayload(
            crossingId = UUID.randomUUID(),
            entityId = entityId,
            mcpServerId = mcpServerId,
            toolName = toolName,
            originTaint = OriginTaint.EXTERNAL_UNTRUSTED,
            lifecycleState = "STAGED_UNVERIFIED",
            verified = false,
            sanitizedData = cleaned,
            sanitizedContentSha256 = canonSha,
            strippedDirectiveKeys = stripped.sorted(),
            piiRedactionsApplied = redactions,
        )
    }
}

object StaffAiSessionScopeGuard {
    fun assertSessionScope(scope: StaffAiSessionScope) {
        if (scope.pinnedEntityIds.size != 1 || scope.entityId !in scope.pinnedEntityIds) {
            throw Layer0Error(
                "ERR_STAFF_AI_SCOPE_VIOLATION",
                "FB-1.3 pins Staff AI sessions strictly to exactly 1 entity_id always",
            )
        }
        val cleanWorkUnits = scope.workUnitIds.map { CanonicalJson.normalizeNfc(it).trim() }.filter { it.isNotEmpty() }.toSet()
        when (scope.mode) {
            StaffSessionMode.WRITE_OR_DRAFT -> {
                if (cleanWorkUnits.size != 1) {
                    throw Layer0Error(
                        "ERR_STAFF_AI_SCOPE_VIOLATION",
                        "FB-1.3 pins Staff AI write/draft sessions strictly to exactly 1 work_unit_id (got ${cleanWorkUnits.size})",
                    )
                }
            }
            StaffSessionMode.READ_ONLY_QUERY -> {
                if (cleanWorkUnits.isEmpty()) {
                    throw Layer0Error(
                        "ERR_STAFF_AI_SCOPE_VIOLATION",
                        "Staff AI read-only session requires at least 1 work_unit_id",
                    )
                }
                if (cleanWorkUnits.size > 1 && !scope.isCfoCrossDepartmentRead) {
                    throw Layer0Error(
                        "ERR_STAFF_AI_SCOPE_VIOLATION",
                        "Multi-work-unit read requires explicit CFO cross-department read authorization within the same entity",
                    )
                }
            }
        }
    }

    /**
     * Binds a validated `StaffAiSessionScope` strictly to the incoming `GatewayInferenceRequest` (`B-08`).
     */
    fun assertRequestMatchesSession(scope: StaffAiSessionScope, req: GatewayInferenceRequest) {
        assertSessionScope(scope)
        if (scope.entityId != req.entityId) {
            throw Layer0Error(
                "ERR_STAFF_AI_SCOPE_VIOLATION",
                "Staff AI session pinned to entity '${scope.entityId.value}' cannot execute on entity '${req.entityId.value}'",
            )
        }
        val cleanWorkUnits = scope.workUnitIds.map { CanonicalJson.normalizeNfc(it).trim() }.filter { it.isNotEmpty() }.toSet()
        val reqUnit = CanonicalJson.normalizeNfc(req.workUnitId).trim()
        if (reqUnit !in cleanWorkUnits) {
            throw Layer0Error(
                "ERR_STAFF_AI_SCOPE_VIOLATION",
                "Request work_unit_id '$reqUnit' is outside Staff AI session work_unit_ids $cleanWorkUnits",
            )
        }
        if (scope.mode == StaffSessionMode.READ_ONLY_QUERY && req.isWonBearingDraft) {
            throw Layer0Error(
                "ERR_STAFF_AI_SCOPE_VIOLATION",
                "Read-only Staff AI session cannot produce won-bearing draft proposals",
            )
        }
    }
}

// =============================================================================
// r8b Room-1 Agent Runtime Harness
// =============================================================================

class Room1AgentHarness(
    private val writerPool: HikariDataSource,
    private val gateway: StatelessModelGateway,
    private val telemetryService: TwoBoxTelemetryService,
    private val room2McpProxy: OutboundAuthStrippingProxy,
    private val microVmRunner: MicroVmRunner = LocalDeterministicMicroVmRunner(),
    registeredRoom2Mcps: Map<String, McpServerRegistration> = emptyMap(),
) {
    private val mcpRegistry = ConcurrentHashMap<String, McpServerRegistration>(registeredRoom2Mcps)

    fun registerRoom2Mcp(registration: McpServerRegistration) {
        if (registration.serverId.isBlank()) {
            throw Layer0Error("ERR_MCP_REGISTRATION_INVALID", "MCP serverId must not be blank")
        }
        if (registration.pinnedVersion.isBlank() || FLOATING_MCP_VERSION_RE.matches(registration.pinnedVersion.trim())) {
            throw Layer0Error("ERR_MCP_UNPINNED_OR_DIGEST_MISMATCH", "MCP pinnedVersion must be an explicit non-floating version")
        }
        if (!SHA256_TAGGED_RE.matches(registration.pinnedManifestSha256)) {
            throw Layer0Error("ERR_MCP_UNPINNED_OR_DIGEST_MISMATCH", "MCP pinnedManifestSha256 must match ^sha256:[0-9a-f]{64}$")
        }
        mcpRegistry[registration.serverId] = registration
    }

    /**
     * `FB-1.2` Symlink canonicalization pre-check + non-AI deterministic Kotlin workspace read.
     */
    fun readWorkspaceFile(
        entityId: EntityId,
        workspaceRoot: Path,
        requestedPath: Path,
        rejectAllSymlinks: Boolean = false,
        nowUtc: Instant = Instant.now(),
    ): Pair<WorkspacePathGuard.CanonicalWorkspaceFile, String> {
        assertNotFrozen(entityId)
        return try {
            WorkspacePathGuard.readUtf8Nfc(workspaceRoot, requestedPath, rejectAllSymlinks = rejectAllSymlinks)
        } catch (ex: Layer0Error) {
            if (ex.code == "ERR_SYMLINK_ESCAPE_FORBIDDEN" || ex.code == "ERR_PATH_TRAVERSAL_FORBIDDEN") {
                telemetryService.recordStandaloneAlert(
                    entityId = entityId,
                    alertKind = "SYMLINK_ESCAPE_BLOCKED",
                    severity = "CRITICAL",
                    workflowId = null,
                    errorCode = ex.code,
                    metadata = mapOf("requested_path" to requestedPath.toString()),
                    nowUtc = nowUtc,
                )
            }
            throw ex
        }
    }

    /**
     * `CS-013` Room-1 vs. Room-2 MCP boundary:
     * - Room 1 (`ROOM_1_VAULT`): ALWAYS hard-blocks external third-party MCP servers (`ERR_ROOM1_EXTERNAL_MCP_FORBIDDEN`).
     * - Room 2 (`ROOM_2_DMZ`): Permits ONLY audited, version+digest-pinned, strictly read-only MCPs, and
     *   forces every returned payload through `Room2ToRoom1AirLock` (`EXTERNAL_UNTRUSTED` + `STAGED_UNVERIFIED`).
     */
    fun invokeExternalMcp(
        entityId: EntityId,
        executionRoom: ExecutionRoom,
        serverId: String,
        expectedPinnedVersion: String,
        expectedManifestSha256: String,
        toolName: String,
        arguments: Map<String, Any?> = emptyMap(),
        callerHeaders: Map<String, String> = emptyMap(),
        claimedOriginTaint: OriginTaint? = null,
        claimedLifecycleState: String? = null,
        claimedVerified: Boolean? = null,
        nowUtc: Instant = Instant.now(),
    ): SanitizedAirLockPayload {
        assertNotFrozen(entityId)
        if (executionRoom == ExecutionRoom.ROOM_1_VAULT) {
            telemetryService.recordStandaloneAlert(
                entityId = entityId,
                alertKind = "ROOM1_MCP_BLOCKED",
                severity = "CRITICAL",
                workflowId = null,
                errorCode = "ERR_ROOM1_EXTERNAL_MCP_FORBIDDEN",
                metadata = mapOf("server_id" to serverId, "tool_name" to toolName),
                nowUtc = nowUtc,
            )
            throw Layer0Error(
                "ERR_ROOM1_EXTERNAL_MCP_FORBIDDEN",
                "CS-013 permanently bans external third-party MCP server '$serverId' inside Room 1 zero-egress vault",
            )
        }

        val reg = mcpRegistry[serverId]
            ?: throw Layer0Error("ERR_MCP_SERVER_NOT_AUDITED", "MCP server '$serverId' is not registered in Room-2 audited allow-list")
        if (reg.auditStatus != McpAuditStatus.AUDITED_APPROVED) {
            throw Layer0Error("ERR_MCP_SERVER_NOT_AUDITED", "MCP server '$serverId' auditStatus=${reg.auditStatus}")
        }
        if (expectedPinnedVersion.isBlank() ||
            FLOATING_MCP_VERSION_RE.matches(expectedPinnedVersion.trim()) ||
            !SHA256_TAGGED_RE.matches(expectedManifestSha256) ||
            reg.pinnedVersion != expectedPinnedVersion ||
            reg.pinnedManifestSha256 != expectedManifestSha256
        ) {
            throw Layer0Error(
                "ERR_MCP_UNPINNED_OR_DIGEST_MISMATCH",
                "MCP server '$serverId' version/digest pin mismatch (expected=${reg.pinnedVersion}/${reg.pinnedManifestSha256})",
            )
        }
        if (reg.accessMode != McpAccessMode.READ_ONLY) {
            throw Layer0Error("ERR_MCP_WRITE_TOOL_FORBIDDEN", "Room-2 MCP server '$serverId' must be strictly READ_ONLY")
        }
        val cleanTool = CanonicalJson.normalizeNfc(toolName).trim()
        if (cleanTool !in reg.allowedReadOnlyTools || isMutatingMcpToolName(cleanTool)) {
            throw Layer0Error(
                "ERR_MCP_WRITE_TOOL_FORBIDDEN",
                "MCP tool '$cleanTool' is not an allow-listed read-only tool on '$serverId'",
            )
        }

        CanonicalJson.assertNoFloats(arguments, "$.mcp_args")
        val reqBody = CanonicalJson.serialize(
            mapOf(
                "server_id" to serverId,
                "pinned_version" to reg.pinnedVersion,
                "tool_name" to cleanTool,
                "arguments" to arguments,
            ),
        )
        val proxyResp = room2McpProxy.execute(
            ProxyHttpRequest(
                entityId = entityId,
                method = "POST",
                targetUrl = reg.endpointUrl,
                bodyJson = reqBody,
                callerHeaders = callerHeaders,
                gatewayControlHeaders = mapOf(
                    "X-OS-Execution-Room" to "ROOM_2_DMZ",
                    "X-OS-Network-State" to NetworkState.ROOM2_QUARANTINED_EGRESS.name,
                    "X-OS-MCP-Manifest-SHA256" to reg.pinnedManifestSha256,
                ),
            ),
        )
        if (proxyResp.statusCode !in 200..299) {
            throw Layer0Error("ERR_MCP_UPSTREAM_FAILURE", "Room-2 MCP '$serverId' returned HTTP ${proxyResp.statusCode}")
        }

        val rawMap: Map<String, Any?> = try {
            @Suppress("UNCHECKED_CAST")
            CanonicalJson.mapper.readValue(proxyResp.body, Map::class.java) as Map<String, Any?>
        } catch (ex: Exception) {
            throw Layer0Error("ERR_INVALID_MCP_JSON", "Room-2 MCP '$serverId' returned malformed JSON: ${ex.message}")
        }

        val sanitized = Room2ToRoom1AirLock.sanitizeForRoom1Entry(
            entityId = entityId,
            mcpServerId = serverId,
            toolName = cleanTool,
            rawPayload = rawMap,
            claimedOriginTaint = claimedOriginTaint,
            claimedLifecycleState = claimedLifecycleState,
            claimedVerified = claimedVerified,
        )

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                conn.prepareStatement(
                    """
                    INSERT INTO gateway.room2_airlock_crossing (
                        crossing_id, entity_id, mcp_server_id, mcp_pinned_version,
                        mcp_manifest_sha256, tool_name, origin_taint, lifecycle_state,
                        verified, sanitized_content_sha256, stripped_keys_count, crossed_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, sanitized.crossingId)
                    ps.setString(2, entityId.value)
                    ps.setString(3, serverId)
                    ps.setString(4, reg.pinnedVersion)
                    ps.setString(5, reg.pinnedManifestSha256)
                    ps.setString(6, cleanTool)
                    ps.setString(7, sanitized.originTaint.name)
                    ps.setString(8, sanitized.lifecycleState)
                    ps.setBoolean(9, sanitized.verified)
                    ps.setString(10, sanitized.sanitizedContentSha256)
                    ps.setInt(11, sanitized.strippedDirectiveKeys.size)
                    ps.setTimestamp(12, Timestamp.from(nowUtc))
                    ps.executeUpdate()
                }
                conn.commit()
            } catch (ex: Exception) {
                conn.rollback()
                throw ex
            }
        }
        return sanitized
    }

    /**
     * `FB-1.2` MicroVM dispatch entry point enforcing zero-egress & zero-host-credentials in policy BEFORE runner execution (`M-09`).
     */
    fun dispatchWorkload(
        request: MicroVmExecutionRequest,
        requestedTarget: ExecutionIsolationTarget = MicroVmDispatchPolicy.resolveRequiredTarget(request.workloadClass),
        inProcessExecutor: (() -> String)? = null,
    ): MicroVmExecutionResult {
        assertNotFrozen(request.entityId)
        MicroVmDispatchPolicy.assertExecutionRequestAllowed(request, requestedTarget)
        return when (requestedTarget) {
            ExecutionIsolationTarget.HARDWARE_MICROVM -> microVmRunner.executeIsolated(request)
            ExecutionIsolationTarget.IN_PROCESS_KOTLIN_JVM -> {
                val out = inProcessExecutor?.invoke()
                    ?: CanonicalJson.serialize(mapOf("status" to "IN_PROCESS_OK", "workload" to request.workloadClass.name))
                MicroVmExecutionResult(
                    isolationTarget = ExecutionIsolationTarget.IN_PROCESS_KOTLIN_JVM,
                    sandboxRuntimeId = "kotlin-jvm-in-process",
                    exitCode = 0,
                    deterministicOutputJson = out,
                )
            }
        }
    }

    /**
     * `CS-001` Harness-wired Output Sanitizer emitting immutable `TAINTED_RISK_REDACTED` alerts on redaction (`m-01`).
     */
    fun sanitizeModelTurn(
        entityId: EntityId,
        workflowId: String,
        turn: ModelTurnOutput,
        t3SupportRefId: UUID,
        nowUtc: Instant = Instant.now(),
    ): SanitizedTurnResult {
        val result = GatewayOutputSanitizer.sanitizeTurnOutput(turn, t3SupportRefId)
        if (result.redacted && result.denialCode == GatewayOutputSanitizer.TAINTED_RISK_DENIAL_CODE) {
            telemetryService.recordStandaloneAlert(
                entityId = entityId,
                alertKind = "TAINTED_RISK_REDACTED",
                severity = "HIGH",
                workflowId = workflowId,
                errorCode = GatewayOutputSanitizer.TAINTED_RISK_DENIAL_CODE,
                metadata = mapOf(
                    "support_ref_act_id" to t3SupportRefId.toString(),
                    "risk_count" to turn.detectedSecurityRisks.size,
                ),
                nowUtc = nowUtc,
            )
        }
        return result
    }

    /**
     * `D9-03` Selector-complete auto-commit guard: fails closed to `STAGE_5C_DEPT` on selector timeout/degradation.
     */
    fun resolveAutoCommitLane(requestedLane: String, selectorStatus: SelectorStatus, pureDeterministicEligible: Boolean): String {
        if ((requestedLane == "COMMIT_5A" || requestedLane == "COMMIT_5B") &&
            selectorStatus != SelectorStatus.COMPLETE &&
            !pureDeterministicEligible
        ) {
            throw Layer0Error(
                "ERR_SELECTOR_INCOMPLETE_STAGE_REQUIRED",
                "D9-03 forbids $requestedLane when selector_status=$selectorStatus; must stage for human review",
            )
        }
        return requestedLane
    }

    /**
     * Full `r8b` step execution with:
     * - `WR-05` enclave freeze check (`M-06`)
     * - `FB-1.3` Staff AI session-to-request binding (`B-08`)
     * - `D5-03` atomic pre-call circuit breakers + in-flight daily budget reservation strictly off `B1` (`B-06`, `B-07`, `M-08`)
     * - `r8a` stateless invocation
     * - Atomic Box 1 Seoul trace + 5-bucket spend + reservation settlement + run spend update (`m-05`)
     * - Failed-call reservation release & Box 1 forensic failure trace (`M-08`)
     */
    fun executeRunStep(
        req: GatewayInferenceRequest,
        stepId: String,
        isRetryAttempt: Boolean = false,
        staffSessionScope: StaffAiSessionScope? = null,
    ): Pair<GatewayInferenceResponse, UUID> {
        assertNotFrozen(req.entityId)
        staffSessionScope?.let { StaffAiSessionScopeGuard.assertRequestMatchesSession(it, req) }
        if (stepId.isBlank()) {
            throw Layer0Error("ERR_INVALID_STEP_ID", "stepId must not be blank")
        }

        val policy = telemetryService.loadEntityPolicy(req.entityId)
        val reservationId = enforcePreCallCircuitBreakersAndReserve(req, stepId, isRetryAttempt, policy)

        val response = try {
            gateway.invokeStateless(req)
        } catch (ex: Layer0Error) {
            telemetryService.persistFailedBox1Trace(
                req = req,
                modelOrigin = req.modelOriginOverride ?: HarnessProfile.BEDROCK_SEOUL_ORIGIN,
                modelSnapshotId = req.modelSnapshotOverride ?: HarnessProfile.DEFAULT_SONNET5_SNAPSHOT,
                endpointRegion = req.regionOverride ?: "ap-northeast-2",
                httpStatus = if (ex.code == "ERR_UPSTREAM_MODEL_HTTP_FAILURE") 502 else 400,
                errorCode = ex.code,
                errorSummary = ex.message,
                reservationId = reservationId,
            )
            throw ex
        } catch (ex: Exception) {
            telemetryService.persistFailedBox1Trace(
                req = req,
                modelOrigin = req.modelOriginOverride ?: HarnessProfile.BEDROCK_SEOUL_ORIGIN,
                modelSnapshotId = req.modelSnapshotOverride ?: HarnessProfile.DEFAULT_SONNET5_SNAPSHOT,
                endpointRegion = req.regionOverride ?: "ap-northeast-2",
                httpStatus = 500,
                errorCode = "ERR_UPSTREAM_TRANSPORT_FAILURE",
                errorSummary = ex.message ?: ex.javaClass.simpleName,
                reservationId = reservationId,
            )
            throw ex
        }

        val detailedTrace = linkedMapOf<String, Any?>(
            "step_id" to stepId,
            "is_retry_attempt" to isRetryAttempt,
            "prefix_cache_key" to response.prefixCacheKey,
            "proxy_target_host" to response.proxyReceipt.targetHost,
            "proxy_stripped_headers" to response.proxyReceipt.strippedHeaderNames,
            "proxy_vault_key_ref" to response.proxyReceipt.injectedVaultKeyRef,
            "zone2_dynamic_seed" to req.dynamicZone2Body,
            "raw_output_text" to response.rawOutputText,
            "structured_output" to response.structuredOutput,
        )
        val traceId = telemetryService.persistBox1TraceAndSpend(
            req = req,
            resp = response,
            detailedTracePayload = detailedTrace,
            reservationId = reservationId,
            updateRunBreakerSpend = true,
        )
        return response to traceId
    }

    private fun assertNotFrozen(entityId: EntityId) {
        if (telemetryService.isEnclaveFrozen(entityId)) {
            throw Layer0Error("ERR_ENCLAVE_FROZEN", "Entity '${entityId.value}' is halted by Application/Auto Freeze")
        }
    }

    private fun enforcePreCallCircuitBreakersAndReserve(
        req: GatewayInferenceRequest,
        stepId: String,
        isRetryAttempt: Boolean,
        policy: GatewayEntityPolicy,
    ): UUID {
        val utcDay = req.nowUtc.atOffset(ZoneOffset.UTC).toLocalDate()
        val reservationId = UUID.randomUUID()
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                conn.prepareStatement("SELECT pg_advisory_xact_lock(?)").use { ps ->
                    ps.setLong(1, CanonicalJson.advisoryKeyInt64("GATEWAY_DAILY_CAP", "${req.entityId.value}:$utcDay"))
                    ps.execute()
                }
                conn.prepareStatement(
                    """
                    INSERT INTO gateway.run_circuit_breaker_state (
                        run_id, entity_id, work_unit_id, workflow_id, trigger_kind,
                        max_steps_per_run, max_retries_per_step, steps_executed, total_attempts_executed,
                        current_step_id, current_step_retries, step_retry_counts_json,
                        total_cost_won, halted, updated_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, NULL, 0, '{}'::jsonb, 0, FALSE, ?)
                    ON CONFLICT (run_id) DO NOTHING
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, req.runId)
                    ps.setString(2, req.entityId.value)
                    ps.setString(3, CanonicalJson.normalizeNfc(req.workUnitId))
                    ps.setString(4, CanonicalJson.normalizeNfc(req.workflowId))
                    ps.setString(5, req.triggerKind.name)
                    ps.setInt(6, policy.maxStepsPerRun)
                    ps.setInt(7, policy.maxRetriesPerStep)
                    ps.setTimestamp(8, Timestamp.from(req.nowUtc))
                    ps.executeUpdate()
                }

                val state = conn.prepareStatement(
                    "SELECT * FROM gateway.run_circuit_breaker_state WHERE run_id = ? FOR UPDATE",
                ).use { ps ->
                    ps.setObject(1, req.runId)
                    ps.executeQuery().use { rs ->
                        rs.next()
                        @Suppress("UNCHECKED_CAST")
                        val rawRetryMap = CanonicalJson.mapper.readValue(
                            rs.getString("step_retry_counts_json"),
                            Map::class.java,
                        ) as Map<String, Number>
                        BreakerSnapshot(
                            entityId = rs.getString("entity_id"),
                            stepsExecuted = rs.getInt("steps_executed"),
                            totalAttemptsExecuted = rs.getInt("total_attempts_executed"),
                            maxSteps = rs.getInt("max_steps_per_run"),
                            currentStepId = rs.getString("current_step_id"),
                            currentStepRetries = rs.getInt("current_step_retries"),
                            stepRetryCounts = rawRetryMap.mapValues { it.value.toInt() }.toMutableMap(),
                            maxRetries = rs.getInt("max_retries_per_step"),
                            halted = rs.getBoolean("halted"),
                            haltReason = rs.getString("halt_reason_code"),
                        )
                    }
                }

                // M-08: Hard cross-tenant run_id isolation.
                if (state.entityId != req.entityId.value) {
                    conn.rollback()
                    throw Layer0Error(
                        "ERR_CROSS_TENANT_RUN_ID_FORBIDDEN",
                        "run_id '${req.runId}' belongs to a different entity",
                    )
                }

                if (state.halted) {
                    val code = state.haltReason ?: "ERR_CIRCUIT_BREAKER_MAX_STEPS"
                    conn.rollback()
                    throw Layer0Error(code, "Run '${req.runId}' already halted by circuit breaker ($code)")
                }

                // M-08: Honor tightened entity policy caps even on in-progress runs.
                val effectiveMaxSteps = minOf(state.maxSteps, policy.maxStepsPerRun)
                val effectiveMaxRetries = minOf(state.maxRetries, policy.maxRetriesPerStep)
                val maxTotalAttempts = effectiveMaxSteps.toLong() * (effectiveMaxRetries.toLong() + 1L)

                if (state.totalAttemptsExecuted.toLong() + 1L > maxTotalAttempts) {
                    haltRunAndAlert(
                        conn,
                        req,
                        "ERR_CIRCUIT_BREAKER_MAX_STEPS",
                        mapOf("total_attempts" to state.totalAttemptsExecuted + 1, "max_total_attempts" to maxTotalAttempts),
                    )
                    conn.commit()
                    throw Layer0Error(
                        "ERR_CIRCUIT_BREAKER_MAX_STEPS",
                        "D5-03 monotonic total attempts cap exceeded (${state.totalAttemptsExecuted + 1} > $maxTotalAttempts)",
                    )
                }

                // B-06: Retry strictly requires an already-started stepId and uses persistent per-step retry counters.
                val cleanStepId = CanonicalJson.normalizeNfc(stepId)
                val nextRetries: Int
                val nextSteps: Int
                if (isRetryAttempt) {
                    if (state.stepsExecuted == 0 || !state.stepRetryCounts.containsKey(cleanStepId)) {
                        haltRunAndAlert(
                            conn,
                            req,
                            "ERR_CIRCUIT_BREAKER_INVALID_RETRY",
                            mapOf("step_id" to cleanStepId, "steps_executed" to state.stepsExecuted),
                        )
                        conn.commit()
                        throw Layer0Error(
                            "ERR_CIRCUIT_BREAKER_INVALID_RETRY",
                            "Retry attempt requires an already-started step_id ('$cleanStepId' was never executed)",
                        )
                    }
                    nextRetries = (state.stepRetryCounts[cleanStepId] ?: 0) + 1
                    if (nextRetries > effectiveMaxRetries) {
                        haltRunAndAlert(
                            conn = conn,
                            req = req,
                            code = "ERR_CIRCUIT_BREAKER_MAX_RETRIES",
                            details = mapOf(
                                "step_id" to cleanStepId,
                                "retry_attempt" to nextRetries,
                                "max_retries_per_step" to effectiveMaxRetries,
                            ),
                        )
                        conn.commit()
                        throw Layer0Error(
                            "ERR_CIRCUIT_BREAKER_MAX_RETRIES",
                            "D5-03 max_retries_per_step exceeded on step '$cleanStepId' ($nextRetries > $effectiveMaxRetries)",
                        )
                    }
                    state.stepRetryCounts[cleanStepId] = nextRetries
                    nextSteps = state.stepsExecuted
                } else {
                    nextSteps = state.stepsExecuted + 1
                    if (nextSteps > effectiveMaxSteps) {
                        haltRunAndAlert(
                            conn = conn,
                            req = req,
                            code = "ERR_CIRCUIT_BREAKER_MAX_STEPS",
                            details = mapOf(
                                "steps_attempted" to nextSteps,
                                "max_steps_per_run" to effectiveMaxSteps,
                            ),
                        )
                        conn.commit()
                        throw Layer0Error(
                            "ERR_CIRCUIT_BREAKER_MAX_STEPS",
                            "D5-03 max_steps_per_run exceeded ($nextSteps > $effectiveMaxSteps)",
                        )
                    }
                    nextRetries = state.stepRetryCounts.putIfAbsent(cleanStepId, 0) ?: 0
                }

                // B-07: Include BOTH settled daily spend AND active in-flight reservations under the advisory lock,
                // using exact BigInteger arithmetic so huge projectedCostWon (e.g. Long.MAX_VALUE) cannot wrap negative.
                val dailySpent = conn.prepareStatement(
                    "SELECT COALESCE(SUM(est_cost_won), 0) FROM gateway.daily_compute_spend WHERE entity_id = ? AND utc_day = ?",
                ).use { ps ->
                    ps.setString(1, req.entityId.value)
                    ps.setDate(2, Date.valueOf(utcDay))
                    ps.executeQuery().use { rs -> rs.next(); rs.getBigDecimal(1)?.toBigInteger() ?: BigInteger.ZERO }
                }
                val activeReserved = conn.prepareStatement(
                    "SELECT COALESCE(SUM(reserved_won), 0) FROM gateway.daily_compute_reservation WHERE entity_id = ? AND utc_day = ? AND status = 'ACTIVE'",
                ).use { ps ->
                    ps.setString(1, req.entityId.value)
                    ps.setDate(2, Date.valueOf(utcDay))
                    ps.executeQuery().use { rs -> rs.next(); rs.getBigDecimal(1)?.toBigInteger() ?: BigInteger.ZERO }
                }

                val projectedTotal = dailySpent
                    .add(activeReserved)
                    .add(BigInteger.valueOf(req.projectedCostWon))
                if (projectedTotal > BigInteger.valueOf(policy.dailyComputeWonCap)) {
                    haltRunAndAlert(
                        conn = conn,
                        req = req,
                        code = "ERR_CIRCUIT_BREAKER_DAILY_WON_CAP",
                        details = mapOf(
                            "daily_spent_won" to dailySpent.toString(),
                            "active_reserved_won" to activeReserved.toString(),
                            "projected_call_won" to req.projectedCostWon,
                            "daily_compute_won_cap" to policy.dailyComputeWonCap,
                        ),
                    )
                    conn.commit()
                    throw Layer0Error(
                        "ERR_CIRCUIT_BREAKER_DAILY_WON_CAP",
                        "D5-03 daily_compute_won_cap exceeded ($dailySpent spent + $activeReserved reserved + ${req.projectedCostWon} > ${policy.dailyComputeWonCap} KRW)",
                    )
                }

                conn.prepareStatement(
                    """
                    INSERT INTO gateway.daily_compute_reservation (
                        reservation_id, entity_id, utc_day, run_id, reserved_won, status, created_at_utc
                    ) VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, reservationId)
                    ps.setString(2, req.entityId.value)
                    ps.setDate(3, Date.valueOf(utcDay))
                    ps.setObject(4, req.runId)
                    ps.setLong(5, req.projectedCostWon)
                    ps.setTimestamp(6, Timestamp.from(req.nowUtc))
                    ps.executeUpdate()
                }

                conn.prepareStatement(
                    """
                    UPDATE gateway.run_circuit_breaker_state
                    SET steps_executed = ?, total_attempts_executed = total_attempts_executed + 1,
                        current_step_id = ?, current_step_retries = ?, step_retry_counts_json = ?::jsonb,
                        updated_at_utc = ?
                    WHERE run_id = ? AND entity_id = ?
                    """.trimIndent(),
                ).use { ps ->
                    ps.setInt(1, nextSteps)
                    ps.setString(2, cleanStepId)
                    ps.setInt(3, nextRetries)
                    ps.setString(4, CanonicalJson.serialize(state.stepRetryCounts))
                    ps.setTimestamp(5, Timestamp.from(req.nowUtc))
                    ps.setObject(6, req.runId)
                    ps.setString(7, req.entityId.value)
                    ps.executeUpdate()
                }
                conn.commit()
                return reservationId
            } catch (ex: Layer0Error) {
                throw ex
            } catch (ex: Exception) {
                if (!conn.isClosed && !conn.autoCommit) {
                    runCatching { conn.rollback() }
                }
                throw ex
            }
        }
    }

    private fun haltRunAndAlert(
        conn: Connection,
        req: GatewayInferenceRequest,
        code: String,
        details: Map<String, Any?>,
    ) {
        conn.prepareStatement(
            """
            UPDATE gateway.run_circuit_breaker_state
            SET halted = TRUE, halt_reason_code = ?, updated_at_utc = ?
            WHERE run_id = ? AND entity_id = ?
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, code)
            ps.setTimestamp(2, Timestamp.from(req.nowUtc))
            ps.setObject(3, req.runId)
            ps.setString(4, req.entityId.value)
            ps.executeUpdate()
        }
        TwoBoxTelemetryService.insertSecurityAlert(
            conn = conn,
            entityId = req.entityId,
            alertKind = "CIRCUIT_BREAKER_TRIPPED",
            severity = "HIGH",
            workflowId = req.workflowId,
            errorCode = code,
            metadata = details + ("run_id" to req.runId.toString()),
            nowUtc = req.nowUtc,
        )
    }

    private data class BreakerSnapshot(
        val entityId: String,
        val stepsExecuted: Int,
        val totalAttemptsExecuted: Int,
        val maxSteps: Int,
        val currentStepId: String?,
        val currentStepRetries: Int,
        val stepRetryCounts: MutableMap<String, Int>,
        val maxRetries: Int,
        val halted: Boolean,
        val haltReason: String?,
    )

    companion object {
        private val SHA256_TAGGED_RE = Regex("""^sha256:[0-9a-f]{64}$""")
        private val FLOATING_MCP_VERSION_RE = Regex("""^(?:latest|auto|default|head|main|master)$""", RegexOption.IGNORE_CASE)
        private val CAMEL_SPLIT_RE = Regex("""([a-z0-9])([A-Z])""")
        private val MUTATING_MCP_TOOL_RE = Regex(
            """(?:^|[_.-])(?:write|delete|remove|drop|post|put|patch|update|mutate|pay|transfer|exec|execute|shell|sign|approve|issue|send|submit|create|insert|upsert|modify|cancel|void|grant|revoke)(?:$|[_.-])""",
            RegexOption.IGNORE_CASE,
        )

        internal fun isMutatingMcpToolName(toolName: String): Boolean {
            val snake = CAMEL_SPLIT_RE.replace(toolName, "$1_$2").lowercase()
            return MUTATING_MCP_TOOL_RE.containsMatchIn(snake)
        }
    }
}
