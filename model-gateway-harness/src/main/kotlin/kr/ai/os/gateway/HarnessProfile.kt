package kr.ai.os.gateway

import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.Layer0Error
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.text.Normalizer

/**
 * Thin swappable model-slot configuration (`FB-1.6`).
 * Launch Customer #1 on direct AWS Bedrock Seoul (`ap-northeast-2`: Sonnet 5 / Opus 5);
 * every slot is validated fail-closed on construction against positive Seoul host allow-lists,
 * ZDR/EPHEMERAL retention, stateless endpoints, and A1/FB-1.6 provenance rules.
 */
data class ModelSlotSpec(
    val slot: ModelSlot,
    val provider: CloudProvider,
    val endpointRegion: String,
    val endpointBaseUrl: String,
    val invokePathTemplate: String,
    val modelOrigin: String,
    val modelSnapshotId: String,
    val baseLineage: String,
    val zeroDataRetention: Boolean = true,
    val cacheMode: String = "EPHEMERAL",
    val defaultThinkingEffort: ThinkingEffortLevel = ThinkingEffortLevel.HIGH,
    val pricing: TokenWonPricing = TokenWonPricing(),
    val allowLoopbackEndpointForTest: Boolean = false,
) {
    init {
        GatewayPolicyGates.assertValidSlotSpec(this)
    }

    fun resolveInvokeUrl(snapshotId: String = modelSnapshotId): String {
        val trimmedBase = endpointBaseUrl.trimEnd('/')
        val path = invokePathTemplate.replace("{model_id}", snapshotId)
        val normalizedPath = if (path.startsWith("/")) path else "/$path"
        return "$trimmedBase$normalizedPath"
    }
}

/**
 * Thin `HarnessProfile` swap file (`FB-1.6`).
 * Swapping providers or models happens strictly in this declarative profile while keeping
 * `r8a` residency, provenance, ZDR, statelessness, and quarterly pin invariants locked.
 */
data class HarnessProfile(
    val profileId: String,
    val primaryStandard: ModelSlotSpec,
    val escalationComplex: ModelSlotSpec,
    val embeddingSeoul: ModelSlotSpec? = null,
    val secondaryVertexSeoulEnabled: Boolean = false,
) {
    init {
        if (profileId.isBlank()) {
            throw Layer0Error("ERR_INVALID_HARNESS_PROFILE", "HarnessProfile profileId must not be blank")
        }
        GatewayPolicyGates.assertValidSlotSpec(primaryStandard)
        GatewayPolicyGates.assertValidSlotSpec(escalationComplex)
        embeddingSeoul?.let { GatewayPolicyGates.assertValidSlotSpec(it) }
    }

    fun slotFor(slot: ModelSlot): ModelSlotSpec = when (slot) {
        ModelSlot.PRIMARY_STANDARD -> primaryStandard
        ModelSlot.ESCALATION_COMPLEX -> escalationComplex
        ModelSlot.EMBEDDING_SEOUL -> embeddingSeoul
            ?: throw Layer0Error("ERR_MODEL_SLOT_UNCONFIGURED", "No EMBEDDING_SEOUL slot in profile '$profileId'")
    }

    companion object {
        const val DEFAULT_SONNET5_SNAPSHOT = "anthropic.claude-sonnet-5-20261001-v1:0"
        const val DEFAULT_OPUS5_SNAPSHOT = "anthropic.claude-opus-5-20261001-v1:0"
        const val DEFAULT_TITAN_EMBED_SNAPSHOT = "amazon.titan-embed-text-v2:0"
        const val BEDROCK_SEOUL_ORIGIN = "US_ANTHROPIC_BEDROCK_SEOUL"
        const val BEDROCK_AMAZON_SEOUL_ORIGIN = "US_AMAZON_BEDROCK_SEOUL"
        const val VERTEX_SEOUL_ORIGIN = "US_GOOGLE_VERTEX_SEOUL"

        /**
         * Locked Day-1 Customer #1 launch profile: direct AWS Bedrock Seoul (`ap-northeast-2`)
         * Sonnet 5 / Opus 5 with ZDR + EPHEMERAL caching and Vertex Seoul toggled OFF (`M3`).
         */
        fun bedrockSeoulDefault(
            bedrockBaseUrl: String = "https://bedrock-runtime.ap-northeast-2.amazonaws.com",
            sonnetSnapshotId: String = DEFAULT_SONNET5_SNAPSHOT,
            opusSnapshotId: String = DEFAULT_OPUS5_SNAPSHOT,
            secondaryVertexEnabled: Boolean = false,
            allowLoopbackEndpointForTest: Boolean = false,
        ): HarnessProfile = HarnessProfile(
            profileId = "bedrock-seoul-primary-v1",
            primaryStandard = ModelSlotSpec(
                slot = ModelSlot.PRIMARY_STANDARD,
                provider = CloudProvider.AWS_BEDROCK_SEOUL,
                endpointRegion = "ap-northeast-2",
                endpointBaseUrl = bedrockBaseUrl,
                invokePathTemplate = "/model/{model_id}/converse",
                modelOrigin = BEDROCK_SEOUL_ORIGIN,
                modelSnapshotId = sonnetSnapshotId,
                baseLineage = "anthropic-claude-5",
                zeroDataRetention = true,
                cacheMode = "EPHEMERAL",
                defaultThinkingEffort = ThinkingEffortLevel.HIGH,
                pricing = TokenWonPricing(
                    inputWonPerMillion = 4_500L,
                    outputWonPerMillion = 22_500L,
                    cacheReadWonPerMillion = 450L,
                    cacheWriteWonPerMillion = 5_625L,
                    reasoningWonPerMillion = 22_500L,
                ),
                allowLoopbackEndpointForTest = allowLoopbackEndpointForTest,
            ),
            escalationComplex = ModelSlotSpec(
                slot = ModelSlot.ESCALATION_COMPLEX,
                provider = CloudProvider.AWS_BEDROCK_SEOUL,
                endpointRegion = "ap-northeast-2",
                endpointBaseUrl = bedrockBaseUrl,
                invokePathTemplate = "/model/{model_id}/converse",
                modelOrigin = BEDROCK_SEOUL_ORIGIN,
                modelSnapshotId = opusSnapshotId,
                baseLineage = "anthropic-claude-5",
                zeroDataRetention = true,
                cacheMode = "EPHEMERAL",
                defaultThinkingEffort = ThinkingEffortLevel.HIGH,
                pricing = TokenWonPricing(
                    inputWonPerMillion = 22_500L,
                    outputWonPerMillion = 112_500L,
                    cacheReadWonPerMillion = 2_250L,
                    cacheWriteWonPerMillion = 28_125L,
                    reasoningWonPerMillion = 112_500L,
                ),
                allowLoopbackEndpointForTest = allowLoopbackEndpointForTest,
            ),
            embeddingSeoul = ModelSlotSpec(
                slot = ModelSlot.EMBEDDING_SEOUL,
                provider = CloudProvider.AWS_BEDROCK_SEOUL,
                endpointRegion = "ap-northeast-2",
                endpointBaseUrl = bedrockBaseUrl,
                invokePathTemplate = "/model/{model_id}/invoke",
                modelOrigin = BEDROCK_AMAZON_SEOUL_ORIGIN,
                modelSnapshotId = DEFAULT_TITAN_EMBED_SNAPSHOT,
                baseLineage = "amazon-titan-v2",
                zeroDataRetention = true,
                cacheMode = "EPHEMERAL",
                defaultThinkingEffort = ThinkingEffortLevel.HIGH,
                pricing = TokenWonPricing(
                    inputWonPerMillion = 150L,
                    outputWonPerMillion = 0L,
                    cacheReadWonPerMillion = 0L,
                    cacheWriteWonPerMillion = 0L,
                    reasoningWonPerMillion = 0L,
                ),
                allowLoopbackEndpointForTest = allowLoopbackEndpointForTest,
            ),
            secondaryVertexSeoulEnabled = secondaryVertexEnabled,
        )
    }
}

/**
 * Deterministic `TRUSTED_CORE_GATE` policy validators for `r8a`:
 * - `WR-01` 100% Seoul residency (`ap-northeast-2` / `asia-northeast3`) with positive Seoul host allow-list
 * - `A1` + `FB-1.6` Chinese open-weight & derivative ban (`ERR_CN_MODEL_BANNED`)
 * - `CS-003` synthetic-only scorecard model ban on live customer books
 * - `F-10` ZDR + `EPHEMERAL` cache retention enforcement
 * - `FB-1.4` provider-managed thread/state/compaction endpoint, header & payload ban (snake_case + camelCase)
 */
object GatewayPolicyGates {
    val ALLOWED_SEOUL_REGIONS: Set<String> = setOf("ap-northeast-2", "asia-northeast3")

    private val ZERO_WIDTH_RE = Regex("[\u00ad\u034f\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufe00-\ufe0f\ufeff]")
    private val NON_ALNUM_RE = Regex("""[^a-z0-9]+""")

    private val BEDROCK_SEOUL_VPCE_HOST_RE = Regex(
        """^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.bedrock-runtime\.ap-northeast-2\.vpce\.amazonaws\.com$""",
    )

    private val BANNED_CN_AND_DERIVATIVE_COMPACT_TOKENS: List<String> = listOf(
        "qwen", "glm", "chatglm", "zhipu", "deepseek", "kimi", "moonshot",
        "baichuan", "01ai", "minimax", "doubao", "bytedance", "ernie", "baidu",
        "hunyuan", "tencent", "sensenova", "sparkdesk", "alibaba", "stepfun",
        "internlm", "telechat",
        "joey1", "clef", "swe17", "swe2", "swe15",
        "upstage", "solar",
    )

    private val CN_ORIGIN_TOKEN_RE = Regex("""(?:^|[^a-z0-9])cn(?:[^a-z0-9]|$)""", RegexOption.IGNORE_CASE)
    private val BANNED_YI_BOUNDARY_RE = Regex("""(?:^|[^a-z0-9])yi[-_.\s]?[0-9]""", RegexOption.IGNORE_CASE)

    private val CROSS_REGION_ARN_OR_PREFIX_RE = Regex(
        """(?:^|[:/?&=])(?:apac|global|us|eu|jp|au|ca|sa|me|af)\.""",
        RegexOption.IGNORE_CASE,
    )

    private val CLOUD_REGION_IN_HOST_RE = Regex(
        """(?:^|[.-])((?:us|eu|ap|ca|sa|me|af|il|cn|asia|europe|australia|northamerica|southamerica)-(?:gov-)?[a-z]+-?\d+)(?:[.-]|$)""",
        RegexOption.IGNORE_CASE,
    )

    private val CROSS_REGION_HOST_RE = Regex(
        """(?:^|[.-])(?:apac|global)(?:[.-]|$)""",
        RegexOption.IGNORE_CASE,
    )

    private val SYNTHETIC_ONLY_MODELS_COMPACT: Set<String> = setOf("claudeopus55")

    private val LOW_TIER_WON_FORBIDDEN_RE = Regex(
        """(?:^|[-_.\s/:])(?:flash|haiku|mini|nano)(?:[-_.\s/:0-9]|$)""",
        RegexOption.IGNORE_CASE,
    )

    private val FLOATING_ALIAS_RE = Regex(
        """(?:^|[:/._-])(?:latest|auto|default|rolling)(?:$|[/;:.?])""",
        RegexOption.IGNORE_CASE,
    )

    private val BANNED_STATEFUL_PATH_RE = Regex(
        """/(?:responses|threads|assistants|managed[-_]agents|sessions|compactions|conversations|memory[-_]stores)(?:$|[/;:.?])""",
        RegexOption.IGNORE_CASE,
    )

    private val BANNED_STATEFUL_COMPACT_KEYS: Set<String> = setOf(
        "threadid",
        "openaithreadid",
        "claudesessionid",
        "providerthreadid",
        "providerstateid",
        "previousresponseid",
        "responsespreviousid",
        "assistantid",
        "managedagentid",
        "managedagentsessionid",
        "conversationid",
        "providersessionid",
        "sessionid",
        "memoryid",
        "servercompaction",
        "servercompactionenabled",
        "contextmanagement",
        "providermemorystoreid",
        "statefulsessionid",
    )

    private val BANNED_STATEFUL_HEADER_TOKENS: List<String> = listOf(
        "assistants", "managedagents", "servercompaction", "providerthread",
        "openaithread", "claudesession", "responsesstate", "previousresponseid",
        "threadid", "sessionid", "assistantid",
    )

    val ALLOWED_EXTRA_REQUEST_FIELDS: Set<String> = setOf(
        "max_tokens", "temperature_bps", "top_p_bps", "stop_sequences", "metadata_tag",
    )

    fun cleanToken(raw: String): String {
        val stripped = ZERO_WIDTH_RE.replace(raw, "")
        return Normalizer.normalize(stripped, Normalizer.Form.NFKC).trim()
    }

    fun compactAlnum(raw: String): String = NON_ALNUM_RE.replace(cleanToken(raw).lowercase(), "")

    fun assertValidSlotSpec(spec: ModelSlotSpec) {
        assertSeoulRegion(spec.endpointRegion, spec.provider)
        assertModelProvenanceAllowed(
            modelOrigin = spec.modelOrigin,
            modelSnapshotId = spec.modelSnapshotId,
            baseLineage = spec.baseLineage,
            workloadClassification = WorkloadClassification.LIVE_CUSTOMER,
            isWonBearingDraft = false,
        )
        assertNoCrossRegionProfile(spec.modelSnapshotId)
        assertNotFloatingAlias(spec.modelSnapshotId)
        assertEndpointUrlInSeoul(
            url = spec.resolveInvokeUrl(),
            declaredRegion = spec.endpointRegion,
            expectedProvider = spec.provider,
            allowLoopbackForTest = spec.allowLoopbackEndpointForTest,
        )
        assertZdrAndEphemeralCache(spec.zeroDataRetention, spec.cacheMode, allowTraining = false)
        assertStatelessEndpointPath(spec.resolveInvokeUrl())
    }

    fun assertSeoulRegion(region: String, expectedProvider: CloudProvider? = null) {
        val norm = cleanToken(region).lowercase()
        if (norm !in ALLOWED_SEOUL_REGIONS) {
            throw Layer0Error(
                "ERR_NON_SEOUL_ENDPOINT_FORBIDDEN",
                "WR-01 requires 100% Seoul residency (ap-northeast-2 / asia-northeast3); got '$region'",
            )
        }
        if (expectedProvider != null && norm != expectedProvider.requiredRegion) {
            throw Layer0Error(
                "ERR_NON_SEOUL_ENDPOINT_FORBIDDEN",
                "Provider $expectedProvider requires region '${expectedProvider.requiredRegion}', got '$region'",
            )
        }
    }

    fun assertNoCrossRegionProfile(modelIdOrArn: String) {
        val norm = cleanToken(modelIdOrArn)
        val lower = norm.lowercase()
        if (lower.startsWith("arn:aws-cn:") || lower.startsWith("arn:aws-us-gov:")) {
            throw Layer0Error(
                "ERR_NON_SEOUL_ENDPOINT_FORBIDDEN",
                "Non-Seoul AWS partition ARN rejected: '$modelIdOrArn'",
            )
        }
        if (CROSS_REGION_ARN_OR_PREFIX_RE.containsMatchIn(norm)) {
            throw Layer0Error(
                "ERR_CROSS_REGION_INFERENCE_FORBIDDEN",
                "Cross-region inference profile/ARN forbidden (Seoul-only lock): '$modelIdOrArn'",
            )
        }
        if (lower.contains("inference-profile") && !lower.contains("ap-northeast-2") && !lower.contains("asia-northeast3")) {
            throw Layer0Error(
                "ERR_CROSS_REGION_INFERENCE_FORBIDDEN",
                "Non-Seoul inference-profile ARN rejected: '$modelIdOrArn'",
            )
        }
        if (lower.startsWith("arn:aws:bedrock:")) {
            val parts = lower.split(":")
            val arnRegion = parts.getOrNull(3).orEmpty()
            if (arnRegion != "ap-northeast-2") {
                throw Layer0Error(
                    "ERR_NON_SEOUL_ENDPOINT_FORBIDDEN",
                    "Bedrock ARN region must be ap-northeast-2, got '$arnRegion'",
                )
            }
        }
    }

    /**
     * Positive Seoul host allow-list + multi-match host/path/query region & cross-region ARN verification (`WR-01`).
     */
    fun assertEndpointUrlInSeoul(
        url: String,
        declaredRegion: String,
        expectedProvider: CloudProvider? = null,
        allowLoopbackForTest: Boolean = false,
    ) {
        val uri = try {
            URI(cleanToken(url))
        } catch (ex: Exception) {
            throw Layer0Error("ERR_INVALID_ENDPOINT_URL", "Malformed model endpoint URL: ${ex.message}")
        }
        val host = uri.host?.lowercase()?.trimEnd('.')
            ?: throw Layer0Error("ERR_INVALID_ENDPOINT_URL", "Endpoint URL missing host: '$url'")

        if (CROSS_REGION_HOST_RE.containsMatchIn(host)) {
            throw Layer0Error(
                "ERR_CROSS_REGION_INFERENCE_FORBIDDEN",
                "Cross-region/global endpoint host forbidden: '$host'",
            )
        }

        val normDeclared = cleanToken(declaredRegion).lowercase()
        for (match in CLOUD_REGION_IN_HOST_RE.findAll(host)) {
            val hostRegion = match.groupValues[1].lowercase()
            if (hostRegion !in ALLOWED_SEOUL_REGIONS || hostRegion != normDeclared) {
                throw Layer0Error(
                    "ERR_NON_SEOUL_ENDPOINT_FORBIDDEN",
                    "Endpoint host region '$hostRegion' violates Seoul residency lock (declared='$normDeclared')",
                )
            }
        }

        val isLoopback = host == "127.0.0.1" || host == "localhost"
        val isApprovedBedrockSeoul = host == "bedrock-runtime.ap-northeast-2.amazonaws.com" ||
            BEDROCK_SEOUL_VPCE_HOST_RE.matches(host)
        val isApprovedVertexSeoul = host == "asia-northeast3-aiplatform.googleapis.com"

        val hostPermitted = when {
            isLoopback -> allowLoopbackForTest
            expectedProvider == CloudProvider.AWS_BEDROCK_SEOUL -> isApprovedBedrockSeoul
            expectedProvider == CloudProvider.GCP_VERTEX_SEOUL -> isApprovedVertexSeoul
            normDeclared == "ap-northeast-2" -> isApprovedBedrockSeoul
            normDeclared == "asia-northeast3" -> isApprovedVertexSeoul
            else -> false
        }
        if (!hostPermitted) {
            throw Layer0Error(
                "ERR_NON_SEOUL_ENDPOINT_FORBIDDEN",
                "Endpoint host '$host' is not an approved Seoul provider host for region '$normDeclared'",
            )
        }

        val decodedPath = decodeUrlComponent(uri.rawPath.orEmpty())
        val decodedQuery = decodeUrlComponent(uri.rawQuery.orEmpty())
        val decodedCombined = "$decodedPath?$decodedQuery"

        for (match in Regex("""/locations/([a-z0-9-]+)/""", RegexOption.IGNORE_CASE).findAll(decodedCombined)) {
            val pathRegion = match.groupValues[1].lowercase()
            if (pathRegion !in ALLOWED_SEOUL_REGIONS || pathRegion != normDeclared) {
                throw Layer0Error(
                    "ERR_NON_SEOUL_ENDPOINT_FORBIDDEN",
                    "Endpoint path location '$pathRegion' violates Seoul residency lock (declared='$normDeclared')",
                )
            }
        }
        if (CROSS_REGION_ARN_OR_PREFIX_RE.containsMatchIn(decodedPath) ||
            CROSS_REGION_ARN_OR_PREFIX_RE.containsMatchIn(decodedQuery)
        ) {
            throw Layer0Error(
                "ERR_CROSS_REGION_INFERENCE_FORBIDDEN",
                "Endpoint path/query carries forbidden cross-region profile prefix",
            )
        }
    }

    fun assertModelProvenanceAllowed(
        modelOrigin: String,
        modelSnapshotId: String,
        baseLineage: String = "",
        workloadClassification: WorkloadClassification = WorkloadClassification.LIVE_CUSTOMER,
        isWonBearingDraft: Boolean = false,
    ) {
        val origClean = cleanToken(modelOrigin)
        val snapClean = cleanToken(modelSnapshotId)
        val lineageClean = cleanToken(baseLineage)

        CanonicalJson.assertNotBannedModel(origClean, snapClean)

        if (CN_ORIGIN_TOKEN_RE.containsMatchIn(origClean)) {
            throw Layer0Error(
                "ERR_CN_MODEL_BANNED",
                "A1/FB-1.6 banned CN model origin rejected: origin='$modelOrigin'",
            )
        }

        val candidates = listOf(origClean, snapClean, lineageClean)
        for (raw in candidates) {
            if (raw.isEmpty()) continue
            val lower = raw.lowercase()
            val compact = NON_ALNUM_RE.replace(lower, "")
            if (BANNED_CN_AND_DERIVATIVE_COMPACT_TOKENS.any { compact.contains(it) } ||
                BANNED_YI_BOUNDARY_RE.containsMatchIn(lower)
            ) {
                throw Layer0Error(
                    "ERR_CN_MODEL_BANNED",
                    "A1/FB-1.6 banned Chinese open-weight, wrapped derivative, or Upstage model rejected: origin='$modelOrigin' snapshot='$modelSnapshotId'",
                )
            }
        }

        if (workloadClassification == WorkloadClassification.LIVE_CUSTOMER) {
            val snapCompact = NON_ALNUM_RE.replace(snapClean.lowercase(), "")
            if (SYNTHETIC_ONLY_MODELS_COMPACT.any { snapCompact.contains(it) }) {
                throw Layer0Error(
                    "ERR_SYNTHETIC_ONLY_MODEL_FORBIDDEN",
                    "CS-003 synthetic-only benchmark model forbidden on live customer workloads: '$modelSnapshotId'",
                )
            }
        }

        if (isWonBearingDraft && LOW_TIER_WON_FORBIDDEN_RE.containsMatchIn(snapClean)) {
            throw Layer0Error(
                "ERR_LOW_TIER_MODEL_WON_DRAFT_FORBIDDEN",
                "Spec 4B §4.2 bans low-tier Flash/mini models on won-bearing drafts: '$modelSnapshotId'",
            )
        }
    }

    fun assertNotFloatingAlias(modelSnapshotId: String) {
        val clean = cleanToken(modelSnapshotId)
        if (clean.isBlank() || FLOATING_ALIAS_RE.containsMatchIn(clean)) {
            throw Layer0Error(
                "ERR_MODEL_SNAPSHOT_NOT_PINNED",
                "WR-01 forbids floating/unversioned model aliases: '$modelSnapshotId'",
            )
        }
    }

    fun assertZdrAndEphemeralCache(
        zeroDataRetention: Boolean,
        cacheMode: String,
        allowTraining: Boolean,
    ) {
        if (!zeroDataRetention || allowTraining) {
            throw Layer0Error(
                "ERR_ZDR_REQUIRED",
                "Zero Data Retention (ZDR) is mandatory and training opt-in is permanently forbidden",
            )
        }
        val normCache = cleanToken(cacheMode).uppercase()
        if (normCache != "EPHEMERAL") {
            throw Layer0Error(
                "ERR_CACHE_MODE_MUST_BE_EPHEMERAL",
                "F-10/WR-01 requires cache retention mode EPHEMERAL, got '$cacheMode'",
            )
        }
    }

    fun assertStatelessEndpointPath(url: String) {
        val uri = try {
            URI(cleanToken(url))
        } catch (ex: Exception) {
            throw Layer0Error("ERR_INVALID_ENDPOINT_URL", "Malformed URL: ${ex.message}")
        }
        val decodedPath = decodeUrlComponent(uri.rawPath.orEmpty()).lowercase()
        if (BANNED_STATEFUL_PATH_RE.containsMatchIn(decodedPath)) {
            throw Layer0Error(
                "ERR_PROVIDER_MANAGED_STATE_FORBIDDEN",
                "FB-1.4 permanently bans provider-managed thread/state/compaction endpoint '$decodedPath'",
            )
        }
    }

    fun assertNoProviderManagedStateFields(payload: Map<String, Any?>, path: String = "$") {
        scanForProviderState(payload, path)
    }

    fun assertAllowedExtraRequestFields(extraFields: Map<String, Any?>) {
        for (rawKey in extraFields.keys) {
            val normKey = cleanToken(rawKey).lowercase()
            if (normKey !in ALLOWED_EXTRA_REQUEST_FIELDS) {
                throw Layer0Error(
                    "ERR_RESERVED_GATEWAY_FIELD_FORBIDDEN",
                    "extraRequestFields key '$rawKey' is not in allowed safe inference parameter set $ALLOWED_EXTRA_REQUEST_FIELDS",
                )
            }
        }
    }

    fun assertNoProviderManagedStateHeaders(headers: Map<String, String>) {
        for ((k, v) in headers) {
            val kCompact = compactAlnum(k)
            val vCompact = compactAlnum(v)
            if (kCompact in BANNED_STATEFUL_COMPACT_KEYS ||
                BANNED_STATEFUL_HEADER_TOKENS.any { kCompact.contains(it) || vCompact.contains(it) }
            ) {
                throw Layer0Error(
                    "ERR_PROVIDER_MANAGED_STATE_FORBIDDEN",
                    "FB-1.4 forbids provider-managed state/beta header '$k'",
                )
            }
        }
    }

    fun assertNoProviderManagedStateResponseHeaders(headers: Map<String, List<String>>) {
        for ((k, vals) in headers) {
            for (v in vals) {
                val kCompact = compactAlnum(k)
                val vCompact = compactAlnum(v)
                if (kCompact in BANNED_STATEFUL_COMPACT_KEYS ||
                    BANNED_STATEFUL_HEADER_TOKENS.any { kCompact.contains(it) || vCompact.contains(it) }
                ) {
                    throw Layer0Error(
                        "ERR_PROVIDER_MANAGED_STATE_FORBIDDEN",
                        "FB-1.4 forbids upstream provider-managed state response header '$k'",
                    )
                }
            }
        }
    }

    private fun scanForProviderState(node: Any?, path: String) {
        when (node) {
            is Map<*, *> -> {
                for ((k, v) in node) {
                    val keyClean = cleanToken(k.toString())
                    val keyCompact = NON_ALNUM_RE.replace(keyClean.lowercase(), "")
                    val childPath = "$path.$keyClean"
                    if (keyCompact in BANNED_STATEFUL_COMPACT_KEYS) {
                        throw Layer0Error(
                            "ERR_PROVIDER_MANAGED_STATE_FORBIDDEN",
                            "FB-1.4 forbids provider-managed state/thread/compaction field '$keyClean' at $childPath",
                        )
                    }
                    if (keyCompact == "store" && (v == true || v.toString().equals("true", ignoreCase = true))) {
                        throw Layer0Error(
                            "ERR_PROVIDER_MANAGED_STATE_FORBIDDEN",
                            "FB-1.4 forbids provider-side persistence store=true at $childPath",
                        )
                    }
                    scanForProviderState(v, childPath)
                }
            }
            is Iterable<*> -> node.forEachIndexed { idx, item -> scanForProviderState(item, "$path[$idx]") }
            is Array<*> -> node.forEachIndexed { idx, item -> scanForProviderState(item, "$path[$idx]") }
            else -> Unit
        }
    }

    fun assertClass3FencePermittedInSeoulCloud(fenceTags: Collection<String>) {
        if (fenceTags.isEmpty()) return
        val normalized = fenceTags.map { cleanToken(it).uppercase() }
        if ("KR_CLASS3_CORE_TECH" in normalized) {
            throw Layer0Error(
                "ERR_CLASS3_PRE_INFERENCE_BLOCK",
                "KR_CLASS3_CORE_TECH fenced artifacts cannot enter cloud inference (Spec 4A S-18)",
            )
        }
        throw Layer0Error(
            "ERR_FENCE_INTERSECTION_EMPTY",
            "Security fence tags $normalized have empty zone intersection in KR_CLOUD_SEOUL",
        )
    }

    fun decodeUrlComponent(raw: String): String {
        var cur = raw
        repeat(3) {
            val next = runCatching { URLDecoder.decode(cur.replace("+", "%2B"), StandardCharsets.UTF_8) }.getOrElse { cur }
            if (next == cur) return@repeat
            cur = next
        }
        return cleanToken(cur)
    }
}
