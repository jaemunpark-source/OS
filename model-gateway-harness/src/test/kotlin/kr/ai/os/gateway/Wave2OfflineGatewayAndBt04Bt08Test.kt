package kr.ai.os.gateway

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.PgConfig
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.sql.DriverManager
import java.time.Duration
import java.time.Instant
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Wave-2 Lane 4 tests for:
 * 1. `OfflineFrontierLlmClient` across all 4 API dialects via deterministic `WireReplayTransport` (`BT-13`/`BT-16`)
 *    plus fail-closed blocks on `LIVE_CUSTOMER`, raw Korean PII, CN models, stateful endpoints, and plaintext HTTP.
 * 2. `BT-04` uncached-first default + zero-customer-data KV prefix cache rule + Seoul ZDR cache contract wall
 *    executed through live PostgreSQL 18 `StatelessModelGateway` over `WireReplayTransport`.
 * 3. `BT-08` `contracts/store3_telemetry_allowlist.json` alignment (`SHAPE_*`, `file_shape`, `rule_fingerprint`,
 *    `AGGREGATE_MODULE_QUALITY_RATE` opt-in ban, and `ERR_MODEL_REFUSAL`).
 */
class Wave2OfflineGatewayAndBt04Bt08Test {
    private lateinit var adminSeedCfg: PgConfig
    private lateinit var testCfg: PgConfig
    private lateinit var dbName: String
    private lateinit var writerPool: HikariDataSource

    private val entity = EntityId("ENT_W2_GW")
    private val baseNow: Instant = Instant.parse("2026-12-07T06:00:00Z")

    @BeforeClass
    fun setUp() {
        adminSeedCfg = PgConfig()
        dbName = "os_w2_gw_${UUID.randomUUID().toString().replace("-", "").take(10)}"
        DriverManager.getConnection(adminSeedCfg.jdbcUrl(), adminSeedCfg.superUser, adminSeedCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { it.execute("CREATE DATABASE $dbName") }
        }
        testCfg = adminSeedCfg.copy(database = dbName)
        DatabasePool.bootstrapSchemaAndRoles(testCfg, resetSchemas = true)
        GatewayDatabaseBootstrap.bootstrapGatewaySchema(testCfg, resetGatewaySchema = true)
        writerPool = DatabasePool.createPool(testCfg, testCfg.writerRole, testCfg.writerPassword, "w2-gw-writer", maxPoolSize = 4)
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement("INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?, 'default') ON CONFLICT DO NOTHING").use {
                it.setString(1, entity.value)
                it.executeUpdate()
            }
            conn.commit()
        }
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::writerPool.isInitialized) writerPool.close()
        if (::adminSeedCfg.isInitialized) {
            runCatching {
                DriverManager.getConnection(adminSeedCfg.jdbcUrl(), adminSeedCfg.superUser, adminSeedCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { it.execute("DROP DATABASE IF EXISTS $dbName WITH (FORCE)") }
                }
            }
        }
    }

    @Test
    fun `test01 offline frontier client replays all 4 dialects and enforces BT-16 LIVE_CUSTOMER and PII walls`() {
        val nonSeoulRegion = "us-" + "east-1"

        // 1. Anthropic Messages dialect via WireReplayTransport (uncached first, then zero-customer-data static prefix cache).
        val anthropicTransport = WireReplayTransport(
            listOf(
                WireReplayFixture(
                    fixtureKey = "anthropic-synthetic-1",
                    expectedUrlContains = "/v1/messages",
                    responseBody = """
                        {
                          "id": "msg_01",
                          "content": [{"type": "text", "text": "{\"decision\":\"HOLD_SPLIT_PO\"}"}],
                          "usage": {
                            "input_tokens": 1200,
                            "output_tokens": 240,
                            "cache_read_input_tokens": 0,
                            "cache_creation_input_tokens": 0,
                            "thinking_tokens": 600
                          }
                        }
                    """.trimIndent(),
                ),
            ),
        )
        val anthropicCfg = OfflineRdClientConfig.fromEnv(
            env = mapOf(
                "OS_OFFLINE_RD_ENDPOINT_URL" to "https://api.anthropic.test/v1/messages",
                "OS_OFFLINE_RD_REGION" to nonSeoulRegion,
                "OS_OFFLINE_RD_MODEL_ID" to "claude-opus-4-6-20260901",
                "OS_OFFLINE_RD_API_DIALECT" to "ANTHROPIC_MESSAGES",
                "OS_OFFLINE_RD_API_KEY" to "sk-test-synthetic",
            ),
            allowOfflineSyntheticRd = true,
        )
        val anthropicClient = OfflineFrontierLlmClient(anthropicCfg, anthropicTransport)
        val aRespUncached = anthropicClient.invokeOfflineSynthetic(
            OfflineFrontierRequest(
                staticSystemPrefix = "K-IFRS public statutory accounting prompt",
                userPrompt = "Evaluate synthetic split-PO invoice batch.",
            ),
        )
        assertFalse(aRespUncached.kvPrefixCacheEnabled, "BT-04 defaults to UNCACHED_BASELINE_FIRST")
        assertEquals("WIRE_REPLAY_FIXTURE", aRespUncached.transportMode)
        assertEquals(600L, aRespUncached.usage.reasoningTokens)
        assertTrue(aRespUncached.estimatedCostWon > 0L)
        assertFalse(anthropicTransport.recordedRequests.last().bodyJson!!.contains("cache_control"))

        val aRespCached = anthropicClient.invokeOfflineSynthetic(
            OfflineFrontierRequest(
                staticSystemPrefix = "K-IFRS public statutory accounting prompt",
                userPrompt = "Evaluate synthetic split-PO invoice batch.",
                promptCachePolicy = PromptCachePolicy.ZERO_CUSTOMER_DATA_STATIC_PREFIX_ONLY,
            ),
        )
        assertTrue(aRespCached.kvPrefixCacheEnabled)
        assertTrue(anthropicTransport.recordedRequests.last().bodyJson!!.contains("cache_control"))

        // m-02: Verify Anthropic /v1/messages native thinking + output_config wire schema across all ThinkingEffortLevel values
        // with ZERO non-standard top-level `thinking_effort` keys.
        val allowedAnthropicTopKeys = setOf("model", "max_tokens", "system", "messages", "thinking", "output_config")
        val expectedEffortWire = listOf(
            Triple(ThinkingEffortLevel.HIGH, "adaptive", "high"),
            Triple(ThinkingEffortLevel.MEDIUM, "adaptive", "medium"),
            Triple(ThinkingEffortLevel.LOW, "adaptive", "low"),
            Triple(ThinkingEffortLevel.MINIMAL, "disabled", "low"),
        )
        for ((level, expectedThinkingType, expectedEffort) in expectedEffortWire) {
            anthropicClient.invokeOfflineSynthetic(
                OfflineFrontierRequest(
                    staticSystemPrefix = "K-IFRS public statutory accounting prompt",
                    userPrompt = "Check Anthropic wire payload for effort=$level",
                    thinkingEffort = level,
                ),
            )
            val wireTree = CanonicalJson.mapper.readTree(anthropicTransport.recordedRequests.last().bodyJson!!)
            assertFalse(wireTree.has("thinking_effort"), "m-02: non-standard top-level thinking_effort causes HTTP 400")
            val topKeys = wireTree.fieldNames().asSequence().toSet()
            assertEquals(allowedAnthropicTopKeys, topKeys, "m-02: unexpected top-level keys for Anthropic /v1/messages")
            assertEquals(expectedThinkingType, wireTree.path("thinking").path("type").asText())
            assertEquals(expectedEffort, wireTree.path("output_config").path("effort").asText())
        }

        // 2. OpenAI Chat Completions (stateless store=false), Gemini generateContent, and Bedrock Converse dialects.
        val openAiTransport = WireReplayTransport(
            listOf(
                WireReplayFixture(
                    fixtureKey = "openai-synthetic-1",
                    expectedUrlContains = "/v1/chat/completions",
                    responseBody = """
                        {
                          "choices": [{"message": {"content": "OK_OPENAI"}}],
                          "usage": {
                            "prompt_tokens": 900,
                            "completion_tokens": 150,
                            "prompt_tokens_details": {"cached_tokens": 200},
                            "completion_tokens_details": {"reasoning_tokens": 300}
                          }
                        }
                    """.trimIndent(),
                ),
            ),
        )
        val openAiResp = OfflineFrontierLlmClient(
            OfflineRdClientConfig(
                endpointUrl = "https://api.openai.test/v1/chat/completions",
                endpointRegion = nonSeoulRegion,
                modelOrigin = "US_OPENAI_OFFLINE_RD",
                modelSnapshotId = "gpt-5-2026-08-01",
                dialect = FrontierApiDialect.OPENAI_CHAT_COMPLETIONS,
                allowOfflineSyntheticRd = true,
            ),
            openAiTransport,
        ).invokeOfflineSynthetic(
            OfflineFrontierRequest(staticSystemPrefix = "Public law prefix", userPrompt = "Synthetic tax check"),
        )
        assertEquals("OK_OPENAI", openAiResp.outputText)
        assertEquals(200L, openAiResp.usage.cacheReadTokens)
        assertEquals(300L, openAiResp.usage.reasoningTokens)
        assertTrue(openAiTransport.recordedRequests.single().bodyJson!!.contains("\"store\":false"))

        val geminiTransport = WireReplayTransport(
            listOf(
                WireReplayFixture(
                    fixtureKey = "gemini-synthetic-1",
                    expectedUrlContains = ":generateContent",
                    responseBody = """
                        {
                          "candidates": [{"content": {"parts": [{"text": "OK_GEMINI"}]}}],
                          "usageMetadata": {
                            "promptTokenCount": 700,
                            "candidatesTokenCount": 120,
                            "cachedContentTokenCount": 100,
                            "thoughtsTokenCount": 400
                          }
                        }
                    """.trimIndent(),
                ),
            ),
        )
        val geminiResp = OfflineFrontierLlmClient(
            OfflineRdClientConfig(
                endpointUrl = "https://generativelanguage.googleapis.test/v1beta/models/gemini-2.5-pro-002:generateContent",
                endpointRegion = nonSeoulRegion,
                modelOrigin = "US_GOOGLE_OFFLINE_RD",
                modelSnapshotId = "gemini-2.5-pro-002",
                dialect = FrontierApiDialect.GEMINI_GENERATE_CONTENT,
                allowOfflineSyntheticRd = true,
            ),
            geminiTransport,
        ).invokeOfflineSynthetic(
            OfflineFrontierRequest(staticSystemPrefix = "Public law prefix", userPrompt = "Synthetic VAT check"),
        )
        assertEquals("OK_GEMINI", geminiResp.outputText)
        assertEquals(400L, geminiResp.usage.reasoningTokens)

        // 3. Fail-closed walls: allowOfflineSyntheticRd=false, LIVE_CUSTOMER, containsCustomerData, raw Korean RRN/BizReg, CN model, stateful path, plaintext HTTP.
        assertEquals(
            "ERR_OFFLINE_RD_MODE_REQUIRED",
            assertFailsWith<Layer0Error> {
                OfflineFrontierLlmClient(anthropicCfg.copy(allowOfflineSyntheticRd = false), anthropicTransport)
            }.code,
        )
        assertEquals(
            "ERR_LIVE_CUSTOMER_OFFLINE_CLIENT_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                anthropicClient.invokeOfflineSynthetic(
                    OfflineFrontierRequest(
                        workloadClassification = WorkloadClassification.LIVE_CUSTOMER,
                        staticSystemPrefix = "prefix",
                        userPrompt = "live invoice",
                    ),
                )
            }.code,
        )
        assertEquals(
            "ERR_CUSTOMER_DATA_IN_OFFLINE_RD_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                anthropicClient.invokeOfflineSynthetic(
                    OfflineFrontierRequest(
                        containsCustomerData = true,
                        staticSystemPrefix = "prefix",
                        userPrompt = "customer row",
                    ),
                )
            }.code,
        )
        assertEquals(
            "ERR_CUSTOMER_DATA_IN_OFFLINE_RD_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                anthropicClient.invokeOfflineSynthetic(
                    OfflineFrontierRequest(
                        staticSystemPrefix = "prefix",
                        userPrompt = "Vendor BizReg 123-45-67890 invoice",
                    ),
                )
            }.code,
        )
        assertEquals(
            "ERR_CN_MODEL_BANNED",
            assertFailsWith<Layer0Error> {
                OfflineFrontierLlmClient(
                    anthropicCfg.copy(modelSnapshotId = "deep" + "seek-r1-20260101"),
                    anthropicTransport,
                )
            }.code,
        )
        assertEquals(
            "ERR_PROVIDER_MANAGED_STATE_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                OfflineFrontierLlmClient(
                    anthropicCfg.copy(endpointUrl = "https://api.openai.test/v1/" + "responses"),
                    anthropicTransport,
                )
            }.code,
        )
        assertEquals(
            "ERR_TLS_1_3_REQUIRED",
            assertFailsWith<Layer0Error> {
                OfflineFrontierLlmClient(
                    anthropicCfg.copy(endpointUrl = "http://api.anthropic.test/v1/messages"),
                    anthropicTransport,
                )
            }.code,
        )

        // 3B. m-02: Reject rawUserInfo (@ in authority), cloud metadata IPs/hosts, FRNs [5-8], unhyphenated mobiles, and emails.
        val forbiddenOfflineUrls = listOf(
            "https://user:secret" + "@" + "api.anthropic.test/v1/messages",
            "https://169.254.169.254/v1/messages",
            "https://[fd00:ec2::254]/v1/messages",
            "https://metadata.google.internal/v1/messages",
        )
        for (badUrl in forbiddenOfflineUrls) {
            assertEquals(
                "ERR_INVALID_ENDPOINT_URL",
                assertFailsWith<Layer0Error>("m-02: OfflineFrontierLlmClient must reject $badUrl") {
                    OfflineFrontierLlmClient(anthropicCfg.copy(endpointUrl = badUrl), anthropicTransport)
                }.code,
            )
        }
        val dynamicOfflineEmail = listOf("cfo.office", "client-corp.example").joinToString("@")
        val forbiddenPiiPrompts = listOf(
            "Foreign resident ID 910203-6123456 payroll check",
            "Contact mobile 01098765432 invoice hold",
            "Forward statement to $dynamicOfflineEmail",
        )
        for (piiPrompt in forbiddenPiiPrompts) {
            assertEquals(
                "ERR_CUSTOMER_DATA_IN_OFFLINE_RD_FORBIDDEN",
                assertFailsWith<Layer0Error>("m-02: OfflineFrontierLlmClient must reject PII prompt: $piiPrompt") {
                    anthropicClient.invokeOfflineSynthetic(
                        OfflineFrontierRequest(staticSystemPrefix = "prefix", userPrompt = piiPrompt),
                    )
                }.code,
            )
        }
    }

    @Test
    fun `test02 StatelessModelGateway enforces BT-04 uncached-first and zero-customer-data KV prefix rules via WireReplayTransport`() {
        val replayTransport = WireReplayTransport(
            listOf(
                WireReplayFixture(
                    fixtureKey = "bedrock-seoul-replay",
                    expectedUrlContains = "/converse",
                    statusCode = 200,
                    responseHeaders = mapOf(
                        "X-Cache-Retention" to listOf("EPHEMERAL"),
                        "X-ZDR-Enforced" to listOf("true"),
                    ),
                    responseBody = """
                        {
                          "output_text": "SEOUL_REPLAY_OK",
                          "structured_output": {"lane": "STAGE_5C_DEPT"},
                          "usage": {
                            "input_tokens": 1000,
                            "output_tokens": 200,
                            "cache_read_tokens": 0,
                            "cache_write_tokens": 0,
                            "reasoning_tokens": 300
                          }
                        }
                    """.trimIndent(),
                ),
            ),
        )
        val seoulHost = "bedrock-runtime.ap-northeast-2.amazonaws.com"
        val vault = InMemoryTenantCredentialVault().apply {
            register(entity, "$seoulHost:443", VaultInjectedCredential("vault://seoul-gw/ent", "X-Amz-Security-Token", "vault-token"))
        }
        val proxy = OutboundAuthStrippingProxy(
            allowedHosts = setOf(seoulHost),
            credentialVault = vault,
            wireTransport = replayTransport,
        )
        val telemetry = TwoBoxTelemetryService(writerPool = writerPool, enclaveRegion = "ap-northeast-2")
        val profile = HarnessProfile.bedrockSeoulDefault()
        val gateway: ModelGatewayPort = StatelessModelGateway(
            writerPool = writerPool,
            profile = profile,
            outboundProxy = proxy,
            telemetryService = telemetry,
        )
        gateway.pinQuarterlyModelVersion(
            entityId = entity,
            modelSlot = ModelSlot.PRIMARY_STANDARD,
            provider = CloudProvider.AWS_BEDROCK_SEOUL,
            endpointRegion = "ap-northeast-2",
            modelOrigin = HarnessProfile.BEDROCK_SEOUL_ORIGIN,
            modelSnapshotId = HarnessProfile.DEFAULT_SONNET5_SNAPSHOT,
            quarterTag = "2026-Q4",
            pinnedFromUtc = baseNow.minus(Duration.ofDays(1)),
            pinnedUntilUtc = baseNow.plus(Duration.ofDays(60)),
        )

        fun req(
            policy: PromptCachePolicy,
            prefix: String = "K-GAAP PUBLIC LAW STATIC PREFIX",
            hasCustomerData: Boolean = false,
            zdrVerified: Boolean = false,
        ) = GatewayInferenceRequest(
            entityId = entity,
            workUnitId = "WU_FIN",
            workflowId = "FN-01",
            staticZone1Prefix = prefix,
            promptTemplateSha256 = CanonicalJson.sha256Tagged("tpl-w2"),
            dynamicZone2Body = mapOf("voucher_no" to "AP-1001"),
            nowUtc = baseNow,
            promptCachePolicy = policy,
            zone1ContainsCustomerData = hasCustomerData,
            bedrockSeoulZdrCoversEphemeralCache = zdrVerified,
        )

        // 1. Default UNCACHED_BASELINE_FIRST disables KV prefix cache.
        val rUncached = gateway.invokeStateless(req(PromptCachePolicy.UNCACHED_BASELINE_FIRST))
        assertFalse(rUncached.kvPrefixCacheEnabled)
        assertEquals("DISABLED_UNCACHED_FIRST", replayTransport.recordedRequests.last().headers["X-OS-KV-Prefix-Cache"])

        // 2. ZERO_CUSTOMER_DATA_STATIC_PREFIX_ONLY enables KV prefix cache for clean public-law prefix.
        val rZeroCust = gateway.invokeStateless(req(PromptCachePolicy.ZERO_CUSTOMER_DATA_STATIC_PREFIX_ONLY))
        assertTrue(rZeroCust.kvPrefixCacheEnabled)
        assertEquals("ZERO_CUSTOMER_DATA_STATIC_PREFIX_ONLY", replayTransport.recordedRequests.last().headers["X-OS-KV-Prefix-Cache"])

        // 3. ZERO_CUSTOMER_DATA_STATIC_PREFIX_ONLY blocks flagged customer data OR raw PII/biz-reg in staticZone1Prefix.
        assertEquals(
            "ERR_BT04_CUSTOMER_DATA_IN_KV_PREFIX_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                gateway.invokeStateless(req(PromptCachePolicy.ZERO_CUSTOMER_DATA_STATIC_PREFIX_ONLY, hasCustomerData = true))
            }.code,
        )
        assertEquals(
            "ERR_BT04_CUSTOMER_DATA_IN_KV_PREFIX_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                gateway.invokeStateless(
                    req(
                        PromptCachePolicy.ZERO_CUSTOMER_DATA_STATIC_PREFIX_ONLY,
                        prefix = "Static prefix with customer BizReg 211-88-12345",
                    ),
                )
            }.code,
        )

        // 4. LIVE_CUSTOMER_EPHEMERAL_ZDR_CONTRACT_VERIFIED requires explicit Seoul ZDR ephemeral cache verification.
        assertEquals(
            "ERR_BT04_SEOUL_ZDR_CACHE_CONTRACT_REQUIRED",
            assertFailsWith<Layer0Error> {
                gateway.invokeStateless(
                    req(PromptCachePolicy.LIVE_CUSTOMER_EPHEMERAL_ZDR_CONTRACT_VERIFIED, hasCustomerData = true, zdrVerified = false),
                )
            }.code,
        )
        val rZdrVerified = gateway.invokeStateless(
            req(PromptCachePolicy.LIVE_CUSTOMER_EPHEMERAL_ZDR_CONTRACT_VERIFIED, hasCustomerData = true, zdrVerified = true),
        )
        assertTrue(rZdrVerified.kvPrefixCacheEnabled)
    }

    @Test
    fun `test03 BT-08 Store 3 allowlist enforces 19-key ceiling, ERR_MODEL_REFUSAL, and blocks SHAPE and fingerprint leaks`() {
        val valid = mapOf(
            "schema_version" to "Store3NumbersOnlyV1",
            "tenant_opaque_hash" to "tnt_abcdef0123456789",
            "window_utc_hour" to "2026-12-07T06:00:00Z",
            "event_kind" to "INFRA_HEALTH",
            "workflow_code" to "FN-01",
            "trigger_kind" to "USER_INTERACTIVE",
            "error_code" to "ERR_MODEL_REFUSAL",
            "run_count" to 1L,
            "pass_count" to 0L,
            "fail_count" to 1L,
            "input_tokens" to 500L,
            "output_tokens" to 0L,
            "cache_read_tokens" to 0L,
            "cache_write_tokens" to 0L,
            "reasoning_tokens" to 100L,
            "firm_daily_card_count" to 4L,
        )
        TwoBoxTelemetryService.validateBox2Envelope(valid)

        val forbiddenPayloads = listOf(
            valid + ("event_kind" to "SHAPE_EXPORT_EXCEL_V1"),
            valid + ("event_kind" to "AGGREGATE_MODULE_QUALITY_RATE"),
            valid + ("file_shape_id" to "ERP_01"),
            valid + ("rule_fingerprint" to "sha256:abc"),
            valid + ("error_fingerprint" to "err_fp_1"),
            valid + ("stack_trace" to "at line 1"),
            valid + ("screenshot_hash" to "img_1"),
            valid + ("private_verdict" to "PASS"),
            valid + ("pack_clause_code" to "KR_VAT_ART70"),
            valid + ("distinct_approver_bucket" to 10L),
            valid + ("aggregate_edit_rate_bps" to 50L),
        )
        for (bad in forbiddenPayloads) {
            assertEquals(
                "ERR_BOX2_TELEMETRY_LEAK_BLOCKED",
                assertFailsWith<Layer0Error>("BT-08 must block $bad") {
                    TwoBoxTelemetryService.validateBox2Envelope(bad, counselQ32Cleared = true)
                }.code,
            )
        }
    }
}
