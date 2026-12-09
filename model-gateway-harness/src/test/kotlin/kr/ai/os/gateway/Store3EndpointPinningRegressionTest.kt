package kr.ai.os.gateway

import com.sun.net.httpserver.HttpServer
import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.PgConfig
import kr.ai.os.core.WriteGate
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.sql.DriverManager
import java.time.Instant
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class Store3EndpointPinningRegressionTest {
    private lateinit var adminSeedCfg: PgConfig
    private lateinit var testCfg: PgConfig
    private lateinit var dbName: String
    private lateinit var writerPool: HikariDataSource
    private lateinit var writeGate: WriteGate

    private lateinit var mockStore3Server: HttpServer
    private var mockStore3Port: Int = 0
    private val httpCallCount = AtomicInteger(0)
    private val httpReceivedUris = CopyOnWriteArrayList<String>()

    private lateinit var vault: InMemoryTenantCredentialVault
    private lateinit var liveStore3Proxy: OutboundAuthStrippingProxy
    private lateinit var telemetryService: TwoBoxTelemetryService

    private val entityMain = EntityId("ENT_STORE3_PIN_MAIN")
    private val entityFrozen = EntityId("ENT_STORE3_PIN_FROZEN")
    private val baseNow: Instant = Instant.parse("2026-12-09T06:00:00Z")

    @BeforeClass
    fun setUp() {
        adminSeedCfg = PgConfig()
        dbName = "os_store3_pin_${UUID.randomUUID().toString().replace("-", "").take(10)}"
        DriverManager.getConnection(adminSeedCfg.jdbcUrl(), adminSeedCfg.superUser, adminSeedCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { it.execute("CREATE DATABASE $dbName") }
        }
        testCfg = adminSeedCfg.copy(database = dbName)
        DatabasePool.bootstrapSchemaAndRoles(testCfg, resetSchemas = true)
        GatewayDatabaseBootstrap.bootstrapGatewaySchema(testCfg, resetGatewaySchema = true)

        writerPool = DatabasePool.createPool(testCfg, testCfg.writerRole, testCfg.writerPassword, "store3-pin-writer", maxPoolSize = 4)
        writeGate = WriteGate(writerPool)
        seedEntity(entityMain)
        seedEntity(entityFrozen)

        mockStore3Server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        mockStore3Port = mockStore3Server.address.port
        mockStore3Server.createContext("/") { ex ->
            httpCallCount.incrementAndGet()
            httpReceivedUris.add(ex.requestURI.toASCIIString())
            ex.requestBody.readBytes()
            val resp = """{"accepted":true}""".toByteArray(StandardCharsets.UTF_8)
            ex.responseHeaders.add("Content-Type", "application/json; charset=utf-8")
            ex.sendResponseHeaders(200, resp.size.toLong())
            ex.responseBody.use { it.write(resp) }
        }
        mockStore3Server.start()

        vault = InMemoryTenantCredentialVault().apply {
            for (ent in listOf(entityMain, entityFrozen)) {
                register(
                    ent,
                    "127.0.0.1:$mockStore3Port",
                    VaultInjectedCredential(
                        vaultKeyRef = "vault:kms:${ent.value}:store3-loopback",
                        headerName = "X-Tenant-Vault-Auth",
                        headerValue = "vault-secret-${ent.value}",
                    ),
                )
                register(
                    ent,
                    "store3.kr.internal:443",
                    VaultInjectedCredential(
                        vaultKeyRef = "vault:kms:${ent.value}:store3-seoul",
                        headerName = "X-Tenant-Vault-Auth",
                        headerValue = "vault-secret-seoul-${ent.value}",
                    ),
                )
            }
        }

        liveStore3Proxy = OutboundAuthStrippingProxy(
            allowedHosts = setOf("127.0.0.1:$mockStore3Port", "store3.kr.internal"),
            credentialVault = vault,
            allowLoopbackHttpForTest = true,
        )
        telemetryService = TwoBoxTelemetryService(
            writerPool = writerPool,
            enclaveRegion = "ap-northeast-2",
            store3Proxy = liveStore3Proxy,
            allowedStore3Hosts = setOf("127.0.0.1:$mockStore3Port", "store3.kr.internal"),
            allowLoopbackStore3ForTest = true,
        )
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::mockStore3Server.isInitialized) mockStore3Server.stop(0)
        if (::writerPool.isInitialized) writerPool.close()
        if (::adminSeedCfg.isInitialized) {
            runCatching {
                DriverManager.getConnection(adminSeedCfg.jdbcUrl(), adminSeedCfg.superUser, adminSeedCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { it.execute("DROP DATABASE IF EXISTS $dbName WITH (FORCE)") }
                }
            }.onFailure { err ->
                System.err.println("Failed to drop temporary DB $dbName: ${err.message}")
            }
        }
    }

    @Test
    fun `test01 rejects all Store 3 path query fragment encoding traversal and userinfo smuggling fail-closed`() {
        val base = "http://127.0.0.1:$mockStore3Port"
        val httpsHost = "store3.kr.internal"
        val userinfoPrefix = "user:pass" + "@"
        val emptyUserinfoPrefix = "@"

        val forbiddenUrls = listOf(
            "$base/store3/ingest/cust-kim-rrn",
            "$base/store3/ingest?memo=secret",
            "$base/store3/ingest?x=1",
            "$base/store3/ingest?",
            "$base/store3/ingest#secret",
            "$base/store3/ingest#",
            "$base/store3/ingest%2Fleak",
            "$base/store3/ingest%3Fmemo=secret",
            "$base/store3/ingest%23secret",
            "$base/store3/%69ngest",
            "$base/store3/../store3/ingest",
            "$base/./store3/ingest",
            "$base//store3/ingest",
            "$base/store3/ingest/",
            "$base/store3/ingest;secret=1",
            "http://${userinfoPrefix}127.0.0.1:$mockStore3Port/store3/ingest",
            "http://${"cust-kim-rrn" + "@"}127.0.0.1:$mockStore3Port/store3/ingest",
            "http://${emptyUserinfoPrefix}127.0.0.1:$mockStore3Port/store3/ingest",
            "$base/v2/leak",
            "$base/",
            base,
            "$base/Store3/Ingest",
            "https://$httpsHost/store3/ingest/cust-kim-rrn",
            "https://$httpsHost/store3/ingest?memo=secret",
            "https://$httpsHost/store3/ingest#secret",
            "https://${userinfoPrefix}$httpsHost/store3/ingest",
        )

        val wireRequests = CopyOnWriteArrayList<WireHttpRequest>()
        val spyProxy = OutboundAuthStrippingProxy(
            allowedHosts = setOf("127.0.0.1:$mockStore3Port", httpsHost),
            credentialVault = vault,
            allowLoopbackHttpForTest = true,
            wireTransport = object : HttpWireTransport {
                override fun send(request: WireHttpRequest): WireHttpResponse {
                    wireRequests.add(request)
                    return WireHttpResponse(200, """{"accepted":true}""", emptyMap(), "TEST_SPY")
                }
            },
        )
        val spyTelemetry = TwoBoxTelemetryService(
            writerPool = writerPool,
            enclaveRegion = "ap-northeast-2",
            store3Proxy = spyProxy,
            allowedStore3Hosts = setOf("127.0.0.1:$mockStore3Port", httpsHost),
            allowLoopbackStore3ForTest = true,
        )

        val envelope = validBox2Envelope()
        val callsBefore = httpCallCount.get()
        val rowsBefore = countExportRows(entityMain)

        for (badUrl in forbiddenUrls) {
            val liveErr = assertFailsWith<Layer0Error>("Live proxy must reject Store 3 URL: $badUrl") {
                telemetryService.exportToStore3(entityMain, badUrl, envelope, baseNow)
            }
            assertEquals("ERR_STORE3_ENDPOINT_PATH_FORBIDDEN", liveErr.code, "Wrong error code for $badUrl")
            assertFalse(liveErr.message.orEmpty().contains("cust-kim-rrn"), "Error message must not echo smuggled PII")
            assertFalse(liveErr.message.orEmpty().contains("secret"), "Error message must not echo smuggled query/fragment")

            val spyErr = assertFailsWith<Layer0Error>("Spy proxy must reject Store 3 URL: $badUrl") {
                spyTelemetry.exportToStore3(entityMain, badUrl, envelope, baseNow)
            }
            assertEquals("ERR_STORE3_ENDPOINT_PATH_FORBIDDEN", spyErr.code, "Wrong spy error code for $badUrl")
        }

        assertEquals(callsBefore, httpCallCount.get(), "Zero live HTTP requests may leave on rejected Store 3 URLs")
        assertTrue(wireRequests.isEmpty(), "Zero spy proxy requests may execute on rejected Store 3 URLs")
        assertEquals(rowsBefore, countExportRows(entityMain), "Zero rows may be inserted into box2_store3_export_log on rejection")
    }

    @Test
    fun `test02 clean exact store3 ingest succeeds and forwards strictly reconstructed canonical pinned URL`() {
        val envelope = validBox2Envelope()
        val liveCallsBefore = httpCallCount.get()
        val liveUrisBefore = httpReceivedUris.size
        val rowsBefore = countExportRows(entityMain)

        val exactUrl = "http://127.0.0.1:$mockStore3Port/store3/ingest"
        val receipt = telemetryService.exportToStore3(entityMain, exactUrl, envelope, baseNow)
        assertEquals(200, receipt.httpStatus)
        assertEquals("127.0.0.1", receipt.destinationHost)
        assertEquals("Store3NumbersOnlyV1", receipt.schemaVersion)
        assertEquals(liveCallsBefore + 1, httpCallCount.get())
        assertEquals("/store3/ingest", httpReceivedUris[liveUrisBefore])
        assertEquals(rowsBefore + 1L, countExportRows(entityMain))

        val wireRequests = CopyOnWriteArrayList<WireHttpRequest>()
        val spyProxy = OutboundAuthStrippingProxy(
            allowedHosts = setOf("127.0.0.1:$mockStore3Port", "store3.kr.internal"),
            credentialVault = vault,
            allowLoopbackHttpForTest = true,
            wireTransport = object : HttpWireTransport {
                override fun send(request: WireHttpRequest): WireHttpResponse {
                    wireRequests.add(request)
                    return WireHttpResponse(200, """{"accepted":true}""", emptyMap(), "TEST_SPY")
                }
            },
        )
        val spyTelemetry = TwoBoxTelemetryService(
            writerPool = writerPool,
            enclaveRegion = "ap-northeast-2",
            store3Proxy = spyProxy,
            allowedStore3Hosts = setOf("127.0.0.1:$mockStore3Port", "store3.kr.internal"),
            allowLoopbackStore3ForTest = true,
        )

        val canonicalCases = listOf(
            "  HTTP://127.0.0.1:$mockStore3Port/store3/ingest  " to "http://127.0.0.1:$mockStore3Port/store3/ingest",
            "https://STORE3.KR.INTERNAL./store3/ingest" to "https://store3.kr.internal/store3/ingest",
            "https://store3.kr.internal:443/store3/ingest" to "https://store3.kr.internal:443/store3/ingest",
        )
        for ((inputUrl, expectedCanonicalUrl) in canonicalCases) {
            val spyReceipt = spyTelemetry.exportToStore3(entityMain, inputUrl, envelope, baseNow)
            assertEquals(200, spyReceipt.httpStatus)
            assertEquals(expectedCanonicalUrl, wireRequests.last().url)
        }
        assertEquals(rowsBefore + 1L + canonicalCases.size.toLong(), countExportRows(entityMain))
    }

    @Test
    fun `test03 existing allowlist scheme and enclave freeze guards remain intact`() {
        val envelope = validBox2Envelope()
        val callsBefore = httpCallCount.get()

        assertEquals(
            "ERR_TLS_1_3_REQUIRED",
            assertFailsWith<Layer0Error> {
                telemetryService.exportToStore3(entityMain, "http://store3.kr.internal/store3/ingest", envelope, baseNow)
            }.code,
        )
        assertEquals(
            "ERR_US_LOGGING_SAAS_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                telemetryService.exportToStore3(entityMain, "https://unapproved.kr.internal/store3/ingest", envelope, baseNow)
            }.code,
        )
        assertEquals(
            "ERR_INVALID_ENDPOINT_URL",
            assertFailsWith<Layer0Error> {
                telemetryService.exportToStore3(entityMain, "http://127.0.0.1:0/store3/ingest", envelope, baseNow)
            }.code,
        )
        assertEquals(
            "ERR_INVALID_ENDPOINT_URL",
            assertFailsWith<Layer0Error> {
                telemetryService.exportToStore3(entityMain, "http://127.0.0.1:/store3/ingest", envelope, baseNow)
            }.code,
        )

        telemetryService.triggerEnclaveFreeze(entityFrozen, "ERR_TEST_FREEZE", "security_ops", baseNow)
        assertEquals(
            "ERR_ENCLAVE_FROZEN",
            assertFailsWith<Layer0Error> {
                telemetryService.exportToStore3(
                    entityFrozen,
                    "http://127.0.0.1:$mockStore3Port/store3/ingest",
                    envelope,
                    baseNow,
                )
            }.code,
        )
        assertEquals(callsBefore, httpCallCount.get())
        assertEquals(0L, countExportRows(entityFrozen))
    }

    @Test
    fun `test04 malformed and missing-host Store 3 URLs return fixed error text without echoing credentials or URL content`() {
        val envelope = validBox2Envelope()
        val callsBefore = httpCallCount.get()
        val rowsBefore = countExportRows(entityMain)
        val credsPrefix = "apiuser:super-secret-pass" + "@"

        val malformedUrls = listOf(
            "https://${credsPrefix}store3.kr.internal/store3/ingest?bad={cust-kim-rrn}",
            "http://${credsPrefix}127.0.0.1:$mockStore3Port/store3/ingest?q=secret value",
            "https://${credsPrefix}store3.kr.internal/store3/ingest%ZZ",
        )
        for (badUrl in malformedUrls) {
            val err = assertFailsWith<Layer0Error>("Malformed Store 3 URL must fail: $badUrl") {
                telemetryService.exportToStore3(entityMain, badUrl, envelope, baseNow)
            }
            assertEquals("ERR_INVALID_ENDPOINT_URL", err.code)
            assertEquals("Malformed Store 3 URL", err.message)
            assertFalse(err.message.orEmpty().contains("super-secret-pass"))
            assertFalse(err.message.orEmpty().contains("apiuser"))
            assertFalse(err.message.orEmpty().contains("cust-kim-rrn"))
            assertFalse(err.message.orEmpty().contains("secret"))
        }

        val missingHostUrls = listOf(
            "https://${credsPrefix}/store3/ingest",
            "https:///store3/ingest?token=super-secret-pass&memo=cust-kim-rrn",
            "/store3/ingest?secret=super-secret-pass",
            "https://${credsPrefix}bad_host/store3/ingest",
        )
        for (badUrl in missingHostUrls) {
            val err = assertFailsWith<Layer0Error>("Missing-host Store 3 URL must fail: $badUrl") {
                telemetryService.exportToStore3(entityMain, badUrl, envelope, baseNow)
            }
            assertEquals("ERR_INVALID_ENDPOINT_URL", err.code)
            assertEquals("Store 3 URL missing host", err.message)
            assertFalse(err.message.orEmpty().contains("super-secret-pass"))
            assertFalse(err.message.orEmpty().contains("apiuser"))
            assertFalse(err.message.orEmpty().contains("cust-kim-rrn"))
            assertFalse(err.message.orEmpty().contains("bad_host"))
            assertFalse(err.message.orEmpty().contains("/store3/ingest"))
        }

        assertEquals(callsBefore, httpCallCount.get(), "Zero live HTTP requests may leave on malformed or missing-host URLs")
        assertEquals(rowsBefore, countExportRows(entityMain), "Zero export rows may be logged on malformed or missing-host URLs")
    }

    @Test
    fun `test05 allowlist scheme and banned destination rejections use fixed error text without echoing caller hostname`() {
        val envelope = validBox2Envelope()
        val callsBefore = httpCallCount.get()
        val rowsBefore = countExportRows(entityMain)

        for (unapprovedUrl in listOf(
            "https://customer-123.example.invalid/store3/ingest",
            "https://customer-123.example.invalid:8443/store3/ingest",
        )) {
            val err = assertFailsWith<Layer0Error>("Unapproved Store 3 URL must fail: $unapprovedUrl") {
                telemetryService.exportToStore3(entityMain, unapprovedUrl, envelope, baseNow)
            }
            assertEquals("ERR_US_LOGGING_SAAS_FORBIDDEN", err.code)
            assertEquals("Store 3 destination is not on the approved Seoul Store 3 allow-list", err.message)
            assertFalse(err.message.orEmpty().contains("customer-123"))
            assertFalse(err.message.orEmpty().contains("example.invalid"))
            assertFalse(err.message.orEmpty().contains("8443"))
        }

        val usSaasErr = assertFailsWith<Layer0Error> {
            telemetryService.exportToStore3(
                entityMain,
                "https://customer-123.datadoghq.com/store3/ingest",
                envelope,
                baseNow,
            )
        }
        assertEquals("ERR_US_LOGGING_SAAS_FORBIDDEN", usSaasErr.code)
        assertEquals(
            "FB-1.2/2.6 permanently bans exporting telemetry/traces to third-party US logging SaaS destinations",
            usSaasErr.message,
        )
        assertFalse(usSaasErr.message.orEmpty().contains("customer-123"))
        assertFalse(usSaasErr.message.orEmpty().contains("datadoghq.com"))

        val socErr = assertFailsWith<Layer0Error> {
            telemetryService.exportToStore3(
                entityMain,
                "https://customer-123.ahnlab.com/store3/ingest",
                envelope,
                baseNow,
            )
        }
        assertEquals("ERR_OUTSOURCED_SOC_FORBIDDEN", socErr.code)
        assertEquals(
            "WR-05 bans outsourced third-party SOC destinations; run 100% in-house monitoring",
            socErr.message,
        )
        assertFalse(socErr.message.orEmpty().contains("customer-123"))
        assertFalse(socErr.message.orEmpty().contains("ahnlab.com"))

        for (nonTlsUrl in listOf(
            "http://customer-123.example.invalid/store3/ingest",
            "ftp://customer-123.example.invalid/store3/ingest",
        )) {
            val tlsErr = assertFailsWith<Layer0Error>("Non-HTTPS Store 3 URL must fail: $nonTlsUrl") {
                telemetryService.exportToStore3(entityMain, nonTlsUrl, envelope, baseNow)
            }
            assertEquals("ERR_TLS_1_3_REQUIRED", tlsErr.code)
            assertEquals("Store 3 export requires TLS 1.3 HTTPS", tlsErr.message)
            assertFalse(tlsErr.message.orEmpty().contains("customer-123"))
            assertFalse(tlsErr.message.orEmpty().contains("example.invalid"))
            assertFalse(tlsErr.message.orEmpty().contains("ftp"))
        }

        assertEquals(callsBefore, httpCallCount.get(), "Zero live HTTP requests may leave on rejected Store 3 destinations")
        assertEquals(rowsBefore, countExportRows(entityMain), "Zero export rows may be logged on rejected Store 3 destinations")
    }

    private fun validBox2Envelope(): Map<String, Any?> = mapOf(
        "schema_version" to "Store3NumbersOnlyV1",
        "tenant_opaque_hash" to "tnt_0123456789abcdef",
        "window_utc_hour" to "2026-12-09T06:00:00Z",
        "event_kind" to "INFRA_HEALTH",
        "workflow_code" to "FN-01",
        "trigger_kind" to "USER_INTERACTIVE",
        "error_code" to "NONE",
        "step_latency_ms" to 120L,
        "input_tokens" to 1_000L,
        "output_tokens" to 250L,
        "cache_read_tokens" to 0L,
        "cache_write_tokens" to 0L,
        "reasoning_tokens" to 0L,
    )

    private fun seedEntity(entityId: EntityId) {
        writeGate.withEntityChainTx(entityId, requestedNowUtc = baseNow) { }
    }

    private fun countExportRows(entityId: EntityId): Long {
        writerPool.connection.use { conn ->
            conn.prepareStatement(
                "SELECT COUNT(*) FROM gateway.box2_store3_export_log WHERE entity_id = ?",
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.executeQuery().use { rs ->
                    rs.next()
                    return rs.getLong(1)
                }
            }
        }
    }
}
