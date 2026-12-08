package kr.ai.os.dark.distressradar

import kr.ai.os.dark.wall.DarkCanonicalJson
import kr.ai.os.dark.wall.DarkPackError
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.time.Duration
import java.time.LocalDate
import java.util.concurrent.CopyOnWriteArrayList
import javax.net.ssl.SSLParameters

enum class NtsBusinessStatusCode(val apiCode: String) {
    ACTIVE_CONTINUING("01"),
    SUSPENDED("02"),
    CLOSED("03"),
    NOT_REGISTERED(""),
    ;

    companion object {
        fun fromApiCode(code: String): NtsBusinessStatusCode = when (code.trim()) {
            "01" -> ACTIVE_CONTINUING
            "02" -> SUSPENDED
            "03" -> CLOSED
            else -> NOT_REGISTERED
        }
    }
}

data class NtsBusinessStatusRecord(
    val bizRegNo: String,
    val statusCode: NtsBusinessStatusCode,
    val statusLabelKo: String,
    val taxTypeCode: String,
    val closedDateYyyyMmDd: String?,
    val checkedOn: LocalDate,
)

/**
 * Request payload for NTS 15081808 `POST /validate`.
 * Privacy Fence: representative name (`pNm`) is NEVER exposed in `toString()` or audit logs.
 */
data class NtsValidateRequest(
    val bNo: String,
    val startDt: String,
    val pNm: String,
) {
    init {
        if (!Regex("""^\d{10}$""").matches(bNo)) {
            throw DarkPackError("ERR_NTS_INVALID_BIZ_REG_NO", "NTS b_no must be 10 digits, got '$bNo'")
        }
        if (!Regex("""^\d{8}$""").matches(startDt)) {
            throw DarkPackError("ERR_NTS_INVALID_START_DT", "NTS start_dt must be YYYYMMDD, got '$startDt'")
        }
        if (pNm.isBlank()) {
            throw DarkPackError("ERR_NTS_MISSING_REP_NAME", "NTS validate request requires non-blank p_nm")
        }
    }

    override fun toString(): String = "NtsValidateRequest(bNo=${maskBizRegNo(bNo)}, startDt=$startDt, pNm=[REDACTED_P_NM])"

    companion object {
        fun maskBizRegNo(bNo: String): String =
            if (bNo.length == 10) "${bNo.substring(0, 3)}-**-${bNo.substring(5)}" else "***"
    }
}

data class NtsValidationRecord(
    val bizRegNo: String,
    val valid: Boolean,
    val validCode: String,
    val statusCode: NtsBusinessStatusCode,
    val checkedOn: LocalDate,
)

/**
 * Zero-PII audit log entry for NTS 15081808 invocations.
 * Structurally omits `p_nm` (representative name) so PII is never logged.
 */
data class NtsAuditLogEntry(
    val endpointPath: String,
    val mode: String,
    val httpStatus: Int,
    val batchSize: Int,
    val maskedBizRegNos: List<String>,
    val checkedOn: LocalDate,
)

/**
 * Port interface for NTS 15081808 Business Registration Status & Validation API (`api.odcloud.kr`).
 * Defaults to `OfflineStubNtsStatusClient` until a `data.go.kr` service key is minted.
 */
interface NtsStatusClient {
    val mode: String
    fun checkBusinessStatus(bizRegNumbers: List<String>, asOfDate: LocalDate): List<NtsBusinessStatusRecord>
    fun validateBusinessRegistration(requests: List<NtsValidateRequest>, asOfDate: LocalDate): List<NtsValidationRecord>
    fun auditLogSnapshot(): List<NtsAuditLogEntry>
}

/**
 * Clean offline default stub for NTS 15081808 until Jae mints a live `data.go.kr` key.
 */
class OfflineStubNtsStatusClient(
    private val statusFixtures: Map<String, NtsBusinessStatusRecord> = emptyMap(),
    private val validBizRegNos: Set<String> = emptySet(),
) : NtsStatusClient {
    override val mode: String = "OFFLINE_STUB_PENDING_DATA_GO_KR_KEY"
    private val auditLogs = CopyOnWriteArrayList<NtsAuditLogEntry>()

    override fun checkBusinessStatus(bizRegNumbers: List<String>, asOfDate: LocalDate): List<NtsBusinessStatusRecord> {
        val cleaned = bizRegNumbers.map { validateTenDigits(it) }
        auditLogs.add(
            NtsAuditLogEntry(
                endpointPath = "/api/nts-businessman/v1/status",
                mode = mode,
                httpStatus = 200,
                batchSize = cleaned.size,
                maskedBizRegNos = cleaned.map { NtsValidateRequest.maskBizRegNo(it) },
                checkedOn = asOfDate,
            ),
        )
        return cleaned.map { bNo ->
            statusFixtures[bNo]?.copy(checkedOn = asOfDate) ?: NtsBusinessStatusRecord(
                bizRegNo = bNo,
                statusCode = NtsBusinessStatusCode.ACTIVE_CONTINUING,
                statusLabelKo = "계속사업자",
                taxTypeCode = "01",
                closedDateYyyyMmDd = null,
                checkedOn = asOfDate,
            )
        }
    }

    override fun validateBusinessRegistration(
        requests: List<NtsValidateRequest>,
        asOfDate: LocalDate,
    ): List<NtsValidationRecord> {
        auditLogs.add(
            NtsAuditLogEntry(
                endpointPath = "/api/nts-businessman/v1/validate",
                mode = mode,
                httpStatus = 200,
                batchSize = requests.size,
                maskedBizRegNos = requests.map { NtsValidateRequest.maskBizRegNo(it.bNo) },
                checkedOn = asOfDate,
            ),
        )
        return requests.map { req ->
            val st = statusFixtures[req.bNo]?.statusCode ?: NtsBusinessStatusCode.ACTIVE_CONTINUING
            val isValid = req.bNo in validBizRegNos || (validBizRegNos.isEmpty() && st == NtsBusinessStatusCode.ACTIVE_CONTINUING)
            NtsValidationRecord(
                bizRegNo = req.bNo,
                valid = isValid,
                validCode = if (isValid) "01" else "02",
                statusCode = st,
                checkedOn = asOfDate,
            )
        }
    }

    override fun auditLogSnapshot(): List<NtsAuditLogEntry> = auditLogs.toList()

    private fun validateTenDigits(raw: String): String {
        val digits = raw.replace("-", "").trim()
        if (!Regex("""^\d{10}$""").matches(digits)) {
            throw DarkPackError("ERR_NTS_INVALID_BIZ_REG_NO", "NTS b_no must be 10 digits, got '$raw'")
        }
        return digits
    }
}

/**
 * Pure Kotlin/JVM HTTP client for NTS 15081808 (`POST /status` and `POST /validate`) using JDK 21 HttpClient.
 * Enforces TLS 1.3 for external hosts, requires non-blank data.go.kr service key, and NEVER logs `p_nm`.
 */
class HttpNtsStatusClient(
    private val serviceKey: String,
    private val baseUrl: String = "https://api.odcloud.kr",
    private val allowLoopbackHttpForTest: Boolean = false,
    private val timeout: Duration = Duration.ofSeconds(10),
) : NtsStatusClient {
    override val mode: String = "HTTP_NTS_15081808"
    private val auditLogs = CopyOnWriteArrayList<NtsAuditLogEntry>()

    init {
        if (serviceKey.isBlank()) {
            throw DarkPackError(
                "ERR_NTS_SERVICE_KEY_NOT_CONFIGURED",
                "data.go.kr NTS 15081808 service key is blank; stay on OfflineStubNtsStatusClient until key is minted",
            )
        }
        val uri = URI.create(baseUrl)
        val host = uri.host?.lowercase().orEmpty()
        val isLoopback = host == "127.0.0.1" || host == "localhost"
        if (uri.scheme.lowercase() != "https" && !(allowLoopbackHttpForTest && isLoopback)) {
            throw DarkPackError("ERR_TLS_REQUIRED", "Non-HTTPS NTS endpoint forbidden: '$baseUrl'")
        }
        if (host != "api.odcloud.kr" && !(allowLoopbackHttpForTest && isLoopback)) {
            throw DarkPackError("ERR_NTS_HOST_FORBIDDEN", "Only official api.odcloud.kr host permitted, got '$host'")
        }
    }

    companion object {
        // Official NTS 15081808 (data.go.kr) maximum items per HTTP request.
        const val MAX_BATCH_SIZE = 100
    }

    private val httpClient: HttpClient = HttpClient.newBuilder()
        .connectTimeout(timeout)
        .sslParameters(SSLParameters().apply { protocols = arrayOf("TLSv1.3") })
        .build()

    override fun checkBusinessStatus(bizRegNumbers: List<String>, asOfDate: LocalDate): List<NtsBusinessStatusRecord> {
        val cleaned = bizRegNumbers.map { raw ->
            val digits = raw.replace("-", "").trim()
            if (!Regex("""^\d{10}$""").matches(digits)) {
                throw DarkPackError("ERR_NTS_INVALID_BIZ_REG_NO", "NTS b_no must be 10 digits, got '$raw'")
            }
            digits
        }
        if (cleaned.isEmpty()) return emptyList()
        val results = mutableListOf<NtsBusinessStatusRecord>()
        val encodedKey = URLEncoder.encode(serviceKey, StandardCharsets.UTF_8)
        val endpoint = "/api/nts-businessman/v1/status"
        for (chunk in cleaned.chunked(MAX_BATCH_SIZE)) {
            val bodyJson = DarkCanonicalJson.serialize(mapOf("b_no" to chunk))
            val req = HttpRequest.newBuilder()
                .uri(URI.create("${baseUrl.trimEnd('/')}$endpoint?serviceKey=$encodedKey"))
                .timeout(timeout)
                .header("Content-Type", "application/json; charset=UTF-8")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(bodyJson, StandardCharsets.UTF_8))
                .build()

            val resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
            auditLogs.add(
                NtsAuditLogEntry(
                    endpointPath = endpoint,
                    mode = mode,
                    httpStatus = resp.statusCode(),
                    batchSize = chunk.size,
                    maskedBizRegNos = chunk.map { NtsValidateRequest.maskBizRegNo(it) },
                    checkedOn = asOfDate,
                ),
            )
            if (resp.statusCode() !in 200..299) {
                throw DarkPackError("ERR_NTS_HTTP_STATUS", "NTS /status returned HTTP ${resp.statusCode()}")
            }
            val root = DarkCanonicalJson.mapper.readTree(resp.body())
            val dataNode = root.path("data")
            if (!dataNode.isArray) {
                throw DarkPackError("ERR_NTS_INVALID_RESPONSE", "NTS /status response missing data[] array")
            }
            for (item in dataNode) {
                val endDt = item.path("end_dt").asText("").trim().ifEmpty { null }
                results.add(
                    NtsBusinessStatusRecord(
                        bizRegNo = item.path("b_no").asText("").trim(),
                        statusCode = NtsBusinessStatusCode.fromApiCode(item.path("b_stt_cd").asText("")),
                        statusLabelKo = DarkCanonicalJson.normalizeNfc(item.path("b_stt").asText("")),
                        taxTypeCode = item.path("tax_type_cd").asText("").trim(),
                        closedDateYyyyMmDd = endDt,
                        checkedOn = asOfDate,
                    ),
                )
            }
        }
        return results
    }

    override fun validateBusinessRegistration(
        requests: List<NtsValidateRequest>,
        asOfDate: LocalDate,
    ): List<NtsValidationRecord> {
        if (requests.isEmpty()) return emptyList()
        val results = mutableListOf<NtsValidationRecord>()
        val encodedKey = URLEncoder.encode(serviceKey, StandardCharsets.UTF_8)
        val endpoint = "/api/nts-businessman/v1/validate"
        for (chunk in requests.chunked(MAX_BATCH_SIZE)) {
            val payload = mapOf(
                "businesses" to chunk.map { r ->
                    linkedMapOf(
                        "b_no" to r.bNo,
                        "start_dt" to r.startDt,
                        "p_nm" to r.pNm,
                    )
                },
            )
            val bodyJson = DarkCanonicalJson.serialize(payload)
            val req = HttpRequest.newBuilder()
                .uri(URI.create("${baseUrl.trimEnd('/')}$endpoint?serviceKey=$encodedKey"))
                .timeout(timeout)
                .header("Content-Type", "application/json; charset=UTF-8")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(bodyJson, StandardCharsets.UTF_8))
                .build()

            val resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
            // Privacy fence: record ONLY masked b_no + metadata; NEVER log p_nm.
            auditLogs.add(
                NtsAuditLogEntry(
                    endpointPath = endpoint,
                    mode = mode,
                    httpStatus = resp.statusCode(),
                    batchSize = chunk.size,
                    maskedBizRegNos = chunk.map { NtsValidateRequest.maskBizRegNo(it.bNo) },
                    checkedOn = asOfDate,
                ),
            )
            if (resp.statusCode() !in 200..299) {
                throw DarkPackError("ERR_NTS_HTTP_STATUS", "NTS /validate returned HTTP ${resp.statusCode()}")
            }
            val root = DarkCanonicalJson.mapper.readTree(resp.body())
            val dataNode = root.path("data")
            if (!dataNode.isArray) {
                throw DarkPackError("ERR_NTS_INVALID_RESPONSE", "NTS /validate response missing data[] array")
            }
            for (item in dataNode) {
                val validCode = item.path("valid").asText("").trim()
                val statusCode = NtsBusinessStatusCode.fromApiCode(item.path("status").path("b_stt_cd").asText(""))
                results.add(
                    NtsValidationRecord(
                        bizRegNo = item.path("b_no").asText("").trim(),
                        valid = validCode == "01",
                        validCode = validCode,
                        statusCode = statusCode,
                        checkedOn = asOfDate,
                    ),
                )
            }
        }
        return results
    }

    override fun auditLogSnapshot(): List<NtsAuditLogEntry> = auditLogs.toList()
}
