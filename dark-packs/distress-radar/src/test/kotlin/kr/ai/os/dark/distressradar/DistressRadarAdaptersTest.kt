package kr.ai.os.dark.distressradar

import com.sun.net.httpserver.HttpServer
import kr.ai.os.dark.wall.DarkCanonicalJson
import kr.ai.os.dark.wall.DarkPackError
import org.testng.annotations.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.fail
import java.net.InetSocketAddress
import java.net.URI
import java.nio.charset.StandardCharsets
import java.time.LocalDate
import java.util.concurrent.atomic.AtomicInteger

class DistressRadarAdaptersTest {
    @Test
    fun testOpenDartApiJsonParserEnforcesPitRejectsFloatsStringFloatsMalformedDatesAndMapsNonUnqualified() {
        val asOf = LocalDate.of(2026, 4, 1)
        val apiJson = """
            {
              "status": "000",
              "list": [
                {
                  "corp_code": "00112233",
                  "corp_name": "합성전자주식회사",
                  "bsns_year": "2025",
                  "fs_div": "CFS",
                  "rcept_no": "20260330000111",
                  "rcept_dt": "20260330",
                  "operating_profit_minor": -250000000,
                  "paid_in_capital_minor": 500000000,
                  "total_equity_minor": 100000000,
                  "audit_opinion": "비적정"
                },
                {
                  "corp_code": "00112233",
                  "corp_name": "합성전자주식회사",
                  "bsns_year": "2026",
                  "fs_div": "CFS",
                  "rcept_no": "20260515000999",
                  "rcept_dt": "20260515",
                  "operating_profit_minor": -999000000
                }
              ]
            }
        """.trimIndent()

        val parsed = OpenDartPitAdapter.parseApiReceiptJson(apiJson, asOf)
        assertEquals(1, parsed.admittedFacts.size)
        assertEquals(1, parsed.excludedFutureLookaheadCount)
        assertEquals(OpenDartPitAdapter.CLEAN_ROOM_STUDY_POSTURE, parsed.studyPosture)
        assertEquals(OpenDartAuditOpinion.NON_UNQUALIFIED, parsed.admittedFacts.single().auditOpinion, "비적정 MUST NOT map to UNQUALIFIED")
        assertTrue(parsed.admittedFacts.single().hasGoingConcernUncertainty)

        // Numeric JSON float -> ERR_FLOAT_FORBIDDEN
        val floatJson = """{"status":"000","list":[{"corp_code":"00112233","bsns_year":"2025","rcept_dt":"20260330","operating_profit_minor":123.45}]}"""
        try {
            OpenDartPitAdapter.parseApiReceiptJson(floatJson, asOf)
            fail("Expected ERR_FLOAT_FORBIDDEN on numeric float JSON")
        } catch (e: DarkPackError) {
            assertEquals("ERR_FLOAT_FORBIDDEN", e.code)
        }

        // String JSON float -> ERR_FLOAT_FORBIDDEN (NEVER silently coerced to 0L!)
        val stringFloatJson = """{"status":"000","list":[{"corp_code":"00112233","bsns_year":"2025","rcept_dt":"20260330","operating_profit_minor":"-500.50"}]}"""
        try {
            OpenDartPitAdapter.parseApiReceiptJson(stringFloatJson, asOf)
            fail("Expected ERR_FLOAT_FORBIDDEN on string float JSON")
        } catch (e: DarkPackError) {
            assertEquals("ERR_FLOAT_FORBIDDEN", e.code)
        }

        // Malformed string amount -> ERR_OPENDART_INVALID_AMOUNT (NEVER silently 0L!)
        val badAmountJson = """{"status":"000","list":[{"corp_code":"00112233","bsns_year":"2025","rcept_dt":"20260330","operating_profit_minor":"abc"}]}"""
        try {
            OpenDartPitAdapter.parseApiReceiptJson(badAmountJson, asOf)
            fail("Expected ERR_OPENDART_INVALID_AMOUNT on malformed string amount")
        } catch (e: DarkPackError) {
            assertEquals("ERR_OPENDART_INVALID_AMOUNT", e.code)
        }

        // Malformed rcept_dt -> ERR_OPENDART_INVALID_RCEPT_DT
        val badDateJson = """{"status":"000","list":[{"corp_code":"00112233","bsns_year":"2025","rcept_dt":"2026-99-99","operating_profit_minor":-10}]}"""
        try {
            OpenDartPitAdapter.parseApiReceiptJson(badDateJson, asOf)
            fail("Expected ERR_OPENDART_INVALID_RCEPT_DT on malformed date")
        } catch (e: DarkPackError) {
            assertEquals("ERR_OPENDART_INVALID_RCEPT_DT", e.code)
        }
    }

    @Test
    fun testSeoulBankruptcyCourtRestrictsToHttpsCorporateBoards41_47_172BlocksDuplicateGubunAndCaptcha() {
        for (gubun in listOf(41, 47, 172)) {
            val uri = SeoulBankruptcyCourtAdapter.buildCorporateBoardUrl(gubun = gubun, pageIndex = 1)
            assertEquals("https", uri.scheme)
            assertEquals("slb.scourt.go.kr", uri.host)
            assertTrue(uri.rawQuery.contains("gubun=$gubun"))
        }

        // Plain HTTP on slb.scourt.go.kr MUST be rejected
        try {
            SeoulBankruptcyCourtAdapter.validateBoardUri(URI.create("http://slb.scourt.go.kr/dcboard/new/DcNewsListAction.work?gubun=41"))
            fail("Expected ERR_TLS_REQUIRED for plain http://slb.scourt.go.kr")
        } catch (e: DarkPackError) {
            assertEquals("ERR_TLS_REQUIRED", e.code)
        }

        // Duplicate/polluted gubun query parameters (?gubun=41&gubun=42) MUST be rejected
        try {
            SeoulBankruptcyCourtAdapter.validateBoardUri(URI.create("https://slb.scourt.go.kr/dcboard/new/DcNewsListAction.work?gubun=41&gubun=42"))
            fail("Expected ERR_SCOURT_DUPLICATE_GUBUN for polluted query")
        } catch (e: DarkPackError) {
            assertEquals("ERR_SCOURT_DUPLICATE_GUBUN", e.code)
        }

        // Individual boards (e.g. gubun=42/48) MUST be rejected
        for (badGubun in listOf(42, 48, 99)) {
            try {
                SeoulBankruptcyCourtAdapter.buildCorporateBoardUrl(gubun = badGubun)
                fail("Expected ERR_SCOURT_NON_CORPORATE_BOARD_FORBIDDEN for gubun=$badGubun")
            } catch (e: DarkPackError) {
                assertEquals("ERR_SCOURT_NON_CORPORATE_BOARD_FORBIDDEN", e.code)
            }
        }

        // Arbitrary path on slb.scourt.go.kr MUST be rejected fail-closed
        try {
            SeoulBankruptcyCourtAdapter.validateBoardUri(URI.create("https://slb.scourt.go.kr/dcboard/new/OtherAction.work?gubun=41"))
            fail("Expected ERR_SCOURT_PATH_FORBIDDEN for arbitrary path")
        } catch (e: DarkPackError) {
            assertEquals("ERR_SCOURT_PATH_FORBIDDEN", e.code)
        }

        // Percent-encoded forbidden tokens in query MUST be decoded and rejected
        for (encodedUrl in listOf(
            "https://slb.scourt.go.kr/dcboard/new/DcNewsListAction.work?gubun=41&q=%63%61%70%74%63%68%61",
            "https://slb.scourt.go.kr/dcboard/new/DcNewsListAction.work?gubun=41&q=%EC%82%AC%EA%B1%B4%EA%B2%80%EC%83%89",
        )) {
            try {
                SeoulBankruptcyCourtAdapter.validateBoardUri(URI.create(encodedUrl))
                fail("Expected ERR_SCOURT_CAPTCHA_OR_INDIVIDUAL_LOOKUP_FORBIDDEN for percent-encoded URI: $encodedUrl")
            } catch (e: DarkPackError) {
                assertEquals("ERR_SCOURT_CAPTCHA_OR_INDIVIDUAL_LOOKUP_FORBIDDEN", e.code)
            }
        }

        // CAPTCHA / individual case lookup markup MUST be rejected fail-closed
        val captchaHtml = """<html><body><form id="captchaForm">자동입력방지 문자 입력</form></body></html>"""
        try {
            SeoulBankruptcyCourtAdapter.parseCorporateNoticeBoardHtml(captchaHtml, gubun = 41, asOfDate = LocalDate.of(2026, 12, 7))
            fail("Expected ERR_SCOURT_CAPTCHA_OR_INDIVIDUAL_LOOKUP_FORBIDDEN")
        } catch (e: DarkPackError) {
            assertEquals("ERR_SCOURT_CAPTCHA_OR_INDIVIDUAL_LOOKUP_FORBIDDEN", e.code)
        }
    }

    @Test
    fun testNts15081808WireReplayChunkingZeroRepNameLoggingAndBlankKeyRefusal() {
        // 1. Blank service key MUST fail closed
        try {
            HttpNtsStatusClient(serviceKey = "   ")
            fail("Expected ERR_NTS_SERVICE_KEY_NOT_CONFIGURED")
        } catch (e: DarkPackError) {
            assertEquals("ERR_NTS_SERVICE_KEY_NOT_CONFIGURED", e.code)
        }

        // 2. NtsValidateRequest.toString() MUST redact p_nm
        val secretRepName = "홍길동대표이사"
        val validateReq = NtsValidateRequest(bNo = "1234567890", startDt = "20200115", pNm = secretRepName)
        assertFalse(validateReq.toString().contains(secretRepName), "p_nm MUST NEVER appear in toString()")
        assertTrue(validateReq.toString().contains("[REDACTED_P_NM]"))

        // 3. Real loopback HTTP wire-replay test for POST /status (including >100 chunking) & POST /validate
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val statusCallCount = AtomicInteger(0)
        var observedValidateBody = ""
        server.createContext("/api/nts-businessman/v1/status") { ex ->
            statusCallCount.incrementAndGet()
            val reqBody = ex.requestBody.readBytes().toString(StandardCharsets.UTF_8)
            val bNos = DarkCanonicalJson.mapper.readTree(reqBody).path("b_no").map { it.asText() }
            assertTrue(bNos.size <= HttpNtsStatusClient.MAX_BATCH_SIZE, "NTS chunk must never exceed 100 items")
            val dataItems = bNos.joinToString(",") { bNo ->
                if (bNo == "1234567890") {
                    """{"b_no":"$bNo","b_stt":"폐업자","b_stt_cd":"03","tax_type_cd":"01","end_dt":"20261130"}"""
                } else {
                    """{"b_no":"$bNo","b_stt":"계속사업자","b_stt_cd":"01","tax_type_cd":"01","end_dt":""}"""
                }
            }
            val resp = """{"status_code":"OK","data":[$dataItems]}""".toByteArray(StandardCharsets.UTF_8)
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(200, resp.size.toLong())
            ex.responseBody.use { it.write(resp) }
        }
        server.createContext("/api/nts-businessman/v1/validate") { ex ->
            observedValidateBody = ex.requestBody.readBytes().toString(StandardCharsets.UTF_8)
            val resp = """
                {
                  "status_code": "OK",
                  "data": [
                    {"b_no": "1234567890", "valid": "01", "status": {"b_stt_cd": "01"}}
                  ]
                }
            """.trimIndent().toByteArray(StandardCharsets.UTF_8)
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(200, resp.size.toLong())
            ex.responseBody.use { it.write(resp) }
        }
        server.start()
        try {
            val port = server.address.port
            val client = HttpNtsStatusClient(
                serviceKey = "TEST_SYNTH_KEY_ONLY",
                baseUrl = "http://127.0.0.1:$port",
                allowLoopbackHttpForTest = true,
            )
            val asOf = LocalDate.of(2026, 12, 7)

            // 105 items MUST be chunked into 2 HTTP calls (100 + 5) per NTS 15081808 spec
            val batch105 = listOf("123-45-67890") + (1..104).map { String.format("200000%04d", it) }
            val statuses = client.checkBusinessStatus(batch105, asOf)
            assertEquals(105, statuses.size)
            assertEquals(2, statusCallCount.get(), "105 bizRegNos MUST be chunked into 2 HTTP calls of <=100")
            assertEquals(NtsBusinessStatusCode.CLOSED, statuses.first().statusCode)
            assertEquals("20261130", statuses.first().closedDateYyyyMmDd)

            val validations = client.validateBusinessRegistration(listOf(validateReq), asOf)
            assertEquals(1, validations.size)
            assertTrue(validations.single().valid)
            assertTrue(observedValidateBody.contains("\"p_nm\""))

            val logs = client.auditLogSnapshot()
            assertEquals(3, logs.size)
            assertFalse(logs.toString().contains(secretRepName), "p_nm MUST NEVER leak into NTS audit logs")
        } finally {
            server.stop(0)
        }
    }
}
