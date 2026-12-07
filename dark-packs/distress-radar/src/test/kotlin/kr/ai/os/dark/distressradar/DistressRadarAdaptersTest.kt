package kr.ai.os.dark.distressradar

import com.sun.net.httpserver.HttpServer
import kr.ai.os.dark.wall.DarkPackError
import org.testng.annotations.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.fail
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.time.LocalDate

class DistressRadarAdaptersTest {
    @Test
    fun testOpenDartApiJsonParserEnforcesPitAndRejectsFloats() {
        val asOf = LocalDate.of(2026, 4, 1)
        val apiJson = """
            {
              "status": "000",
              "list": [
                {
                  "corp_code": "00112233",
                  "corp_name": "합성전자주식회사",
                  "bsns_year": "2025",
                  "rcept_no": "20260330000111",
                  "rcept_dt": "20260330",
                  "operating_profit_minor": -250000000,
                  "paid_in_capital_minor": 500000000,
                  "total_equity_minor": 100000000,
                  "audit_opinion": "의견거절"
                },
                {
                  "corp_code": "00112233",
                  "corp_name": "합성전자주식회사",
                  "bsns_year": "2026",
                  "rcept_no": "20260515000999",
                  "rcept_dt": "20260515",
                  "operating_profit_minor": -999000000
                }
              ]
            }
        """.trimIndent()

        val parsed = OpenDartPitAdapter.parseApiReceiptJson(apiJson, asOf)
        assertEquals(parsed.admittedFacts.size, 1)
        assertEquals(parsed.excludedFutureLookaheadCount, 1)
        assertEquals(parsed.studyPosture, OpenDartPitAdapter.CLEAN_ROOM_STUDY_POSTURE)
        assertEquals(parsed.admittedFacts.single().auditOpinion, OpenDartAuditOpinion.DISCLAIMER)
        assertTrue(parsed.admittedFacts.single().hasGoingConcernUncertainty)

        val floatJson = """{"status":"000","list":[{"corp_code":"00112233","bsns_year":"2025","rcept_dt":"20260330","operating_profit_minor":123.45}]}"""
        try {
            OpenDartPitAdapter.parseApiReceiptJson(floatJson, asOf)
            fail("Expected ERR_FLOAT_FORBIDDEN on OpenDART float JSON")
        } catch (e: DarkPackError) {
            assertEquals(e.code, "ERR_FLOAT_FORBIDDEN")
        }
    }

    @Test
    fun testSeoulBankruptcyCourtRestrictsToCorporateBoards41_47_172AndBlocksCaptcha() {
        for (gubun in listOf(41, 47, 172)) {
            val uri = SeoulBankruptcyCourtAdapter.buildCorporateBoardUrl(gubun = gubun, pageIndex = 1)
            assertEquals(uri.host, "slb.scourt.go.kr")
            assertTrue(uri.rawQuery.contains("gubun=$gubun"))
        }

        // Individual boards (e.g. gubun=42/48) MUST be rejected
        for (badGubun in listOf(42, 48, 99)) {
            try {
                SeoulBankruptcyCourtAdapter.buildCorporateBoardUrl(gubun = badGubun)
                fail("Expected ERR_SCOURT_NON_CORPORATE_BOARD_FORBIDDEN for gubun=$badGubun")
            } catch (e: DarkPackError) {
                assertEquals(e.code, "ERR_SCOURT_NON_CORPORATE_BOARD_FORBIDDEN")
            }
        }

        // CAPTCHA / individual case lookup markup MUST be rejected fail-closed
        val captchaHtml = """<html><body><form id="captchaForm">자동입력방지 문자 입력</form></body></html>"""
        try {
            SeoulBankruptcyCourtAdapter.parseCorporateNoticeBoardHtml(captchaHtml, gubun = 41, asOfDate = LocalDate.of(2026, 12, 7))
            fail("Expected ERR_SCOURT_CAPTCHA_OR_INDIVIDUAL_LOOKUP_FORBIDDEN")
        } catch (e: DarkPackError) {
            assertEquals(e.code, "ERR_SCOURT_CAPTCHA_OR_INDIVIDUAL_LOOKUP_FORBIDDEN")
        }
    }

    @Test
    fun testNts15081808WireReplayAndZeroRepNameLoggingAndBlankKeyRefusal() {
        // 1. Blank service key MUST fail closed (reminds caller to use OfflineStubNtsStatusClient until key is minted)
        try {
            HttpNtsStatusClient(serviceKey = "   ")
            fail("Expected ERR_NTS_SERVICE_KEY_NOT_CONFIGURED")
        } catch (e: DarkPackError) {
            assertEquals(e.code, "ERR_NTS_SERVICE_KEY_NOT_CONFIGURED")
        }

        // 2. NtsValidateRequest.toString() MUST redact p_nm
        val secretRepName = "홍길동대표이사"
        val validateReq = NtsValidateRequest(bNo = "1234567890", startDt = "20200115", pNm = secretRepName)
        assertFalse(validateReq.toString().contains(secretRepName), "p_nm MUST NEVER appear in toString()")
        assertTrue(validateReq.toString().contains("[REDACTED_P_NM]"))

        // 3. Real loopback HTTP wire-replay test for POST /status & POST /validate
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        var observedStatusBody = ""
        var observedValidateBody = ""
        server.createContext("/api/nts-businessman/v1/status") { ex ->
            observedStatusBody = ex.requestBody.readBytes().toString(StandardCharsets.UTF_8)
            val resp = """
                {
                  "status_code": "OK",
                  "data": [
                    {"b_no": "1234567890", "b_stt": "폐업자", "b_stt_cd": "03", "tax_type_cd": "01", "end_dt": "20261130"}
                  ]
                }
            """.trimIndent().toByteArray(StandardCharsets.UTF_8)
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

            val statuses = client.checkBusinessStatus(listOf("123-45-67890"), asOf)
            assertEquals(statuses.size, 1)
            assertEquals(statuses.single().statusCode, NtsBusinessStatusCode.CLOSED)
            assertEquals(statuses.single().closedDateYyyyMmDd, "20261130")
            assertTrue(observedStatusBody.contains("1234567890"))

            val validations = client.validateBusinessRegistration(listOf(validateReq), asOf)
            assertEquals(validations.size, 1)
            assertTrue(validations.single().valid)
            assertTrue(observedValidateBody.contains("\"p_nm\""))

            val logs = client.auditLogSnapshot()
            assertEquals(logs.size, 2)
            assertFalse(logs.toString().contains(secretRepName), "p_nm MUST NEVER leak into NTS audit logs")
        } finally {
            server.stop(0)
        }
    }
}
