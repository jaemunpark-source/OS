package kr.ai.os.dark.distressradar

import kr.ai.os.dark.wall.DarkCanonicalJson
import kr.ai.os.dark.wall.DarkEntityId
import kr.ai.os.dark.wall.DarkLeafActivationState
import kr.ai.os.dark.wall.DarkLeafRuntimePolicy
import kr.ai.os.dark.wall.DarkPackError
import kr.ai.os.dark.wall.DarkPgConfig
import kr.ai.os.dark.wall.DarkWallDatabase
import kr.ai.os.dark.wall.DarkWallPgTestSandbox
import org.testng.annotations.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.fail
import java.nio.charset.Charset
import java.time.LocalDate

class DistressRadarEngineTest {
    private val entityId = DarkEntityId("ENT_SYNTH_MFG_01")
    private val cp949 = Charset.forName("x-windows-949")

    private fun shadowPolicy() = DarkLeafRuntimePolicy(
        leafId = DistressRadarEngine.LEAF_ID,
        activationState = DarkLeafActivationState.SHADOW_CLEAN_ROOM_EVAL,
    )

    @Test
    fun testPointInTimeRceptDtBlocksFutureLookaheadAndEmitsExactFactualFlagsOnReceiptDate() {
        // Multi-year synthetic OpenDART CP949 TSV including downstream pre-tax row (법인세비용차감전계속영업이익)
        // which MUST NOT overwrite 영업이익!
        val tsvText = listOf(
            "고유번호\t회사명\t사업연도\t재무제표종류\t접수번호\t접수일자\t항목명\t당기\t감사의견\t강조사항",
            "00999001\t주식회사 합성정밀부품\t2024\tCFS\t20250328000101\t20250328\t영업이익\t-500,000,000\t적정\t",
            "00999001\t주식회사 합성정밀부품\t2024\tCFS\t20250328000101\t20250328\t법인세비용차감전계속영업이익\t900,000,000\t적정\t",
            "00999001\t주식회사 합성정밀부품\t2024\tCFS\t20250328000101\t20250328\t자본금\t1,000,000,000\t적정\t",
            "00999001\t주식회사 합성정밀부품\t2024\tCFS\t20250328000101\t20250328\t자본총계\t1,200,000,000\t적정\t",
            "00999001\t주식회사 합성정밀부품\t2025\tCFS\t20260331000202\t20260331\t영업이익\t-800,000,000\t적정\t계속기업 관련 중요한 불확실성",
            "00999001\t주식회사 합성정밀부품\t2025\tCFS\t20260331000202\t20260331\t계속영업이익\t300,000,000\t적정\t",
            "00999001\t주식회사 합성정밀부품\t2025\tCFS\t20260331000202\t20260331\t자본금\t1,000,000,000\t적정\t",
            "00999001\t주식회사 합성정밀부품\t2025\tCFS\t20260331000202\t20260331\t자본총계\t400,000,000\t적정\t",
        ).joinToString("\n")
        val cp949Bytes = tsvText.toByteArray(cp949)

        val target = CounterpartyRadarTarget(
            entityId = entityId,
            partyId = "PARTY_SYNTH_SUPP_01",
            canonicalName = "주식회사 합성정밀부품",
            bizRegNo = "1234567890",
            dartCorpCode = "00999001",
        )
        val ntsStub = OfflineStubNtsStatusClient(
            statusFixtures = mapOf(
                "1234567890" to NtsBusinessStatusRecord(
                    bizRegNo = "1234567890",
                    statusCode = NtsBusinessStatusCode.SUSPENDED,
                    statusLabelKo = "휴업자",
                    taxTypeCode = "01",
                    closedDateYyyyMmDd = null,
                    checkedOn = LocalDate.of(2026, 3, 15),
                ),
            ),
        )
        val engine = DistressRadarEngine(runtimePolicy = shadowPolicy(), ntsStatusClient = ntsStub)

        // 1. Evaluate on 2026-03-15 (BEFORE 2026-03-31 rcept_dt): ZERO future look-ahead!
        val beforeDate = LocalDate.of(2026, 3, 15)
        val pitBefore = OpenDartPitAdapter.parseBulkCp949Tsv(cp949Bytes, beforeDate)
        assertEquals(4, pitBefore.excludedFutureLookaheadCount, "All 4 FY2025 rows with rcept_dt=2026-03-31 MUST be blocked on 2026-03-15")
        assertEquals(LocalDate.of(2025, 3, 28), pitBefore.maxAdmittedRceptDt)
        assertEquals(-500_000_000L, pitBefore.admittedFacts.single().operatingProfitMinor, "법인세비용차감전계속영업이익 MUST NOT overwrite 영업이익")

        val alertsBefore = engine.evaluateSingleTenantCounterparties(
            enclaveEntityId = entityId,
            targets = listOf(target),
            openDartResult = pitBefore,
            lawStamp = DistressRadarEngine.defaultCreditInfoLawStamp(beforeDate),
        )
        val pktBefore = alertsBefore.single()
        val codesBefore = pktBefore.flags.map { it.code }.toSet()
        assertFalse(FactualDistressFlagCode.CONSECUTIVE_OPERATING_LOSS_2Y in codesBefore, "Future FY2025 loss MUST NOT leak")
        assertFalse(FactualDistressFlagCode.CAPITAL_IMPAIRMENT_PCT_BPS in codesBefore, "Future FY2025 impairment MUST NOT leak")
        assertFalse(FactualDistressFlagCode.GOING_CONCERN_AUDIT_NOTE in codesBefore, "Future FY2025 going concern MUST NOT leak")
        assertTrue(FactualDistressFlagCode.NTS_CLOSURE_OR_SUSPENSION in codesBefore)

        // 2. Evaluate on 2026-03-31 (ON rcept_dt) + Seoul Bankruptcy Court corporate board gubun=41 notice
        val onReceiptDate = LocalDate.of(2026, 3, 31)
        val pitOn = OpenDartPitAdapter.parseBulkCp949Tsv(cp949Bytes, onReceiptDate)
        assertEquals(0, pitOn.excludedFutureLookaheadCount)
        assertEquals(onReceiptDate, pitOn.maxAdmittedRceptDt)

        val courtHtml = """
            <table>
              <tr><td>1</td><td>2026회합100777</td><td>(주)합성정밀부품</td><td>회생절차개시결정</td><td>2026.03.30</td></tr>
              <tr><td>2</td><td>2026회합100999</td><td>(주)미래공고법인</td><td>파산선고</td><td>2026.04.05</td></tr>
            </table>
        """.trimIndent()
        val courtParsed = SeoulBankruptcyCourtAdapter.parseCorporateNoticeBoardHtml(courtHtml, gubun = 41, asOfDate = onReceiptDate)
        assertEquals(1, courtParsed.excludedFutureLookaheadCount)

        val alertsOn = engine.evaluateSingleTenantCounterparties(
            enclaveEntityId = entityId,
            targets = listOf(target),
            openDartResult = pitOn,
            scourtResult = courtParsed,
            lawStamp = DistressRadarEngine.defaultCreditInfoLawStamp(onReceiptDate),
        )
        val pktOn = alertsOn.single()
        val codesOn = pktOn.flags.map { it.code }.toSet()
        assertEquals(
            setOf(
                FactualDistressFlagCode.CONSECUTIVE_OPERATING_LOSS_2Y,
                FactualDistressFlagCode.CAPITAL_IMPAIRMENT_PCT_BPS,
                FactualDistressFlagCode.GOING_CONCERN_AUDIT_NOTE,
                FactualDistressFlagCode.REHABILITATION_COMMENCEMENT_NOTICE,
                FactualDistressFlagCode.NTS_CLOSURE_OR_SUSPENSION,
            ),
            codesOn,
        )
        val impairmentFlag = pktOn.flags.single { it.code == FactualDistressFlagCode.CAPITAL_IMPAIRMENT_PCT_BPS }
        assertEquals(6_000L, impairmentFlag.metricValueMinor)

        // Canonical SHA-256 parity against exact serialized toCanonicalMap()
        val expectedSha = DarkCanonicalJson.sha256Tagged(DarkCanonicalJson.serialize(pktOn.toCanonicalMap()))
        assertEquals(expectedSha, pktOn.canonicalAlertSha256)

        // HARD LEGAL FENCE ASSERTION (신용정보법 §§2, 6): ZERO credit_score / credit_rating / grade / PD in serialized JSON!
        val jsonOut = DarkCanonicalJson.serialize(pktOn.toCanonicalMap()).lowercase()
        for (forbidden in listOf("credit_score", "credit_rating", "credit_grade", "\"grade\"", "\"rating\"", "default_probability", "pd_bps", "pooled_score")) {
            assertFalse(jsonOut.contains(forbidden), "Serialized distress alert MUST NEVER contain forbidden field '$forbidden'")
        }
    }

    @Test
    fun testRecoveryClearsTrailingFlagsPartialAmendmentMergesAndCfsPreferredOverOfs() {
        val engine = DistressRadarEngine(runtimePolicy = shadowPolicy())
        val asOf = LocalDate.of(2026, 6, 1)
        val lawStamp = DistressRadarEngine.defaultCreditInfoLawStamp(asOf)

        // 1. Historical FY22-23 losses + going-concern note, then FY24-25 recovery to profit + clean UNQUALIFIED audit -> flags CLEAR!
        val recoveredFacts = listOf(
            OpenDartFilingFact("00777001", "회복기업", 2022, "CFS", "20230330001", LocalDate.of(2023, 3, 30), -100L, 1000L, 1200L, OpenDartAuditOpinion.ADVERSE, true, "OPENDART_API_JSON"),
            OpenDartFilingFact("00777001", "회복기업", 2023, "CFS", "20240330001", LocalDate.of(2024, 3, 30), -200L, 1000L, 1100L, OpenDartAuditOpinion.UNQUALIFIED, true, "OPENDART_API_JSON"),
            OpenDartFilingFact("00777001", "회복기업", 2024, "CFS", "20250330001", LocalDate.of(2025, 3, 30), 300L, 1000L, 1500L, OpenDartAuditOpinion.UNQUALIFIED, false, "OPENDART_API_JSON"),
            OpenDartFilingFact("00777001", "회복기업", 2025, "CFS", "20260330001", LocalDate.of(2026, 3, 30), 500L, 1000L, 2000L, OpenDartAuditOpinion.UNQUALIFIED, false, "OPENDART_API_JSON"),
        )
        val recoveredTarget = CounterpartyRadarTarget(entityId, "P_RECOVER", "회복기업", dartCorpCode = "00777001")
        val recoveredPkt = engine.evaluateSingleTenantCounterparties(
            entityId,
            listOf(recoveredTarget),
            openDartResult = OpenDartPitParseResult(recoveredFacts, 0, LocalDate.of(2026, 3, 30)),
            lawStamp = lawStamp,
        ).single()
        assertTrue(recoveredPkt.flags.isEmpty(), "Recovered company MUST have 0 stale distress flags, got ${recoveredPkt.flags}")

        // 2. Non-consecutive losses (2023 loss / 2024 profit / 2025 loss) + paidInCapital==0 + equity>=paidInCapital -> NO flags
        val nonConsecFacts = listOf(
            OpenDartFilingFact("00777002", "교차손익기업", 2023, "OFS", "20240330001", LocalDate.of(2024, 3, 30), -100L, 0L, 0L, OpenDartAuditOpinion.UNQUALIFIED, false, "OPENDART_API_JSON"),
            OpenDartFilingFact("00777002", "교차손익기업", 2024, "OFS", "20250330001", LocalDate.of(2025, 3, 30), 250L, 0L, 0L, OpenDartAuditOpinion.UNQUALIFIED, false, "OPENDART_API_JSON"),
            OpenDartFilingFact("00777002", "교차손익기업", 2025, "OFS", "20260330001", LocalDate.of(2026, 3, 30), -50L, 0L, 500L, OpenDartAuditOpinion.UNQUALIFIED, false, "OPENDART_API_JSON"),
        )
        val nonConsecTarget = CounterpartyRadarTarget(entityId, "P_NONCONSEC", "교차손익기업", dartCorpCode = "00777002")
        val nonConsecPkt = engine.evaluateSingleTenantCounterparties(
            entityId,
            listOf(nonConsecTarget),
            openDartResult = OpenDartPitParseResult(nonConsecFacts, 0, LocalDate.of(2026, 3, 30)),
            lawStamp = lawStamp,
        ).single()
        assertTrue(nonConsecPkt.flags.isEmpty(), "Non-consecutive losses & paidInCapital==0 MUST emit 0 flags")

        // 3. Partial 정정공시 amendment (updates totalEquity only) preserves earlier operatingProfit & paidInCapital,
        //    and CFS is preferred over OFS on same fiscal year!
        val amendedFacts = listOf(
            OpenDartFilingFact("00777003", "정정공시기업", 2024, "CFS", "20250330001", LocalDate.of(2025, 3, 30), -300L, 1000L, 1000L, OpenDartAuditOpinion.UNQUALIFIED, false, "OPENDART_API_JSON"),
            // FY2025 OFS shows profit, CFS shows loss -> CFS must win!
            OpenDartFilingFact("00777003", "정정공시기업", 2025, "OFS", "20260330001", LocalDate.of(2026, 3, 30), 999L, 1000L, 2000L, OpenDartAuditOpinion.UNQUALIFIED, false, "OPENDART_API_JSON"),
            OpenDartFilingFact("00777003", "정정공시기업", 2025, "CFS", "20260330002", LocalDate.of(2026, 3, 30), -400L, 1000L, 900L, OpenDartAuditOpinion.UNQUALIFIED, false, "OPENDART_API_JSON"),
            // Partial 정정공시 on 2026-04-10 updates ONLY totalEquity (null operatingProfit & null paidInCapital) -> must preserve -400L & 1000L!
            OpenDartFilingFact("00777003", "정정공시기업", 2025, "CFS", "20260410001", LocalDate.of(2026, 4, 10), null, null, 300L, OpenDartAuditOpinion.UNKNOWN, false, "OPENDART_API_JSON"),
        )
        val amendedTarget = CounterpartyRadarTarget(entityId, "P_AMEND", "정정공시기업", dartCorpCode = "00777003")
        val amendedPkt = engine.evaluateSingleTenantCounterparties(
            entityId,
            listOf(amendedTarget),
            openDartResult = OpenDartPitParseResult(amendedFacts, 0, LocalDate.of(2026, 4, 10)),
            lawStamp = lawStamp,
        ).single()
        assertEquals(
            setOf(FactualDistressFlagCode.CONSECUTIVE_OPERATING_LOSS_2Y, FactualDistressFlagCode.CAPITAL_IMPAIRMENT_PCT_BPS),
            amendedPkt.flags.map { it.code }.toSet(),
        )
        // Amended totalEquity=300 against preserved paidInCapital=1000 -> 7000 bps (70.00%)
        assertEquals(7_000L, amendedPkt.flags.single { it.code == FactualDistressFlagCode.CAPITAL_IMPAIRMENT_PCT_BPS }.metricValueMinor)

        // 4. Empty normalized corp name "(주)" MUST NOT falsely match a blank debtor court row
        val emptyNormTarget = CounterpartyRadarTarget(entityId, "P_EMPTY_NORM", "(주)")
        val blankNotice = ScourtCorporateNotice(41, "2026회합1", "(주)", "회생절차개시결정", LocalDate.of(2026, 3, 1))
        val emptyNormPkt = engine.evaluateSingleTenantCounterparties(
            entityId,
            listOf(emptyNormTarget),
            scourtResult = ScourtParseResult(listOf(blankNotice), 0),
            lawStamp = lawStamp,
        ).single()
        assertTrue(emptyNormPkt.flags.isEmpty(), "Empty normalized corp name must never produce spurious matches")
        // 5. Same-day 정정공시 reverse-order regression: amendment rcept_no=20260331000200 (-900M) fed BEFORE
        //    original rcept_no=20260331000100 (+500M) on same date 20260331 MUST let -900M win in both TSV & JSON!
        val sameDayTsv = listOf(
            "고유번호\t회사명\t사업연도\t재무제표종류\t접수번호\t접수일자\t항목명\t당기\t감사의견\t강조사항",
            "00888001\t주식회사 당일정정기업\t2024\tCFS\t20250331000100\t20250331\t영업이익\t-100,000,000\t적정\t",
            "00888001\t주식회사 당일정정기업\t2025\tCFS\t20260331000200\t20260331\t영업이익\t-900,000,000\t적정\t",
            "00888001\t주식회사 당일정정기업\t2025\tCFS\t20260331000100\t20260331\t영업이익\t500,000,000\t적정\t",
        ).joinToString("\n").toByteArray(cp949)
        val sameDayTsvParsed = OpenDartPitAdapter.parseBulkCp949Tsv(sameDayTsv, asOf)
        val fy25TsvFacts = sameDayTsvParsed.admittedFacts.filter { it.fiscalYear == 2025 }
        assertEquals(2, fy25TsvFacts.size, "Same-day original and amendment filings MUST stay distinct facts")
        assertEquals(500_000_000L, fy25TsvFacts.single { it.rceptNo == "20260331000100" }.operatingProfitMinor)
        assertEquals(-900_000_000L, fy25TsvFacts.single { it.rceptNo == "20260331000200" }.operatingProfitMinor)
        val sameDayTarget = CounterpartyRadarTarget(entityId, "P_SAMEDAY", "주식회사 당일정정기업", dartCorpCode = "00888001")
        val sameDayTsvPkt = engine.evaluateSingleTenantCounterparties(
            entityId,
            listOf(sameDayTarget),
            openDartResult = sameDayTsvParsed,
            lawStamp = lawStamp,
        ).single()
        val tsvLossFlag = sameDayTsvPkt.flags.singleOrNull { it.code == FactualDistressFlagCode.CONSECUTIVE_OPERATING_LOSS_2Y }
        assertTrue(tsvLossFlag != null, "Amendment rcept_no=20260331000200 (-900M) MUST beat original 20260331000100 (+500M) in TSV")
        assertTrue(tsvLossFlag.evidenceRef.contains("rcept_no=20260331000200"))

        val sameDayApiJson = """
            {
              "status": "000",
              "list": [
                {"corp_code":"00888001","corp_name":"주식회사 당일정정기업","bsns_year":"2024","fs_div":"CFS","rcept_no":"20250331000100","rcept_dt":"20250331","operating_profit_minor":-100000000},
                {"corp_code":"00888001","corp_name":"주식회사 당일정정기업","bsns_year":"2025","fs_div":"CFS","rcept_no":"20260331000200","rcept_dt":"20260331","operating_profit_minor":-900000000},
                {"corp_code":"00888001","corp_name":"주식회사 당일정정기업","bsns_year":"2025","fs_div":"CFS","rcept_no":"20260331000100","rcept_dt":"20260331","operating_profit_minor":500000000}
              ]
            }
        """.trimIndent()
        val sameDayJsonParsed = OpenDartPitAdapter.parseApiReceiptJson(sameDayApiJson, asOf)
        assertEquals(2, sameDayJsonParsed.admittedFacts.count { it.fiscalYear == 2025 })
        val sameDayJsonPkt = engine.evaluateSingleTenantCounterparties(
            entityId,
            listOf(sameDayTarget),
            openDartResult = sameDayJsonParsed,
            lawStamp = lawStamp,
        ).single()
        val jsonLossFlag = sameDayJsonPkt.flags.singleOrNull { it.code == FactualDistressFlagCode.CONSECUTIVE_OPERATING_LOSS_2Y }
        assertTrue(jsonLossFlag != null, "Amendment rcept_no=20260331000200 (-900M) MUST beat original 20260331000100 (+500M) in JSON")
        assertTrue(jsonLossFlag.evidenceRef.contains("rcept_no=20260331000200"))
    }

    @Test
    fun testHardLegalFenceRejectsCreditScoreAndCrossTenantPoolingAndPersistsToDarkPacks() {
        // 1. CreditInfoActFence rejects any attempted credit_score / credit_rating / grade / camelCase / Korean / metric_name bypass
        //    AND does NOT false-positive on benign keys containing 'rating' substring like 'operating_profit'
        CreditInfoActFence.assertNoCreditScoreOrGradeFields(mapOf("operating_profit" to -100L, "operating_margin_bps" to 500L))
        for (badKey in listOf(
            "credit_score", "credit_rating", "credit_grade", "grade", "rating", "risk_rating",
            "default_probability", "pooled_score", "creditScore", "creditGrade", "defaultProbability",
            "probabilityOfDefault", "riskScore", "riskGrade", "compositeScore", "bureauScore",
            "credit-score", "신용점수", "신용등급", "신용평점", "부도확률",
        )) {
            try {
                CreditInfoActFence.assertNoCreditScoreOrGradeFields(mapOf("nested" to mapOf(badKey to 750)))
                fail("Expected ERR_CREDIT_INFO_ACT_FORBIDDEN_FIELD for '$badKey'")
            } catch (e: DarkPackError) {
                assertEquals("ERR_CREDIT_INFO_ACT_FORBIDDEN_FIELD", e.code)
            }
        }
        try {
            CreditInfoActFence.assertNoCreditScoreOrGradeFields(mapOf("factual_flags" to listOf(mapOf("metric_name" to "credit_score"))))
            fail("Expected ERR_CREDIT_INFO_ACT_FORBIDDEN_FIELD for metric_name='credit_score'")
        } catch (e: DarkPackError) {
            assertEquals("ERR_CREDIT_INFO_ACT_FORBIDDEN_FIELD", e.code)
        }
        try {
            FactualDistressFlag(
                code = FactualDistressFlagCode.NTS_CLOSURE_OR_SUSPENSION,
                sourceSystem = "NTS_15081808",
                observedDate = LocalDate.of(2026, 12, 7),
                metricName = "credit_score",
                metricValueMinor = 720L,
                evidenceRef = "test",
                factualSummaryKo = "사실조회",
            )
            fail("Expected ERR_CREDIT_INFO_ACT_FORBIDDEN_FIELD for FactualDistressFlag metricName='credit_score'")
        } catch (e: DarkPackError) {
            assertEquals("ERR_CREDIT_INFO_ACT_FORBIDDEN_FIELD", e.code)
        }
        try {
            FactualDistressFlag(
                code = FactualDistressFlagCode.NTS_CLOSURE_OR_SUSPENSION,
                sourceSystem = "NTS_15081808",
                observedDate = LocalDate.of(2026, 12, 7),
                metricName = "nts_status_code_num",
                metricValueMinor = 3L,
                evidenceRef = "test",
                factualSummaryKo = "신용등급 BBB- 판정",
            )
            fail("Expected ERR_CREDIT_INFO_ACT_FORBIDDEN_FIELD for FactualDistressFlag factualSummaryKo containing 신용등급")
        } catch (e: DarkPackError) {
            assertEquals("ERR_CREDIT_INFO_ACT_FORBIDDEN_FIELD", e.code)
        }
        try {
            FactualDistressFlag(
                code = FactualDistressFlagCode.NTS_CLOSURE_OR_SUSPENSION,
                sourceSystem = "NTS_15081808",
                observedDate = LocalDate.of(2026, 12, 7),
                metricName = "unlisted_custom_metric",
                metricValueMinor = 3L,
                evidenceRef = "test",
                factualSummaryKo = "국세청 사실조회",
            )
            fail("Expected ERR_CREDIT_INFO_ACT_FORBIDDEN_METRIC for unallowlisted metricName")
        } catch (e: DarkPackError) {
            assertEquals("ERR_CREDIT_INFO_ACT_FORBIDDEN_METRIC", e.code)
        }

        // 2. Cross-tenant pooling MUST fail closed
        val engine = DistressRadarEngine(runtimePolicy = shadowPolicy())
        val activeStamp = DistressRadarEngine.defaultCreditInfoLawStamp(LocalDate.of(2026, 12, 7))
        val mixedTargets = listOf(
            CounterpartyRadarTarget(entityId, "P1", "합성A"),
            CounterpartyRadarTarget(DarkEntityId("ENT_OTHER_TENANT_99"), "P2", "합성B"),
        )
        try {
            engine.evaluateSingleTenantCounterparties(
                enclaveEntityId = entityId,
                targets = mixedTargets,
                lawStamp = activeStamp,
            )
            fail("Expected ERR_CROSS_TENANT_POOLING_FORBIDDEN")
        } catch (e: DarkPackError) {
            assertEquals("ERR_CROSS_TENANT_POOLING_FORBIDDEN", e.code)
        }

        // 3. Stale law stamp MUST fail closed with ERR_DARK_LAW_VERSION_STALE, and blank lawVersion with ERR_DARK_LAW_VERSION_MISSING
        try {
            engine.evaluateSingleTenantCounterparties(
                enclaveEntityId = entityId,
                targets = listOf(CounterpartyRadarTarget(entityId, "P1", "합성A")),
                lawStamp = DistressRadarEngine.defaultCreditInfoLawStamp(LocalDate.of(2028, 5, 1)),
            )
            fail("Expected ERR_DARK_LAW_VERSION_STALE")
        } catch (e: DarkPackError) {
            assertEquals("ERR_DARK_LAW_VERSION_STALE", e.code)
        }
        try {
            engine.evaluateSingleTenantCounterparties(
                enclaveEntityId = entityId,
                targets = listOf(CounterpartyRadarTarget(entityId, "P1", "합성A")),
                lawStamp = activeStamp.copy(lawVersion = ""),
            )
            fail("Expected ERR_DARK_LAW_VERSION_MISSING")
        } catch (e: DarkPackError) {
            assertEquals("ERR_DARK_LAW_VERSION_MISSING", e.code)
        }

        // 4. Live PG18 read from dark_ro.v1_counterparties (l0_dark_readonly) + write to dark_packs.distress_radar_factual_alert
        val cfg = DarkPgConfig()
        DarkWallPgTestSandbox.ensureDatabaseAndDarkWall(cfg, resetSchemas = true)
        DarkWallPgTestSandbox.seedSyntheticCoreFixtures(cfg, entityId.value)

        val targetsFromRo = DarkWallDatabase.createPool(cfg, cfg.darkReadonlyRole, cfg.darkReadonlyPassword, "dr-ro", maxPoolSize = 2).use { roPool ->
            DarkWallDatabase.queryCounterpartiesReadOnly(roPool, entityId).map { row ->
                CounterpartyRadarTarget(
                    entityId = DarkEntityId(row.entityId),
                    partyId = row.partyId,
                    canonicalName = row.canonicalName,
                    bizRegNo = row.bizRegNo,
                    dartCorpCode = row.dartCorpCode,
                )
            }
        }
        assertEquals(1, targetsFromRo.size)

        val ntsClosedStub = OfflineStubNtsStatusClient(
            statusFixtures = mapOf(
                "1234567890" to NtsBusinessStatusRecord(
                    bizRegNo = "1234567890",
                    statusCode = NtsBusinessStatusCode.CLOSED,
                    statusLabelKo = "폐업자",
                    taxTypeCode = "01",
                    closedDateYyyyMmDd = "20261201",
                    checkedOn = LocalDate.of(2026, 12, 7),
                ),
            ),
        )
        val persistEngine = DistressRadarEngine(runtimePolicy = shadowPolicy(), ntsStatusClient = ntsClosedStub)
        DarkWallDatabase.createPool(cfg, cfg.darkEphemeralWriterRole, cfg.darkEphemeralWriterPassword, "dr-wr", maxPoolSize = 2).use { wrPool ->
            val persisted = persistEngine.evaluateAndPersistAlerts(
                ephemeralWriterPool = wrPool,
                enclaveEntityId = entityId,
                targets = targetsFromRo,
                lawStamp = DistressRadarEngine.defaultCreditInfoLawStamp(LocalDate.of(2026, 12, 7)),
            )
            assertEquals(1, persisted.size)
            assertEquals(FactualDistressFlagCode.NTS_CLOSURE_OR_SUSPENSION, persisted.single().flags.single().code)
            val (_, drCount) = DarkWallDatabase.countEphemeralRows(wrPool)
            assertEquals(1L, drCount)
        }
    }
}
