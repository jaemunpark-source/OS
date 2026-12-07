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
        // Multi-year synthetic OpenDART CP949 TSV:
        // - FY 2024 filed 2025-03-28 (Operating loss -500M)
        // - FY 2025 filed 2026-03-31 (Operating loss -800M, Paid-in capital 1,000M, Equity 400M -> 6000 bps impairment, going concern note)
        val tsvText = listOf(
            "고유번호\t회사명\t사업연도\t접수번호\t접수일자\t항목명\t당기\t감사의견\t강조사항",
            "00999001\t주식회사 합성정밀부품\t2024\t20250328000101\t20250328\t영업이익\t-500,000,000\t적정\t",
            "00999001\t주식회사 합성정밀부품\t2024\t20250328000101\t20250328\t자본금\t1,000,000,000\t적정\t",
            "00999001\t주식회사 합성정밀부품\t2024\t20250328000101\t20250328\t자본총계\t1,200,000,000\t적정\t",
            "00999001\t주식회사 합성정밀부품\t2025\t20260331000202\t20260331\t영업이익\t-800,000,000\t적정\t계속기업 관련 중요한 불확실성",
            "00999001\t주식회사 합성정밀부품\t2025\t20260331000202\t20260331\t자본금\t1,000,000,000\t적정\t",
            "00999001\t주식회사 합성정밀부품\t2025\t20260331000202\t20260331\t자본총계\t400,000,000\t적정\t",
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
        assertEquals(pitBefore.excludedFutureLookaheadCount, 3, "All 3 FY2025 rows with rcept_dt=2026-03-31 MUST be blocked on 2026-03-15")
        assertEquals(pitBefore.maxAdmittedRceptDt, LocalDate.of(2025, 3, 28))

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
        assertEquals(pitOn.excludedFutureLookaheadCount, 0)
        assertEquals(pitOn.maxAdmittedRceptDt, onReceiptDate)

        val courtHtml = """
            <table>
              <tr><td>1</td><td>2026회합100777</td><td>(주)합성정밀부품</td><td>회생절차개시결정</td><td>2026.03.30</td></tr>
              <tr><td>2</td><td>2026회합100999</td><td>(주)미래공고법인</td><td>파산선고</td><td>2026.04.05</td></tr>
            </table>
        """.trimIndent()
        val courtParsed = SeoulBankruptcyCourtAdapter.parseCorporateNoticeBoardHtml(courtHtml, gubun = 41, asOfDate = onReceiptDate)
        assertEquals(courtParsed.excludedFutureLookaheadCount, 1)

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
            codesOn,
            setOf(
                FactualDistressFlagCode.CONSECUTIVE_OPERATING_LOSS_2Y,
                FactualDistressFlagCode.CAPITAL_IMPAIRMENT_PCT_BPS,
                FactualDistressFlagCode.GOING_CONCERN_AUDIT_NOTE,
                FactualDistressFlagCode.REHABILITATION_COMMENCEMENT_NOTICE,
                FactualDistressFlagCode.NTS_CLOSURE_OR_SUSPENSION,
            ),
        )
        val impairmentFlag = pktOn.flags.single { it.code == FactualDistressFlagCode.CAPITAL_IMPAIRMENT_PCT_BPS }
        // Exact integer math: (1,000,000,000 - 400,000,000) * 10,000 / 1,000,000,000 = 6,000 bps (60.00%)
        assertEquals(impairmentFlag.metricValueMinor, 6_000L)

        // HARD LEGAL FENCE ASSERTION (신용정보법 §§2, 6): ZERO credit_score / credit_rating / grade / PD in serialized JSON!
        val jsonOut = DarkCanonicalJson.serialize(pktOn.toCanonicalMap()).lowercase()
        for (forbidden in listOf("credit_score", "credit_rating", "credit_grade", "\"grade\"", "\"rating\"", "default_probability", "pd_bps", "pooled_score")) {
            assertFalse(jsonOut.contains(forbidden), "Serialized distress alert MUST NEVER contain forbidden field '$forbidden'")
        }
    }

    @Test
    fun testHardLegalFenceRejectsCreditScoreAndCrossTenantPoolingAndPersistsToDarkPacks() {
        // 1. CreditInfoActFence rejects any attempted credit_score / credit_rating / grade field
        for (badKey in listOf("credit_score", "credit_rating", "credit_grade", "grade", "default_probability", "pooled_score")) {
            try {
                CreditInfoActFence.assertNoCreditScoreOrGradeFields(mapOf("nested" to mapOf(badKey to 750)))
                fail("Expected ERR_CREDIT_INFO_ACT_FORBIDDEN_FIELD for '$badKey'")
            } catch (e: DarkPackError) {
                assertEquals(e.code, "ERR_CREDIT_INFO_ACT_FORBIDDEN_FIELD")
            }
        }

        // 2. Cross-tenant pooling MUST fail closed
        val engine = DistressRadarEngine(runtimePolicy = shadowPolicy())
        val mixedTargets = listOf(
            CounterpartyRadarTarget(entityId, "P1", "합성A"),
            CounterpartyRadarTarget(DarkEntityId("ENT_OTHER_TENANT_99"), "P2", "합성B"),
        )
        try {
            engine.evaluateSingleTenantCounterparties(entityId, mixedTargets)
            fail("Expected ERR_CROSS_TENANT_POOLING_FORBIDDEN")
        } catch (e: DarkPackError) {
            assertEquals(e.code, "ERR_CROSS_TENANT_POOLING_FORBIDDEN")
        }

        // 3. Stale law stamp MUST fail closed with ERR_DARK_LAW_VERSION_STALE
        try {
            engine.evaluateSingleTenantCounterparties(
                enclaveEntityId = entityId,
                targets = listOf(CounterpartyRadarTarget(entityId, "P1", "합성A")),
                lawStamp = DistressRadarEngine.defaultCreditInfoLawStamp(LocalDate.of(2028, 5, 1)),
            )
            fail("Expected ERR_DARK_LAW_VERSION_STALE")
        } catch (e: DarkPackError) {
            assertEquals(e.code, "ERR_DARK_LAW_VERSION_STALE")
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
        assertEquals(targetsFromRo.size, 1)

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
            assertEquals(persisted.size, 1)
            assertEquals(persisted.single().flags.single().code, FactualDistressFlagCode.NTS_CLOSURE_OR_SUSPENSION)
            val (_, drCount) = DarkWallDatabase.countEphemeralRows(wrPool)
            assertEquals(drCount, 1L)
        }
    }
}
