package kr.ai.os.dark.distressradar

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.dark.wall.DarkCanonicalJson
import kr.ai.os.dark.wall.DarkEntityId
import kr.ai.os.dark.wall.DarkLeafActivationState
import kr.ai.os.dark.wall.DarkLeafRuntimeGuard
import kr.ai.os.dark.wall.DarkLeafRuntimePolicy
import kr.ai.os.dark.wall.DarkModelInvocationPort
import kr.ai.os.dark.wall.DarkPackError
import kr.ai.os.dark.wall.DeterministicZeroModelPort
import kr.ai.os.dark.wall.ExactIntegerMath
import kr.ai.os.dark.wall.LawVersionStamp
import java.math.BigInteger
import java.time.LocalDate
import java.util.UUID

/**
 * R3-09 Single-Tenant Factual Counterparty Distress Radar Engine.
 *
 * - Runs strictly single-tenant inside the customer enclave (zero cross-customer pooling).
 * - Emits RAW FACTUAL FLAGS ONLY (zero credit score, credit grade, or default probability per 신용정보법 §§2, 6).
 * - Defaults strictly to DISABLED_VERIFIED; refuses runtime with 0 DB rows written and 0 model calls.
 */
class DistressRadarEngine(
    private val runtimePolicy: DarkLeafRuntimePolicy = defaultDisabledPolicy(),
    private val ntsStatusClient: NtsStatusClient = OfflineStubNtsStatusClient(),
    @Suppress("UNUSED_PARAMETER")
    private val modelPort: DarkModelInvocationPort = DeterministicZeroModelPort,
) {
    companion object {
        const val LEAF_ID = "R3-09"
        const val STATUTE_ID_CREDIT_INFO_ACT = "KR_CREDIT_INFO_ACT_S2_S6"
        const val LAW_VERSION_CREDIT_INFO_ACT = "KR_CREDIT_INFO_ACT_S2_S6_2026_V1"

        fun defaultDisabledPolicy(): DarkLeafRuntimePolicy = DarkLeafRuntimePolicy(
            leafId = LEAF_ID,
            activationState = DarkLeafActivationState.DISABLED_VERIFIED,
        )

        fun defaultCreditInfoLawStamp(asOfDate: LocalDate): LawVersionStamp = LawVersionStamp(
            statuteId = STATUTE_ID_CREDIT_INFO_ACT,
            lawVersion = LAW_VERSION_CREDIT_INFO_ACT,
            asOfDate = asOfDate,
            lawEffectiveFromDate = LocalDate.of(2026, 1, 1),
            lawEffectiveThroughDate = LocalDate.of(2027, 12, 31),
            sourceAuthority = "MOLEG_LAWMCP+FSC_CREDIT_INFO_ACT",
        )
    }

    fun evaluateSingleTenantCounterparties(
        enclaveEntityId: DarkEntityId,
        targets: List<CounterpartyRadarTarget>,
        openDartResult: OpenDartPitParseResult = OpenDartPitParseResult(emptyList(), 0, null),
        scourtResult: ScourtParseResult = ScourtParseResult(emptyList(), 0),
        lawStamp: LawVersionStamp = defaultCreditInfoLawStamp(LocalDate.of(2026, 12, 7)),
    ): List<FactualDistressAlertPacket> {
        DarkLeafRuntimeGuard.assertRunnable(runtimePolicy, lawStamp)
        CreditInfoActFence.assertSingleTenantEnclave(enclaveEntityId, targets.map { it.entityId })

        val asOfDate = lawStamp.asOfDate

        // Defense-in-depth PIT gate in case caller supplied unparsed OpenDartFilingFact list directly.
        val admittedDart = openDartResult.admittedFacts.filter { !it.rceptDt.isAfter(asOfDate) }
        val extraExcludedDart = openDartResult.admittedFacts.size - admittedDart.size
        val admittedNotices = scourtResult.admittedNotices.filter { !it.noticeDate.isAfter(asOfDate) }
        val extraExcludedNotices = scourtResult.admittedNotices.size - admittedNotices.size
        val totalExcludedFuture = openDartResult.excludedFutureLookaheadCount +
            extraExcludedDart +
            scourtResult.excludedFutureLookaheadCount +
            extraExcludedNotices

        val bizNos = targets.mapNotNull { it.bizRegNo?.replace("-", "")?.trim()?.takeIf { s -> s.isNotEmpty() } }.distinct()
        val ntsByBizNo = if (bizNos.isNotEmpty()) {
            ntsStatusClient.checkBusinessStatus(bizNos, asOfDate).associateBy { it.bizRegNo }
        } else {
            emptyMap()
        }

        return targets.map { target ->
            evaluateSingleCounterparty(
                target = target,
                admittedDart = admittedDart,
                admittedNotices = admittedNotices,
                ntsRecord = target.bizRegNo?.replace("-", "")?.trim()?.let { ntsByBizNo[it] },
                totalExcludedFuture = totalExcludedFuture,
                lawStamp = lawStamp,
            )
        }
    }

    fun evaluateAndPersistAlerts(
        ephemeralWriterPool: HikariDataSource,
        enclaveEntityId: DarkEntityId,
        targets: List<CounterpartyRadarTarget>,
        openDartResult: OpenDartPitParseResult = OpenDartPitParseResult(emptyList(), 0, null),
        scourtResult: ScourtParseResult = ScourtParseResult(emptyList(), 0),
        lawStamp: LawVersionStamp = defaultCreditInfoLawStamp(LocalDate.of(2026, 12, 7)),
    ): List<FactualDistressAlertPacket> {
        DarkLeafRuntimeGuard.assertRunnable(runtimePolicy, lawStamp)
        val packets = evaluateSingleTenantCounterparties(enclaveEntityId, targets, openDartResult, scourtResult, lawStamp)
        for (pkt in packets) {
            persistAlertPacket(ephemeralWriterPool, pkt)
        }
        return packets
    }

    fun persistAlertPacket(ephemeralWriterPool: HikariDataSource, packet: FactualDistressAlertPacket) {
        DarkLeafRuntimeGuard.assertRunnable(runtimePolicy, packet.lawStamp)
        val canonicalMap = packet.toCanonicalMap()
        CreditInfoActFence.assertNoCreditScoreOrGradeFields(canonicalMap)
        val flagsJson = DarkCanonicalJson.serialize(mapOf("factual_flags" to packet.flags.map { it.toCanonicalMap() }))
        val sourcesJson = DarkCanonicalJson.serialize(packet.evidenceSources)

        val sql = """
            INSERT INTO dark_packs.distress_radar_factual_alert (
                alert_id, entity_id, counterparty_party_id, biz_reg_no, dart_corp_code,
                law_statute_id, law_version, as_of_date, law_effective_from_date, law_effective_through_date,
                max_rcept_dt, single_tenant_enclave_only, raw_factual_flags_only,
                factual_flags_json, evidence_sources_json, alert_sha256
            ) VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, TRUE, TRUE, ?::jsonb, ?::jsonb, ?
            )
        """.trimIndent()
        ephemeralWriterPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                conn.prepareStatement(sql).use { ps ->
                    ps.setObject(1, packet.alertId)
                    ps.setString(2, packet.entityId.value)
                    ps.setString(3, packet.counterpartyPartyId)
                    ps.setString(4, packet.bizRegNo)
                    ps.setString(5, packet.dartCorpCode)
                    ps.setString(6, packet.lawStamp.statuteId)
                    ps.setString(7, packet.lawStamp.lawVersion)
                    ps.setObject(8, packet.lawStamp.asOfDate)
                    ps.setObject(9, packet.lawStamp.lawEffectiveFromDate)
                    ps.setObject(10, packet.lawStamp.lawEffectiveThroughDate)
                    ps.setObject(11, packet.maxRceptDt)
                    ps.setString(12, flagsJson)
                    ps.setString(13, sourcesJson)
                    ps.setString(14, packet.canonicalAlertSha256)
                    ps.executeUpdate()
                }
                conn.commit()
            } catch (e: Exception) {
                runCatching { conn.rollback() }.onFailure { rbErr -> e.addSuppressed(rbErr) }
                throw e
            }
        }
    }

    private fun evaluateSingleCounterparty(
        target: CounterpartyRadarTarget,
        admittedDart: List<OpenDartFilingFact>,
        admittedNotices: List<ScourtCorporateNotice>,
        ntsRecord: NtsBusinessStatusRecord?,
        totalExcludedFuture: Int,
        lawStamp: LawVersionStamp,
    ): FactualDistressAlertPacket {
        val flags = mutableListOf<FactualDistressFlag>()
        val sources = linkedSetOf<String>()

        // 1. OpenDART multi-year PIT facts (keep latest filing per fiscal year where rcept_dt <= asOfDate)
        val corpFilingsByYear = if (!target.dartCorpCode.isNullOrBlank()) {
            admittedDart
                .filter { it.corpCode == target.dartCorpCode }
                .groupBy { it.fiscalYear }
                .mapValues { (_, list) -> list.maxBy { it.rceptDt } }
                .toSortedMap()
        } else {
            sortedMapOf()
        }
        val latestFilings = corpFilingsByYear.values.toList()
        val maxRceptDt = latestFilings.maxOfOrNull { it.rceptDt }

        if (latestFilings.isNotEmpty()) {
            sources.addAll(latestFilings.map { "${it.sourceFormat}:${it.studyPosture}" })

            // Flag A: CONSECUTIVE_OPERATING_LOSS_2Y (2+ consecutive fiscal years with operating profit < 0)
            val yearsSorted = corpFilingsByYear.keys.sorted()
            var streak = 0
            var maxStreak = 0
            var lastYear: Int? = null
            var streakEndFiling: OpenDartFilingFact? = null
            for (yr in yearsSorted) {
                val filing = corpFilingsByYear[yr] ?: continue
                val op = filing.operatingProfitMinor
                if (op != null && op < 0L) {
                    streak = if (lastYear != null && yr == lastYear + 1) streak + 1 else 1
                    if (streak >= maxStreak) {
                        maxStreak = streak
                        streakEndFiling = filing
                    }
                } else {
                    streak = 0
                }
                lastYear = yr
            }
            if (maxStreak >= 2 && streakEndFiling != null) {
                flags.add(
                    FactualDistressFlag(
                        code = FactualDistressFlagCode.CONSECUTIVE_OPERATING_LOSS_2Y,
                        sourceSystem = streakEndFiling.sourceFormat,
                        observedDate = streakEndFiling.rceptDt,
                        metricName = "consecutive_operating_loss_years",
                        metricValueMinor = maxStreak.toLong(),
                        evidenceRef = "rcept_no=${streakEndFiling.rceptNo};fy=${streakEndFiling.fiscalYear}",
                        factualSummaryKo = "연속 ${maxStreak}개 사업연도 영업손실 공시 (접수일 ${streakEndFiling.rceptDt})",
                    ),
                )
            }

            // Flag B: CAPITAL_IMPAIRMENT_PCT_BPS (latest PIT filing where paidInCapital > 0 and totalEquity < paidInCapital)
            val latestCapitalFiling = latestFilings.lastOrNull { it.paidInCapitalMinor != null && it.totalEquityMinor != null }
            if (latestCapitalFiling != null) {
                val paidIn = latestCapitalFiling.paidInCapitalMinor!!
                val equity = latestCapitalFiling.totalEquityMinor!!
                if (paidIn > 0L && equity < paidIn) {
                    val impairmentNum = BigInteger.valueOf(paidIn).subtract(BigInteger.valueOf(equity))
                    val impairmentBps = ExactIntegerMath.ratioToBpsHalfUp(impairmentNum, BigInteger.valueOf(paidIn))
                    if (impairmentBps > 0L) {
                        flags.add(
                            FactualDistressFlag(
                                code = FactualDistressFlagCode.CAPITAL_IMPAIRMENT_PCT_BPS,
                                sourceSystem = latestCapitalFiling.sourceFormat,
                                observedDate = latestCapitalFiling.rceptDt,
                                metricName = "capital_impairment_pct_bps",
                                metricValueMinor = impairmentBps,
                                evidenceRef = "rcept_no=${latestCapitalFiling.rceptNo};fy=${latestCapitalFiling.fiscalYear}",
                                factualSummaryKo = "자본잠식률 ${impairmentBps}bps 공시 (자본금=${paidIn}, 자본총계=${equity})",
                            ),
                        )
                    }
                }
            }

            // Flag C: GOING_CONCERN_AUDIT_NOTE
            val latestGcFiling = latestFilings.lastOrNull { it.hasGoingConcernUncertainty }
            if (latestGcFiling != null) {
                flags.add(
                    FactualDistressFlag(
                        code = FactualDistressFlagCode.GOING_CONCERN_AUDIT_NOTE,
                        sourceSystem = latestGcFiling.sourceFormat,
                        observedDate = latestGcFiling.rceptDt,
                        metricName = "audit_opinion_going_concern",
                        metricValueMinor = 1L,
                        evidenceRef = "rcept_no=${latestGcFiling.rceptNo};opinion=${latestGcFiling.auditOpinion.name}",
                        factualSummaryKo = "감사보고서 계속기업 불확실성/비적정 의견 공시 (${latestGcFiling.auditOpinion.name})",
                    ),
                )
            }
        }

        // 2. Seoul Bankruptcy Court zero-login corporate notice boards (gubun=41/47/172)
        val normTargetName = SeoulBankruptcyCourtAdapter.normalizeKoreanCorpName(target.canonicalName)
        val matchedNotices = admittedNotices.filter { notice ->
            SeoulBankruptcyCourtAdapter.normalizeKoreanCorpName(notice.debtorCorpName) == normTargetName
        }
        for (notice in matchedNotices) {
            sources.add("SEOUL_BANKRUPTCY_COURT_GUBUN_${notice.boardGubun}")
            flags.add(
                FactualDistressFlag(
                    code = FactualDistressFlagCode.REHABILITATION_COMMENCEMENT_NOTICE,
                    sourceSystem = "SEOUL_BANKRUPTCY_COURT_BOARD",
                    observedDate = notice.noticeDate,
                    metricName = "scourt_board_gubun",
                    metricValueMinor = notice.boardGubun.toLong(),
                    evidenceRef = "gubun=${notice.boardGubun};case_no=${notice.caseNumber}",
                    factualSummaryKo = "서울회생법원 법인공고(gubun=${notice.boardGubun}): ${notice.noticeKind} (${notice.caseNumber})",
                ),
            )
        }

        // 3. NTS 15081808 business registration VAT status (closure/suspension factual flag ONLY)
        if (ntsRecord != null) {
            sources.add("NTS_15081808:${ntsStatusClient.mode}")
            if (ntsRecord.statusCode == NtsBusinessStatusCode.SUSPENDED ||
                ntsRecord.statusCode == NtsBusinessStatusCode.CLOSED
            ) {
                flags.add(
                    FactualDistressFlag(
                        code = FactualDistressFlagCode.NTS_CLOSURE_OR_SUSPENSION,
                        sourceSystem = "NTS_15081808",
                        observedDate = ntsRecord.checkedOn,
                        metricName = "nts_status_code_num",
                        metricValueMinor = ntsRecord.statusCode.apiCode.toLongOrNull(),
                        evidenceRef = "b_stt_cd=${ntsRecord.statusCode.apiCode};end_dt=${ntsRecord.closedDateYyyyMmDd ?: "NONE"}",
                        factualSummaryKo = "국세청 사업자상태 사실조회: ${ntsRecord.statusLabelKo} (코드 ${ntsRecord.statusCode.apiCode})",
                    ),
                )
            }
        }

        val alertId = UUID.randomUUID()
        val unsignedBody = linkedMapOf(
            "alert_id" to alertId.toString(),
            "entity_id" to target.entityId.value,
            "counterparty_party_id" to target.partyId,
            "canonical_name" to target.canonicalName,
            "biz_reg_no" to target.bizRegNo,
            "dart_corp_code" to target.dartCorpCode,
            "law_stamp" to lawStamp.toCanonicalMap(),
            "max_rcept_dt" to maxRceptDt?.toString(),
            "excluded_future_lookahead_count" to totalExcludedFuture,
            "single_tenant_enclave_only" to true,
            "raw_factual_flags_only" to true,
            "factual_flags" to flags.map { it.toCanonicalMap() },
            "evidence_sources" to sources.toList(),
        )
        CreditInfoActFence.assertNoCreditScoreOrGradeFields(unsignedBody)
        val sha = DarkCanonicalJson.sha256Tagged(DarkCanonicalJson.serialize(unsignedBody))

        return FactualDistressAlertPacket(
            alertId = alertId,
            entityId = target.entityId,
            counterpartyPartyId = target.partyId,
            canonicalName = target.canonicalName,
            bizRegNo = target.bizRegNo,
            dartCorpCode = target.dartCorpCode,
            lawStamp = lawStamp,
            preLiveGate = runtimePolicy.preLiveGate,
            maxRceptDt = maxRceptDt,
            excludedFutureLookaheadCount = totalExcludedFuture,
            flags = flags,
            evidenceSources = sources.toList(),
            canonicalAlertSha256 = sha,
        )
    }
}
