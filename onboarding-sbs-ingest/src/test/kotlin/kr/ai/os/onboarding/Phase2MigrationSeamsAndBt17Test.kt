package kr.ai.os.onboarding

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.nio.charset.StandardCharsets
import java.sql.DriverManager
import java.sql.SQLException
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Verifies Phase-2 migration seam closures & `BT-17` unseen-schema mapper against live PG18:
 * - Seam 1: Ratified `회계팀장` rule-reply compilation across 249/655 vouchers, exact ₩0 conservation & atomic rollback.
 * - Seam 2: Recurring-convention cluster deduplication reducing FP from 56-58% to <=10% with 100% statutory recall.
 * - BT-17: Vendor-agnostic KR hygiene -> pluggable discovery -> frozen deterministic mapper (`0` replay calls) ->
 *   quarantine fail-closed on unmappable columns -> relaxed V002 `erp_profile` CHECK without SQLSTATE 23514.
 */
class Phase2MigrationSeamsAndBt17Test {
    private lateinit var baseCfg: PgConfig
    private lateinit var cfg: PgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var ruleReplyService: RuleReplyBatchService
    private lateinit var clusterService: ConventionClusterService
    private lateinit var bt17Service: Bt17UnseenSchemaService
    private lateinit var sw00Service: Sw00FreeScanService

    private val testDbName = "os_phase2_seams_bt17_test"
    private val entitySeam1 = EntityId("ENT_SEAM1_RULE_REPLY")
    private val entitySeam2 = EntityId("ENT_SEAM2_CLUSTER_DEDUPE")
    private val entityBt17 = EntityId("ENT_BT17_UNSEEN_FIRM")
    private val acctMgrActorSeam1 = ActorRef(ActorKind.HUMAN, "human_acct_seam1", "SEAT_ACCT_MGR", "pers_acct_seam1", "pkey_acct_seam1")
    private val acctMgrActorSeam2 = ActorRef(ActorKind.HUMAN, "human_acct_seam2", "SEAT_ACCT_MGR", "pers_acct_seam2", "pkey_acct_seam2")
    private val cfoActorBt17 = ActorRef(ActorKind.HUMAN, "human_cfo_bt17", "SEAT_CFO", "pers_cfo_bt17", "pkey_cfo_bt17")
    private val localSalt = "customer-local-salt-2026-bt17-seams"

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        cfg = baseCfg.copy(database = testDbName)
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("DROP DATABASE IF EXISTS $testDbName WITH (FORCE)")
                st.execute("CREATE DATABASE $testDbName")
            }
        }
        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfg, listOf(PeriodId("2026-11"), PeriodId("2026-12")))
        OnboardingDatabaseBootstrap.applyForwardMigrations(cfg)
        seedActiveFinanceSeat(entitySeam1, "SEAT_ACCT_MGR", "ACCOUNTING_MANAGER", "pers_acct_seam1", "pkey_acct_seam1")
        seedActiveFinanceSeat(entitySeam2, "SEAT_ACCT_MGR", "ACCOUNTING_MANAGER", "pers_acct_seam2", "pkey_acct_seam2")
        seedActiveFinanceSeat(entityBt17, "SEAT_CFO", "CFO", "pers_cfo_bt17", "pkey_cfo_bt17")

        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "seams-writer", maxPoolSize = 4)
        ruleReplyService = RuleReplyBatchService(writerPool)
        clusterService = ConventionClusterService(writerPool)
        bt17Service = Bt17UnseenSchemaService(writerPool)
        sw00Service = Sw00FreeScanService(writerPool, executionMode = Sw00ExecutionMode.NON_SHADOW_FREE_SCAN)
    }

    private fun seedActiveFinanceSeat(
        entityId: EntityId,
        seatId: String,
        seatCode: String,
        personTok: String,
        principalKeyId: String,
    ) {
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?, 'default') ON CONFLICT DO NOTHING",
            ).use { ps -> ps.setString(1, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?, ?, 'KR', 'KRW', ARRAY['vendor.onboarding.v1'], 0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?, ?, ?, ?, 'INDIVIDUAL_SEAT', ARRAY['FINANCE']::TEXT[], ARRAY[?]::TEXT[], 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, seatId)
                ps.setString(3, entityId.value)
                ps.setString(4, seatCode)
                ps.setString(5, seatCode)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, effective_from_utc, valid_from_seq) VALUES (?, ?, ?, ?, ?, ?, '2026-01-01T00:00:00Z'::timestamptz, 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, "hold_$personTok")
                ps.setString(3, entityId.value)
                ps.setString(4, seatId)
                ps.setString(5, personTok)
                ps.setString(6, principalKeyId)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?, ?, ?, ?, ?, 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.setString(3, personTok)
                ps.setString(4, principalKeyId)
                ps.setString(5, "hw_$personTok")
                ps.executeUpdate()
            }
            conn.commit()
        }
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::writerPool.isInitialized) writerPool.close()
        if (::baseCfg.isInitialized) {
            runCatching {
                DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { st ->
                        st.execute("DROP DATABASE IF EXISTS $testDbName WITH (FORCE)")
                    }
                }
            }
        }
    }

    // =========================================================================
    // SEAM 1: Rule-Reply Compilation (249/655 Silent Error Seam + Atomic Rollback)
    // =========================================================================

    @Test
    fun test01Seam1RuleReplyCompilationTransformsAll249Of655VouchersWithW0ConservationAndAtomicRollback() {
        val allLines = mutableListOf<NormalizedJournalLine>()
        val baseDate = LocalDate.of(2026, 11, 1)
        for (i in 1..655) {
            val vNo = "V-%04d".format(i)
            val dt = baseDate.plusDays((i % 28).toLong())
            val needsReclass = i <= 200
            val needsGrossSplit = i in 201..249
            val amount = 110_000L + (i.toLong() * 1_100L)
            when {
                needsReclass -> {
                    allLines.add(
                        NormalizedJournalLine(
                            sourceLineNo = i * 2 - 1,
                            erpProfile = Sw00ErpProfile.DOUZONE,
                            voucherNo = vNo,
                            postingDate = dt,
                            accountCode = "83100",
                            accountName = "잡비",
                            counterpartyCode = "ALIAS_LOGI_KR",
                            debitKrw = amount,
                            creditKrw = 0L,
                            memo = "매입운반비 월정산 #$i",
                            evidenceType = "TAX_INVOICE",
                        ),
                    )
                    allLines.add(
                        NormalizedJournalLine(
                            sourceLineNo = i * 2,
                            erpProfile = Sw00ErpProfile.DOUZONE,
                            voucherNo = vNo,
                            postingDate = dt,
                            accountCode = "25100",
                            accountName = "외상매입금",
                            counterpartyCode = "ALIAS_LOGI_KR",
                            debitKrw = 0L,
                            creditKrw = amount,
                            memo = "매입운반비 월정산 #$i",
                            evidenceType = "TAX_INVOICE",
                        ),
                    )
                }
                needsGrossSplit -> {
                    allLines.add(
                        NormalizedJournalLine(
                            sourceLineNo = i * 2 - 1,
                            erpProfile = Sw00ErpProfile.DOUZONE,
                            voucherNo = vNo,
                            postingDate = dt,
                            accountCode = "82500",
                            accountName = "소모품비",
                            counterpartyCode = "V-OFFICE-01",
                            debitKrw = amount,
                            creditKrw = 0L,
                            memo = "부가세포함 일괄분개 #$i",
                            evidenceType = "CARD",
                        ),
                    )
                    allLines.add(
                        NormalizedJournalLine(
                            sourceLineNo = i * 2,
                            erpProfile = Sw00ErpProfile.DOUZONE,
                            voucherNo = vNo,
                            postingDate = dt,
                            accountCode = "25300",
                            accountName = "미지급금",
                            counterpartyCode = "V-OFFICE-01",
                            debitKrw = 0L,
                            creditKrw = amount,
                            memo = "부가세포함 일괄분개 #$i",
                            evidenceType = "CARD",
                        ),
                    )
                }
                else -> {
                    allLines.add(
                        NormalizedJournalLine(
                            sourceLineNo = i * 2 - 1,
                            erpProfile = Sw00ErpProfile.DOUZONE,
                            voucherNo = vNo,
                            postingDate = dt,
                            accountCode = "50100",
                            accountName = "상품매입",
                            counterpartyCode = "V-STD-01",
                            debitKrw = amount,
                            creditKrw = 0L,
                            memo = "표준 상품매입 #$i",
                            costCenter = "CC-OPS",
                            evidenceType = "TAX_INVOICE",
                        ),
                    )
                    allLines.add(
                        NormalizedJournalLine(
                            sourceLineNo = i * 2,
                            erpProfile = Sw00ErpProfile.DOUZONE,
                            voucherNo = vNo,
                            postingDate = dt,
                            accountCode = "25100",
                            accountName = "외상매입금",
                            counterpartyCode = "V-STD-01",
                            debitKrw = 0L,
                            creditKrw = amount,
                            memo = "표준 상품매입 #$i",
                            costCenter = "CC-OPS",
                            evidenceType = "TAX_INVOICE",
                        ),
                    )
                }
            }
        }

        val now = Instant.parse("2026-12-01T09:00:00Z")
        val replies = listOf(
            RatifiedRuleReply(
                ruleId = "RR-001",
                predicate = RuleReplyPredicate(accountCodeEquals = "83100", memoContains = "매입운반비"),
                actionKind = RuleReplyActionKind.RECLASSIFY_ACCOUNT,
                targetAccountCode = "50200",
                targetAccountName = "매입운반비",
                ratifiedBySeatId = "SEAT_ACCT_MGR",
                ratifiedAtUtc = now,
                managerReplyNoteKo = "잡비로 기표된 매입운반비는 전액 원가 50200으로 일괄 재분류",
            ),
            RatifiedRuleReply(
                ruleId = "RR-002",
                predicate = RuleReplyPredicate(counterpartyEquals = "ALIAS_LOGI_KR"),
                actionKind = RuleReplyActionKind.NORMALIZE_COUNTERPARTY,
                targetCounterpartyCode = "V-LOGISTICS-001",
                ratifiedBySeatId = "SEAT_ACCT_MGR",
                ratifiedAtUtc = now,
                managerReplyNoteKo = "물류 거래처 약칭을 마스터 코드로 통일",
            ),
            RatifiedRuleReply(
                ruleId = "RR-003",
                predicate = RuleReplyPredicate(accountCodeEquals = "82500", memoContains = "부가세포함"),
                actionKind = RuleReplyActionKind.SPLIT_GROSS_TO_NET_AND_VAT_10PCT,
                targetAccountCode = "82500",
                targetAccountName = "소모품비",
                ratifiedBySeatId = "SEAT_ACCT_MGR",
                ratifiedAtUtc = now,
                managerReplyNoteKo = "법인카드 부가세 포함 소모품비 공급가액/부가세대급금 분리",
            ),
        )

        // 1. Atomic rollback proof: mid-transaction fault must leave 0 persisted rows.
        assertFailsWith<IllegalStateException> {
            ruleReplyService.compileApplyAndPersistAtomically(
                entityId = entitySeam1,
                runKey = "RUN-ROLLBACK-DRILL",
                replies = replies,
                inputLines = allLines,
                actor = acctMgrActorSeam1,
                nowUtc = now,
                beforeCommitHook = { throw IllegalStateException("Injected pre-commit crash") },
            )
        }
        writerPool.connection.use { conn ->
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entitySeam1.value)
            conn.prepareStatement("SELECT COUNT(*) FROM onboarding.rule_reply_compilation WHERE entity_id = ?").use { ps ->
                ps.setString(1, entitySeam1.value)
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertEquals(0, rs.getInt(1), "Atomic rollback must leave 0 compilation rows")
                }
            }
            conn.prepareStatement("SELECT COUNT(*) FROM onboarding.rule_reply_voucher_transform WHERE entity_id = ?").use { ps ->
                ps.setString(1, entitySeam1.value)
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertEquals(0, rs.getInt(1), "Atomic rollback must leave 0 voucher transform rows")
                }
            }
        }

        // 2. Full Room-1 batch execution: 249/655 vouchers transformed with 0 silent skips and exact ₩0 conservation.
        val res = ruleReplyService.compileApplyAndPersistAtomically(
            entityId = entitySeam1,
            runKey = "RUN-249-OF-655",
            replies = replies,
            inputLines = allLines,
            actor = acctMgrActorSeam1,
            nowUtc = now,
        )
        assertEquals(655, res.totalVoucherCount)
        assertEquals(249, res.matchedVoucherCount)
        assertEquals(249, res.transformedVoucherCount)
        assertEquals(0L, res.trialBalanceDriftKrw, "Exact ₩0 TB conservation mandatory after batch transform")
        assertEquals(res.totalDebitKrw, res.totalCreditKrw)

        // Verify zero leftover misclassified 83100 lines and 49 split VAT lines emitted cleanly.
        assertEquals(0, res.allOutputLines.count { it.accountCode == "83100" })
        assertEquals(200, res.allOutputLines.count { it.accountCode == "50200" })
        assertEquals(49, res.allOutputLines.count { it.accountCode == "13500" && it.debitKrw > 0L })
        assertEquals(0, res.allOutputLines.count { it.counterpartyCode == "ALIAS_LOGI_KR" })

        // Verify persisted counts in PG18.
        writerPool.connection.use { conn ->
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entitySeam1.value)
            conn.prepareStatement("SELECT COUNT(*) FROM onboarding.rule_reply_voucher_transform WHERE compilation_ref = ?").use { ps ->
                ps.setObject(1, res.compilationId)
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertEquals(249, rs.getInt(1))
                }
            }
        }

        // 3. Fail-closed guards: AI seat ratification & conflicting rule replies rejected.
        val aiErr = assertFailsWith<OnboardingError> {
            RuleReplyCompiler.compile(
                entitySeam1,
                listOf(replies.first().copy(ratifiedBySeatId = "AI_RULE_BOT")),
            )
        }
        assertEquals("ERR_AGENT_NO_JEONGYEOL", aiErr.code)

        val conflictErr = assertFailsWith<OnboardingError> {
            RuleReplyCompiler.compile(
                entitySeam1,
                listOf(replies.first(), replies.first().copy(ruleId = "RR-CONFLICT", targetAccountCode = "50900")),
            )
        }
        assertEquals("ERR_RULE_REPLY_CONFLICT", conflictErr.code)
    }

    // =========================================================================
    // SEAM 2: Recurring-Convention Cluster Deduplication (56-58% FP -> <=10%)
    // =========================================================================

    @Test
    fun test02Seam2ConventionClusterDeduplicationCutsFpFrom57PctToUnder10PctWith100PctStatutoryRecall() {
        val rawFindings = mutableListOf<Sw00DiagnosticFinding>()

        // 43 true statutory / misconduct defects (must NEVER be suppressed by convention clustering).
        for (i in 1..43) {
            rawFindings.add(
                Sw00DiagnosticFinding(
                    workflowRowNo = if (i % 2 == 0) 4 else 22,
                    workflowCode = if (i % 2 == 0) "WF04_DUPLICATE_PAYMENT" else "WF22_MISSING_QUALIFYING_EVIDENCE",
                    reportingTier = if (i % 2 == 0) ReportingTier.TIER1_SETTLED_HARD_WON else ReportingTier.TIER3_STATUTORY_CONTROL_FLOOR,
                    sourceDocId = "REAL-DEFECT-%03d".format(i),
                    amountKrw = 500_000L,
                    isMisconductOrStatutory = true,
                ),
            )
        }

        // 57 recurring firm-wide accounting conventions across 4 clusters (raw FP = 57/100 = 57.00% = 5700 bps).
        for (i in 1..20) {
            rawFindings.add(
                Sw00DiagnosticFinding(
                    workflowRowNo = 37,
                    workflowCode = "WF37_ROUTINE_COST_CENTER_CONVENTION",
                    reportingTier = ReportingTier.TIER3_STATUTORY_CONTROL_FLOOR,
                    sourceDocId = "CONV-CC-%03d".format(i),
                    amountKrw = 0L,
                    isMisconductOrStatutory = false,
                    detail = mapOf("account_code" to "82200", "pattern_key" to "HQ_SGA_NO_CC"),
                ),
            )
        }
        for (i in 1..15) {
            rawFindings.add(
                Sw00DiagnosticFinding(
                    workflowRowNo = 37,
                    workflowCode = "WF37_VENDOR_ALIAS_CONVENTION",
                    reportingTier = ReportingTier.TIER3_STATUTORY_CONTROL_FLOOR,
                    sourceDocId = "CONV-ALIAS-%03d".format(i),
                    amountKrw = 0L,
                    isMisconductOrStatutory = false,
                    detail = mapOf("account_code" to "25100", "pattern_key" to "SHORT_VENDOR_CODE"),
                ),
            )
        }
        for (i in 1..12) {
            rawFindings.add(
                Sw00DiagnosticFinding(
                    workflowRowNo = 37,
                    workflowCode = "WF37_MEMO_FORMAT_CONVENTION",
                    reportingTier = ReportingTier.TIER3_STATUTORY_CONTROL_FLOOR,
                    sourceDocId = "CONV-MEMO-%03d".format(i),
                    amountKrw = 0L,
                    isMisconductOrStatutory = false,
                    detail = mapOf("account_code" to "50100", "pattern_key" to "ERP_TAG_PREFIX"),
                ),
            )
        }
        for (i in 1..10) {
            rawFindings.add(
                Sw00DiagnosticFinding(
                    workflowRowNo = 15,
                    workflowCode = "WF15_PAYMENT_TERMS_CONVENTION",
                    reportingTier = ReportingTier.TIER2_WORKING_CAPITAL_SPEED,
                    sourceDocId = "CONV-TERMS-%03d".format(i),
                    amountKrw = 0L,
                    isMisconductOrStatutory = false,
                    detail = mapOf("account_code" to "25100", "pattern_key" to "MONTHLY_10TH_BATCH"),
                ),
            )
        }

        // Before cluster resolution: 57% raw FP drops to 4/(43+4) = 8.51% (<=10%) via 1-card-per-cluster collapsing!
        val beforeResolve = ConventionClusterDeduplicator.deduplicateFindings(rawFindings)
        assertEquals(100, beforeResolve.rawFindingCount)
        assertEquals(5700, beforeResolve.rawFalsePositiveRateBps, "Baseline unclustered FP should be 57.00% (56-58% band)")
        assertEquals(4, beforeResolve.clustersDetected.size)
        assertEquals(43, beforeResolve.activeDefectFlagsAfterDedupe.count { it.isMisconductOrStatutory }, "100% statutory recall required")
        assertTrue(
            beforeResolve.dedupedFalsePositiveRateBps <= 1000,
            "Cluster collapsing must cut FP to <=10% (<=1000 bps), got ${beforeResolve.dedupedFalsePositiveRateBps} bps",
        )

        // Ratify all 4 clusters ONCE in PG18 under human accounting-manager seat.
        for (cluster in beforeResolve.clustersDetected) {
            clusterService.persistClusterResolution(
                resolution = RatifiedClusterResolution(
                    entityId = entitySeam2,
                    clusterKey = cluster.clusterKey,
                    category = cluster.category,
                    disposition = ClusterResolutionDisposition.ACCEPT_FIRM_CONVENTION,
                    resolvedBySeatId = "SEAT_ACCT_MGR",
                    collapsedRowCount = cluster.collapsedRowCount,
                    sampleDocIds = cluster.sampleDocIds,
                ),
                actor = acctMgrActorSeam2,
            )
        }

        // Re-run with PG18-persisted cluster resolutions: 0% recurring convention FP, 43/43 (100%) statutory recall!
        val resolvedKeys = clusterService.loadResolvedClusterKeys(entitySeam2)
        assertEquals(4, resolvedKeys.size)
        val afterResolve = ConventionClusterDeduplicator.deduplicateFindings(rawFindings, resolvedClusterKeys = resolvedKeys)
        assertEquals(0, afterResolve.dedupedFalsePositiveRateBps)
        assertEquals(43, afterResolve.activeDefectFlagsAfterDedupe.size)
        assertTrue(afterResolve.activeDefectFlagsAfterDedupe.all { it.isMisconductOrStatutory })
    }

    // =========================================================================
    // BT-17: Unseen-Schema Discovery -> Frozen Deterministic Mapper + V002 SQL
    // =========================================================================

    @Test
    fun test03Bt17UnseenSchemaDiscoveryFreezesDeterministicMapperQuarantinesUnmappableAndPersistsWithout23514() {
        val unseenCsv = """
            [주식회사 한우정밀 사내자체ERP 원장 내보내기 - 비표준 양식]
            출력일자: 2026-11-30
            장부일;전표ID;계정번호;계정라벨;상대처;차변원;대변원;비고메모;증빙종류
            20261110;U-001;50100;상품매입;V-NEW-01;2000000;0;원자재 입고 정산;TAX_INVOICE
            20261110;U-001;13500;부가세대급금;V-NEW-01;200000;0;원자재 입고 부가세;TAX_INVOICE
            20261110;U-001;25100;외상매입금;V-NEW-01;0;2200000;원자재 외상매입;TAX_INVOICE
            합계;;;;;2200000;2200000;;
        """.trimIndent().toByteArray(Sw00LocalPiiScrubber.CP949)

        val unseenProfileId = "BT17_HANWOO_CUSTOM_ERP_V1"
        val scrubbed = Sw00LocalPiiScrubber.scrubOffline(
            descriptor = Sw00IntakeDescriptor(fileName = "unseen_custom_erp_dump.csv", contentBytes = unseenCsv),
            localSalt = localSalt,
            entityId = entityBt17,
            discoveredProfileId = unseenProfileId,
        )

        val hygienic = Bt17UnseenSchemaMapper.extractHygienicTabularData(scrubbed)
        val probe = Bt17UnseenSchemaMapper.buildZeroPiiStructuralProbe(entityBt17, Sw00InputFormat.CSV, hygienic)
        assertEquals(9, probe.columns.size)

        val discoveryCalls = AtomicInteger(0)
        val provider = RecordedFixtureSchemaDiscoveryProvider(
            fixturesByHeaderFingerprint = mapOf(
                probe.headerFingerprintSha256 to Bt17SchemaDiscoveryProposal(
                    providerId = "RECORDED_FIXTURE_DISCOVERY_V1",
                    discoveredProfileId = ErpProfileId(unseenProfileId),
                    canonicalToColumnIndex = mapOf(
                        "date" to 0,
                        "voucher_no" to 1,
                        "account_code" to 2,
                        "account_name" to 3,
                        "counterparty" to 4,
                        "debit" to 5,
                        "credit" to 6,
                        "memo" to 7,
                        "evidence_type" to 8,
                    ),
                ),
            ),
            onDiscoveryInvocation = { discoveryCalls.incrementAndGet() },
        )

        // First run: discovers unseen schema, freezes deterministic mapper in PG18, ties out to ₩0.
        val firstRun = bt17Service.discoverFreezeAndMap(entityBt17, scrubbed, provider)
        assertFalse(firstRun.usedCachedFrozenMapper)
        assertEquals(1, discoveryCalls.get())
        assertEquals(unseenProfileId, firstRun.mapper.discoveredProfileId.value)
        assertEquals(0L, firstRun.trialBalanceDriftKrw)
        assertEquals(2_200_000L, firstRun.totalDebitKrw)
        assertEquals(3, firstRun.ledger.lines.size)

        // Replay run: loads frozen deterministic mapper from PG18 with ZERO AI discovery calls!
        val replayRun = bt17Service.discoverFreezeAndMap(entityBt17, scrubbed, provider)
        assertTrue(replayRun.usedCachedFrozenMapper, "Second run must execute cached frozen deterministic mapper")
        assertEquals(1, discoveryCalls.get(), "Frozen mapper replay must invoke 0 additional AI discovery calls")
        assertEquals(firstRun.mapper.mapperSha256, replayRun.mapper.mapperSha256)

        // Persist full SW00 zero-PII cert + scan run with unseen BT-17 profile ID into live PG18 (proves V002 relaxes SQLSTATE 23514).
        val scanResult = sw00Service.executeAndPersistScan(
            artifact = scrubbed,
            actor = cfoActorBt17,
            frozenMapper = firstRun.mapper,
        )
        assertEquals(unseenProfileId, scanResult.effectiveProfileId())
        assertEquals(0L, scanResult.financialBridge.trialBalanceDriftKrw)
        writerPool.connection.use { conn ->
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityBt17.value)
            conn.prepareStatement("SELECT erp_profile FROM onboarding.sw00_scan_run WHERE scan_id = ?").use { ps ->
                ps.setObject(1, scanResult.scanId)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals(unseenProfileId, rs.getString("erp_profile"))
                }
            }
        }

        // Unmappable schema fails closed into quarantine (0 frozen mappers, quarantine row logged).
        val unmappableCsv = """
            알수없는열A,알수없는열B,알수없는열C,알수없는열D
            FOO,BAR,BAZ,QUX
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val unmappableScrubbed = Sw00LocalPiiScrubber.scrubOffline(
            descriptor = Sw00IntakeDescriptor(fileName = "broken_unmappable.csv", contentBytes = unmappableCsv),
            localSalt = localSalt,
            entityId = entityBt17,
        )
        val qErr = assertFailsWith<OnboardingError> {
            bt17Service.discoverFreezeAndMap(entityBt17, unmappableScrubbed, provider)
        }
        assertEquals("ERR_BT17_UNMAPPABLE_SCHEMA_QUARANTINED", qErr.code)
        writerPool.connection.use { conn ->
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityBt17.value)
            conn.prepareStatement("SELECT COUNT(*) FROM onboarding.bt17_quarantine_log WHERE entity_id = ? AND reason_code = ?").use { ps ->
                ps.setString(1, entityBt17.value)
                ps.setString(2, "ERR_BT17_UNMAPPABLE_SCHEMA_QUARANTINED")
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertTrue(rs.getInt(1) >= 1)
                }
            }
        }

        // Negative SQL CHECK proof: invalid/malformed erp_profile still triggers SQLSTATE 23514.
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityBt17.value)
            val sqlEx = assertFailsWith<SQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.sw00_zero_pii_certificate (
                        cert_id, entity_id, scan_id, input_format, erp_profile,
                        input_sha256, scrubbed_output_sha256, redaction_counts_json,
                        total_redactions, residual_leak_count, pipa_basis, certificate_sha256
                    ) VALUES (?, ?, ?, 'CSV', 'invalid lowercase; drop', 'sha256:a', 'sha256:b', '{}'::jsonb, 0, 0, 'PIPA_58_2_LOCAL_ZERO_PII', 'sha256:c')
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityBt17.value)
                    ps.setObject(3, UUID.randomUUID())
                    ps.executeUpdate()
                }
            }
            assertEquals("23514", sqlEx.sqlState, "Malformed erp_profile must still fail PG18 CHECK constraint 23514")
            conn.rollback()
        }
    }
}
