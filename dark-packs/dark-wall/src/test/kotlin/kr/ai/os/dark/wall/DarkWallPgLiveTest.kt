package kr.ai.os.dark.wall

import org.postgresql.util.PSQLException
import org.testng.annotations.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.fail
import java.sql.DriverManager
import java.time.LocalDate
import java.util.UUID

class DarkWallPgLiveTest {
    private val cfg = DarkPgConfig()
    private val entityId = DarkEntityId("ENT_SYNTH_MFG_01")

    private fun assertSqlDenied(
        role: String,
        password: String,
        sql: String,
        label: String,
    ) {
        DriverManager.getConnection(cfg.jdbcUrl(), role, password).use { conn ->
            conn.autoCommit = true
            try {
                conn.createStatement().use { st -> st.execute(sql) }
                fail("Expected role '$role' to be DENIED on [$label], but SQL succeeded: $sql")
            } catch (e: PSQLException) {
                val state = e.sqlState ?: ""
                assertTrue(
                    state in setOf("42501", "25006", "23514"),
                    "Expected SQLSTATE 42501/25006/23514 on [$label], got sqlState=$state msg=${e.message}",
                )
            }
        }
    }

    @Test
    fun test01RoleAttributesAndVersionedReadOnlyViewsExcludePiiAndHr() {
        DarkWallPgTestSandbox.ensureDatabaseAndDarkWall(cfg, resetSchemas = true)
        DarkWallPgTestSandbox.seedSyntheticCoreFixtures(cfg, entityId.value)

        // 1. Verify l0_dark_readonly role flags in pg_roles
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.prepareStatement(
                """
                SELECT rolsuper, rolcreatedb, rolcreaterole, rolinherit, rolreplication, rolbypassrls
                FROM pg_roles
                WHERE rolname = 'l0_dark_readonly'
                """.trimIndent(),
            ).use { ps ->
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next(), "l0_dark_readonly role must exist")
                    assertFalse(rs.getBoolean("rolsuper"))
                    assertFalse(rs.getBoolean("rolcreatedb"))
                    assertFalse(rs.getBoolean("rolcreaterole"))
                    assertFalse(rs.getBoolean("rolinherit"))
                    assertFalse(rs.getBoolean("rolreplication"))
                    assertFalse(rs.getBoolean("rolbypassrls"))
                }
            }

            // Verify dark_ro.v1_counterparties does NOT expose pii_contact_tokens or bank_master_ref
            conn.prepareStatement(
                """
                SELECT column_name
                FROM information_schema.columns
                WHERE table_schema = 'dark_ro' AND table_name = 'v1_counterparties'
                """.trimIndent(),
            ).use { ps ->
                val cols = mutableSetOf<String>()
                ps.executeQuery().use { rs -> while (rs.next()) cols.add(rs.getString(1)) }
                assertFalse("pii_contact_tokens" in cols, "pii_contact_tokens must NEVER appear in dark_ro.v1_counterparties")
                assertFalse("bank_master_ref" in cols, "bank_master_ref must NEVER appear in dark_ro.v1_counterparties")
            }
        }

        // 2. Verify l0_dark_readonly CAN read all 3 versioned views and HR Class-0 PII rows are excluded
        DarkWallDatabase.createPool(cfg, cfg.darkReadonlyRole, cfg.darkReadonlyPassword, "dark-ro-test", maxPoolSize = 2).use { roPool ->
            val contracts = DarkWallDatabase.queryContractsReadOnly(roPool, entityId)
            assertEquals(contracts.size, 1, "Only non-HR commercial contract should be visible")
            assertEquals(contracts.single().contractCode, "SYNTH-CTR-2026-001")
            assertEquals(contracts.single().vatIncludedAmountMinor, 220_000_000L)
            assertEquals(contracts.single().contractDurationDays, 182)

            val counterparties = DarkWallDatabase.queryCounterpartiesReadOnly(roPool, entityId)
            assertEquals(counterparties.size, 1)
            assertEquals(counterparties.single().partyId, "PARTY_SYNTH_SUPP_01")
            assertEquals(counterparties.single().bizRegNo, "1234567890")
            assertEquals(counterparties.single().dartCorpCode, "00999001")

            val lines = DarkWallDatabase.queryDeliveryLinesReadOnly(roPool, entityId)
            assertEquals(lines.size, 1, "HR Class-0 PII delivery leg must be excluded by security_barrier")
            assertEquals(lines.single().functionalAmount, 50_000_000L)
        }
    }

    @Test
    fun test02DarkReadOnlyRoleHardDeniedOnPiiT3CoreAndAllModuleSchemas() {
        DarkWallPgTestSandbox.ensureDatabaseAndDarkWall(cfg, resetSchemas = true)
        DarkWallPgTestSandbox.seedSyntheticCoreFixtures(cfg, entityId.value)

        val deniedReadStatements = listOf(
            "pii_vault.person_pii SELECT" to "SELECT * FROM pii_vault.person_pii",
            "pii_vault.dek SELECT" to "SELECT * FROM pii_vault.dek",
            "t3.sealed_act SELECT" to "SELECT * FROM t3.sealed_act",
            "public.event SELECT" to "SELECT * FROM public.event",
            "public.t1_counterparty SELECT" to "SELECT * FROM public.t1_counterparty",
            "public.ledger_leg SELECT" to "SELECT * FROM public.ledger_leg",
            "l1_acct SELECT" to "SELECT * FROM l1_acct.probe_guard_table",
            "approval_desk SELECT" to "SELECT * FROM approval_desk.probe_guard_table",
            "core_memory SELECT" to "SELECT * FROM core_memory.probe_guard_table",
            "brain SELECT" to "SELECT * FROM brain.probe_guard_table",
            "gateway SELECT" to "SELECT * FROM gateway.probe_guard_table",
            "onboarding SELECT" to "SELECT * FROM onboarding.probe_guard_table",
            "dark_packs SELECT" to "SELECT * FROM dark_packs.price_linkage_draft_packet",
        )
        for ((label, sql) in deniedReadStatements) {
            assertSqlDenied(cfg.darkReadonlyRole, cfg.darkReadonlyPassword, sql, label)
        }

        val deniedWriteAndDosStatements = listOf(
            "public.t1_counterparty UPDATE" to "UPDATE public.t1_counterparty SET canonical_name = 'TAMPER'",
            "public.event DELETE" to "DELETE FROM public.event",
            "public.record_head TRUNCATE" to "TRUNCATE TABLE public.record_head",
            "l1_acct INSERT" to "INSERT INTO l1_acct.probe_guard_table VALUES (gen_random_uuid(), 'E1', 'X')",
            "approval_desk INSERT" to "INSERT INTO approval_desk.probe_guard_table VALUES (gen_random_uuid(), 'E1', 'X')",
            "core_memory INSERT" to "INSERT INTO core_memory.probe_guard_table VALUES (gen_random_uuid(), 'E1', 'X')",
            "brain INSERT" to "INSERT INTO brain.probe_guard_table VALUES (gen_random_uuid(), 'E1', 'X')",
            "gateway INSERT" to "INSERT INTO gateway.probe_guard_table VALUES (gen_random_uuid(), 'E1', 'X')",
            "onboarding INSERT" to "INSERT INTO onboarding.probe_guard_table VALUES (gen_random_uuid(), 'E1', 'X')",
            "CREATE TEMP TABLE" to "CREATE TEMP TABLE illegal_tmp (id INT)",
            "pg_advisory_lock DoS" to "SELECT pg_advisory_lock(424242)",
        )
        for ((label, sql) in deniedWriteAndDosStatements) {
            assertSqlDenied(cfg.darkReadonlyRole, cfg.darkReadonlyPassword, sql, label)
        }
    }

    @Test
    fun test03BidirectionalIsolationCoreWriterBlockedFromDarkPacksAndDarkWriterBlockedFromCore() {
        DarkWallPgTestSandbox.ensureDatabaseAndDarkWall(cfg, resetSchemas = true)
        DarkWallPgTestSandbox.seedSyntheticCoreFixtures(cfg, entityId.value)

        // 1. l0_core_writer MUST NOT read or write dark_packs.*
        assertSqlDenied(
            DarkWallPgTestSandbox.CORE_WRITER_ROLE,
            DarkWallPgTestSandbox.CORE_WRITER_PW,
            "SELECT * FROM dark_packs.price_linkage_draft_packet",
            "l0_core_writer SELECT dark_packs",
        )
        assertSqlDenied(
            DarkWallPgTestSandbox.CORE_WRITER_ROLE,
            DarkWallPgTestSandbox.CORE_WRITER_PW,
            """
            INSERT INTO dark_packs.price_linkage_draft_packet (
                draft_packet_id, entity_id, contract_code, counterparty_party_id,
                law_statute_id, law_version, as_of_date, law_effective_from_date, law_effective_through_date,
                eligible, trigger_direction, delivered_qty_minor, base_unit_price_minor,
                adjusted_unit_price_minor, unit_delta_minor, total_adjustment_minor,
                packet_payload_json, packet_sha256
            ) VALUES (
                gen_random_uuid(), 'E1', 'C1', 'P1', 'Act_21340_2026_12_03', 'V1',
                DATE '2026-12-07', DATE '2026-12-03', DATE '2027-12-31',
                TRUE, 'UPWARD_ADJUSTMENT', 10, 1000, 1100, 100, 1000, '{}'::jsonb, 'sha256:x'
            )
            """.trimIndent(),
            "l0_core_writer INSERT dark_packs",
        )

        // 2. l0_dark_ephemeral_writer MUST NOT read/write core or sibling schemas
        for (sql in listOf(
            "SELECT * FROM public.event",
            "SELECT * FROM pii_vault.person_pii",
            "SELECT * FROM t3.sealed_act",
            "INSERT INTO l1_acct.probe_guard_table VALUES (gen_random_uuid(), 'E1', 'X')",
            "DELETE FROM dark_packs.price_linkage_draft_packet",
        )) {
            assertSqlDenied(cfg.darkEphemeralWriterRole, cfg.darkEphemeralWriterPassword, sql, "ephemeral_writer:$sql")
        }

        // 3. DB CHECK constraints inside dark_packs block credit_score, future rcept_dt, auto_send=true, and stale law
        assertSqlDenied(
            cfg.darkEphemeralWriterRole,
            cfg.darkEphemeralWriterPassword,
            """
            INSERT INTO dark_packs.distress_radar_factual_alert (
                alert_id, entity_id, counterparty_party_id, law_statute_id, law_version,
                as_of_date, law_effective_from_date, law_effective_through_date, max_rcept_dt,
                factual_flags_json, evidence_sources_json, alert_sha256
            ) VALUES (
                '${UUID.randomUUID()}', 'E1', 'P1', 'KR_CREDIT_INFO_ACT_S2_S6', 'V1',
                DATE '2026-12-07', DATE '2026-01-01', DATE '2027-12-31', DATE '2026-12-07',
                '{"credit_score": 720}'::jsonb, '[]'::jsonb, 'sha256:bad'
            )
            """.trimIndent(),
            "DB CHECK forbids credit_score",
        )
        assertSqlDenied(
            cfg.darkEphemeralWriterRole,
            cfg.darkEphemeralWriterPassword,
            """
            INSERT INTO dark_packs.distress_radar_factual_alert (
                alert_id, entity_id, counterparty_party_id, law_statute_id, law_version,
                as_of_date, law_effective_from_date, law_effective_through_date, max_rcept_dt,
                factual_flags_json, evidence_sources_json, alert_sha256
            ) VALUES (
                '${UUID.randomUUID()}', 'E1', 'P1', 'KR_CREDIT_INFO_ACT_S2_S6', 'V1',
                DATE '2026-03-15', DATE '2026-01-01', DATE '2027-12-31', DATE '2026-03-31',
                '{"flags":[]}'::jsonb, '[]'::jsonb, 'sha256:future'
            )
            """.trimIndent(),
            "DB CHECK forbids future rcept_dt > as_of_date",
        )
        assertSqlDenied(
            cfg.darkEphemeralWriterRole,
            cfg.darkEphemeralWriterPassword,
            """
            INSERT INTO dark_packs.price_linkage_draft_packet (
                draft_packet_id, entity_id, contract_code, counterparty_party_id,
                law_statute_id, law_version, as_of_date, law_effective_from_date, law_effective_through_date,
                eligible, trigger_direction, delivered_qty_minor, base_unit_price_minor,
                adjusted_unit_price_minor, unit_delta_minor, total_adjustment_minor,
                auto_send_allowed, packet_payload_json, packet_sha256
            ) VALUES (
                '${UUID.randomUUID()}', 'E1', 'C1', 'P1', 'Act_21340_2026_12_03', 'V1',
                DATE '2026-12-07', DATE '2026-12-03', DATE '2027-12-31',
                TRUE, 'UPWARD_ADJUSTMENT', 10, 1000, 1100, 100, 1000,
                TRUE, '{}'::jsonb, 'sha256:autosend'
            )
            """.trimIndent(),
            "DB CHECK forbids auto_send_allowed = TRUE",
        )
    }

    @Test
    fun test04LawVersionStaleAndPreLiveGateMetadataFailClosed() {
        val staleStamp = LawVersionStamp(
            statuteId = "Act_21340_2026_12_03",
            lawVersion = "KR_SUBCONTRACT_LINKAGE_ACT_21340_2026_12_03",
            asOfDate = LocalDate.of(2028, 1, 1),
            lawEffectiveFromDate = LocalDate.of(2026, 12, 3),
            lawEffectiveThroughDate = LocalDate.of(2027, 12, 31),
            sourceAuthority = "FTC_C4_01+LAWMCP",
        )
        val shadowPolicy = DarkLeafRuntimePolicy(
            leafId = "R3-02",
            activationState = DarkLeafActivationState.SHADOW_CLEAN_ROOM_EVAL,
        )
        try {
            DarkLeafRuntimeGuard.assertRunnable(shadowPolicy, staleStamp)
            fail("Expected ERR_DARK_LAW_VERSION_STALE")
        } catch (e: DarkPackError) {
            assertEquals(e.code, "ERR_DARK_LAW_VERSION_STALE")
        }

        val freshStamp = staleStamp.copy(asOfDate = LocalDate.of(2026, 12, 7))
        // Default policy MUST be DISABLED_VERIFIED
        val defaultPolicy = DarkLeafRuntimePolicy(leafId = "R3-02")
        assertEquals(defaultPolicy.activationState, DarkLeafActivationState.DISABLED_VERIFIED)
        assertEquals(defaultPolicy.preLiveGate.requiredMinBlindTraps, 50)
        assertEquals(defaultPolicy.preLiveGate.requiredPreLiveHumanSampleN, 30)
        assertEquals(defaultPolicy.preLiveGate.requiredQuarterlyHumanSampleN, 15)
        try {
            DarkLeafRuntimeGuard.assertRunnable(defaultPolicy, freshStamp)
            fail("Expected ERR_DARK_LEAF_DISABLED_VERIFIED")
        } catch (e: DarkPackError) {
            assertEquals(e.code, "ERR_DARK_LEAF_DISABLED_VERIFIED")
        }

        // LIVE with <50 blind traps or <30 human expert samples MUST fail closed
        val unmetLivePolicy = DarkLeafRuntimePolicy(
            leafId = "R3-02",
            activationState = DarkLeafActivationState.LIVE,
            preLiveGate = PreLiveGateMetadata(
                observedBlindTrapsPassed = 49,
                observedPreLiveHumanSampleN = 30,
                founderAndStatutorySignOff = true,
            ),
        )
        try {
            DarkLeafRuntimeGuard.assertRunnable(unmetLivePolicy, freshStamp)
            fail("Expected ERR_DARK_LEAF_PRE_LIVE_GATE_UNMET")
        } catch (e: DarkPackError) {
            assertEquals(e.code, "ERR_DARK_LEAF_PRE_LIVE_GATE_UNMET")
        }
    }
}
