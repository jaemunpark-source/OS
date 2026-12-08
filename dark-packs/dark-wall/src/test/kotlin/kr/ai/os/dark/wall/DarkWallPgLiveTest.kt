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

    /**
     * Asserts strict PostgreSQL ACL denial (SQLSTATE 42501 ONLY).
     * When [forceReadWriteSession] is true, overrides l0_dark_readonly's USERSET
     * default_transaction_read_only GUC via SET TRANSACTION READ WRITE so 25006 can NEVER
     * mask an underlying ACL leak.
     */
    private fun assertAclDenied(
        role: String,
        password: String,
        sql: String,
        label: String,
        forceReadWriteSession: Boolean = false,
    ) {
        DriverManager.getConnection(cfg.jdbcUrl(), role, password).use { conn ->
            if (forceReadWriteSession) {
                conn.autoCommit = false
                conn.createStatement().use { st -> st.execute("SET TRANSACTION READ WRITE") }
            } else {
                conn.autoCommit = true
            }
            try {
                conn.createStatement().use { st -> st.execute(sql) }
                fail("Expected role '$role' to be ACL-DENIED (42501) on [$label], but SQL succeeded: $sql")
            } catch (e: PSQLException) {
                val state = e.sqlState ?: ""
                assertEquals(
                    "42501",
                    state,
                    "Expected strict ACL denial SQLSTATE 42501 on [$label] (never 25006 read-only masking), got sqlState=$state msg=${e.message}",
                )
            } finally {
                if (forceReadWriteSession) {
                    runCatching { conn.rollback() }.onFailure { /* cleanup */ }
                }
            }
        }
    }

    private fun assertCheckConstraintViolation(
        role: String,
        password: String,
        sql: String,
        label: String,
    ) {
        DriverManager.getConnection(cfg.jdbcUrl(), role, password).use { conn ->
            conn.autoCommit = true
            try {
                conn.createStatement().use { st -> st.execute(sql) }
                fail("Expected CHECK violation (23514) on [$label], but SQL succeeded")
            } catch (e: PSQLException) {
                assertEquals(
                    "23514",
                    e.sqlState ?: "",
                    "Expected strict CHECK violation SQLSTATE 23514 on [$label], got sqlState=${e.sqlState} msg=${e.message}",
                )
            }
        }
    }

    @Test
    fun test01RoleAttributesAndVersionedReadOnlyViewsExcludePiiAndHr() {
        DarkWallPgTestSandbox.ensureDatabaseAndDarkWall(cfg, resetSchemas = true)
        DarkWallPgTestSandbox.seedSyntheticCoreFixtures(cfg, entityId.value)

        // 1. Verify l0_dark_readonly and l0_dark_ephemeral_writer role flags in pg_roles
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            for (roleName in listOf("l0_dark_readonly", "l0_dark_ephemeral_writer")) {
                conn.prepareStatement(
                    """
                    SELECT rolsuper, rolcreatedb, rolcreaterole, rolinherit, rolreplication, rolbypassrls
                    FROM pg_roles
                    WHERE rolname = ?
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, roleName)
                    ps.executeQuery().use { rs ->
                        assertTrue(rs.next(), "$roleName role must exist")
                        assertFalse(rs.getBoolean("rolsuper"))
                        assertFalse(rs.getBoolean("rolcreatedb"))
                        assertFalse(rs.getBoolean("rolcreaterole"))
                        assertFalse(rs.getBoolean("rolinherit"))
                        assertFalse(rs.getBoolean("rolreplication"))
                        assertFalse(rs.getBoolean("rolbypassrls"))
                    }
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
            assertEquals(1, contracts.size, "Only non-HR commercial contract should be visible")
            assertEquals("SYNTH-CTR-2026-001", contracts.single().contractCode)
            assertEquals(220_000_000L, contracts.single().vatIncludedAmountMinor)
            assertEquals(182, contracts.single().contractDurationDays)

            val counterparties = DarkWallDatabase.queryCounterpartiesReadOnly(roPool, entityId)
            assertEquals(1, counterparties.size)
            assertEquals("PARTY_SYNTH_SUPP_01", counterparties.single().partyId)
            assertEquals("1234567890", counterparties.single().bizRegNo)
            assertEquals("00999001", counterparties.single().dartCorpCode)

            val lines = DarkWallDatabase.queryDeliveryLinesReadOnly(roPool, entityId)
            assertEquals(1, lines.size, "HR Class-0 PII delivery leg must be excluded by security_barrier")
            assertEquals(50_000_000L, lines.single().functionalAmount)
        }
    }

    @Test
    fun test02DarkReadOnlyRoleHardDeniedStrict42501AndZeroCatalogPrivileges() {
        DarkWallPgTestSandbox.ensureDatabaseAndDarkWall(cfg, resetSchemas = true)
        DarkWallPgTestSandbox.seedSyntheticCoreFixtures(cfg, entityId.value)

        // 1. Direct PostgreSQL catalog privilege assertions (catches dangling table/schema/fn grants even without schema USAGE)
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            val forbiddenSchemas = listOf(
                "public", "t3", "pii_vault", "l1_acct", "approval_desk",
                "core_memory", "brain", "gateway", "onboarding", "dark_packs",
            )
            for (sch in forbiddenSchemas) {
                for (priv in listOf("USAGE", "CREATE")) {
                    adminConn.prepareStatement("SELECT has_schema_privilege('l0_dark_readonly', ?, ?)").use { ps ->
                        ps.setString(1, sch)
                        ps.setString(2, priv)
                        ps.executeQuery().use { rs ->
                            rs.next()
                            assertFalse(rs.getBoolean(1), "l0_dark_readonly MUST NOT hold $priv on schema $sch")
                        }
                    }
                }
            }

            val forbiddenTables = listOf(
                "pii_vault.person_pii", "pii_vault.dek", "t3.sealed_act",
                "public.event", "public.t1_counterparty", "public.ledger_leg", "public.record_head",
                "l1_acct.probe_guard_table", "approval_desk.probe_guard_table", "core_memory.probe_guard_table",
                "brain.probe_guard_table", "gateway.probe_guard_table", "onboarding.probe_guard_table",
                "dark_packs.price_linkage_draft_packet", "dark_packs.distress_radar_factual_alert",
            )
            for (tbl in forbiddenTables) {
                for (priv in listOf("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE")) {
                    adminConn.prepareStatement("SELECT has_table_privilege('l0_dark_readonly', ?, ?)").use { ps ->
                        ps.setString(1, tbl)
                        ps.setString(2, priv)
                        ps.executeQuery().use { rs ->
                            rs.next()
                            assertFalse(rs.getBoolean(1), "l0_dark_readonly MUST NOT hold $priv on $tbl")
                        }
                    }
                }
            }

            for (dbPriv in listOf("TEMP", "CREATE")) {
                adminConn.prepareStatement("SELECT has_database_privilege('l0_dark_readonly', current_database(), ?)").use { ps ->
                    ps.setString(1, dbPriv)
                    ps.executeQuery().use { rs ->
                        rs.next()
                        assertFalse(rs.getBoolean(1), "l0_dark_readonly MUST NOT hold $dbPriv on database")
                    }
                }
            }

            for (fn in listOf(
                "public.fn_period_partitions_provisioned(text)",
                "public.fn_ensure_period_partitions(text)",
                "pg_catalog.pg_advisory_lock(bigint)",
            )) {
                adminConn.prepareStatement("SELECT has_function_privilege('l0_dark_readonly', ?, 'EXECUTE')").use { ps ->
                    ps.setString(1, fn)
                    ps.executeQuery().use { rs ->
                        rs.next()
                        assertFalse(rs.getBoolean(1), "l0_dark_readonly MUST NOT hold EXECUTE on $fn")
                    }
                }
            }
        }

        // 2. Live execution probes requiring strict 42501 on reads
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
            assertAclDenied(cfg.darkReadonlyRole, cfg.darkReadonlyPassword, sql, label, forceReadWriteSession = false)
        }

        // 3. Live write/TEMP/DoS probes executed inside SET TRANSACTION READ WRITE so 25006 CANNOT mask ACLs!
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
            assertAclDenied(cfg.darkReadonlyRole, cfg.darkReadonlyPassword, sql, label, forceReadWriteSession = true)
        }
    }

    @Test
    fun test03BidirectionalIsolationAndRecursiveCreditInfoActDbCheck() {
        DarkWallPgTestSandbox.ensureDatabaseAndDarkWall(cfg, resetSchemas = true)
        DarkWallPgTestSandbox.seedSyntheticCoreFixtures(cfg, entityId.value)

        // 1. l0_core_writer MUST NOT read or write dark_packs.*
        assertAclDenied(
            DarkWallPgTestSandbox.CORE_WRITER_ROLE,
            DarkWallPgTestSandbox.CORE_WRITER_PW,
            "SELECT * FROM dark_packs.price_linkage_draft_packet",
            "l0_core_writer SELECT dark_packs",
        )
        assertAclDenied(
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
            assertAclDenied(cfg.darkEphemeralWriterRole, cfg.darkEphemeralWriterPassword, sql, "ephemeral_writer:$sql")
        }

        // 3. DB CHECK constraints block BOTH top-level AND nested production-shape credit_score/grade payloads!
        assertCheckConstraintViolation(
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
                '{"credit_score": 720}'::jsonb, '[]'::jsonb, 'sha256:bad_top'
            )
            """.trimIndent(),
            "DB CHECK forbids top-level credit_score",
        )
        assertCheckConstraintViolation(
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
                '{"factual_flags": [{"code": "X", "credit_score": 720, "credit_grade": "BBB-"}]}'::jsonb, '[]'::jsonb, 'sha256:bad_nested'
            )
            """.trimIndent(),
            "DB CHECK forbids nested factual_flags credit_score/credit_grade",
        )
        val bypassedPayloads = listOf(
            "camelCase creditScore" to """{"factual_flags": [{"code": "X", "creditScore": 720}]}""",
            "camelCase creditGrade" to """{"factual_flags": [{"code": "X", "creditGrade": "BBB-"}]}""",
            "camelCase defaultProbability" to """{"factual_flags": [{"code": "X", "defaultProbability": 1500}]}""",
            "Korean 신용등급 key" to """{"신용등급": "BBB-"}""",
            "Korean 신용등급 summary value" to """{"factual_flags": [{"metric_name": "nts_status_code_num", "factual_summary_ko": "신용등급 BBB- 판정"}]}""",
            "metric_name credit_score" to """{"factual_flags": [{"metric_name": "credit_score", "metric_value_minor": 720}]}""",
            "metricName credit_score" to """{"factual_flags": [{"metricName": "credit_score", "metric_value_minor": 720}]}""",
            "unallowlisted metric_name" to """{"factual_flags": [{"metric_name": "custom_rank", "metric_value_minor": 1}]}""",
        )
        for ((label, payload) in bypassedPayloads) {
            assertCheckConstraintViolation(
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
                    '$payload'::jsonb, '[]'::jsonb, 'sha256:bad_bypass'
                )
                """.trimIndent(),
                "DB CHECK forbids $label",
            )
        }
        assertCheckConstraintViolation(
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
                '{"factual_flags":[]}'::jsonb, '[]'::jsonb, 'sha256:future'
            )
            """.trimIndent(),
            "DB CHECK forbids future rcept_dt > as_of_date",
        )
        assertCheckConstraintViolation(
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
    fun test04LawVersionWindowStaleNotYetEffectiveAndPreLiveGateMetadata() {
        val baseStamp = LawVersionStamp(
            statuteId = "Act_21340_2026_12_03",
            lawVersion = "KR_SUBCONTRACT_LINKAGE_ACT_21340_2026_12_03",
            asOfDate = LocalDate.of(2026, 12, 7),
            lawEffectiveFromDate = LocalDate.of(2026, 12, 3),
            lawEffectiveThroughDate = LocalDate.of(2027, 12, 31),
            sourceAuthority = "FTC_C4_01+LAWMCP",
        )
        val shadowPolicy = DarkLeafRuntimePolicy(
            leafId = "R3-02",
            activationState = DarkLeafActivationState.SHADOW_CLEAN_ROOM_EVAL,
        )
        // Stale law (asOfDate > lawEffectiveThroughDate) -> ERR_DARK_LAW_VERSION_STALE
        try {
            DarkLeafRuntimeGuard.assertRunnable(shadowPolicy, baseStamp.copy(asOfDate = LocalDate.of(2028, 1, 1)))
            fail("Expected ERR_DARK_LAW_VERSION_STALE")
        } catch (e: DarkPackError) {
            assertEquals("ERR_DARK_LAW_VERSION_STALE", e.code)
        }

        // Blank lawVersion -> ERR_DARK_LAW_VERSION_MISSING
        try {
            DarkLeafRuntimeGuard.assertRunnable(shadowPolicy, baseStamp.copy(lawVersion = "   "))
            fail("Expected ERR_DARK_LAW_VERSION_MISSING")
        } catch (e: DarkPackError) {
            assertEquals("ERR_DARK_LAW_VERSION_MISSING", e.code)
        }

        // Pre-effective law (asOfDate < lawEffectiveFromDate) -> ERR_DARK_LAW_VERSION_NOT_YET_EFFECTIVE
        try {
            DarkLeafRuntimeGuard.assertRunnable(shadowPolicy, baseStamp.copy(asOfDate = LocalDate.of(2026, 12, 2)))
            fail("Expected ERR_DARK_LAW_VERSION_NOT_YET_EFFECTIVE")
        } catch (e: DarkPackError) {
            assertEquals("ERR_DARK_LAW_VERSION_NOT_YET_EFFECTIVE", e.code)
        }

        // Default policy MUST be DISABLED_VERIFIED with F-11/A-04 floors (50 / 30 / 15)
        val defaultPolicy = DarkLeafRuntimePolicy(leafId = "R3-02")
        assertEquals(DarkLeafActivationState.DISABLED_VERIFIED, defaultPolicy.activationState)
        assertEquals(50, defaultPolicy.preLiveGate.requiredMinBlindTraps)
        assertEquals(30, defaultPolicy.preLiveGate.requiredPreLiveHumanSampleN)
        assertEquals(15, defaultPolicy.preLiveGate.requiredQuarterlyHumanSampleN)
        try {
            DarkLeafRuntimeGuard.assertRunnable(defaultPolicy, baseStamp)
            fail("Expected ERR_DARK_LEAF_DISABLED_VERIFIED")
        } catch (e: DarkPackError) {
            assertEquals("ERR_DARK_LEAF_DISABLED_VERIFIED", e.code)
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
            DarkLeafRuntimeGuard.assertRunnable(unmetLivePolicy, baseStamp)
            fail("Expected ERR_DARK_LEAF_PRE_LIVE_GATE_UNMET")
        } catch (e: DarkPackError) {
            assertEquals("ERR_DARK_LEAF_PRE_LIVE_GATE_UNMET", e.code)
        }
    }

    @Test
    fun test05FreshDefaultPublicSchemaAndSiblingPublicGrantsLockedDownByDarkWall() {
        DarkWallPgTestSandbox.ensureDatabaseAndDarkWall(cfg, resetSchemas = true)

        // Simulate fresh PostgreSQL initdb defaults: PUBLIC holds USAGE on public + EXECUTE on public functions + USAGE on l1_acct
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            adminConn.autoCommit = true
            adminConn.createStatement().use { st ->
                st.execute("GRANT USAGE ON SCHEMA public TO PUBLIC")
                st.execute("GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO PUBLIC")
                st.execute("GRANT USAGE ON SCHEMA l1_acct TO PUBLIC")
            }
        }

        // Re-applying dark_wall_v1.sql MUST strip all PUBLIC defaults so l0_dark_readonly gets ZERO public/l1_acct access
        DarkWallDatabase.applyDarkWall(cfg)

        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            adminConn.prepareStatement("SELECT has_schema_privilege('l0_dark_readonly', 'public', 'USAGE')").use { ps ->
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertFalse(rs.getBoolean(1), "PUBLIC USAGE on public must be stripped by dark_wall_v1.sql")
                }
            }
            adminConn.prepareStatement("SELECT has_function_privilege('l0_dark_readonly', 'public.fn_period_partitions_provisioned(text)', 'EXECUTE')").use { ps ->
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertFalse(rs.getBoolean(1), "PUBLIC EXECUTE on public functions must be stripped by dark_wall_v1.sql")
                }
            }
            adminConn.prepareStatement("SELECT has_schema_privilege('l0_dark_readonly', 'l1_acct', 'USAGE')").use { ps ->
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertFalse(rs.getBoolean(1), "PUBLIC USAGE on l1_acct must be stripped by dark_wall_v1.sql")
                }
            }
        }

        assertAclDenied(
            cfg.darkReadonlyRole,
            cfg.darkReadonlyPassword,
            "SELECT public.fn_period_partitions_provisioned('2026-12')",
            "l0_dark_readonly EXECUTE public.fn_period_partitions_provisioned",
        )
    }
}
