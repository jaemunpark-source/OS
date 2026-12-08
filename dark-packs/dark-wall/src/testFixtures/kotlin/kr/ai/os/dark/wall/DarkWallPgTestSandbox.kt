package kr.ai.os.dark.wall

import java.io.File
import java.sql.DriverManager
import java.time.LocalDate
import java.util.UUID

/**
 * Shared live-PG18 test sandbox bootstrapper for dark-packs tests.
 * Creates isolated database `os_dark_packs_test` (never touches `os_layer0_test`),
 * applies real canonical core DDL (`core-layer0/src/main/resources/sql/schema_v52.sql`)
 * plus representative sibling module schemas, then applies `dark-packs/sql/dark_wall_v1.sql`.
 */
object DarkWallPgTestSandbox {
    const val CORE_WRITER_ROLE = "l0_core_writer"
    const val CORE_WRITER_PW = "l0_core_writer_local_pw"

    private fun locateRepoRoot(): File {
        var cur = File(System.getProperty("user.dir")).canonicalFile
        repeat(5) {
            if (File(cur, "core-layer0/src/main/resources/sql/schema_v52.sql").exists()) {
                return cur
            }
            cur = cur.parentFile ?: return@repeat
        }
        throw IllegalStateException("Cannot locate repo root containing core-layer0/src/main/resources/sql/schema_v52.sql")
    }

    fun ensureDatabaseAndDarkWall(cfg: DarkPgConfig = DarkPgConfig(), resetSchemas: Boolean = true) {
        ensureDatabaseExists(cfg)
        val coreDdl = File(locateRepoRoot(), "core-layer0/src/main/resources/sql/schema_v52.sql").readText()

        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.autoCommit = false
            try {
                conn.createStatement().use { st ->
                    if (resetSchemas) {
                        st.execute("DROP PUBLICATION IF EXISTS b1_causal_stream")
                        st.execute(
                            "DROP SCHEMA IF EXISTS dark_ro, dark_packs, l1_acct, approval_desk, core_memory, brain, gateway, onboarding, t3, pii_vault, public CASCADE",
                        )
                        st.execute("CREATE SCHEMA public")
                    }
                    st.execute(
                        """
                        DO ${'$'}${'$'}
                        BEGIN
                            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '$CORE_WRITER_ROLE') THEN
                                CREATE ROLE $CORE_WRITER_ROLE LOGIN PASSWORD '$CORE_WRITER_PW' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
                            END IF;
                        END
                        ${'$'}${'$'};
                        """.trimIndent(),
                    )
                    st.execute("ALTER ROLE $CORE_WRITER_ROLE WITH LOGIN PASSWORD '$CORE_WRITER_PW'")
                    st.execute(coreDdl)

                    // Provision sibling module schemas with representative probe tables to verify hard physical denial.
                    val siblingSchemas = listOf("l1_acct", "approval_desk", "core_memory", "brain", "gateway", "onboarding")
                    for (sch in siblingSchemas) {
                        st.execute("CREATE SCHEMA IF NOT EXISTS $sch")
                        st.execute(
                            """
                            CREATE TABLE IF NOT EXISTS $sch.probe_guard_table (
                                row_id UUID PRIMARY KEY,
                                entity_id TEXT NOT NULL,
                                payload_note TEXT NOT NULL
                            )
                            """.trimIndent(),
                        )
                        st.execute("REVOKE ALL ON SCHEMA $sch FROM PUBLIC")
                        st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA $sch FROM PUBLIC")
                    }

                    // Grant l0_core_writer canonical core access (mirroring core-layer0) so we can prove
                    // l0_core_writer is still blocked from writing dark_packs.*.
                    st.execute("GRANT USAGE ON SCHEMA public, t3, pii_vault TO $CORE_WRITER_ROLE")
                    st.execute("GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO $CORE_WRITER_ROLE")
                    st.execute("GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA t3 TO $CORE_WRITER_ROLE")
                    st.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA pii_vault TO $CORE_WRITER_ROLE")

                    // Pre-provision 2026-12 partitions for synthetic fixtures.
                    st.execute("SELECT public.fn_ensure_period_partitions('2026-12')")
                }
                conn.commit()
            } catch (e: Exception) {
                runCatching { conn.rollback() }.onFailure { rbErr -> e.addSuppressed(rbErr) }
                throw e
            }
        }

        // Apply dark_wall_v1.sql twice to prove DDL idempotency.
        DarkWallDatabase.applyDarkWall(cfg)
        DarkWallDatabase.applyDarkWall(cfg)
    }

    private fun ensureDatabaseExists(cfg: DarkPgConfig) {
        DriverManager.getConnection(cfg.jdbcUrl("postgres"), cfg.superUser, cfg.superPassword).use { adminConn ->
            adminConn.autoCommit = true
            val exists = adminConn.prepareStatement("SELECT 1 FROM pg_database WHERE datname = ?").use { ps ->
                ps.setString(1, cfg.database)
                ps.executeQuery().use { rs -> rs.next() }
            }
            if (!exists) {
                require(Regex("^[a-zA-Z0-9_]+$").matches(cfg.database)) { "Unsafe database identifier: ${cfg.database}" }
                adminConn.createStatement().use { st ->
                    st.execute("CREATE DATABASE ${cfg.database}")
                }
            }
        }
    }

    fun seedSyntheticCoreFixtures(cfg: DarkPgConfig = DarkPgConfig(), entityId: String = "ENT_SYNTH_MFG_01") {
        val actId = UUID.randomUUID()
        val hrActId = UUID.randomUUID()
        val contractEventId = UUID.randomUUID()
        val contractRecordId = UUID.randomUUID()
        val hrEventId = UUID.randomUUID()
        val hrRecordId = UUID.randomUUID()
        val deliveryEventId = UUID.randomUUID()
        val deliveryRecordId = UUID.randomUUID()
        val deliveryLegId = UUID.randomUUID()
        val hrDeliveryLegId = UUID.randomUUID()
        val zeroLeaf = ByteArray(32) { 0x11 }

        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.autoCommit = false
            try {
                // Seed two sealed_act rows (one commercial, one HR Class-0 PII)
                val insertAct = """
                    INSERT INTO t3.sealed_act (
                        act_id, entity_id, chain_id, bundle_id, bundle_sha256, t3_seq, recorded_seq,
                        act_kind, outcome, actor_ref_json, model_origin, network_state,
                        act_payload_sha256, prev_entry_sha256, entry_sha256, recorded_at_utc
                    ) VALUES (?, ?, ?, ?, 'sha256:aaa', ?, ?, 'COMMIT', 'COMMITTED', '{"actor_kind":"HUMAN","actor_id":"H1"}'::jsonb,
                              'NONE', 'ROOM1_ZERO_EGRESS', 'sha256:bbb', 'sha256:000', 'sha256:ccc', now())
                """.trimIndent()
                conn.prepareStatement(insertAct).use { ps ->
                    ps.setObject(1, actId)
                    ps.setString(2, entityId)
                    ps.setString(3, "default")
                    ps.setObject(4, UUID.randomUUID())
                    ps.setLong(5, 1L)
                    ps.setLong(6, 1L)
                    ps.executeUpdate()

                    ps.setObject(1, hrActId)
                    ps.setString(2, entityId)
                    ps.setString(3, "hr_confidential")
                    ps.setObject(4, UUID.randomUUID())
                    ps.setLong(5, 1L)
                    ps.setLong(6, 2L)
                    ps.executeUpdate()
                }

                // Seed Class-0 PII row to verify l0_dark_readonly cannot touch pii_vault.*
                conn.prepareStatement(
                    """
                    INSERT INTO pii_vault.person_pii (pii_token_id, entity_id, subject_kind, full_name, gov_id_number)
                    VALUES ('pii_synth_001', ?, 'EMPLOYEE', 'SYNTHETIC_PERSON_A', '900101-1234567')
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId)
                    ps.executeUpdate()
                }

                // Seed counterparty with pii_contact_tokens & bank_master_ref (must be stripped in dark_ro.v1_counterparties)
                conn.prepareStatement(
                    """
                    INSERT INTO public.t1_counterparty (
                        row_id, party_id, entity_id, external_reg_ids_json, canonical_name,
                        alias_names, party_roles, bank_master_ref, attributes_json, pii_contact_tokens, valid_from_seq
                    ) VALUES (
                        ?, 'PARTY_SYNTH_SUPP_01', ?,
                        '{"biz_reg_no":"1234567890","corp_reg_no":"1101110000001","dart_corp_code":"00999001"}'::jsonb,
                        '주식회사 합성정밀부품', ARRAY['합성정밀'], ARRAY['SUPPLIER'],
                        'BANK_SECRET_REF_001', '{"counterparty_tier":"TIER1","is_sme":true}'::jsonb,
                        ARRAY['pii_synth_001'], 1
                    )
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId)
                    ps.executeUpdate()
                }

                // Seed commercial contract event + record_head + HR fenced contract event + record_head
                val insertEvent = """
                    INSERT INTO public.event (
                        event_id, entity_id, chain_id, recorded_seq, recorded_at, occurred_on,
                        governing_contract_signed_on, attributed_period, book_id, pack_id,
                        record_type, record_id, version_no, status, compartment_id,
                        security_fence_tags, effective_from_on, effective_to_on,
                        payload_json, content_sha256, zk_leaf_sha256, actor_ref, taint_envelope, authority_act_id
                    ) VALUES (
                        ?, ?, ?, ?, now(), ?, ?, '2026-12', 'STATUTORY', 'commercial.v1',
                        ?, ?, 1, 'ACTIVE', ?, ?, ?, ?, ?::jsonb, 'sha256:ev1', ?,
                        '{"actor_kind":"HUMAN","actor_id":"H1"}'::jsonb,
                        '{"origin":"INTERNAL_TRUSTED","verified":true}'::jsonb, ?
                    )
                """.trimIndent()
                val contractPayload = """
                    {
                      "contract_code": "SYNTH-CTR-2026-001",
                      "counterparty_party_id": "PARTY_SYNTH_SUPP_01",
                      "supply_amount_minor": 200000000,
                      "vat_included_amount_minor": 220000000,
                      "currency_code": "KRW",
                      "unit_scale": 0,
                      "linkage_clause": {
                        "major_input_kind": "MAJOR_ENERGY",
                        "trigger_bps": 500,
                        "cap_bps": 800
                      }
                    }
                """.trimIndent()
                conn.prepareStatement(insertEvent).use { ps ->
                    ps.setObject(1, contractEventId)
                    ps.setString(2, entityId)
                    ps.setString(3, "default")
                    ps.setLong(4, 10L)
                    ps.setObject(5, LocalDate.of(2026, 12, 4))
                    ps.setObject(6, LocalDate.of(2026, 12, 4))
                    ps.setString(7, "commercial.supply_contract")
                    ps.setObject(8, contractRecordId)
                    ps.setString(9, "COMMERCIAL_STD")
                    ps.setArray(10, conn.createArrayOf("text", emptyArray<String>()))
                    ps.setObject(11, LocalDate.of(2026, 12, 4))
                    ps.setObject(12, LocalDate.of(2027, 6, 3))
                    ps.setString(13, contractPayload)
                    ps.setBytes(14, zeroLeaf)
                    ps.setObject(15, actId)
                    ps.executeUpdate()

                    // HR fenced contract that MUST be filtered out by dark_ro.v1_entity_contracts
                    ps.setObject(1, hrEventId)
                    ps.setString(2, entityId)
                    ps.setString(3, "hr_confidential")
                    ps.setLong(4, 11L)
                    ps.setObject(5, LocalDate.of(2026, 12, 4))
                    ps.setObject(6, LocalDate.of(2026, 12, 4))
                    ps.setString(7, "commercial.supply_contract")
                    ps.setObject(8, hrRecordId)
                    ps.setString(9, "HR_CLASS0_PII")
                    ps.setArray(10, conn.createArrayOf("text", arrayOf("CLASS0_HR_PII")))
                    ps.setObject(11, LocalDate.of(2026, 12, 4))
                    ps.setObject(12, LocalDate.of(2027, 6, 3))
                    ps.setString(13, """{"contract_code":"HR-SECRET-CTR","counterparty_party_id":"HR_HIDDEN","supply_amount_minor":500000000,"vat_included_amount_minor":550000000}""")
                    ps.setBytes(14, zeroLeaf)
                    ps.setObject(15, hrActId)
                    ps.executeUpdate()

                    // Commercial delivery event
                    ps.setObject(1, deliveryEventId)
                    ps.setString(2, entityId)
                    ps.setString(3, "default")
                    ps.setLong(4, 12L)
                    ps.setObject(5, LocalDate.of(2026, 12, 6))
                    ps.setObject(6, LocalDate.of(2026, 12, 4))
                    ps.setString(7, "commercial.delivery_receipt")
                    ps.setObject(8, deliveryRecordId)
                    ps.setString(9, "COMMERCIAL_STD")
                    ps.setArray(10, conn.createArrayOf("text", emptyArray<String>()))
                    ps.setObject(11, LocalDate.of(2026, 12, 6))
                    ps.setObject(12, LocalDate.of(2026, 12, 6))
                    ps.setString(13, """{"contract_code":"SYNTH-CTR-2026-001"}""")
                    ps.setBytes(14, zeroLeaf)
                    ps.setObject(15, actId)
                    ps.executeUpdate()
                }

                val insertHead = """
                    INSERT INTO public.record_head (
                        entity_id, record_type, record_id, head_event_id, head_attributed_period,
                        version_no, status, compartment_id, effective_fence_tags, content_sha256, payload_json, updated_at_seq
                    ) VALUES (?, 'commercial.supply_contract', ?, ?, '2026-12', 1, 'ACTIVE', ?, ?, 'sha256:rh1', ?::jsonb, ?)
                """.trimIndent()
                conn.prepareStatement(insertHead).use { ps ->
                    ps.setString(1, entityId)
                    ps.setObject(2, contractRecordId)
                    ps.setObject(3, contractEventId)
                    ps.setString(4, "COMMERCIAL_STD")
                    ps.setArray(5, conn.createArrayOf("text", emptyArray<String>()))
                    ps.setString(6, contractPayload)
                    ps.setLong(7, 10L)
                    ps.executeUpdate()

                    ps.setString(1, entityId)
                    ps.setObject(2, hrRecordId)
                    ps.setObject(3, hrEventId)
                    ps.setString(4, "HR_CLASS0_PII")
                    ps.setArray(5, conn.createArrayOf("text", arrayOf("CLASS0_HR_PII")))
                    ps.setString(6, """{"contract_code":"HR-SECRET-CTR","counterparty_party_id":"HR_HIDDEN","supply_amount_minor":500000000,"vat_included_amount_minor":550000000}""")
                    ps.setLong(7, 11L)
                    ps.executeUpdate()
                }

                val insertLeg = """
                    INSERT INTO public.ledger_leg (
                        leg_id, entity_id, recorded_seq, occurred_on, attributed_period, book_id,
                        event_id, compartment_id, resource_class, item_id, lot_id, account_or_bin_id,
                        stock_status, unit_code, unit_scale, functional_currency, txn_amount, functional_amount,
                        party_id, order_or_project_id, zk_leaf_sha256, authority_act_id
                    ) VALUES (?, ?, ?, ?, '2026-12', 'STATUTORY', ?, ?, 'CURRENCY', 'SKU-SYNTH-01', 'LOT-01', '5010_COGS',
                              'N_A', 'KRW', 0, 'KRW', ?, ?, 'PARTY_SYNTH_SUPP_01', 'SYNTH-CTR-2026-001', ?, ?)
                """.trimIndent()
                conn.prepareStatement(insertLeg).use { ps ->
                    ps.setObject(1, deliveryLegId)
                    ps.setString(2, entityId)
                    ps.setLong(3, 12L)
                    ps.setObject(4, LocalDate.of(2026, 12, 6))
                    ps.setObject(5, deliveryEventId)
                    ps.setString(6, "COMMERCIAL_STD")
                    ps.setLong(7, 50_000_000L)
                    ps.setLong(8, 50_000_000L)
                    ps.setBytes(9, zeroLeaf)
                    ps.setObject(10, actId)
                    ps.executeUpdate()

                    // HR compartment leg must be filtered out of dark_ro.v1_delivery_lines
                    ps.setObject(1, hrDeliveryLegId)
                    ps.setString(2, entityId)
                    ps.setLong(3, 13L)
                    ps.setObject(4, LocalDate.of(2026, 12, 6))
                    ps.setObject(5, hrEventId)
                    ps.setString(6, "HR_CLASS0_PII")
                    ps.setLong(7, 9_999_999L)
                    ps.setLong(8, 9_999_999L)
                    ps.setBytes(9, zeroLeaf)
                    ps.setObject(10, hrActId)
                    ps.executeUpdate()
                }

                conn.commit()
            } catch (e: Exception) {
                runCatching { conn.rollback() }.onFailure { rbErr -> e.addSuppressed(rbErr) }
                throw e
            }
        }
    }
}
