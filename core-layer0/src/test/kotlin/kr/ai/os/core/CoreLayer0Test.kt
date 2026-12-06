package kr.ai.os.core

import com.zaxxer.hikari.HikariDataSource
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.sql.DriverManager
import java.sql.SQLException
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class CoreLayer0Test {
    private lateinit var cfg: PgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var readerPool: HikariDataSource
    private lateinit var writeGate: WriteGate

    private val mainEntity = EntityId("ENT_CORE_MAIN")
    private val peerEntity = EntityId("ENT_CORE_PEER")
    private val periodNov = PeriodId("2026-11")

    private val makerActor = ActorRef(ActorKind.HUMAN, "human:maker_1", "SEAT_MAKER", "pers_maker_1", "pkey_maker_1")
    private val checkerActor = ActorRef(ActorKind.HUMAN, "human:checker_1", "SEAT_CHECKER", "pers_checker_1", "pkey_checker_1")
    private val adminActor = ActorRef(ActorKind.HUMAN, "human:admin_1", "SEAT_ADMIN", "pers_admin_1", "pkey_admin_1")

    @BeforeClass
    fun setUp() {
        cfg = PgConfig()
        // Reset cleanly once, then re-apply DDL a second time to verify idempotency.
        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = true)
        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(
            cfg,
            (1..12).map { PeriodId(String.format("2026-%02d", it)) } + PeriodId("2026-12-ADJ1"),
        )
        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "core-writer-test", maxPoolSize = 8)
        readerPool = DatabasePool.createPool(cfg, cfg.readerRole, cfg.readerPassword, "core-reader-test", maxPoolSize = 2, autoCommit = true)
        writeGate = WriteGate(writerPool)
        seedCoreEntity(mainEntity)
        seedCoreEntity(peerEntity)
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::readerPool.isInitialized) readerPool.close()
        if (::writerPool.isInitialized) writerPool.close()
    }

    private fun seedCoreEntity(entityId: EntityId) {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,'default') ON CONFLICT DO NOTHING",
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['vendor.core.v1'],0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            val seats = listOf(
                Triple("SEAT_MAKER", "MAKER", arrayOf("OPS", "PRIVACY")),
                Triple("SEAT_CHECKER", "CHECKER", arrayOf("OPS", "PRIVACY")),
                Triple("SEAT_ADMIN", "ADMIN", arrayOf("OPS", "PRIVACY", "GOV")),
                Triple("SEAT_TEMP", "TEMP", arrayOf("OPS")),
                Triple("SEAT_ISOLATED", "ISO", arrayOf("ISO_ONLY")),
            )
            for ((sid, code, comps) in seats) {
                conn.prepareStatement(
                    "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, status, valid_from_seq) VALUES (?,?,?,?,'INDIVIDUAL_SEAT',?,'ACTIVE',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, sid)
                    ps.setString(3, entityId.value)
                    ps.setString(4, code)
                    ps.setArray(5, conn.createArrayOf("text", comps))
                    ps.executeUpdate()
                }
            }
            val holdings = listOf(
                Triple("SEAT_MAKER", "pers_maker_1", "pkey_maker_1"),
                Triple("SEAT_CHECKER", "pers_checker_1", "pkey_checker_1"),
                Triple("SEAT_ADMIN", "pers_admin_1", "pkey_admin_1"),
                Triple("SEAT_TEMP", "pers_temp_1", "pkey_temp_1"),
                Triple("SEAT_ISOLATED", "pers_iso_1", "pkey_iso_1"),
            )
            for ((sid, ptok, pkey) in holdings) {
                conn.prepareStatement(
                    "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, valid_from_seq) VALUES (?,?,?,?,?,?,0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, "hold_$sid")
                    ps.setString(3, entityId.value)
                    ps.setString(4, sid)
                    ps.setString(5, ptok)
                    ps.setString(6, pkey)
                    ps.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId.value)
                    ps.setString(3, ptok)
                    ps.setString(4, pkey)
                    ps.setString(5, "hw_$ptok")
                    ps.executeUpdate()
                }
            }
            conn.prepareStatement(
                "INSERT INTO t1_agent_identity (row_id, agent_id, entity_id, module_id, sponsor_seat_id, max_auto_commit, status, valid_from_seq) VALUES (?,'AGENT_CORE_01',?,'MOD-CORE','SEAT_TEMP',FALSE,'ACTIVE',0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_delegation (row_id, delegation_id, entity_id, from_seat_id, to_seat_id, granted_by_person, allowed_scopes_json, is_financial, max_amount_minor, valid_from_utc, valid_to_utc, valid_from_seq) VALUES (?,'DEL_TEMP_01',?,'SEAT_TEMP','SEAT_MAKER','pers_temp_1','[\"core.entry\"]'::jsonb,TRUE,500000,now() - INTERVAL '1 day',now() + INTERVAL '30 days',0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO b3a_authority_matrix (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale, valid_from_seq) VALUES (?,?,'SEAT_CHECKER','vendor.core.v1','core.entry',5000000,20000000,'KRW',0,0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                """
                INSERT INTO entitlement_module (row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id, activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq)
                VALUES (?,?,'MOD-CORE','vendor.core.v1','gl','SEAT_ADMIN','LIVE','EXTERNAL_ORACLE','RUNG_3_AUTO_STATUTORY','ORACLE_ELIGIBLE',TRUE,0),
                       (?,?,'MOD-OFF','vendor.core.v1','gl','SEAT_ADMIN','OFF','INTERNAL_STATE','RUNG_2_DRAFT','LAW_PHYSICS_PERMANENT',FALSE,0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.setObject(3, UUID.randomUUID())
                ps.setString(4, entityId.value)
                ps.executeUpdate()
            }
            conn.commit()
        }
    }

    @Test
    fun test01Exact41TablesWalPublicationAndAbsentDeferredTables() {
        val counts = DatabasePool.countBaseTables(writerPool)
        assertEquals(2, counts["t3"])
        assertEquals(6, counts["pii_vault"])
        assertEquals(33, counts["public"])
        assertEquals(41, counts.values.sum())

        val tables = DatabasePool.listBaseTables(writerPool)
        val removedOrDeferred = setOf(
            "pii_vault.read_access_head",
            "public.channel_taint_map",
            "public.working_draft",
            "public.attestation_replay_guard",
            "public.l06_scheduled_job",
            "public.t1_compartment_lineage",
        )
        assertTrue(tables.intersect(removedOrDeferred).isEmpty(), "Removed/deferred tables must not exist")

        writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT to_regclass('public.v_pack_compartment_records')").use { ps ->
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertNotNull(rs.getString(1))
                }
            }
            val pubCols = linkedMapOf<String, List<String>>()
            conn.prepareStatement(
                "SELECT tablename, attnames FROM pg_publication_tables WHERE pubname = 'b1_causal_stream' ORDER BY tablename",
            ).use { ps ->
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        @Suppress("UNCHECKED_CAST")
                        pubCols[rs.getString("tablename")] = (rs.getArray("attnames").array as Array<String>).toList()
                    }
                }
            }
            assertEquals(
                setOf("event", "ledger_leg", "lot_genealogy", "leg_settlement_alloc", "record_link"),
                pubCols.keys,
            )
            assertFalse("text_envelopes_json" in pubCols.getValue("event"))
            assertFalse("actor_ref" in pubCols.getValue("event"))
        }
    }

    @Test
    fun test02RoleWallsWriterAndPackReader() {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            val ex1 = assertFailsWith<SQLException> {
                conn.createStatement().use { it.execute("SELECT fn_ensure_period_partitions('2030-01')") }
            }
            assertEquals("42501", ex1.sqlState)
            conn.rollback()

            val ex2 = assertFailsWith<SQLException> {
                conn.createStatement().use { it.execute("CREATE TABLE public.rogue_tbl(id int)") }
            }
            assertEquals("42501", ex2.sqlState)
            conn.rollback()
        }

        val readerDenied = listOf(
            "CREATE TABLE evil_sidecar(id int)",
            "DELETE FROM record_head",
            "SELECT * FROM pii_vault.dek LIMIT 1",
            "SELECT * FROM pii_vault.person_pii LIMIT 1",
            "SELECT * FROM pii_vault.read_access_log LIMIT 1",
            "SELECT * FROM t3.sealed_act LIMIT 1",
            "SET ROLE l0_core_writer",
        )
        readerPool.connection.use { conn ->
            for (sql in readerDenied) {
                val ex = assertFailsWith<SQLException>("Expected 42501 on: $sql") {
                    conn.createStatement().use { it.execute(sql) }
                }
                assertEquals("42501", ex.sqlState)
            }
            conn.prepareStatement("SELECT COUNT(*) FROM record_head").use { ps ->
                ps.executeQuery().use { rs -> assertTrue(rs.next()) }
            }
            conn.prepareStatement("SELECT COUNT(*) FROM v_pack_compartment_records").use { ps ->
                ps.executeQuery().use { rs -> assertTrue(rs.next()) }
            }
        }
    }

    @Test
    fun test03MoneyUnitsNormalizationAndCoreGuards() {
        val amt = MinorAmount(250_000L, "KRW", 0)
        assertEquals(250_000L, amt.amountMinor)
        assertEquals(mapOf("v" to "1250", "scale" to 4), ScaledDecimal(1250L, 4).toCanonicalMap())
        assertEquals("ERR_INVALID_UNIT_SCALE", assertFailsWith<Layer0Error> { MinorAmount(1L, "KRW", 19) }.code)

        assertEquals(
            "ERR_FLOAT_FORBIDDEN",
            assertFailsWith<Layer0Error> { CanonicalJson.assertNoFloats(mapOf("x" to 12.34)) }.code,
        )
        assertEquals(
            "ERR_SURVEILLANCE_KEY_FORBIDDEN",
            assertFailsWith<Layer0Error> { CanonicalJson.assertNoSurveillanceKeys(mapOf("dwell_ms" to 100)) }.code,
        )
        assertEquals(
            "ERR_FREE_TEXT_MUST_USE_ENVELOPE",
            assertFailsWith<Layer0Error> { CanonicalJson.assertStructuredPayloadOnly(mapOf("txt" to "a".repeat(65))) }.code,
        )
        assertEquals(
            "ERR_PAYMENT_INITIATION_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                writeGate.submit(
                    SubmitBundle(
                        entityId = mainEntity,
                        actor = makerActor,
                        packId = "vendor.core.v1",
                        moduleId = "MOD-CORE",
                        recordType = "core.entry",
                        occurredOn = LocalDate.of(2026, 11, 5),
                        attributedPeriod = periodNov,
                        compartmentId = "OPS",
                        paymentInitiationRequested = true,
                    ),
                )
            }.code,
        )
        assertEquals(
            "ERR_CN_MODEL_BANNED",
            assertFailsWith<Layer0Error> { CanonicalJson.assertNotBannedModel("CN", "qwen-3") }.code,
        )

        TelemetryValidator.registerPackClauseCodes(listOf("CORE-RULE-01"))
        val okErrors = TelemetryValidator.validate(
            mapOf(
                "schema_version" to "OutboundTelemetryEnvelopeV1",
                "tenant_opaque_hash" to "tnt_0123456789abcdef",
                "window_utc_hour" to "2026-12-06T09:00Z",
                "event_kind" to "STATUTORY_RULE_COVERAGE",
                "pack_clause_code" to "CORE-RULE-01",
                "run_count" to 10,
            ),
        )
        assertTrue(okErrors.isEmpty(), "Unexpected telemetry errors: $okErrors")
        val badErrors = TelemetryValidator.validate(
            mapOf(
                "schema_version" to "OutboundTelemetryEnvelopeV1",
                "tenant_opaque_hash" to "tnt_0123456789abcdef",
                "window_utc_hour" to "2026-12-06T09:00Z",
                "event_kind" to "AGGREGATE_MODULE_QUALITY_RATE",
                "distinct_approver_bucket" to 3,
                "amount_krw" to 1000,
            ),
        )
        assertTrue(badErrors.isNotEmpty())
    }

    @Test
    fun test04SqlCheckConstraintsAiApproversA04B07Channels() {
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            val badSqls = listOf(
                """
                INSERT INTO t3.sealed_act
                  (act_id, entity_id, chain_id, bundle_id, bundle_sha256, t3_seq, act_kind, outcome,
                   signature_scope, signer_saw_text, signer_saw_sha256, actor_ref_json, model_origin,
                   network_state, act_payload_sha256, prev_entry_sha256, entry_sha256, recorded_at_utc)
                VALUES (gen_random_uuid(),'E_CHK','default',gen_random_uuid(),'sha256:a',1,'SIGN:APPROVE','COMMIT',
                        'SINGLE_ITEM','txt','sha256:t','{"actor_kind":"AGENT","actor_id":"ag_1"}'::jsonb,'NONE',
                        'ROOM1_ZERO_EGRESS','sha256:a','sha256:0','sha256:1',now())
                """.trimIndent(),
                "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, status, valid_from_seq) VALUES (gen_random_uuid(),'AI_SEAT','E_CHK','AI','INDIVIDUAL_SEAT','ACTIVE',1)",
                "INSERT INTO b3a_authority_matrix (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, valid_from_seq) VALUES (gen_random_uuid(),'E_CHK','AGENT_MGR','p','r',1000,1)",
                "INSERT INTO entitlement_module (row_id,entity_id,module_id,pack_id,owner_seat_id,activation_state,oracle_class,eval_rung,autonomy_policy_class,valid_from_seq) VALUES (gen_random_uuid(),'E_CHK','M1','p','S','LIVE','EXPERT_SAMPLED','RUNG_2_DRAFT','ORACLE_ELIGIBLE',1)",
                "INSERT INTO entitlement_module (row_id,entity_id,module_id,pack_id,owner_seat_id,activation_state,oracle_class,eval_rung,autonomy_policy_class,valid_from_seq) VALUES (gen_random_uuid(),'E_CHK','M2','p','S','LIVE','EXPERT_SAMPLED','RUNG_3_AUTO_STATUTORY','OUTCOME_GATED_CRUTCH',1)",
                "INSERT INTO entitlement_module (row_id,entity_id,module_id,pack_id,owner_seat_id,activation_state,oracle_class,eval_rung,valid_from_seq) VALUES (gen_random_uuid(),'E_CHK','M3','p','S','LIVE','INTERNAL_STATE','RUNG_3_AUTO_STATUTORY',1)",
                "INSERT INTO entitlement_module (row_id,entity_id,module_id,pack_id,owner_seat_id,activation_state,oracle_class,eval_rung,autonomy_policy_class,graduated_action_specs,valid_from_seq) VALUES (gen_random_uuid(),'E_CHK','M4','p','S','LIVE','EXPERT_SAMPLED','RUNG_2_DRAFT','OUTCOME_GATED_CRUTCH',ARRAY['op'],1)",
                "INSERT INTO workflow_checkpoint (workflow_id, step_id, entity_id, output_json, watermark_json) VALUES ('wf_bad','s1','E_CHK','{\"thread_id\":\"th_1\"}'::jsonb,'{}'::jsonb)",
                "INSERT INTO b3a_policy_rule (row_id, rule_id, entity_id, tier, lifecycle_state, ratification_channel, precedent_domain, contract_bound, taint_verified_clean, created_by_seat_id, scope_filter_json, write_gate_lane, effective_occurred_from, effective_occurred_to, predicate_json, effect_json, valid_from_seq) VALUES (gen_random_uuid(),'R_BAD','E_CHK','TIER_4_DIVISION','ACTIVE','APPROVAL_CARD_ONETAP','TEAM_OPERATING_PREFERENCE','NONE',TRUE,'SEAT_MAKER','{\"party_id\":\"*\"}'::jsonb,'STAGE_5C_DEPT','2026-11-01','2026-12-01','{}'::jsonb,'{}'::jsonb,1)",
            )
            for (sql in badSqls) {
                val ex = assertFailsWith<SQLException>("Expected PG 23514 on: $sql") {
                    adminConn.createStatement().use { it.execute(sql) }
                }
                assertEquals("23514", ex.sqlState)
                adminConn.rollback()
            }
        }

        assertEquals(17, SourceChannel.entries.size)
        assertEquals(
            "ERR_UNAUTHORIZED_INTAKE_CHANNEL",
            assertFailsWith<Layer0Error> { SourceChannel.parseStrict("MCP_EXTERNAL") }.code,
        )
        assertEquals(
            "ERR_TAINT_DOWNGRADE_FORBIDDEN",
            assertFailsWith<Layer0Error> { SourceChannel.parseStrict("DOC_UPLOAD", OriginTaint.INTERNAL_TRUSTED) }.code,
        )
    }

    @Test
    fun test05FullErasureLifecycleFieldKeyPersonPiiBlobKeyAndSmt() {
        val (piiTok, bkeyTok) = writerPool.connection.use { conn ->
            conn.autoCommit = true
            val p = PiiVault.upsertPersonPii(
                conn = conn,
                entityId = mainEntity,
                subjectKind = "VENDOR_CONTACT",
                fullName = "홍길동",
                govIdNumber = "800101-1000001",
                phone = "010-9999-0001",
            )
            val b = PiiVault.registerBlobKey(conn, mainEntity).first
            p to b
        }

        val committed = writeGate.submit(
            SubmitBundle(
                entityId = mainEntity,
                actor = makerActor,
                packId = "vendor.core.v1",
                moduleId = "MOD-CORE",
                recordType = "core.entry",
                occurredOn = LocalDate.of(2026, 11, 15),
                attributedPeriod = periodNov,
                compartmentId = "OPS",
                payload = mapOf("ref" to "ERASURE-TEST-01"),
                freeTextSlots = mapOf("note" to "기밀 자유 텍스트 슬롯"),
                piiSubjectTokens = listOf(piiTok),
                evidence = listOf(
                    EvidenceInput(
                        compartmentId = "OPS",
                        sourceChannel = "MANUAL_FORM",
                        claimedTaint = OriginTaint.INTERNAL_TRUSTED,
                        plaintextSha256 = "sha256:p1",
                        ciphertextSha256 = "sha256:c1",
                        storageUri = "s3://synthetic/ev1",
                        encryptionKeyTokenId = bkeyTok,
                        piiVaultRefs = listOf(piiTok),
                    ),
                ),
                legs = listOf(
                    LedgerLegInput(compartmentId = "OPS", accountOrBinId = "ACCT_DEBIT", amount = MinorAmount(50_000L, "KRW", 0)),
                    LedgerLegInput(compartmentId = "OPS", accountOrBinId = "ACCT_CREDIT", amount = MinorAmount(-50_000L, "KRW", 0)),
                ),
            ),
        )
        val evId = committed.eventId!!
        val noteEnv = committed.envelopes.getValue("note")

        // Pre-shred decrypt succeeds and appends to lock-free read_access_log
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            assertEquals("기밀 자유 텍스트 슬롯", PiiVault.decryptTextSlot(conn, mainEntity, noteEnv, adminActor))
        }

        // 1. FIELD_KEY legal hold -> block -> release -> shred -> SMT non-inclusion verified
        val hEv = writerPool.connection.use { conn ->
            conn.autoCommit = true
            PiiVault.placeLegalHold(conn, mainEntity, "EVENT", evId.toString(), "HOLD_EVENT")
        }
        assertEquals(
            "ERR_LEGAL_HOLD_ACTIVE",
            assertFailsWith<Layer0Error> {
                writeGate.redactFieldSlot(mainEntity, evId, "note", "ERASURE_21", adminActor, periodNov)
            }.code,
        )
        writerPool.connection.use { conn -> conn.autoCommit = true; PiiVault.releaseLegalHold(conn, hEv) }
        val (_, fieldCertId) = writeGate.redactFieldSlot(mainEntity, evId, "note", "ERASURE_21", adminActor, periodNov)
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            assertEquals(
                "ERR_FIELD_KEY_SHREDDED",
                assertFailsWith<Layer0Error> { PiiVault.decryptTextSlot(conn, mainEntity, noteEnv, adminActor) }.code,
            )
        }

        // 2. PERSON_PII legal hold -> block -> release -> erase -> row gone + cert persisted
        val hPerson = writerPool.connection.use { conn ->
            conn.autoCommit = true
            PiiVault.placeLegalHold(conn, mainEntity, "PERSON_PII", piiTok, "HOLD_PERSON")
        }
        assertEquals(
            "ERR_LEGAL_HOLD_ACTIVE",
            assertFailsWith<Layer0Error> {
                writeGate.erasePersonPii(mainEntity, piiTok, "ERASURE_21", adminActor, periodNov)
            }.code,
        )
        writerPool.connection.use { conn -> conn.autoCommit = true; PiiVault.releaseLegalHold(conn, hPerson) }
        val (_, personCertId) = writeGate.erasePersonPii(mainEntity, piiTok, "ERASURE_21", adminActor, periodNov)

        // 3. BLOB_KEY legal hold -> block -> release -> shred -> SMT non-inclusion verified
        val hBlob = writerPool.connection.use { conn ->
            conn.autoCommit = true
            PiiVault.placeLegalHold(conn, mainEntity, "EVIDENCE", bkeyTok, "HOLD_BLOB")
        }
        assertEquals(
            "ERR_LEGAL_HOLD_ACTIVE",
            assertFailsWith<Layer0Error> {
                writeGate.shredBlobKey(mainEntity, bkeyTok, "ERASURE_21", adminActor, periodNov)
            }.code,
        )
        writerPool.connection.use { conn -> conn.autoCommit = true; PiiVault.releaseLegalHold(conn, hBlob) }
        val (_, blobCertId) = writeGate.shredBlobKey(mainEntity, bkeyTok, "ERASURE_21", adminActor, periodNov)

        // Verify deletion_certificates, SMT root non-inclusion proof, and immutability
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            val kinds = linkedMapOf<UUID, String>()
            conn.prepareStatement(
                "SELECT cert_id, target_kind, smt_proof_json::text FROM pii_vault.deletion_certificate WHERE entity_id = ? AND cert_id = ANY(?)",
            ).use { ps ->
                ps.setString(1, mainEntity.value)
                ps.setArray(2, conn.createArrayOf("uuid", arrayOf(fieldCertId, personCertId, blobCertId)))
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        kinds[rs.getObject("cert_id") as UUID] = rs.getString("target_kind")
                    }
                }
            }
            assertEquals("FIELD_KEY", kinds[fieldCertId])
            assertEquals("PERSON_PII", kinds[personCertId])
            assertEquals("BLOB_KEY", kinds[blobCertId])

            val smtRoot = conn.prepareStatement(
                "SELECT key_state_smt_root_sha256 FROM t3.entity_chain_head WHERE entity_id = ? AND chain_id = 'default'",
            ).use { ps ->
                ps.setString(1, mainEntity.value)
                ps.executeQuery().use { rs -> rs.next(); rs.getString(1) }
            }
            val liveTokens = mutableListOf<String>()
            conn.prepareStatement("SELECT key_token_id FROM pii_vault.dek WHERE entity_id = ?").use { ps ->
                ps.setString(1, mainEntity.value)
                ps.executeQuery().use { rs -> while (rs.next()) liveTokens.add(rs.getString(1)) }
            }
            val smt = SparseMerkleTree256(liveTokens)
            assertEquals(smtRoot, smt.rootSha256)
            assertTrue(SparseMerkleTree256.verifyNonInclusion(smt.proveNonInclusion(noteEnv.keyTokenId), smtRoot))
            assertTrue(SparseMerkleTree256.verifyNonInclusion(smt.proveNonInclusion(bkeyTok), smtRoot))

            val exImm = assertFailsWith<SQLException> {
                conn.prepareStatement("DELETE FROM pii_vault.deletion_certificate WHERE cert_id = ?").use { ps ->
                    ps.setObject(1, fieldCertId)
                    ps.executeUpdate()
                }
            }
            assertTrue(exImm.message?.contains("ERR_APPEND_ONLY_IMMUTABLE") == true)
        }

        // Cross-tenant DEK reuse blocked at PostgreSQL key_ownership composite FK
        val peerBlob = writerPool.connection.use { conn ->
            conn.autoCommit = true
            PiiVault.registerBlobKey(conn, peerEntity).first
        }
        assertEquals(
            "ERR_CROSS_TENANT_DEK_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                writeGate.submit(
                    SubmitBundle(
                        entityId = mainEntity,
                        actor = makerActor,
                        packId = "vendor.core.v1",
                        moduleId = "MOD-CORE",
                        recordType = "core.entry",
                        occurredOn = LocalDate.of(2026, 11, 15),
                        attributedPeriod = periodNov,
                        compartmentId = "OPS",
                        evidence = listOf(
                            EvidenceInput(
                                compartmentId = "OPS",
                                sourceChannel = "MANUAL_FORM",
                                claimedTaint = OriginTaint.INTERNAL_TRUSTED,
                                plaintextSha256 = "sha256:p",
                                ciphertextSha256 = "sha256:c",
                                storageUri = "s3://synthetic/peer",
                                encryptionKeyTokenId = peerBlob,
                            ),
                        ),
                    ),
                )
            }.code,
        )
    }

    @Test
    fun test06SeatHandoverAbolitionPartitionAndSanitizerGuards() {
        // Off-hot-path partition guard
        assertEquals(
            "ERR_PERIOD_PARTITION_NOT_PROVISIONED",
            assertFailsWith<Layer0Error> {
                writeGate.submit(
                    SubmitBundle(
                        entityId = mainEntity,
                        actor = makerActor,
                        packId = "vendor.core.v1",
                        moduleId = "MOD-CORE",
                        recordType = "core.entry",
                        occurredOn = LocalDate.of(2031, 9, 10),
                        attributedPeriod = PeriodId("2031-09"),
                        compartmentId = "OPS",
                    ),
                )
            }.code,
        )

        // Retroactive authority backdate >60s blocked
        assertEquals(
            "ERR_RETROACTIVE_AUTHORITY_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                writeGate.handoverSeat(
                    entityId = mainEntity,
                    seatId = "SEAT_TEMP",
                    newPersonTokenId = "pers_new",
                    newPrincipalKeyId = "pkey_new",
                    effectiveFromUtc = Instant.now().minusSeconds(3600),
                    actor = adminActor,
                    attributedPeriod = periodNov,
                )
            }.code,
        )

        // Seat abolition closes holdings, revokes delegations, suspends sponsored agent
        writeGate.abolishSeat(mainEntity, "SEAT_TEMP", adminActor, periodNov)
        assertEquals(
            "ERR_SEAT_ABOLISHED_OR_INACTIVE",
            assertFailsWith<Layer0Error> {
                writeGate.submit(
                    SubmitBundle(
                        entityId = mainEntity,
                        actor = ActorRef(ActorKind.HUMAN, "human:temp", "SEAT_TEMP", "pers_temp_1", "pkey_temp_1"),
                        packId = "vendor.core.v1",
                        moduleId = "MOD-CORE",
                        recordType = "core.entry",
                        occurredOn = LocalDate.of(2026, 11, 15),
                        attributedPeriod = periodNov,
                        compartmentId = "OPS",
                    ),
                )
            }.code,
        )
        assertEquals(
            "ERR_AGENT_INACTIVE",
            assertFailsWith<Layer0Error> {
                writeGate.submit(
                    SubmitBundle(
                        entityId = mainEntity,
                        actor = ActorRef(ActorKind.AGENT, "agent:core01", agentId = "AGENT_CORE_01", sponsorSeatId = "SEAT_TEMP"),
                        packId = "vendor.core.v1",
                        moduleId = "MOD-CORE",
                        recordType = "core.entry",
                        occurredOn = LocalDate.of(2026, 11, 15),
                        attributedPeriod = periodNov,
                        compartmentId = "OPS",
                    ),
                )
            }.code,
        )

        // FeatureFlagGuard fail-closed checks
        writerPool.connection.use { conn ->
            assertEquals(
                "ERR_RBAC_FLAG_OFF_DENIED",
                assertFailsWith<Layer0Error> {
                    FeatureFlagGuard.assertAuthorized(
                        conn,
                        FeatureFlagGuard.AccessRequest(mainEntity, "MOD-CORE", "SEAT_MAKER", "OPS", mapOf("f1" to false), "f1"),
                    )
                }.code,
            )
            assertEquals(
                "ERR_COMPARTMENT_ACCESS_DENIED",
                assertFailsWith<Layer0Error> {
                    FeatureFlagGuard.assertAuthorized(
                        conn,
                        FeatureFlagGuard.AccessRequest(mainEntity, "MOD-CORE", "SEAT_ISOLATED", "OPS", emptyMap()),
                    )
                }.code,
            )
            assertEquals(
                "ERR_MODULE_NOT_LIVE",
                assertFailsWith<Layer0Error> {
                    FeatureFlagGuard.assertAuthorized(
                        conn,
                        FeatureFlagGuard.AccessRequest(mainEntity, "MOD-OFF", "SEAT_MAKER", "OPS", emptyMap()),
                    )
                }.code,
            )
        }

        // CardRenderSanitizer checks
        assertEquals(
            "ERR_UI_LEAK_BLOCKED",
            assertFailsWith<Layer0Error> {
                CardRenderSanitizer.sanitizeCard(mapOf("card_type" to "CARD_1_STANDARD", "rationale_ko" to "DT-FIN-02에 의해 거절"))
            }.code,
        )
        val safeDenial = CardRenderSanitizer.renderHardBlockDenial("ACCESS_DENIED", "act-123")
        assertEquals("HARD_BLOCK_DENIAL", safeDenial["card_type"])

        val stagedBundle = SubmitBundle(
            bundleId = UUID.randomUUID(),
            entityId = mainEntity,
            actor = makerActor,
            packId = "vendor.core.v1",
            moduleId = "MOD-CORE",
            recordType = "core.entry",
            occurredOn = LocalDate.of(2026, 11, 15),
            attributedPeriod = periodNov,
            stageAsProposal = true,
            compartmentId = "OPS",
            payload = mapOf("ref" to "STAGED-REPLAY-01"),
        )
        val staged1 = writeGate.submit(stagedBundle)
        assertNull(staged1.eventId)
        assertNotNull(staged1.stagedProposalId)
        val stagedReplay = writeGate.submit(stagedBundle)
        assertEquals("IDEMPOTENT_REPLAY", stagedReplay.outcome)
        assertNull(stagedReplay.eventId)
        assertEquals(staged1.stagedProposalId, stagedReplay.stagedProposalId)

        assertEquals(
            "ERR_INVALID_HOUR_BUCKET",
            assertFailsWith<Layer0Error> { writeGate.sealReadAccessHour(mainEntity, "2026-12-06 21") }.code,
        )
        val loggedBuckets = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT DISTINCT sealed_hour_bucket FROM pii_vault.read_access_log WHERE entity_id = ?").use { ps ->
                ps.setString(1, mainEntity.value)
                ps.executeQuery().use { rs ->
                    buildList { while (rs.next()) add(rs.getString(1)) }
                }
            }
        }
        val fallbackBucket = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH").withZone(ZoneOffset.UTC).format(Instant.now())
        val bucketsToSeal = (loggedBuckets + fallbackBucket).distinct()
        val sealedTotal = bucketsToSeal.sumOf { b -> writeGate.sealReadAccessHour(mainEntity, b).logCount }
        assertTrue(sealedTotal >= 1, "Expected >=1 sealed read_access_log entry, got $sealedTotal")
        val audit = writeGate.verifyEntityAudit(mainEntity)
        assertTrue(audit.merkleBatchesChecked >= 1)
        assertEquals(0, audit.t3ChainBreaks)
        assertEquals(0, audit.missingB1EventRefs)
        assertEquals(0, audit.wysiwysViolations)
        assertEquals(0, audit.merkleBreaks)
        assertEquals(0, audit.zkLeafBreaks)
        assertEquals(0L, audit.trialBalanceDriftMinor)
    }
}
