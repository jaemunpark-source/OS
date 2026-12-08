package kr.ai.os.slice

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.BatchItemDecision
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.CoreSealHash
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.OriginSurface
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.WriteGate
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.sql.DriverManager
import java.sql.SQLException
import java.text.Normalizer
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Live PostgreSQL 18.7 release-profile verification tests for RP-01 (`T03`, `T06`) hosted in `:vertical-slice`
 * while `:core-layer0` remains frozen.
 */
class CoreReleaseProfileTests {
    private lateinit var baseCfg: PgConfig
    private lateinit var testCfg: PgConfig
    private lateinit var dbName: String
    private lateinit var writerPool: HikariDataSource
    private lateinit var writeGate: WriteGate

    private val entityT03 = EntityId("ENT_RP01_T03")
    private val entityT06 = EntityId("ENT_RP01_T06")
    private val periodNov = PeriodId("2026-11")

    private val makerActor = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:maker_rp01",
        seatId = "SEAT_MAKER",
        personTokenId = "pers_maker_rp01",
        principalKeyId = "pkey_maker_rp01",
        hw2faVerified = true,
    )
    private val samePersonDiffKeyActor = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:maker_alt_seat",
        seatId = "SEAT_CHECKER_SAME_PERSON",
        personTokenId = "pers_maker_rp01",
        principalKeyId = "pkey_alt_distinct",
        hw2faVerified = true,
    )
    private val diffPersonSameKeyActor = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:checker_shared_key",
        seatId = "SEAT_CHECKER_SAME_KEY",
        personTokenId = "pers_other_distinct",
        principalKeyId = "pkey_maker_rp01",
        hw2faVerified = true,
    )
    private val independentChecker = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:checker_indep",
        seatId = "SEAT_CHECKER",
        personTokenId = "pers_checker_indep",
        principalKeyId = "pkey_checker_indep",
        hw2faVerified = true,
    )
    private val adminActor = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:admin_rp01",
        seatId = "SEAT_ADMIN",
        personTokenId = "pers_admin_rp01",
        principalKeyId = "pkey_admin_rp01",
        hw2faVerified = true,
    )
    private val sponsoredAgentActive = ActorRef(
        actorKind = ActorKind.AGENT,
        actorId = "agent:rp01_active",
        agentId = "AGENT_RP01_01",
        sponsorSeatId = "SEAT_SPONSOR_A",
    )
    private val sponsoredAgentInactiveSeat = ActorRef(
        actorKind = ActorKind.AGENT,
        actorId = "agent:rp01_orphan",
        agentId = "AGENT_RP01_ORPHAN",
        sponsorSeatId = "SEAT_SPONSOR_INACTIVE",
    )

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        dbName = "os_g4_rp01_${UUID.randomUUID().toString().replace("-", "").take(10)}"
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("CREATE DATABASE $dbName")
            }
        }
        testCfg = baseCfg.copy(database = dbName)
        DatabasePool.bootstrapSchemaAndRoles(testCfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(testCfg, listOf(periodNov, PeriodId("2026-12")))
        writerPool = DatabasePool.createPool(testCfg, testCfg.writerRole, testCfg.writerPassword, "g4-rp01-writer", maxPoolSize = 6)
        writeGate = WriteGate(writerPool)
        seedEntity(entityT03)
        seedEntity(entityT06)
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::writerPool.isInitialized) writerPool.close()
        if (::baseCfg.isInitialized && ::dbName.isInitialized) {
            runCatching {
                DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { st ->
                        st.execute("DROP DATABASE IF EXISTS $dbName WITH (FORCE)")
                    }
                }
            }
        }
    }

    private fun seedEntity(entityId: EntityId) {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,'default') ON CONFLICT DO NOTHING",
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['vendor.rp01.v1'],0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            val seats = listOf(
                Triple("SEAT_MAKER", "MAKER", "ACTIVE"),
                Triple("SEAT_CHECKER_SAME_PERSON", "CHK_SP", "ACTIVE"),
                Triple("SEAT_CHECKER_SAME_KEY", "CHK_SK", "ACTIVE"),
                Triple("SEAT_CHECKER", "CHECKER", "ACTIVE"),
                Triple("SEAT_ADMIN", "ADMIN", "ACTIVE"),
                Triple("SEAT_SPONSOR_A", "SPONSOR_A", "ACTIVE"),
                Triple("SEAT_SPONSOR_INACTIVE", "SPONSOR_INACT", "ABOLISHED"),
            )
            for ((sid, code, status) in seats) {
                conn.prepareStatement(
                    "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, status, valid_from_seq) VALUES (?,?,?,?,'INDIVIDUAL_SEAT',ARRAY['FINANCE','OPS','GOV'],?,0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, sid)
                    ps.setString(3, entityId.value)
                    ps.setString(4, code)
                    ps.setString(5, status)
                    ps.executeUpdate()
                }
            }
            val holdings = listOf(
                Triple("SEAT_MAKER", "pers_maker_rp01", "pkey_maker_rp01"),
                Triple("SEAT_CHECKER_SAME_PERSON", "pers_maker_rp01", "pkey_alt_distinct"),
                Triple("SEAT_CHECKER_SAME_KEY", "pers_other_distinct", "pkey_maker_rp01"),
                Triple("SEAT_CHECKER", "pers_checker_indep", "pkey_checker_indep"),
                Triple("SEAT_ADMIN", "pers_admin_rp01", "pkey_admin_rp01"),
                Triple("SEAT_SPONSOR_A", "pers_sponsor_a", "pkey_sponsor_a"),
            )
            for ((sid, ptok, pkey) in holdings) {
                conn.prepareStatement(
                    "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, valid_from_seq) VALUES (?,?,?,?,?,?,0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, "hold_${entityId.value}_$sid")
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
                    ps.setString(5, "hw_${sid}_$ptok")
                    ps.executeUpdate()
                }
            }
            conn.prepareStatement(
                "INSERT INTO t1_agent_identity (row_id, agent_id, entity_id, module_id, sponsor_seat_id, max_auto_commit, status, valid_from_seq) VALUES (?,'AGENT_RP01_01',?,'MOD-RP01','SEAT_SPONSOR_A',FALSE,'ACTIVE',0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_agent_identity (row_id, agent_id, entity_id, module_id, sponsor_seat_id, max_auto_commit, status, valid_from_seq) VALUES (?,'AGENT_RP01_ORPHAN',?,'MOD-RP01','SEAT_SPONSOR_INACTIVE',FALSE,'ACTIVE',0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            for (chkSeat in listOf("SEAT_CHECKER_SAME_PERSON", "SEAT_CHECKER_SAME_KEY", "SEAT_CHECKER")) {
                conn.prepareStatement(
                    "INSERT INTO b3a_authority_matrix (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale, valid_from_seq) VALUES (?,?,?,'vendor.rp01.v1','rp01.entry',50000000,200000000,'KRW',0,0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId.value)
                    ps.setString(3, chkSeat)
                    ps.executeUpdate()
                }
            }
            conn.prepareStatement(
                "INSERT INTO entitlement_module (row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id, activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq) VALUES (?,?,'MOD-RP01','vendor.rp01.v1','gl','SEAT_ADMIN','LIVE','EXTERNAL_ORACLE','RUNG_3_AUTO_STATUTORY','ORACLE_ELIGIBLE',TRUE,0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            conn.commit()
        }
    }

    @Test
    fun test01_t03_nfcRfc8785CanonicalJsonAndT3HashChainLivePg18() {
        val koreanNfc = Normalizer.normalize("한글정규화전표", Normalizer.Form.NFC)
        val koreanNfd = Normalizer.normalize("한글정규화전표", Normalizer.Form.NFD)
        assertTrue(koreanNfc != koreanNfd, "Precondition: NFD Hangul codepoints must differ from NFC")

        val objFromNfc = linkedMapOf<String, Any?>(
            "z_key" to 42L,
            "a_key" to koreanNfc,
            "nested" to linkedMapOf("b" to 2L, "a" to 1L),
        )
        val objFromNfd = linkedMapOf<String, Any?>(
            "nested" to linkedMapOf("a" to 1L, "b" to 2L),
            "a_key" to koreanNfd,
            "z_key" to 42L,
        )
        val serNfc = CanonicalJson.serialize(objFromNfc)
        val serNfd = CanonicalJson.serialize(objFromNfd)
        assertEquals(serNfc, serNfd, "RFC 8785 key sort + Unicode NFC must produce identical canonical JSON")
        assertEquals(
            """{"a_key":"$koreanNfc","nested":{"a":1,"b":2},"z_key":42}""",
            serNfc,
        )
        assertEquals(CanonicalJson.sha256Tagged(serNfc), CanonicalJson.sha256Tagged(serNfd))
        assertEquals(
            "ERR_FLOAT_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                CoreSealHash.canonicalizeJsonText("""{"amt": 12.34}""")
            }.code,
        )

        val sharedRecordId = UUID.randomUUID()
        val t0 = Instant.parse("2026-11-10T01:00:00Z")
        val act1 = writeGate.submit(
            SubmitBundle(
                entityId = entityT03,
                actor = makerActor,
                packId = "vendor.rp01.v1",
                moduleId = "MOD-RP01",
                recordType = "rp01.entry",
                recordId = sharedRecordId,
                occurredOn = LocalDate.of(2026, 11, 10),
                attributedPeriod = periodNov,
                compartmentId = "FINANCE",
                payload = mapOf("z_ref" to "CHAIN-01", "vendor_ko" to koreanNfd),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "50100", amount = MinorAmount(1_000_000L, "KRW", 0)),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "25100", amount = MinorAmount(-1_000_000L, "KRW", 0)),
                ),
                nowUtc = t0,
            ),
        )
        val act2 = writeGate.submit(
            SubmitBundle(
                entityId = entityT03,
                actor = independentChecker,
                packId = "vendor.rp01.v1",
                moduleId = "MOD-RP01",
                recordType = "rp01.entry",
                occurredOn = LocalDate.of(2026, 11, 10),
                attributedPeriod = periodNov,
                compartmentId = "FINANCE",
                payload = mapOf("vendor_ko" to koreanNfc, "z_ref" to "CHAIN-02"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "50100", amount = MinorAmount(500_000L, "KRW", 0)),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "25100", amount = MinorAmount(-500_000L, "KRW", 0)),
                ),
                nowUtc = t0.plusSeconds(10),
            ),
        )
        assertEquals("COMMITTED", act1.outcome)
        assertEquals("COMMITTED", act2.outcome)
        assertEquals(1L, act1.t3Seq)
        assertEquals(2L, act2.t3Seq)

        val expectedContentShaFromNfc = CoreSealHash.computeEventContentSha256(
            coreSchemaVersion = 5,
            recordType = "rp01.entry",
            recordId = sharedRecordId.toString(),
            versionNo = 1,
            status = "POSTED",
            payload = mapOf("vendor_ko" to koreanNfc, "z_ref" to "CHAIN-01"),
            textEnvelopes = emptyMap(),
        )
        assertEquals(
            expectedContentShaFromNfc,
            act1.contentSha256,
            "Persisted event content_sha256 from NFD payload must match NFC canonical SHA-256",
        )

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            val acts = conn.prepareStatement(
                """
                SELECT act_id, core_schema_version, entity_id, chain_id, timeline_epoch, t3_seq, recorded_seq,
                       act_kind, outcome, ui_lane_label, committed_ids, staged_proposal_id, signature_scope,
                       authority_basis, signer_saw_sha256, high_risk_acks_json::text, parent_batch_act_id,
                       act_metadata_json::text, actor_ref_json::text, principal_key_id, model_origin,
                       model_snapshot_id, prompt_template_sha256, network_state, sig_alg, key_epoch,
                       bundle_id, bundle_sha256, act_payload_sha256, b1_row_hashes_json::text,
                       prev_entry_sha256, entry_sha256, recorded_at_utc, shipped_external
                FROM t3.sealed_act
                WHERE entity_id = ? AND chain_id = 'default'
                ORDER BY t3_seq ASC
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityT03.value)
                ps.executeQuery().use { rs ->
                    val rows = mutableListOf<Pair<String, String>>()
                    var expectedPrev = CoreSealHash.GENESIS_HASH
                    while (rs.next()) {
                        assertEquals(CoreSealHash.HARDENED_SIG_ALG, rs.getString("sig_alg"))
                        val prev = rs.getString("prev_entry_sha256")
                        val stored = rs.getString("entry_sha256")
                        assertEquals(expectedPrev, prev, "T3 hash chain prev_entry_sha256 link mismatch")
                        @Suppress("UNCHECKED_CAST")
                        val committedIds = (rs.getArray("committed_ids")?.array as? Array<String>)?.toList() ?: emptyList()
                        val recSeqObj = rs.getObject("recorded_seq") as? Number
                        val recomputed = CoreSealHash.computeT3EntrySha256V2(
                            actId = rs.getObject("act_id").toString(),
                            coreSchemaVersion = rs.getInt("core_schema_version"),
                            entityId = rs.getString("entity_id"),
                            chainId = rs.getString("chain_id"),
                            timelineEpoch = rs.getLong("timeline_epoch"),
                            t3Seq = rs.getLong("t3_seq"),
                            recordedSeq = recSeqObj?.toLong(),
                            actKind = rs.getString("act_kind"),
                            outcome = rs.getString("outcome"),
                            uiLaneLabel = rs.getString("ui_lane_label"),
                            committedIds = committedIds,
                            stagedProposalId = rs.getObject("staged_proposal_id")?.toString(),
                            signatureScope = rs.getString("signature_scope"),
                            authorityBasis = rs.getString("authority_basis"),
                            signerSawSha256 = rs.getString("signer_saw_sha256"),
                            highRiskAcks = CoreSealHash.canonicalizeJsonText(rs.getString("high_risk_acks_json")),
                            parentBatchActId = rs.getObject("parent_batch_act_id")?.toString(),
                            actMetadata = CoreSealHash.canonicalizeJsonText(rs.getString("act_metadata_json")),
                            actorRef = CoreSealHash.canonicalizeJsonText(rs.getString("actor_ref_json")),
                            principalKeyId = rs.getString("principal_key_id"),
                            modelOrigin = rs.getString("model_origin"),
                            modelSnapshotId = rs.getString("model_snapshot_id"),
                            promptTemplateSha256 = rs.getString("prompt_template_sha256"),
                            networkState = rs.getString("network_state"),
                            sigAlg = rs.getString("sig_alg"),
                            keyEpoch = rs.getInt("key_epoch"),
                            bundleId = rs.getObject("bundle_id").toString(),
                            bundleSha256 = rs.getString("bundle_sha256"),
                            actPayloadSha256 = rs.getString("act_payload_sha256"),
                            b1RowHashes = CoreSealHash.canonicalizeJsonText(rs.getString("b1_row_hashes_json")),
                            prevEntrySha256 = prev,
                            recordedAtEpochMicros = CoreSealHash.toEpochMicros(rs.getTimestamp("recorded_at_utc").toInstant()),
                            shippedExternal = rs.getBoolean("shipped_external"),
                        )
                        assertEquals(stored, recomputed, "Recomputed V2 T3 SHA-256 must match persisted entry_sha256")
                        expectedPrev = stored
                        rows.add(prev to stored)
                    }
                    rows
                }
            }
            assertEquals(2, acts.size)
            val headTip = conn.prepareStatement(
                "SELECT last_entry_sha256 FROM t3.entity_chain_head WHERE entity_id = ? AND chain_id = 'default'",
            ).use { ps ->
                ps.setString(1, entityT03.value)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    rs.getString(1)
                }
            }
            assertEquals(acts.last().second, headTip)

            val immutEx = assertFailsWith<SQLException>("t3.sealed_act must forbid mutation via fn_forbid_mutation()") {
                conn.prepareStatement("UPDATE t3.sealed_act SET outcome = 'TAMPERED' WHERE act_id = ?").use { ps ->
                    ps.setObject(1, act1.t3ActId)
                    ps.executeUpdate()
                }
            }
            assertTrue(immutEx.message?.contains("ERR_APPEND_ONLY_IMMUTABLE") == true)
            conn.rollback()
        }

        val audit = writeGate.verifyEntityAudit(entityT03)
        assertEquals(2, audit.t3ActCount)
        assertEquals(0, audit.t3ChainBreaks)
        assertEquals(0, audit.missingB1EventRefs)
        assertEquals(0, audit.wysiwysViolations)
        assertEquals(0L, audit.trialBalanceDriftMinor)
    }

    @Test
    fun test02_t06_activeSeatSponsorAndMakerCheckerDualIdLivePg18() {
        val t0 = Instant.parse("2026-11-11T02:00:00Z")

        // 1. Agent bound to an ACTIVE sponsor seat can stage a proposal cleanly; agent with ABOLISHED sponsor seat fails closed.
        val agentStaged = writeGate.submit(
            SubmitBundle(
                entityId = entityT06,
                actor = sponsoredAgentActive,
                packId = "vendor.rp01.v1",
                moduleId = "MOD-RP01",
                recordType = "rp01.entry",
                occurredOn = LocalDate.of(2026, 11, 11),
                attributedPeriod = periodNov,
                compartmentId = "FINANCE",
                stageAsProposal = true,
                uiLaneLabel = "5C",
                exposureMinor = 1_000_000L,
                payload = mapOf("ref" to "AGENT-SPONSOR-OK"),
                nowUtc = t0,
            ),
        )
        assertNotNull(agentStaged.stagedProposalId)

        assertEquals(
            "ERR_SEAT_ABOLISHED_OR_INACTIVE",
            assertFailsWith<Layer0Error> {
                writeGate.submit(
                    SubmitBundle(
                        entityId = entityT06,
                        actor = sponsoredAgentInactiveSeat,
                        packId = "vendor.rp01.v1",
                        moduleId = "MOD-RP01",
                        recordType = "rp01.entry",
                        occurredOn = LocalDate.of(2026, 11, 11),
                        attributedPeriod = periodNov,
                        compartmentId = "FINANCE",
                        stageAsProposal = true,
                        payload = mapOf("ref" to "ORPHAN-SPONSOR-BLOCK"),
                        nowUtc = t0.plusSeconds(1),
                    ),
                )
            }.code,
        )

        // Abolishing active sponsor seat SEAT_SPONSOR_A immediately suspends AGENT_RP01_01 and blocks SEAT_SPONSOR_A.
        writeGate.abolishSeat(entityT06, "SEAT_SPONSOR_A", adminActor, periodNov)
        assertEquals(
            "ERR_AGENT_INACTIVE",
            assertFailsWith<Layer0Error> {
                writeGate.submit(
                    SubmitBundle(
                        entityId = entityT06,
                        actor = sponsoredAgentActive,
                        packId = "vendor.rp01.v1",
                        moduleId = "MOD-RP01",
                        recordType = "rp01.entry",
                        occurredOn = LocalDate.of(2026, 11, 11),
                        attributedPeriod = periodNov,
                        compartmentId = "FINANCE",
                        stageAsProposal = true,
                        payload = mapOf("ref" to "POST-ABOLISH-AGENT-BLOCK"),
                        nowUtc = t0.plusSeconds(2),
                    ),
                )
            }.code,
        )
        assertEquals(
            "ERR_SEAT_ABOLISHED_OR_INACTIVE",
            assertFailsWith<Layer0Error> {
                writeGate.submit(
                    SubmitBundle(
                        entityId = entityT06,
                        actor = ActorRef(ActorKind.HUMAN, "human:sponsor_a", "SEAT_SPONSOR_A", "pers_sponsor_a", "pkey_sponsor_a"),
                        packId = "vendor.rp01.v1",
                        moduleId = "MOD-RP01",
                        recordType = "rp01.entry",
                        occurredOn = LocalDate.of(2026, 11, 11),
                        attributedPeriod = periodNov,
                        compartmentId = "FINANCE",
                        payload = mapOf("ref" to "POST-ABOLISH-HUMAN-BLOCK"),
                        nowUtc = t0.plusSeconds(3),
                    ),
                )
            }.code,
        )

        // 2. Dual-ID maker != checker enforcement on BOTH person_token_id AND principal_key_id via WriteGate.signBatch().
        val stagedByMaker = writeGate.submit(
            SubmitBundle(
                entityId = entityT06,
                actor = makerActor,
                packId = "vendor.rp01.v1",
                moduleId = "MOD-RP01",
                recordType = "rp01.entry",
                occurredOn = LocalDate.of(2026, 11, 11),
                attributedPeriod = periodNov,
                compartmentId = "FINANCE",
                stageAsProposal = true,
                uiLaneLabel = "5C",
                batchGroupKey = "GRP_T06_DUAL_ID",
                exposureMinor = 2_000_000L,
                payload = mapOf("ref" to "DUAL-ID-MAKER-CHECKER"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "50100", amount = MinorAmount(2_000_000L, "KRW", 0)),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "25100", amount = MinorAmount(-2_000_000L, "KRW", 0)),
                ),
                nowUtc = t0.plusSeconds(4),
            ),
        )
        val propId = assertNotNull(stagedByMaker.stagedProposalId)
        val contentSha = assertNotNull(stagedByMaker.contentSha256)

        // Case A: Same person_token_id with DIFFERENT seat_id & DIFFERENT principal_key_id -> BLOCKED!
        val samePersonRes = writeGate.signBatch(
            entityId = entityT06,
            itemDecisions = listOf(BatchItemDecision(propId, "APPROVE", contentSha)),
            actor = samePersonDiffKeyActor,
            originSurface = OriginSurface.APPROVAL_DESK_R5,
            nowUtc = t0.plusSeconds(5),
        )
        assertEquals("BLOCKED", samePersonRes.outcomes.single().outcome)
        assertEquals("PENDING_APPROVAL", samePersonRes.outcomes.single().finalStatus)
        assertEquals("ERR_MAKER_CHECKER_VIOLATION", samePersonRes.outcomes.single().errorCode)
        assertNull(samePersonRes.outcomes.single().eventId)

        // Case B: Different person_token_id with SAME principal_key_id -> BLOCKED!
        val sameKeyRes = writeGate.signBatch(
            entityId = entityT06,
            itemDecisions = listOf(BatchItemDecision(propId, "APPROVE", contentSha)),
            actor = diffPersonSameKeyActor,
            originSurface = OriginSurface.APPROVAL_DESK_R5,
            nowUtc = t0.plusSeconds(6),
        )
        assertEquals("BLOCKED", sameKeyRes.outcomes.single().outcome)
        assertEquals("PENDING_APPROVAL", sameKeyRes.outcomes.single().finalStatus)
        assertEquals("ERR_MAKER_CHECKER_VIOLATION", sameKeyRes.outcomes.single().errorCode)
        assertNull(sameKeyRes.outcomes.single().eventId)

        // Case C: Independent checker distinct on BOTH person_token_id AND principal_key_id -> COMMITTED!
        val okRes = writeGate.signBatch(
            entityId = entityT06,
            itemDecisions = listOf(BatchItemDecision(propId, "APPROVE", contentSha)),
            actor = independentChecker,
            originSurface = OriginSurface.APPROVAL_DESK_R5,
            nowUtc = t0.plusSeconds(7),
        )
        assertEquals("COMMITTED", okRes.outcomes.single().outcome)
        assertEquals("APPROVED_COMMITTED", okRes.outcomes.single().finalStatus)
        assertNotNull(okRes.outcomes.single().eventId)

        writerPool.connection.use { conn ->
            conn.autoCommit = true
            val deniedCount = conn.prepareStatement(
                "SELECT COUNT(*) FROM t3.sealed_act WHERE entity_id = ? AND outcome = 'DENIED_MAKER_CHECKER' AND staged_proposal_id = ?",
            ).use { ps ->
                ps.setString(1, entityT06.value)
                ps.setObject(2, propId)
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            assertEquals(2, deniedCount, "Both person_token_id and principal_key_id maker=checker attempts must seal DENIED_MAKER_CHECKER")
        }

        val audit = writeGate.verifyEntityAudit(entityT06)
        assertEquals(0, audit.t3ChainBreaks)
        assertEquals(0, audit.missingB1EventRefs)
        assertEquals(0, audit.wysiwysViolations)
        assertEquals(0L, audit.trialBalanceDriftMinor)
    }
}
