package kr.ai.os.cpa

import com.fasterxml.jackson.core.type.TypeReference
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.sql.DriverManager
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * CG3 Cross-Module Hardening Contract Tests (`DEF-04` & `DEF-05`):
 * - `DEF-04`: `:approval-desk` production authority bases + cryptographic sequential `policy_epoch` verification.
 * - `DEF-05`: `Sw01CanonicalHash.ALLOWED_MODEL_ORIGINS` aligned with `:model-gateway-harness` and `:memory-engine` Seoul origins,
 *             while continuing to fail closed on non-Seoul and banned Chinese/Upstage origins.
 */
class Cg3Sw01VerifierContractTest {
    private lateinit var adminCfg: PgConfig
    private lateinit var baseCfg: PgConfig
    private lateinit var cpaCfg: CpaAuditorPgConfig
    private lateinit var isolatedDbName: String
    private lateinit var workDir: Path
    private lateinit var cleanSw01Dir: Path

    private val entityId = EntityId("ENT_CG3_SW01_2025")
    private val fiscalYear = 2025

    @BeforeClass
    fun setUp() {
        adminCfg = PgConfig()
        isolatedDbName = "os_cg3_cpa_${UUID.randomUUID().toString().replace("-", "").take(10)}"
        DriverManager.getConnection(adminCfg.copy(database = "postgres").jdbcUrl(), adminCfg.superUser, adminCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("CREATE DATABASE \"$isolatedDbName\"")
            }
        }
        baseCfg = adminCfg.copy(database = isolatedDbName)
        cpaCfg = CpaAuditorPgConfig(base = baseCfg)
        workDir = Files.createTempDirectory("cg3_sw01_contract_test_")
        cleanSw01Dir = workDir.resolve("clean_sw01")

        DatabasePool.bootstrapSchemaAndRoles(baseCfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(
            baseCfg,
            (1..12).map { PeriodId(String.format("%04d-%02d", fiscalYear, it)) } + PeriodId("$fiscalYear-12-ADJ1"),
        )
        CpaAuditSchemaBootstrap.applyMigration(cpaCfg)

        val writerPool = DatabasePool.createPool(baseCfg, baseCfg.writerRole, baseCfg.writerPassword, "cg3-cpa-w", maxPoolSize = 4)
        val auditorPool = CpaAuditSchemaBootstrap.createAuditorReadOnlyPool(cpaCfg, poolName = "cg3-cpa-a", maxPoolSize = 4)
        try {
            writerPool.connection.use { wConn ->
                CpaSyntheticLedgerSeeder(wConn, entityId, fiscalYear).seedAll()
            }
            auditorPool.connection.use { aConn ->
                Sw01BundleExporter.exportBundle(aConn, entityId, fiscalYear, cleanSw01Dir)
            }
        } finally {
            auditorPool.close()
            writerPool.close()
        }
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::workDir.isInitialized) {
            workDir.toFile().deleteRecursively()
        }
        if (::isolatedDbName.isInitialized && ::adminCfg.isInitialized) {
            DriverManager.getConnection(adminCfg.copy(database = "postgres").jdbcUrl(), adminCfg.superUser, adminCfg.superPassword).use { conn ->
                conn.autoCommit = true
                conn.createStatement().use { st ->
                    st.execute(
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '$isolatedDbName' AND pid <> pg_backend_pid()",
                    )
                    st.execute("DROP DATABASE IF EXISTS \"$isolatedDbName\"")
                }
            }
        }
    }

    @Test
    fun test01_def05_seoulModelOriginsAcceptedAndNonSeoulOrBannedOriginsRejected() {
        val allowedSeoulOrigins = listOf(
            "NONE",
            "AWS_BEDROCK_AP_NORTHEAST_2",
            "AWS_BEDROCK_SEOUL",
            "US_ANTHROPIC_BEDROCK_SEOUL",
            "US_AMAZON_BEDROCK_SEOUL",
            "US_GOOGLE_VERTEX_SEOUL",
            "KR_LOCAL",
        )
        for (origin in allowedSeoulOrigins) {
            assertTrue(
                Sw01CanonicalHash.isAllowedModelOrigin(origin),
                "DEF-05: Allowed Seoul model origin '$origin' must be accepted by Sw01CanonicalHash",
            )
        }

        val forbiddenOrigins = listOf(
            "US_ANTHROPIC_US_EAST_1",
            "AWS_BEDROCK_US_WEST_2",
            "AWS_BEDROCK_AP_NORTHEAST_1",
            "GOOGLE_VERTEX_ASIA_NORTHEAST1",
            "EU_CENTRAL_1_BEDROCK",
            "CN_QWEN_SEOUL",
            "DEEPSEEK_LOCAL",
            "UPSTAGE_SOLAR_PRO_SEOUL",
            "KIMI_MOONSHOT_KR",
            "GLM_4_KR",
            "",
        )
        for (bad in forbiddenOrigins) {
            assertFalse(
                Sw01CanonicalHash.isAllowedModelOrigin(bad),
                "DEF-05: Forbidden non-Seoul or banned model origin '$bad' must fail closed",
            )
        }

        // Live bundle verification: append a valid T3 act stamped with US_ANTHROPIC_BEDROCK_SEOUL -> PASS 9/9!
        val passDir = copyCleanBundle("def05_seoul_pass")
        appendSealedActToHead(
            dir = passDir,
            actKind = "SYS:MODEL_ORIGIN_CHECK",
            authorityBasis = "SYSTEM_NOTARY",
            modelOrigin = "US_ANTHROPIC_BEDROCK_SEOUL",
            modelSnapshotId = "anthropic.claude-sonnet-4-5-v1:0",
            actMetadata = mapOf("origin_check" to true),
            bumpPolicyEpoch = false,
        )
        val passReport = Sw01OfflineVerifier.verifyBundle(passDir)
        assertEquals("PASS", passReport.verdict, "DEF-05 Seoul gateway origin must pass 9/9 SW01 checks: ${passReport.defects}")
        assertEquals(9, passReport.checksPassed)
        assertTrue(passReport.defects.isEmpty())

        // Live bundle verification: append a T3 act stamped with non-Seoul origin -> FAIL CHK-07 ERR_MODEL_RESIDENCY_BREACH!
        val failDir = copyCleanBundle("def05_non_seoul_fail")
        appendSealedActToHead(
            dir = failDir,
            actKind = "SYS:MODEL_ORIGIN_BREACH",
            authorityBasis = "SYSTEM_NOTARY",
            modelOrigin = "AWS_BEDROCK_US_EAST_1",
            modelSnapshotId = "anthropic.claude-sonnet-4-5-v1:0",
            actMetadata = mapOf("origin_check" to false),
            bumpPolicyEpoch = false,
        )
        val failReport = Sw01OfflineVerifier.verifyBundle(failDir)
        assertEquals("FAIL", failReport.verdict)
        assertTrue(
            failReport.defects.any { it.errorCode == "ERR_MODEL_RESIDENCY_VIOLATION" },
            "DEF-05 non-Seoul origin must fail closed with ERR_MODEL_RESIDENCY_VIOLATION, got: ${failReport.defects}",
        )
    }

    @Test
    fun test02_def04_approvalDeskAuthorityBasesAndSequentialPolicyEpochVerification() {
        val requiredApprovalBases = listOf(
            "BT03_BT05_SHADOW_POLICY",
            "FB13_SPLITTING_POLICY",
            "M4_COA_CLASSIFICATION",
            "BT03_SHADOW_DIFF_REVIEW",
            "C4_LANE_5B_VELOCITY",
            "T1_EMERGENCY_FREEZE",
            "T1_PASSKEY_SELF_REGISTER",
            "T1_PASSKEY_RECOVERY_REGISTER",
            "T1_SSO_CONFIG",
            "A04_REPLAY_CERTIFICATE",
            "PLAN_FIRST_COMPENSATION",
        )
        for (basis in requiredApprovalBases) {
            assertTrue(
                basis in Sw01CanonicalHash.ALLOWED_AUTHORITY_BASES,
                "DEF-04: Production authority_basis '$basis' must be in Sw01CanonicalHash.ALLOWED_AUTHORITY_BASES",
            )
        }

        // 1. Valid sequential policy-epoch bumps from authorized :approval-desk authority bases -> PASS 9/9!
        val validDir = copyCleanBundle("def04_valid_epoch_seq")
        appendSealedActToHead(
            dir = validDir,
            actKind = "SYS:SHADOW_POLICY_UPDATE",
            authorityBasis = "BT03_BT05_SHADOW_POLICY",
            actMetadata = mapOf("action" to "SHADOW_POLICY"),
            bumpPolicyEpoch = true,
        )
        appendSealedActToHead(
            dir = validDir,
            actKind = "SYS:SPLITTING_CAP_POLICY_UPDATE",
            authorityBasis = "FB13_SPLITTING_POLICY",
            actMetadata = mapOf("action" to "SPLITTING_CAP"),
            bumpPolicyEpoch = true,
        )
        appendSealedActToHead(
            dir = validDir,
            actKind = "SYS:APPLICATION_FREEZE",
            authorityBasis = "T1_EMERGENCY_FREEZE",
            actMetadata = mapOf("action" to "FREEZE"),
            bumpPolicyEpoch = true,
        )
        val validReport = Sw01OfflineVerifier.verifyBundle(validDir)
        assertEquals("PASS", validReport.verdict, "Valid sequential policy-epoch acts must PASS 9/9: ${validReport.defects}")
        assertEquals(9, validReport.checksPassed)
        assertEquals(0, validReport.defects.size)

        // 2. Unauthorized authority_basis (M4_COA_CLASSIFICATION) attempting policy_epoch_bumped=true -> FAIL ERR_POLICY_EPOCH_UNAUTHORIZED!
        val unauthDir = copyCleanBundle("def04_unauth_epoch_bump")
        appendSealedActToHead(
            dir = unauthDir,
            actKind = "SYS:COA_CLASSIFICATION",
            authorityBasis = "M4_COA_CLASSIFICATION",
            actMetadata = mapOf("action" to "FORGED_EPOCH_BUMP"),
            bumpPolicyEpoch = true,
        )
        val unauthReport = Sw01OfflineVerifier.verifyBundle(unauthDir)
        assertEquals("FAIL", unauthReport.verdict)
        assertTrue(
            unauthReport.defects.any { it.errorCode == "ERR_POLICY_EPOCH_UNAUTHORIZED" },
            "Unauthorized authority_basis claiming policy_epoch_bumped=true must fail ERR_POLICY_EPOCH_UNAUTHORIZED, got: ${unauthReport.defects}",
        )

        // 3. Forged/skipped epoch transition (policy_epoch jumps by +2 instead of +1) -> FAIL ERR_POLICY_EPOCH_TRANSITION_INVALID!
        val skipDir = copyCleanBundle("def04_skipped_epoch_jump")
        appendSealedActToHead(
            dir = skipDir,
            actKind = "SYS:SHADOW_POLICY_UPDATE",
            authorityBasis = "BT03_BT05_SHADOW_POLICY",
            actMetadata = mapOf("action" to "SKIP_JUMP"),
            bumpPolicyEpoch = true,
            overrideEpochDelta = 2L,
        )
        val skipReport = Sw01OfflineVerifier.verifyBundle(skipDir)
        assertEquals("FAIL", skipReport.verdict)
        assertTrue(
            skipReport.defects.any { it.errorCode == "ERR_POLICY_EPOCH_TRANSITION_INVALID" },
            "Skipped policy_epoch jump must fail ERR_POLICY_EPOCH_TRANSITION_INVALID, got: ${skipReport.defects}",
        )

        // 4. Silent head policy_epoch bump without verified event/act -> FAIL ERR_T3_HEAD_MISMATCH!
        val silentHeadDir = copyCleanBundle("def04_silent_head_bump")
        val mastersFile = silentHeadDir.resolve("t1_masters_and_periods.json")
        @Suppress("UNCHECKED_CAST")
        val masters = (Sw01CanonicalHash.jsonNodeToPlainValue(
            Sw01CanonicalHash.parseJsonStrictNoFloats(Files.readString(mastersFile, StandardCharsets.UTF_8), "t1_masters_and_periods.json"),
        ) as Map<String, Any?>).toMutableMap()
        @Suppress("UNCHECKED_CAST")
        val heads = (masters["t3_entity_chain_head"] as List<Map<String, Any?>>).map { it.toMutableMap() }
        heads[0]["policy_epoch"] = (heads[0]["policy_epoch"] as Number).toLong() + 1L
        masters["t3_entity_chain_head"] = heads
        Files.writeString(mastersFile, "${CanonicalJson.serialize(masters)}\n", StandardCharsets.UTF_8)
        rehashExitManifest(silentHeadDir)
        val silentReport = Sw01OfflineVerifier.verifyBundle(silentHeadDir)
        assertEquals("FAIL", silentReport.verdict)
        assertTrue(
            silentReport.defects.any { it.errorCode == "ERR_T3_HEAD_MISMATCH" },
            "Unverified policy_epoch bump in chain head must fail ERR_T3_HEAD_MISMATCH, got: ${silentReport.defects}",
        )
    }

    @Test
    fun test04_pr30B01_sysPolicyEpochRequiresAuthorizedBasisStrictPlusOneAndRejectsOverflow() {
        // 1. sys.policy_epoch event sealed under unauthorized authority_basis='DIRECT_COMMIT' -> FAIL ERR_POLICY_EPOCH_UNAUTHORIZED!
        val unauthEvDir = copyCleanBundle("pr30_b01_unauth_sys_policy_epoch")
        appendPolicyEpochEventAndAct(unauthEvDir, authorityBasis = "DIRECT_COMMIT", claimedEpoch = 2L)
        val unauthReport = Sw01OfflineVerifier.verifyBundle(unauthEvDir)
        assertEquals("FAIL", unauthReport.verdict)
        assertTrue(
            unauthReport.defects.any { it.errorCode == "ERR_POLICY_EPOCH_UNAUTHORIZED" },
            "PR30-B01: sys.policy_epoch with DIRECT_COMMIT must fail ERR_POLICY_EPOCH_UNAUTHORIZED, got: ${unauthReport.defects}",
        )

        // 2. sys.policy_epoch event jumping 1 -> 99 -> FAIL ERR_POLICY_EPOCH_TRANSITION_INVALID!
        val jumpEvDir = copyCleanBundle("pr30_b01_jump_sys_policy_epoch")
        appendPolicyEpochEventAndAct(jumpEvDir, authorityBasis = "STATUTORY_GOVERNANCE", claimedEpoch = 99L)
        val jumpReport = Sw01OfflineVerifier.verifyBundle(jumpEvDir)
        assertEquals("FAIL", jumpReport.verdict)
        assertTrue(
            jumpReport.defects.any { it.errorCode == "ERR_POLICY_EPOCH_TRANSITION_INVALID" },
            "PR30-B01: sys.policy_epoch jump 1->99 must fail ERR_POLICY_EPOCH_TRANSITION_INVALID, got: ${jumpReport.defects}",
        )

        // 3. sys.policy_epoch overflow attempt (Long.MAX_VALUE -> Long.MIN_VALUE) -> FAIL ERR_POLICY_EPOCH_TRANSITION_INVALID!
        val overflowDir = copyCleanBundle("pr30_b01_overflow_sys_policy_epoch")
        appendPolicyEpochEventAndAct(overflowDir, authorityBasis = "STATUTORY_GOVERNANCE", claimedEpoch = Long.MAX_VALUE)
        appendPolicyEpochEventAndAct(overflowDir, authorityBasis = "STATUTORY_GOVERNANCE", claimedEpoch = Long.MIN_VALUE)
        val overflowReport = Sw01OfflineVerifier.verifyBundle(overflowDir)
        assertEquals("FAIL", overflowReport.verdict)
        assertTrue(
            overflowReport.defects.any { it.errorCode == "ERR_POLICY_EPOCH_TRANSITION_INVALID" },
            "PR30-B01: policy_epoch overflow wrap must fail ERR_POLICY_EPOCH_TRANSITION_INVALID, got: ${overflowReport.defects}",
        )

        // 4. Valid strict +1 sys.policy_epoch transition with authorized STATUTORY_GOVERNANCE basis -> PASS CHK-03 (0 policy_epoch defects)!
        val validEvDir = copyCleanBundle("pr30_b01_valid_sys_policy_epoch")
        appendPolicyEpochEventAndAct(validEvDir, authorityBasis = "STATUTORY_GOVERNANCE", claimedEpoch = null)
        val validReport = Sw01OfflineVerifier.verifyBundle(validEvDir)
        val chk03Defects = validReport.defects.filter { it.checkId == "CHK-03" }
        assertTrue(
            chk03Defects.isEmpty(),
            "PR30-B01: Valid strict +1 sys.policy_epoch under STATUTORY_GOVERNANCE must have 0 CHK-03 defects, got: $chk03Defects",
        )
    }

    private fun appendPolicyEpochEventAndAct(dir: Path, authorityBasis: String, claimedEpoch: Long?) {
        val mastersFile = dir.resolve("t1_masters_and_periods.json")
        @Suppress("UNCHECKED_CAST")
        val masters = (Sw01CanonicalHash.jsonNodeToPlainValue(
            Sw01CanonicalHash.parseJsonStrictNoFloats(Files.readString(mastersFile, StandardCharsets.UTF_8), "t1_masters_and_periods.json"),
        ) as Map<String, Any?>).toMutableMap()
        @Suppress("UNCHECKED_CAST")
        val heads = (masters["t3_entity_chain_head"] as List<Map<String, Any?>>).map { it.toMutableMap() }
        val head = heads.first()
        val chainId = head["chain_id"].toString()
        val nextSeq = (head["last_t3_seq"] as Number).toLong() + 1L
        val nextRecSeq = (head["last_recorded_seq"] as Number).toLong() + 1L
        val timelineEpoch = (head["timeline_epoch"] as Number).toLong()
        val prevEntrySha = head["last_entry_sha256"].toString()
        val prevEpoch = (head["policy_epoch"] as Number).toLong()
        val nextEpoch = claimedEpoch ?: (prevEpoch + 1L)
        val nextMicros = Sw01CanonicalHash.parseIsoToEpochMicros(head["last_recorded_at"].toString()) + 1_000_000L
        val nextIso = java.time.Instant.ofEpochSecond(nextMicros / 1_000_000L, (nextMicros % 1_000_000L) * 1000L).toString()

        @Suppress("UNCHECKED_CAST")
        val activeHolding = (masters["t1_seat_holdings"] as List<Map<String, Any?>>).first { it["valid_to_seq"] == null }
        val seatedSeatId = activeHolding["seat_id"].toString()
        val seatedPersonTok = activeHolding["person_token_id"].toString()
        val seatedPrincipalKey = activeHolding["principal_key_id"].toString()

        val actId = UUID.randomUUID().toString()
        val eventId = UUID.randomUUID().toString()
        val recordId = UUID.randomUUID().toString()
        val bundleId = UUID.randomUUID().toString()
        val evPayload = mapOf("policy_epoch" to nextEpoch)
        val payloadSha = CanonicalJson.sha256Tagged(CanonicalJson.serialize(evPayload))
        val actor = linkedMapOf<String, Any?>(
            "actor_kind" to "HUMAN",
            "actor_id" to "human:$seatedPersonTok",
            "seat_id" to seatedSeatId,
            "person_token_id" to seatedPersonTok,
            "principal_key_id" to seatedPrincipalKey,
            "agent_id" to null,
            "sponsor_seat_id" to null,
        )
        val evRow = linkedMapOf<String, Any?>(
            "event_id" to eventId,
            "entity_id" to entityId.value,
            "recorded_seq" to nextRecSeq,
            "occurred_on" to "2026-06-15",
            "recorded_at_utc" to nextIso,
            "recorded_at_epoch_us" to nextMicros,
            "attributed_period" to "2026-06",
            "book_id" to "STATUTORY",
            "pack_id" to "sys.core",
            "pack_semver" to "1.0.0",
            "record_type" to "sys.policy_epoch",
            "record_id" to recordId,
            "version_no" to 1,
            "status" to "COMMITTED",
            "compartment_id" to "GOV",
            "security_fence_tags" to emptyList<String>(),
            "intervention_tag" to "STANDARD",
            "authority_act_id" to actId,
            "parent_event_id" to null,
            "causal_root_event_id" to null,
            "causal_hop_depth" to 0,
            "target_ref" to null,
            "payload_json" to evPayload,
            "text_envelopes_json" to emptyMap<String, Any?>(),
            "taint_envelope_json" to mapOf("origin" to "INTERNAL_TRUSTED", "verified" to true, "fence_tags" to emptyList<String>(), "overlay_ids" to emptyList<String>(), "crosswalk_state" to 1),
            "context_provenance_json" to null,
            "declined_options_json" to null,
            "outcome_watch_json" to null,
            "payload_sha256" to payloadSha,
        )
        val b1Hash = Sw01CanonicalHash.computeEventRowHash(evRow)
        val b1RowHashes = listOf(mapOf("table" to "public.event", "id" to eventId, "row_sha256" to b1Hash))
        val entrySha = Sw01CanonicalHash.computeT3EntrySha256(
            actId = actId, coreSchemaVersion = 5, entityId = entityId.value, chainId = chainId,
            timelineEpoch = timelineEpoch, t3Seq = nextSeq, recordedSeq = nextRecSeq,
            actKind = "COMMIT:sys.policy_epoch", outcome = "COMMITTED", uiLaneLabel = "DIRECT",
            committedIds = listOf(eventId), stagedProposalId = null, signatureScope = null,
            authorityBasis = authorityBasis, signerSawSha256 = null, highRiskAcks = emptyMap<String, Any?>(),
            parentBatchActId = null, actMetadata = emptyMap<String, Any?>(), actorRef = actor,
            principalKeyId = seatedPrincipalKey, modelOrigin = "NONE", modelSnapshotId = "NONE",
            promptTemplateSha256 = null, networkState = "ROOM1_ZERO_EGRESS",
            sigAlg = CpaVerifierModule.HARDENED_SIG_ALG, keyEpoch = 1, bundleId = bundleId,
            bundleSha256 = payloadSha, actPayloadSha256 = payloadSha, b1RowHashes = b1RowHashes,
            prevEntrySha256 = prevEntrySha, recordedAtEpochMicros = nextMicros, shippedExternal = false,
        )
        val actRow = linkedMapOf<String, Any?>(
            "act_id" to actId, "core_schema_version" to 5, "entity_id" to entityId.value, "chain_id" to chainId,
            "bundle_id" to bundleId, "bundle_sha256" to payloadSha, "timeline_epoch" to timelineEpoch,
            "t3_seq" to nextSeq, "recorded_seq" to nextRecSeq, "act_kind" to "COMMIT:sys.policy_epoch",
            "outcome" to "COMMITTED", "ui_lane_label" to "DIRECT", "committed_ids" to listOf(eventId),
            "staged_proposal_id" to null, "signature_scope" to null, "authority_basis" to authorityBasis,
            "signer_saw_text" to null, "signer_saw_sha256" to null, "high_risk_acks_json" to emptyMap<String, Any?>(),
            "parent_batch_act_id" to null, "act_metadata_json" to emptyMap<String, Any?>(), "actor_ref_json" to actor,
            "principal_key_id" to seatedPrincipalKey, "model_origin" to "NONE", "model_snapshot_id" to "NONE",
            "prompt_template_sha256" to null, "network_state" to "ROOM1_ZERO_EGRESS",
            "sig_alg" to CpaVerifierModule.HARDENED_SIG_ALG, "key_epoch" to 1, "act_payload_sha256" to payloadSha,
            "b1_row_hashes_json" to b1RowHashes, "prev_entry_sha256" to prevEntrySha, "entry_sha256" to entrySha,
            "recorded_at_utc" to nextIso, "recorded_at_epoch_us" to nextMicros, "shipped_external" to false,
        )
        val evFile = dir.resolve("b1_events.jsonl")
        val evLines = Files.readAllLines(evFile, StandardCharsets.UTF_8).filter { it.isNotBlank() }.toMutableList()
        evLines.add(CanonicalJson.serialize(evRow))
        Files.writeString(evFile, evLines.joinToString("\n") + "\n", StandardCharsets.UTF_8)

        val actsFile = dir.resolve("t3_sealed_acts.jsonl")
        val actLines = Files.readAllLines(actsFile, StandardCharsets.UTF_8).filter { it.isNotBlank() }.toMutableList()
        actLines.add(CanonicalJson.serialize(actRow))
        Files.writeString(actsFile, actLines.joinToString("\n") + "\n", StandardCharsets.UTF_8)

        head["last_t3_seq"] = nextSeq
        head["last_recorded_seq"] = nextRecSeq
        head["last_entry_sha256"] = entrySha
        head["last_recorded_at"] = nextIso
        head["policy_epoch"] = nextEpoch
        masters["t3_entity_chain_head"] = heads
        Files.writeString(mastersFile, "${CanonicalJson.serialize(masters)}\n", StandardCharsets.UTF_8)
        rehashExitManifest(dir, updatedT3ActCount = actLines.size, updatedEventCount = evLines.size)
    }

    private fun copyCleanBundle(name: String): Path {
        val dst = workDir.resolve(name)
        Files.walk(cleanSw01Dir).use { stream ->
            stream.forEach { src ->
                val target = dst.resolve(cleanSw01Dir.relativize(src))
                if (Files.isDirectory(src)) {
                    Files.createDirectories(target)
                } else {
                    Files.createDirectories(target.parent)
                    Files.copy(src, target)
                }
            }
        }
        return dst
    }

    private fun appendSealedActToHead(
        dir: Path,
        actKind: String,
        authorityBasis: String,
        modelOrigin: String = "NONE",
        modelSnapshotId: String = "NONE",
        actMetadata: Map<String, Any?> = emptyMap(),
        bumpPolicyEpoch: Boolean = false,
        overrideEpochDelta: Long = 1L,
    ) {
        val mastersFile = dir.resolve("t1_masters_and_periods.json")
        @Suppress("UNCHECKED_CAST")
        val masters = (Sw01CanonicalHash.jsonNodeToPlainValue(
            Sw01CanonicalHash.parseJsonStrictNoFloats(Files.readString(mastersFile, StandardCharsets.UTF_8), "t1_masters_and_periods.json"),
        ) as Map<String, Any?>).toMutableMap()
        @Suppress("UNCHECKED_CAST")
        val heads = (masters["t3_entity_chain_head"] as List<Map<String, Any?>>).map { it.toMutableMap() }
        val head = heads.first()
        val chainId = head["chain_id"].toString()
        val prevSeq = (head["last_t3_seq"] as Number).toLong()
        val nextSeq = prevSeq + 1L
        val timelineEpoch = (head["timeline_epoch"] as Number).toLong()
        val prevEntrySha = head["last_entry_sha256"].toString()
        val prevEpoch = (head["policy_epoch"] as Number).toLong()
        val nextEpoch = if (bumpPolicyEpoch) prevEpoch + overrideEpochDelta else prevEpoch
        val prevMicros = Sw01CanonicalHash.parseIsoToEpochMicros(head["last_recorded_at"].toString())
        val nextMicros = prevMicros + 1_000_000L
        val nextIso = java.time.Instant.ofEpochSecond(nextMicros / 1_000_000L, (nextMicros % 1_000_000L) * 1000L).toString()

        val meta = LinkedHashMap<String, Any?>(actMetadata)
        if (bumpPolicyEpoch) {
            meta["policy_epoch_bumped"] = true
            meta["policy_epoch_before"] = prevEpoch
            meta["policy_epoch"] = nextEpoch
        }

        @Suppress("UNCHECKED_CAST")
        val activeHolding = (masters["t1_seat_holdings"] as List<Map<String, Any?>>).first { it["valid_to_seq"] == null }
        val seatedSeatId = activeHolding["seat_id"].toString()
        val seatedPersonTok = activeHolding["person_token_id"].toString()
        val seatedPrincipalKey = activeHolding["principal_key_id"].toString()

        val actId = UUID.randomUUID().toString()
        val bundleId = UUID.randomUUID().toString()
        val payloadSha = CanonicalJson.sha256Tagged("cg3-test-$actId")
        val actor = linkedMapOf<String, Any?>(
            "actor_kind" to "HUMAN",
            "actor_id" to "human:$seatedPersonTok",
            "seat_id" to seatedSeatId,
            "person_token_id" to seatedPersonTok,
            "principal_key_id" to seatedPrincipalKey,
            "agent_id" to null,
            "sponsor_seat_id" to null,
        )
        val entrySha = Sw01CanonicalHash.computeT3EntrySha256(
            actId = actId,
            coreSchemaVersion = 5,
            entityId = entityId.value,
            chainId = chainId,
            timelineEpoch = timelineEpoch,
            t3Seq = nextSeq,
            recordedSeq = null,
            actKind = actKind,
            outcome = "SEALED",
            uiLaneLabel = "DIRECT",
            committedIds = emptyList(),
            stagedProposalId = null,
            signatureScope = null,
            authorityBasis = authorityBasis,
            signerSawSha256 = null,
            highRiskAcks = emptyMap<String, Any?>(),
            parentBatchActId = null,
            actMetadata = meta,
            actorRef = actor,
            principalKeyId = seatedPrincipalKey,
            modelOrigin = modelOrigin,
            modelSnapshotId = modelSnapshotId,
            promptTemplateSha256 = null,
            networkState = "ROOM1_ZERO_EGRESS",
            sigAlg = CpaVerifierModule.HARDENED_SIG_ALG,
            keyEpoch = 1,
            bundleId = bundleId,
            bundleSha256 = payloadSha,
            actPayloadSha256 = payloadSha,
            b1RowHashes = emptyList<Any?>(),
            prevEntrySha256 = prevEntrySha,
            recordedAtEpochMicros = nextMicros,
            shippedExternal = false,
        )
        val actRow = linkedMapOf<String, Any?>(
            "act_id" to actId,
            "core_schema_version" to 5,
            "entity_id" to entityId.value,
            "chain_id" to chainId,
            "bundle_id" to bundleId,
            "bundle_sha256" to payloadSha,
            "timeline_epoch" to timelineEpoch,
            "t3_seq" to nextSeq,
            "recorded_seq" to null,
            "act_kind" to actKind,
            "outcome" to "SEALED",
            "ui_lane_label" to "DIRECT",
            "committed_ids" to emptyList<String>(),
            "staged_proposal_id" to null,
            "signature_scope" to null,
            "authority_basis" to authorityBasis,
            "signer_saw_text" to null,
            "signer_saw_sha256" to null,
            "high_risk_acks_json" to emptyMap<String, Any?>(),
            "parent_batch_act_id" to null,
            "act_metadata_json" to meta,
            "actor_ref_json" to actor,
            "principal_key_id" to seatedPrincipalKey,
            "model_origin" to modelOrigin,
            "model_snapshot_id" to modelSnapshotId,
            "prompt_template_sha256" to null,
            "network_state" to "ROOM1_ZERO_EGRESS",
            "sig_alg" to CpaVerifierModule.HARDENED_SIG_ALG,
            "key_epoch" to 1,
            "act_payload_sha256" to payloadSha,
            "b1_row_hashes_json" to emptyList<Any?>(),
            "prev_entry_sha256" to prevEntrySha,
            "entry_sha256" to entrySha,
            "recorded_at_utc" to nextIso,
            "recorded_at_epoch_us" to nextMicros,
            "shipped_external" to false,
        )

        val actsFile = dir.resolve("t3_sealed_acts.jsonl")
        val lines = Files.readAllLines(actsFile, StandardCharsets.UTF_8).filter { it.isNotBlank() }.toMutableList()
        lines.add(CanonicalJson.serialize(actRow))
        Files.writeString(actsFile, lines.joinToString("\n") + "\n", StandardCharsets.UTF_8)

        head["last_t3_seq"] = nextSeq
        head["last_entry_sha256"] = entrySha
        head["last_recorded_at"] = nextIso
        head["policy_epoch"] = nextEpoch
        masters["t3_entity_chain_head"] = heads
        Files.writeString(mastersFile, "${CanonicalJson.serialize(masters)}\n", StandardCharsets.UTF_8)
        rehashExitManifest(dir, updatedT3ActCount = lines.size)
    }

    private fun rehashExitManifest(dir: Path, updatedT3ActCount: Int? = null, updatedEventCount: Int? = null) {
        val mPath = dir.resolve("exit_manifest_v1.json")
        @Suppress("UNCHECKED_CAST")
        val root = (Sw01CanonicalHash.jsonNodeToPlainValue(
            Sw01CanonicalHash.parseJsonStrictNoFloats(Files.readString(mPath, StandardCharsets.UTF_8), "exit_manifest_v1.json"),
        ) as Map<String, Any?>).toMutableMap()
        @Suppress("UNCHECKED_CAST")
        val files = (root["files"] as Map<String, Map<String, Any?>>).toMutableMap()
        for (rel in files.keys.toList()) {
            val bytes = Files.readAllBytes(dir.resolve(rel))
            files[rel] = mapOf("sha256" to CanonicalJson.sha256Tagged(bytes), "bytes" to bytes.size.toLong())
        }
        root["files"] = files
        if (updatedT3ActCount != null || updatedEventCount != null) {
            @Suppress("UNCHECKED_CAST")
            val counts = (root["statutory_counts"] as Map<String, Any?>).toMutableMap()
            if (updatedT3ActCount != null) counts["t3_sealed_acts"] = updatedT3ActCount.toLong()
            if (updatedEventCount != null) counts["b1_events"] = updatedEventCount.toLong()
            root["statutory_counts"] = counts
        }
        Files.writeString(mPath, "${CanonicalJson.serialize(root)}\n", StandardCharsets.UTF_8)
    }
}
