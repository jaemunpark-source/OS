package kr.ai.os.cpa

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.PiiVault
import kr.ai.os.core.WriteGate
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.io.ByteArrayOutputStream
import java.io.PrintStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.sql.DriverManager
import java.sql.SQLException
import java.util.Base64
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class CpaVerifierIntegrationTest {
    private lateinit var baseCfg: PgConfig
    private lateinit var cpaCfg: CpaAuditorPgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var auditorPool: HikariDataSource
    private lateinit var fixture: SeededAuditFixture
    private lateinit var workDir: Path
    private lateinit var cleanPbcDir: Path
    private lateinit var cleanSw01Dir: Path
    private lateinit var cleanSw01Summary: Sw01ExportSummary

    private val entityId = EntityId("ENT_HANBIT_2025")
    private val fiscalYear = 2025

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        cpaCfg = CpaAuditorPgConfig(base = baseCfg)
        workDir = Files.createTempDirectory("cpa_verifier_test_")
        cleanPbcDir = workDir.resolve("pbc_run1")
        cleanSw01Dir = workDir.resolve("sw01_run1")

        bootstrapAndSeedFresh()
        auditorPool.connection.use { aConn ->
            cleanSw01Summary = Sw01BundleExporter.exportBundle(aConn, entityId, fiscalYear, cleanSw01Dir)
        }
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::auditorPool.isInitialized) auditorPool.close()
        if (::writerPool.isInitialized) writerPool.close()
        if (::workDir.isInitialized) {
            workDir.toFile().deleteRecursively()
        }
    }

    private fun bootstrapAndSeedFresh() {
        if (::auditorPool.isInitialized && !auditorPool.isClosed) auditorPool.close()
        if (::writerPool.isInitialized && !writerPool.isClosed) writerPool.close()

        DatabasePool.bootstrapSchemaAndRoles(baseCfg, resetSchemas = true)
        DatabasePool.preProvisionPeriods(
            baseCfg,
            (1..12).map { PeriodId(String.format("%04d-%02d", fiscalYear, it)) } + PeriodId("$fiscalYear-12-ADJ1"),
        )
        // Apply additive migration twice to prove idempotency
        CpaAuditSchemaBootstrap.applyMigration(cpaCfg)
        CpaAuditSchemaBootstrap.applyMigration(cpaCfg)

        writerPool = DatabasePool.createPool(baseCfg, baseCfg.writerRole, baseCfg.writerPassword, "cpa-writer-test", maxPoolSize = 4)
        auditorPool = CpaAuditSchemaBootstrap.createAuditorReadOnlyPool(cpaCfg, poolName = "cpa-auditor-test", maxPoolSize = 4)

        writerPool.connection.use { wConn ->
            fixture = CpaSyntheticLedgerSeeder(wConn, entityId, fiscalYear).seedAll()
        }
    }

    @Test
    fun test01AuditMigrationPreservesExact41BaseTablesAndBlocksWriterRoleMisuse() {
        assertEquals(":cpa-verifier", CpaVerifierModule.MODULE_ID)
        val counts = DatabasePool.countBaseTables(writerPool)
        assertEquals(2, counts["t3"])
        assertEquals(6, counts["pii_vault"])
        assertEquals(33, counts["public"])
        assertEquals(41, counts.values.sum(), "Additive schema_cpa_v1.sql must not mutate the 41 Layer-0 base tables")

        // Fail-closed: PBC packager and SW01 exporter MUST reject privileged writer connections
        writerPool.connection.use { wConn ->
            val errPbc = assertFailsWith<CpaVerifierError> {
                Tx05aPbcPackager.generatePackage(wConn, entityId, fiscalYear, workDir.resolve("bad_role_pbc"))
            }
            assertEquals("ERR_AUDITOR_ROLE_REQUIRED", errPbc.code)

            val errSw01 = assertFailsWith<CpaVerifierError> {
                Sw01BundleExporter.exportBundle(wConn, entityId, fiscalYear, workDir.resolve("bad_role_sw01"))
            }
            assertEquals("ERR_AUDITOR_ROLE_REQUIRED", errSw01.code)
        }
    }

    @Test
    fun test02AuditorReadOnlyIsolationBlocksPiiVaultWritesPartitionsTempAndSideChannels() {
        // Run ANALYZE as admin first so pg_stats is populated across all base tables and partitions
        val allBaseTables: List<String>
        val allChildPartitions: List<String>
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { adminConn ->
            adminConn.autoCommit = true
            adminConn.createStatement().use { it.execute("ANALYZE") }
            allBaseTables = adminConn.prepareStatement(
                """
                SELECT n.nspname || '.' || c.relname
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname IN ('public', 't3', 'pii_vault')
                  AND c.relkind IN ('r', 'p')
                  AND NOT c.relispartition
                ORDER BY 1
                """.trimIndent(),
            ).use { ps ->
                ps.executeQuery().use { rs -> buildList { while (rs.next()) add(rs.getString(1)) } }
            }
            allChildPartitions = adminConn.prepareStatement(
                """
                SELECT n.nspname || '.' || c.relname
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relispartition
                ORDER BY 1
                """.trimIndent(),
            ).use { ps ->
                ps.executeQuery().use { rs -> buildList { while (rs.next()) add(rs.getString(1)) } }
            }
        }
        assertEquals(41, allBaseTables.size)
        assertEquals(39, allChildPartitions.size, "Expected 13 periods * 3 partitioned tables = 39 child partitions")

        auditorPool.connection.use { aConn ->
            // 1. Positive direct reads via audit_ro.* security_barrier views
            val evCount = queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_statutory_events WHERE entity_id = '${entityId.value}'")
            val legCount = queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_statutory_ledger_legs WHERE entity_id = '${entityId.value}'")
            val t3Count = queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_t3_sealed_acts WHERE entity_id = '${entityId.value}'")
            val pinCount = queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_t1_entity_pack_pins WHERE entity_id = '${entityId.value}'")
            val evidCount = queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_statutory_evidence_manifest WHERE entity_id = '${entityId.value}'")
            val certCount = queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_deletion_certificates WHERE entity_id = '${entityId.value}'")
            assertEquals(fixture.statutoryEventCount, evCount)
            assertEquals(fixture.statutoryLegCount + fixture.physicalLegCount, legCount)
            assertTrue(t3Count >= evCount)
            assertEquals(3, pinCount)
            assertTrue(evidCount >= 40)
            assertEquals(3, certCount)

            // 2. Zero HR Class-0 PII / DEK leaks across ALL audit_ro views (M-01 / HP-23)
            assertEquals(0, queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_statutory_events WHERE compartment_id = 'HR_CLASS0_PII'"))
            assertEquals(0, queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_statutory_evidence_manifest WHERE compartment_id = 'HR_CLASS0_PII'"))
            assertEquals(0, queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_t3_sealed_acts WHERE chain_id = 'hr_class0_pii'"))
            assertEquals(0, queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_t3_entity_chain_head WHERE chain_id = 'hr_class0_pii'"))

            val exposedKeyTokens = aConn.prepareStatement("SELECT key_token_id FROM audit_ro.v_active_field_key_manifest").use { ps ->
                ps.executeQuery().use { rs -> buildSet { while (rs.next()) add(rs.getString(1)) } }
            }
            assertTrue(exposedKeyTokens.isNotEmpty())
            assertTrue(exposedKeyTokens.intersect(fixture.hrBlobKeyTokens.toSet()).isEmpty(), "0/4 HR BLOB_KEYs may leak")
            assertFalse(fixture.hrFieldKeyToken in exposedKeyTokens, "0/1 HR FIELD_KEY may leak")
            assertFalse(fixture.shreddedFieldKeyToken in exposedKeyTokens, "Shredded FIELD_KEY must not appear")
            assertFalse(fixture.shreddedBlobKeyToken in exposedKeyTokens, "Shredded BLOB_KEY must not appear")

            // 3. security_barrier pushdown proof: div-by-zero side-channel MUST NOT evaluate against filtered HR rows
            val barrierSafeEvCount = queryInt(
                aConn,
                "SELECT COUNT(*) FROM audit_ro.v_statutory_events WHERE (1 / CASE WHEN compartment_id = 'HR_CLASS0_PII' THEN 0 ELSE 1 END) = 1",
            )
            assertEquals(fixture.statutoryEventCount, barrierSafeEvCount)
            val hrTok = fixture.hrBlobKeyTokens.first()
            val barrierSafeKeyCount = queryInt(
                aConn,
                "SELECT COUNT(*) FROM audit_ro.v_active_field_key_manifest WHERE (1 / CASE WHEN key_token_id = '$hrTok' THEN 0 ELSE 1 END) = 1",
            )
            assertEquals(exposedKeyTokens.size, barrierSafeKeyCount)

            // 4. Zero pg_stats leaks post-ANALYZE
            val leakedStats = queryInt(aConn, "SELECT COUNT(*) FROM pg_stats WHERE schemaname IN ('public', 't3', 'pii_vault')")
            assertEquals(0, leakedStats, "l0_auditor_readonly must see 0 pg_stats rows on protected schemas")

            // 5. Direct SELECT blocked on ALL 41 base tables (incl. all 6 pii_vault.*, 2 t3.*, 33 public.*)
            for (fq in allBaseTables) {
                val ex = assertFailsWith<SQLException>("Expected 42501 on direct SELECT $fq") {
                    aConn.createStatement().use { it.executeQuery("SELECT * FROM $fq LIMIT 1") }
                }
                assertEquals("42501", ex.sqlState, "Expected 42501 on $fq, got ${ex.sqlState}: ${ex.message}")
            }

            // 6. Direct SELECT blocked on ALL 39/39 child partitions
            for (part in allChildPartitions) {
                val ex = assertFailsWith<SQLException>("Expected 42501 on direct SELECT partition $part") {
                    aConn.createStatement().use { it.executeQuery("SELECT * FROM $part LIMIT 1") }
                }
                assertEquals("42501", ex.sqlState, "Expected 42501 on $part, got ${ex.sqlState}")
            }

            // 7. All write, DDL, escalation, TEMP (m-01), advisory-lock DoS (m-02), and PUBLIC schema function (M-01c) probes blocked
            val hostileSqls = listOf(
                "INSERT INTO public.event (event_id) VALUES (gen_random_uuid())",
                "UPDATE public.period SET state = 'OPEN'",
                "DELETE FROM t3.sealed_act",
                "DELETE FROM pii_vault.person_pii",
                "TRUNCATE public.ledger_leg",
                "DELETE FROM audit_ro.v_statutory_events",
                "CREATE TABLE public.rogue_audit_tbl(x int)",
                "CREATE TABLE audit_ro.rogue_audit_tbl(x int)",
                "CREATE SCHEMA rogue_schema",
                "DROP VIEW audit_ro.v_statutory_events",
                "CREATE TEMP TABLE pg_temp_probe(x int)",
                "SELECT pg_advisory_lock(999999)",
                "SELECT pg_advisory_xact_lock(999999)",
                "SELECT pg_try_advisory_lock(999999)",
                "SELECT public.fn_ensure_period_partitions('2035-01')",
                "SELECT public.fn_period_partitions_provisioned('2025-01')",
                "SET ROLE l0_core_writer",
                "SET ROLE l0_pack_reader",
                "SET ROLE \"${baseCfg.superUser}\"",
            )
            for (sql in hostileSqls) {
                val ex = assertFailsWith<SQLException>("Expected hostile SQL blocked: $sql") {
                    aConn.createStatement().use { it.execute(sql) }
                }
                assertTrue(
                    ex.sqlState in setOf("42501", "25006", "55000", "0A000"),
                    "Expected privilege/read-only failure on '$sql', got ${ex.sqlState}: ${ex.message}",
                )
            }

            // 8. M-01c: Confirm PUBLIC schema USAGE revoked from l0_auditor_readonly while preserved for l0_core_writer
            assertEquals(0, queryInt(aConn, "SELECT CASE WHEN has_schema_privilege('l0_auditor_readonly', 'public', 'USAGE') THEN 1 ELSE 0 END"))
        }

        // 9. M-01a/b, m-03, QA-R2-B05, QA-R2-B06 & QA-R2-m04: Confirm unattested NULL-act cert, HR PERSON_PII holds (active & erased/NULL-act),
        // derived_wall_set HR events, and unwrapped DEKs are hidden by security_barrier views
        val badRoleErr = assertFailsWith<CpaVerifierError> {
            CpaAuditSchemaBootstrap.applyMigration(CpaAuditorPgConfig(base = baseCfg, auditorRole = "custom_rogue_auditor"))
        }
        assertEquals("ERR_INVALID_AUDITOR_ROLE", badRoleErr.code)

        val probeEntity = "ENT_ISOLATION_PROBE"
        writerPool.connection.use { wConn ->
            wConn.autoCommit = true
            assertEquals(1, queryInt(wConn, "SELECT CASE WHEN public.fn_period_partitions_provisioned('2025-01') THEN 1 ELSE 0 END"))
            wConn.prepareStatement(
                "INSERT INTO pii_vault.person_pii (pii_token_id, entity_id, subject_kind, full_name, gov_id_number, phone) VALUES ('pii_hr_emp_probe', ?, 'HR_EMPLOYEE', '홍길동', '900101-1234567', '010-9999-8888')",
            ).use { ps -> ps.setString(1, probeEntity); ps.executeUpdate() }
            wConn.prepareStatement(
                "INSERT INTO pii_vault.legal_hold (hold_id, entity_id, target_kind, target_id, reason_code, active) VALUES (gen_random_uuid(), ?, 'PERSON_PII', 'pii_hr_emp_probe', 'HR_DISPUTE', TRUE)",
            ).use { ps -> ps.setString(1, probeEntity); ps.executeUpdate() }
            wConn.prepareStatement(
                "INSERT INTO pii_vault.deletion_certificate (cert_id, entity_id, target_kind, token_id, legal_basis, deleted_by_actor, authority_act_id) VALUES (gen_random_uuid(), ?, 'PERSON_PII', 'pii_hr_null_act', 'HR_RETENTION', 'hr:admin', NULL)",
            ).use { ps -> ps.setString(1, probeEntity); ps.executeUpdate() }
            // QA-R2-B05: Legal hold pointing to an erased HR PERSON_PII whose deletion_certificate has NULL authority_act_id
            wConn.prepareStatement(
                "INSERT INTO pii_vault.legal_hold (hold_id, entity_id, target_kind, target_id, reason_code, active) VALUES (gen_random_uuid(), ?, 'PERSON_PII', 'pii_hr_null_act', 'HOLD_ERASED_HR_NULL_ACT', TRUE)",
            ).use { ps -> ps.setString(1, probeEntity); ps.executeUpdate() }
            // QA-R2-B06: FINANCE-compartment event carrying sticky derived_wall_set = {HR_CLASS0_PII}
            val derivedActId = UUID.randomUUID()
            val derivedEvId = UUID.randomUUID()
            val probeSha = CanonicalJson.sha256Tagged("derived_hr_probe")
            wConn.prepareStatement("INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?, 'default')").use { ps ->
                ps.setString(1, probeEntity); ps.executeUpdate()
            }
            wConn.prepareStatement(
                """
                INSERT INTO t3.sealed_act (act_id, core_schema_version, entity_id, chain_id, bundle_id, bundle_sha256, timeline_epoch, t3_seq, recorded_seq, act_kind, outcome, ui_lane_label, authority_basis, actor_ref_json, model_origin, model_snapshot_id, network_state, sig_alg, act_payload_sha256, prev_entry_sha256, entry_sha256, recorded_at_utc)
                VALUES (?,5,?,'default',?,?,1,1,1,'COMMIT:PROBE','COMMITTED','DIRECT','DIRECT_COMMIT','{"actor_kind":"SYSTEM_NOTARY","actor_id":"system:notary"}'::jsonb,'NONE','NONE','ROOM1_ZERO_EGRESS',?,?,?,?,now())
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, derivedActId); ps.setString(2, probeEntity); ps.setObject(3, UUID.randomUUID()); ps.setString(4, probeSha)
                ps.setString(5, CpaVerifierModule.HARDENED_SIG_ALG); ps.setString(6, probeSha); ps.setString(7, probeSha); ps.setString(8, probeSha)
                ps.executeUpdate()
            }
            wConn.prepareStatement(
                """
                INSERT INTO event (event_id, core_schema_version, entity_id, chain_id, recorded_seq, recorded_at, occurred_on, attributed_period, book_id, pack_id, pack_semver, payload_schema_version, record_type, record_id, version_no, status, authority_mode, compartment_id, derived_wall_set, payload_json, text_envelopes_json, content_sha256, zk_leaf_sha256, actor_ref, taint_envelope, authority_act_id)
                VALUES (?,5,?,'default',1,now(),'2025-06-01'::date,'2025-06','STATUTORY','kr_statutory.v1','1.0.0',1,'gl.derived_hr_probe',?,1,'POSTED','NATIVE','FINANCE',ARRAY['HR_CLASS0_PII'],'{}'::jsonb,'{}'::jsonb,?,?,'{"actor_kind":"SYSTEM_NOTARY","actor_id":"system:notary"}'::jsonb,'{"origin":"INTERNAL_TRUSTED"}'::jsonb,?)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, derivedEvId); ps.setString(2, probeEntity); ps.setObject(3, UUID.randomUUID())
                ps.setString(4, probeSha); ps.setBytes(5, ByteArray(32)); ps.setObject(6, derivedActId)
                ps.executeUpdate()
            }
            wConn.prepareStatement(
                "INSERT INTO pii_vault.key_ownership (entity_id, key_token_id, key_kind) VALUES (?, 'fkey_unwrapped_probe', 'FIELD_KEY')",
            ).use { ps -> ps.setString(1, probeEntity); ps.executeUpdate() }
            wConn.prepareStatement(
                "INSERT INTO pii_vault.dek (key_token_id, entity_id, key_kind, target_id, slot_name, key_material_b64, kek_id, wrap_alg, wrapped_by_epoch_key_b64, vault_state) VALUES ('fkey_unwrapped_probe', ?, 'FIELD_KEY', gen_random_uuid(), 'memo', 'RAW_SECRET_B64', 'kms:seoul', 'AES-256-GCM', NULL, 'ACTIVE')",
            ).use { ps -> ps.setString(1, probeEntity); ps.executeUpdate() }
        }
        auditorPool.connection.use { aConn ->
            assertEquals(0, queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_legal_holds WHERE entity_id = '$probeEntity'"), "HR active & erased/NULL-act PERSON_PII legal holds must not leak (M-01b / QA-R2-B05)")
            assertEquals(0, queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_statutory_events WHERE entity_id = '$probeEntity'"), "Event with derived_wall_set={HR_CLASS0_PII} must not leak (QA-R2-B06)")
            assertEquals(0, queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_deletion_certificates WHERE entity_id = '$probeEntity'"), "NULL authority_act_id deletion cert must not leak (M-01a)")
            assertEquals(0, queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_active_field_key_manifest WHERE entity_id = '$probeEntity'"), "Unwrapped DEK must not expose raw key digest (m-03)")
        }
    }

    @Test
    fun test03Tx05aNineFilePbcPackagerZeroWonTieOutsAndCrossResetDeterminism() {
        val report1 = auditorPool.connection.use { aConn ->
            Tx05aPbcPackager.generatePackage(aConn, entityId, fiscalYear, cleanPbcDir)
        }
        assertTrue(report1.allTieOutsZero(), "All 10 PBC cross-schedule tie-out drifts must be ₩0: $report1")
        assertEquals(9, report1.files.size, "TX-05a PBC must emit exact 9 statutory schedule files")
        assertTrue(report1.closingAssetsKrw > 12_000_000_000L, "Expected unlisted external-audit assets > ₩120억")
        assertTrue(report1.closingAssetsKrw < CpaVerifierModule.TX05A_MAX_ASSETS_EXCLUSIVE_KRW, "Expected assets < ₩500B")
        assertTrue(report1.confirmationCount >= 6, "Expected AR/AP confirmation letters >= 6, got ${report1.confirmationCount}")
        assertTrue(report1.relatedPartyTxCount >= 4)
        assertEquals(report1.relatedPartyTxCount, report1.relatedPartyBoardLinkedCount, "100% of §398 related-party txs must link to board resolutions")
        assertTrue(report1.postCloseAdjustmentCount >= 1)
        assertEquals(3, report1.layer2RuleCount)

        // Independent clean PostgreSQL 18.7 reset -> re-seed -> re-export PBC & SW01 -> 0-byte diff proof across all 27 files!
        bootstrapAndSeedFresh()
        val pbcDir2 = workDir.resolve("pbc_run2")
        val sw01Dir2 = workDir.resolve("sw01_run2")
        val report2 = auditorPool.connection.use { aConn ->
            Tx05aPbcPackager.generatePackage(aConn, entityId, fiscalYear, pbcDir2)
        }
        val sw01Summary2 = auditorPool.connection.use { aConn ->
            Sw01BundleExporter.exportBundle(aConn, entityId, fiscalYear, sw01Dir2)
        }

        assertEquals(report1.manifestSha256, report2.manifestSha256, "PBC manifest SHA-256 must be byte-identical across clean PG resets")
        assertEquals(cleanSw01Summary.manifestSha256, sw01Summary2.manifestSha256, "SW01 manifest SHA-256 must be byte-identical across clean PG resets")
        assertDirectoryByteIdentical(cleanPbcDir, pbcDir2)
        assertDirectoryByteIdentical(cleanSw01Dir, sw01Dir2)
    }

    @Test
    fun test04CleanSw01BundleZeroFalsePositivesKotlinApiAndStandaloneCli() {
        val report = Sw01OfflineVerifier.verifyBundle(cleanSw01Dir)
        assertTrue(report.isPass(), "Clean SW01 bundle must pass with 0 false positives, got defects=${report.defects}")
        assertEquals(9, report.checksPassed)
        assertEquals(9, report.checksTotal)
        assertEquals(0, report.defects.size)
        assertEquals(cleanSw01Summary.manifestSha256, report.manifestSha256)

        // In-process CLI invocation -> exit 0
        val outBuf = ByteArrayOutputStream()
        val cliExit = Sw01VerifierCliMain.runCli(arrayOf("--bundle", cleanSw01Dir.toString()), PrintStream(outBuf, true, StandardCharsets.UTF_8))
        assertEquals(0, cliExit)
        val cliJson = Sw01CanonicalHash.parseJsonStrictNoFloats(outBuf.toString(StandardCharsets.UTF_8), "cli_stdout")
        assertEquals("PASS", cliJson.get("verdict").asText())
        assertEquals(9, cliJson.get("checks_passed").asInt())

        // Invalid args -> exit 2 (fail-closed)
        val badBuf = ByteArrayOutputStream()
        assertEquals(2, Sw01VerifierCliMain.runCli(emptyArray(), PrintStream(badBuf, true, StandardCharsets.UTF_8)))

        // Real standalone OS JVM subprocess invocation -> exit 0
        val (procExit, procOut) = runOfflineCliSubprocess(cleanSw01Dir)
        assertEquals(0, procExit, "Standalone JVM CLI subprocess must exit 0 on clean bundle: $procOut")
        val subJson = Sw01CanonicalHash.parseJsonStrictNoFloats(procOut, "subprocess_stdout")
        assertEquals("PASS", subJson.get("verdict").asText())
    }

    @Test
    fun test05AdversarialHostileTamperSuiteCloses100PctOfBlockersB01ToB06() {
        val results = linkedMapOf<String, Pair<Int, Set<String>>>()

        fun assertTamperCaught(
            attackId: String,
            expectedCodes: Set<String>,
            rehashManifest: Boolean = true,
            verifySubprocess: Boolean = false,
            mutator: (Path) -> Unit,
        ) {
            val dir = cloneBundle(cleanSw01Dir, workDir.resolve("tamper_$attackId"))
            mutator(dir)
            if (rehashManifest) {
                rehashExitManifestFilesOnly(dir)
            }
            val apiReport = Sw01OfflineVerifier.verifyBundle(dir)
            assertFalse(apiReport.isPass(), "Attack $attackId BYPASSED Sw01OfflineVerifier!")
            val actualCodes = apiReport.defects.map { it.errorCode }.toSet()
            assertTrue(
                actualCodes.any { it in expectedCodes },
                "Attack $attackId expected one of $expectedCodes, got $actualCodes (defects=${apiReport.defects})",
            )
            val outBuf = ByteArrayOutputStream()
            val cliExit = Sw01VerifierCliMain.runCli(arrayOf(dir.toString()), PrintStream(outBuf, true, StandardCharsets.UTF_8))
            assertEquals(1, cliExit, "Attack $attackId CLI must return non-zero exit 1")
            if (verifySubprocess) {
                val (subExit, subOut) = runOfflineCliSubprocess(dir)
                assertEquals(1, subExit, "Attack $attackId standalone JVM subprocess must exit 1, got $subExit: $subOut")
            }
            results[attackId] = cliExit to actualCodes
        }

        // B-01 (U01): Duplicate balanced fa.monthly_depreciation event + legs + rehashed manifest
        assertTamperCaught("B01_U01_DUPLICATE_ROW_INFLATION", setOf("ERR_DUPLICATE_PRIMARY_KEY", "ERR_B1_T3_MULTISET_MISMATCH"), verifySubprocess = true) { dir ->
            val evLines = Files.readAllLines(dir.resolve("b1_events.jsonl"), StandardCharsets.UTF_8).toMutableList()
            val deprLine = evLines.first { it.contains("\"fa.monthly_depreciation\"") }
            val deprEvId = Sw01CanonicalHash.parseJsonStrictNoFloats(deprLine, "depr").get("event_id").asText()
            evLines.add(deprLine)
            Files.write(dir.resolve("b1_events.jsonl"), evLines, StandardCharsets.UTF_8)

            val legLines = Files.readAllLines(dir.resolve("b1_ledger_legs.jsonl"), StandardCharsets.UTF_8).toMutableList()
            val deprLegs = legLines.filter { it.contains("\"$deprEvId\"") }
            legLines.addAll(deprLegs)
            Files.write(dir.resolve("b1_ledger_legs.jsonl"), legLines, StandardCharsets.UTF_8)
        }

        // B-01b: Tampered exit_manifest_v1.json statutory_counts
        assertTamperCaught("B01_MANIFEST_COUNT_TAMPER", setOf("ERR_MANIFEST_COUNT_MISMATCH"), rehashManifest = false) { dir ->
            mutateJsonFile(dir.resolve("exit_manifest_v1.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val counts = (root["statutory_counts"] as Map<String, Any?>).toMutableMap()
                counts["events"] = (counts["events"] as Long) + 5L
                root["statutory_counts"] = counts
            }
        }

        // B-02 (U02): Zero-rechain CFO WYSIWYS forgery by setting signature_scope = null and editing signer_saw_text
        assertTamperCaught("B02_U02_ZERO_RECHAIN_WYSIWYS_FORGERY", setOf("ERR_T3_ENTRY_HASH_MISMATCH", "ERR_WYSIWYS_SIGNATURE_SCOPE_MISSING", "ERR_WYSIWYS_VIOLATION"), verifySubprocess = true) { dir ->
            mutateJsonlMatching(dir.resolve("t3_sealed_acts.jsonl"), { it["act_id"] == fixture.cfoPostCloseActId.toString() }) { act ->
                act["signature_scope"] = null
                act["signer_saw_text"] = "위조된 CFO 결재 문구 (금액 ₩999,000,000)"
            }
        }

        // B-02b: AI approver (전결) injection on SIGN:* act
        assertTamperCaught("B02_AI_JEONGYEOL_INJECTION", setOf("ERR_AGENT_NO_JEONGYEOL")) { dir ->
            mutateJsonlMatching(dir.resolve("t3_sealed_acts.jsonl"), { it["act_id"] == fixture.cfoPostCloseActId.toString() }) { act ->
                act["actor_ref_json"] = mapOf(
                    "actor_kind" to "AGENT",
                    "actor_id" to "AI_CFO_BOT",
                    "seat_id" to "AI_SEAT_CFO",
                    "person_token_id" to "AGENT_01",
                    "principal_key_id" to "AGENT_KEY_01",
                )
            }
        }

        // B-03a (U03): Unsealed T3 model_origin / Chinese model injection
        assertTamperCaught("B03_U03_CN_MODEL_AND_ORIGIN", setOf("ERR_T3_ENTRY_HASH_MISMATCH", "ERR_CN_MODEL_BANNED", "ERR_MODEL_RESIDENCY_VIOLATION"), verifySubprocess = true) { dir ->
            mutateJsonlMatching(dir.resolve("t3_sealed_acts.jsonl"), { it["act_id"] == fixture.cfoPostCloseActId.toString() }) { act ->
                act["model_origin"] = "CN"
                act["model_snapshot_id"] = "deepseek-r1-distill"
            }
        }

        // B-03b (U03): Unsealed T3 network_state & authority_basis tamper
        assertTamperCaught("B03_U03_NETWORK_EGRESS_AND_BASIS", setOf("ERR_T3_ENTRY_HASH_MISMATCH", "ERR_NETWORK_EGRESS_VIOLATION", "ERR_INVALID_AUTHORITY_BASIS")) { dir ->
            mutateJsonlMatching(dir.resolve("t3_sealed_acts.jsonl"), { it["act_id"] == fixture.cfoPostCloseActId.toString() }) { act ->
                act["network_state"] = "PUBLIC_INTERNET_EGRESS"
                act["authority_basis"] = "UNVERIFIED_OVERRIDE"
            }
        }

        // B-03c (U04): Unsealed event actor_ref, taint_envelope, violation_flags, matched_mandate_ids tamper
        assertTamperCaught("B03_U04_EVENT_SECURITY_COLS", setOf("ERR_B1_T3_MULTISET_MISMATCH")) { dir ->
            mutateJsonlMatching(dir.resolve("b1_events.jsonl"), { it["record_type"] == "ap.inventory_purchase" }) { ev ->
                ev["violation_flags"] = listOf("TAMPERED_FLAG")
                ev["matched_mandate_ids"] = listOf("FORGED_MANDATE_5A")
                ev["taint_envelope"] = mapOf("origin" to "EXTERNAL_UNTRUSTED", "verified" to false, "fence_tags" to emptyList<String>(), "overlay_ids" to emptyList<String>(), "crosswalk_state" to 0)
            }
        }

        // B-03d (U11): Unsealed ledger_leg order_or_project_id & compartment_id tamper
        assertTamperCaught("B03_U11_LEG_DOCREF_AND_COMPARTMENT", setOf("ERR_B1_T3_MULTISET_MISMATCH")) { dir ->
            mutateJsonlMatching(dir.resolve("b1_ledger_legs.jsonl"), { it["order_or_project_id"] != null }) { leg ->
                leg["order_or_project_id"] = "FORGED-PO-999"
                leg["compartment_id"] = "SHADOW_DEPT"
            }
        }

        // B-03e (U12): Tamper ciphertext_b64 inside event.text_envelopes_json without changing ciphertext_sha256
        assertTamperCaught("B03_U12_CIPHERTEXT_B64_TAMPER", setOf("ERR_CIPHERTEXT_TAMPERED", "ERR_B1_T3_MULTISET_MISMATCH")) { dir ->
            mutateJsonlMatching(dir.resolve("b1_events.jsonl"), {
                @Suppress("UNCHECKED_CAST")
                val envs = it["text_envelopes_json"] as? Map<String, Any?>
                envs != null && envs.isNotEmpty()
            }) { ev ->
                @Suppress("UNCHECKED_CAST")
                val envs = (ev["text_envelopes_json"] as Map<String, Map<String, Any?>>).toMutableMap()
                val slot = envs.keys.first()
                val env = envs.getValue(slot).toMutableMap()
                val bytes = Base64.getDecoder().decode(env["ciphertext_b64"].toString())
                bytes[bytes.lastIndex] = (bytes[bytes.lastIndex].toInt() xor 0xFF).toByte()
                env["ciphertext_b64"] = Base64.getEncoder().encodeToString(bytes)
                envs[slot] = env
                ev["text_envelopes_json"] = envs
            }
        }

        // B-04a (U10): Inject rogue self-consistent T3 chain absent from t3_entity_chain_head
        assertTamperCaught("B04_U10_ROGUE_T3_CHAIN", setOf("ERR_ROGUE_T3_CHAIN"), verifySubprocess = true) { dir ->
            val rogueActId = UUID.randomUUID().toString()
            val rogueBundleId = UUID.randomUUID().toString()
            val roguePayloadSha = CanonicalJson.sha256Tagged("rogue")
            val tsMicros = Sw01CanonicalHash.parseIsoToEpochMicros("2025-12-31T23:59:00Z")
            val actor = mapOf("actor_kind" to "SYSTEM_NOTARY", "actor_id" to "system:notary", "seat_id" to null, "person_token_id" to null, "principal_key_id" to null, "agent_id" to null, "sponsor_seat_id" to null)
            val entrySha = Sw01CanonicalHash.computeT3EntrySha256(
                rogueActId, 5, entityId.value, "rogue_shadow", 1L, 1L, null, "SYS:ROGUE", "COMMITTED", "DIRECT",
                emptyList(), null, null, "SYSTEM_NOTARY", null, emptyMap<String, Any?>(), null, emptyMap<String, Any?>(),
                actor, null, "NONE", "NONE", null, "ROOM1_ZERO_EGRESS", CpaVerifierModule.HARDENED_SIG_ALG, 1,
                rogueBundleId, roguePayloadSha, roguePayloadSha, emptyList<Any?>(), Sw01CanonicalHash.GENESIS_HASH, tsMicros, false,
            )
            val rogueAct = linkedMapOf(
                "act_id" to rogueActId, "core_schema_version" to 5, "entity_id" to entityId.value, "chain_id" to "rogue_shadow",
                "bundle_id" to rogueBundleId, "bundle_sha256" to roguePayloadSha, "timeline_epoch" to 1L, "t3_seq" to 1L,
                "recorded_seq" to null, "act_kind" to "SYS:ROGUE", "outcome" to "COMMITTED", "ui_lane_label" to "DIRECT",
                "committed_ids" to emptyList<String>(), "staged_proposal_id" to null, "signature_scope" to null,
                "authority_basis" to "SYSTEM_NOTARY", "signer_saw_text" to null, "signer_saw_sha256" to null,
                "high_risk_acks_json" to emptyMap<String, Any?>(), "parent_batch_act_id" to null, "act_metadata_json" to emptyMap<String, Any?>(),
                "actor_ref_json" to actor, "principal_key_id" to null, "model_origin" to "NONE", "model_snapshot_id" to "NONE",
                "prompt_template_sha256" to null, "network_state" to "ROOM1_ZERO_EGRESS", "sig_alg" to CpaVerifierModule.HARDENED_SIG_ALG,
                "key_epoch" to 1, "act_payload_sha256" to roguePayloadSha, "b1_row_hashes_json" to emptyList<Any?>(),
                "prev_entry_sha256" to Sw01CanonicalHash.GENESIS_HASH, "entry_sha256" to entrySha,
                "recorded_at_utc" to "2025-12-31T23:59:00Z", "recorded_at_epoch_us" to tsMicros, "shipped_external" to false,
            )
            val lines = Files.readAllLines(dir.resolve("t3_sealed_acts.jsonl"), StandardCharsets.UTF_8).toMutableList()
            lines.add(CanonicalJson.serialize(rogueAct))
            Files.write(dir.resolve("t3_sealed_acts.jsonl"), lines, StandardCharsets.UTF_8)
            rehashExitManifestWithUpdatedCount(dir, "t3_sealed_acts", lines.size)
        }

        // B-04b (U07): Empty rp06a_opening_balance_bridge.json physical_opening_units to {}
        assertTamperCaught("B04_U07_EMPTY_RP06A_PHYSICAL_UNITS", setOf("ERR_RP06A_PHYSICAL_UNIT_MISMATCH")) { dir ->
            mutateJsonFile(dir.resolve("rp06a_opening_balance_bridge.json")) { root ->
                root["physical_opening_units"] = emptyMap<String, Long>()
            }
        }

        // B-05a (U05): Tamper Layer-2 snapshot summary counts, totals, pin_status, and replay drift
        assertTamperCaught("B05_U05_L2_SUMMARY_AND_DRIFT", setOf("ERR_L2_INVOCATION_COUNT_MISMATCH", "ERR_L2_TOTAL_OUTPUT_MISMATCH", "ERR_L2_REPLAY_DRIFT_NONZERO", "ERR_L2_METADATA_MISMATCH"), verifySubprocess = true) { dir ->
            mutateJsonFile(dir.resolve("layer2_custom_rules_snapshot.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val rules = (root["rules"] as List<Map<String, Any?>>).map { it.toMutableMap() }
                rules[0]["fy_invocation_count"] = 99L
                rules[0]["fy_total_output_minor"] = 999_999_999L
                rules[0]["replay_12m_drift_krw"] = 500_000L
                rules[0]["pin_status"] = "ACTIVE"
                root["rules"] = rules
            }
        }

        // B-05b (U05): Shrink effective_to_on date window on Layer-2 rule
        assertTamperCaught("B05_U05_L2_EFFECTIVE_DATE_WINDOW", setOf("ERR_L2_METADATA_MISMATCH", "ERR_L2_EFFECTIVE_DATE_VIOLATION")) { dir ->
            mutateJsonFile(dir.resolve("layer2_custom_rules_snapshot.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val rules = (root["rules"] as List<Map<String, Any?>>).map { it.toMutableMap() }
                val activeV2 = rules.first { it["pack_semver"] == "2.0.0" }
                activeV2["effective_to_on"] = "2025-08-31"
                root["rules"] = rules
            }
        }

        // B-05c (U13): Flip FILED_LOCKED period state back to OPEN
        assertTamperCaught("B05_U13_PERIOD_STATE_FLIP", setOf("ERR_PERIOD_STATE_TAMPERED")) { dir ->
            mutateJsonFile(dir.resolve("t1_masters_and_periods.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val periods = (root["periods"] as List<Map<String, Any?>>).map { it.toMutableMap() }
                val locked = periods.first { it["state"] == "FILED_LOCKED" }
                locked["state"] = "OPEN"
                root["periods"] = periods
            }
        }

        // B-05d (U13): Tamper statutory_approver_crosswalk.json person_token_id
        assertTamperCaught("B05_U13_APPROVER_CROSSWALK_TAMPER", setOf("ERR_APPROVER_CROSSWALK_MISMATCH")) { dir ->
            mutateJsonFile(dir.resolve("statutory_approver_crosswalk.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val entries = (root["entries"] as List<Map<String, Any?>>).map { it.toMutableMap() }
                entries[0]["person_token_id"] = "pers_forged_99"
                root["entries"] = entries
            }
        }

        // B-05e: Stealth hide related party in t1_masters_and_periods.json (is_related_party true -> false)
        assertTamperCaught("B05_STEALTH_HIDE_RELATED_PARTY", setOf("ERR_T1_MASTER_TAMPERED")) { dir ->
            mutateJsonFile(dir.resolve("t1_masters_and_periods.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val cps = (root["t1_counterparty"] as List<Map<String, Any?>>).map { it.toMutableMap() }
                val rp = cps.first { it["party_id"] == "CUST_RP_01" }
                @Suppress("UNCHECKED_CAST")
                val attr = (rp["attributes_json"] as Map<String, Any?>).toMutableMap()
                attr["is_related_party"] = false
                rp["attributes_json"] = attr
                root["t1_counterparty"] = cps
            }
        }

        // B-06a (U06): Flip active legal hold to active: false in pii_governance/legal_holds.json
        assertTamperCaught("B06_U06_LEGAL_HOLD_ACTIVE_FLIP", setOf("ERR_LEGAL_HOLD_MISMATCH"), verifySubprocess = true) { dir ->
            mutateJsonFile(dir.resolve("pii_governance/legal_holds.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val holds = (root["holds"] as List<Map<String, Any?>>).map { it.toMutableMap() }
                val activeHold = holds.first { it["hold_id"] == fixture.activeLegalHoldId.toString() }
                activeHold["active"] = false
                root["holds"] = holds
            }
        }

        // B-06b (U08): Tamper PERSON_PII deletion certificate
        assertTamperCaught("B06_U08_PERSON_PII_CERT_TAMPER", setOf("ERR_PERSON_PII_CERT_MISMATCH")) { dir ->
            mutateJsonFile(dir.resolve("pii_governance/deletion_certificates.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val certs = (root["certificates"] as List<Map<String, Any?>>).map { it.toMutableMap() }
                val piiCert = certs.first { it["target_kind"] == "PERSON_PII" }
                piiCert["legal_basis"] = "FORGED_RETENTION_BASIS"
                root["certificates"] = certs
            }
        }

        // B-06c (U08): Tamper wrapped_field_keys.json kek_id / wrapped_dek_digest_sha256 / target_id
        assertTamperCaught("B06_U08_WRAPPED_KEYS_METADATA_TAMPER", setOf("ERR_WRAPPED_KEY_SMT_MISMATCH")) { dir ->
            mutateJsonFile(dir.resolve("pii_governance/wrapped_field_keys.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val keys = (root["keys"] as List<Map<String, Any?>>).map { it.toMutableMap() }
                keys[0]["kek_id"] = "kms:rogue-unmanaged-key"
                keys[0]["wrapped_dek_digest_sha256"] = CanonicalJson.sha256Tagged("forged_dek")
                root["keys"] = keys
            }
        }

        // B-06d (U08): Inject shredded zombie FIELD_KEY back into wrapped_field_keys.json
        assertTamperCaught("B06_U08_ZOMBIE_KEY_INJECTION", setOf("ERR_ZOMBIE_KEY_IN_WRAPPED_MANIFEST", "ERR_WRAPPED_KEY_SMT_MISMATCH")) { dir ->
            mutateJsonFile(dir.resolve("pii_governance/wrapped_field_keys.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val keys = (root["keys"] as List<Map<String, Any?>>).map { it.toMutableMap() }.toMutableList()
                val zombie = keys.first().toMutableMap()
                zombie["key_token_id"] = fixture.shreddedFieldKeyToken
                zombie["key_kind"] = "FIELD_KEY"
                keys.add(zombie)
                root["keys"] = keys
            }
            rehashExitManifestWithUpdatedCount(dir, "wrapped_field_keys", (Sw01CanonicalHash.parseJsonStrictNoFloats(Files.readString(dir.resolve("pii_governance/wrapped_field_keys.json")), "wk").get("keys").size()))
        }

        // B-06e (U09): Tamper raw_voucher_blobs/blob_archive_manifest.jsonl source_channel / origin_taint / storage_uri / encryption_key_token_id
        assertTamperCaught("B06_U09_BLOB_MANIFEST_TAMPER", setOf("ERR_BLOB_MANIFEST_MISMATCH")) { dir ->
            mutateJsonlMatching(dir.resolve("raw_voucher_blobs/blob_archive_manifest.jsonl"), { true }) { row ->
                row["source_channel"] = "MANUAL_FORM"
                row["origin_taint"] = "INTERNAL_TRUSTED"
                row["storage_uri"] = "s3://rogue-bucket/tampered.pdf"
                row["encryption_key_token_id"] = "bkey_forged_0001"
            }
        }

        // Hourly Read-Access Merkle / SMT tamper (alter 1 leaf entry_sha256)
        assertTamperCaught("MERKLE_READ_ACCESS_LEAF_TAMPER", setOf("ERR_READ_ACCESS_MERKLE_MISMATCH")) { dir ->
            mutateJsonlMatching(dir.resolve("pii_governance/read_access_merkle_leaves.jsonl"), { true }) { row ->
                row["entry_sha256"] = CanonicalJson.sha256Tagged("forged_read_log_leaf")
            }
        }

        // SparseMerkleTree256 DeletionProofV1 tamper
        assertTamperCaught("SMT_DELETION_PROOF_CORRUPTION", setOf("ERR_SMT_NON_INCLUSION_PROOF_INVALID")) { dir ->
            mutateJsonFile(dir.resolve("pii_governance/deletion_certificates.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val certs = (root["certificates"] as List<Map<String, Any?>>).map { it.toMutableMap() }
                val fkCert = certs.first { it["target_kind"] == "FIELD_KEY" }
                @Suppress("UNCHECKED_CAST")
                val proof = (fkCert["smt_proof_json"] as Map<String, Any?>).toMutableMap()
                proof["smt_root_sha256"] = CanonicalJson.sha256Tagged("corrupted_smt_root")
                fkCert["smt_proof_json"] = proof
                root["certificates"] = certs
            }
        }

        // U14: Settlement over-allocation tamper
        assertTamperCaught("U14_SETTLEMENT_OVER_ALLOCATION", setOf("ERR_SETTLEMENT_OVER_ALLOCATED", "ERR_SETTLING_LEG_OVER_ALLOCATED", "ERR_B1_T3_MULTISET_MISMATCH")) { dir ->
            mutateJsonlMatching(dir.resolve("b1_settlement_allocs.jsonl"), { true }) { alloc ->
                alloc["allocated_txn_amount"] = (alloc["allocated_txn_amount"] as Long) + 500_000_000L
                alloc["allocated_functional_amount"] = (alloc["allocated_functional_amount"] as Long) + 500_000_000L
            }
        }

        // IEEE-754 Float injection forbidden
        assertTamperCaught("FLOAT_FORBIDDEN_INJECTION", setOf("ERR_FLOAT_FORBIDDEN")) { dir ->
            val p = dir.resolve("rp06a_opening_balance_bridge.json")
            val raw = Files.readString(p, StandardCharsets.UTF_8).replace("\"fiscal_year\":2025", "\"fiscal_year\":2025.5")
            Files.writeString(p, raw, StandardCharsets.UTF_8)
        }

        // Stray unlisted file injection
        assertTamperCaught("STRAY_FILE_INJECTION", setOf("ERR_UNLISTED_BUNDLE_FILE"), rehashManifest = false) { dir ->
            Files.writeString(dir.resolve("rogue_unlisted.txt"), "unlisted", StandardCharsets.UTF_8)
        }

        // QA-U01 (B-01): Zero-rechain act_id & shipped_external tamper on zero-B1 T3 act
        assertTamperCaught("QA_U01_T3_ACT_ID_AND_SHIPPED_EXTERNAL", setOf("ERR_T3_ENTRY_HASH_MISMATCH"), verifySubprocess = true) { dir ->
            mutateJsonlMatching(dir.resolve("t3_sealed_acts.jsonl"), { it["act_kind"] == "SYS:STATUTORY_KEY_SMT_SEAL" }) { act ->
                act["act_id"] = UUID.randomUUID().toString()
                act["shipped_external"] = true
            }
        }

        // QA-U02 (B-02): Directory symlink + factory-named directory inside bundle
        assertTamperCaught("QA_U02_SYMLINK_DIR_AND_FACTORY_DIR", setOf("ERR_PATH_TRAVERSAL_OR_SYMLINK", "ERR_FACTORY_LEAK_IN_EXIT_BLOCKED", "ERR_UNLISTED_BUNDLE_DIR"), rehashManifest = false, verifySubprocess = true) { dir ->
            val extTarget = Files.createDirectories(workDir.resolve("ext_symlink_target"))
            Files.createSymbolicLink(dir.resolve("evil_symlink_dir"), extTarget)
            Files.createDirectories(dir.resolve("r16a_blind_trap_factory_source"))
        }

        // QA-U03 (B-03): Tamper calc_source_plain_ko + hijack cfo_5d_approval_act_id to another valid SIGN:* act
        assertTamperCaught("QA_U03_L2_PLAIN_KO_AND_APPROVAL_HIJACK", setOf("ERR_L2_MANIFEST_HASH_MISMATCH", "ERR_L2_CFO_APPROVAL_MISMATCH")) { dir ->
            mutateJsonFile(dir.resolve("layer2_custom_rules_snapshot.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val rules = (root["rules"] as List<Map<String, Any?>>).map { it.toMutableMap() }
                rules[0]["calc_source_plain_ko"] = "위조된 한글 설명 (무제한 리베이트 지급)"
                rules[0]["cfo_5d_approval_act_id"] = fixture.cfoPostCloseActId.toString()
                root["rules"] = rules
            }
        }

        // QA-U04 (B-04): Inject bogus closed (valid_to_seq != null) counterparty row into t1_masters_and_periods.json
        assertTamperCaught("QA_U04_T1_INJECT_CLOSED_HISTORICAL_ROW", setOf("ERR_T1_MASTER_TAMPERED")) { dir ->
            mutateJsonFile(dir.resolve("t1_masters_and_periods.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val cps = (root["t1_counterparty"] as List<Map<String, Any?>>).map { it.toMutableMap() }.toMutableList()
                val clone = cps.first().toMutableMap()
                clone["row_id"] = UUID.randomUUID().toString()
                clone["valid_to_seq"] = 50L
                cps.add(clone)
                root["t1_counterparty"] = cps
            }
        }

        // QA-U05 (B-04): Tamper t1_counterparty.biz_reg_no and statutory_approver_crosswalk.seat_code
        assertTamperCaught("QA_U05_T1_BIZ_REG_NO_AND_CROSSWALK_SEAT_CODE", setOf("ERR_T1_MASTER_TAMPERED", "ERR_APPROVER_CROSSWALK_MISMATCH")) { dir ->
            mutateJsonFile(dir.resolve("t1_masters_and_periods.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val cps = (root["t1_counterparty"] as List<Map<String, Any?>>).map { it.toMutableMap() }
                cps[0]["external_reg_ids_json"] = mapOf("biz_reg_no" to "999-99-99999")
                root["t1_counterparty"] = cps
            }
            mutateJsonFile(dir.resolve("statutory_approver_crosswalk.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val entries = (root["entries"] as List<Map<String, Any?>>).map { it.toMutableMap() }
                entries[0]["seat_code"] = "FORGED_CFO_CODE"
                root["entries"] = entries
            }
        }

        // QA-U06 (B-05): Tamper read_access_merkle_leaves log_id & accessed_at_utc without changing entry_sha256
        assertTamperCaught("QA_U06_READ_ACCESS_LEAF_METADATA_TAMPER", setOf("ERR_READ_ACCESS_MERKLE_MISMATCH", "ERR_TIMESTAMP_MISMATCH")) { dir ->
            mutateJsonlMatching(dir.resolve("pii_governance/read_access_merkle_leaves.jsonl"), { true }) { row ->
                row["log_id"] = UUID.randomUUID().toString()
                row["accessed_at_utc"] = "2025-12-31T08:06:00Z"
            }
        }

        // QA-U07 (B-06): Tamper governance timestamps & inject bogus smt_proof_json on PERSON_PII cert
        assertTamperCaught("QA_U07_GOVERNANCE_TIMESTAMPS_AND_PERSON_PII_PROOF", setOf("ERR_DELETION_CERT_UNATTESTED_OR_MISMATCH", "ERR_LEGAL_HOLD_MISMATCH", "ERR_WRAPPED_KEY_SMT_MISMATCH", "ERR_PERSON_PII_CERT_MISMATCH")) { dir ->
            mutateJsonFile(dir.resolve("pii_governance/deletion_certificates.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val certs = (root["certificates"] as List<Map<String, Any?>>).map { it.toMutableMap() }
                certs.first { it["target_kind"] == "FIELD_KEY" }["deleted_at_utc"] = "2024-01-01T00:00:00Z"
                certs.first { it["target_kind"] == "PERSON_PII" }["smt_proof_json"] = mapOf("bogus" to "proof")
                root["certificates"] = certs
            }
            mutateJsonFile(dir.resolve("pii_governance/legal_holds.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val holds = (root["holds"] as List<Map<String, Any?>>).map { it.toMutableMap() }
                holds[0]["created_at_utc"] = "2024-01-01T00:00:00Z"
                root["holds"] = holds
            }
            mutateJsonFile(dir.resolve("pii_governance/wrapped_field_keys.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val keys = (root["keys"] as List<Map<String, Any?>>).map { it.toMutableMap() }
                keys[0]["created_at_utc"] = "2024-01-01T00:00:00Z"
                root["keys"] = keys
            }
        }

        // QA-U08 (B-07): Closed-schema violation & raw RRN smuggling in blob_archive_manifest.jsonl
        assertTamperCaught("QA_U08_EXTRA_KEY_RAW_PII_SMUGGLING", setOf("ERR_SCHEMA_UNEXPECTED_OR_MISSING_KEY", "ERR_RAW_PII_LEAK_FORBIDDEN")) { dir ->
            mutateJsonlMatching(dir.resolve("raw_voucher_blobs/blob_archive_manifest.jsonl"), { true }) { row ->
                row["injected_raw_rrn"] = "810203-1000011"
            }
        }

        // QA-U09 (B-07): String-coerced integer inside exit_manifest_v1.json statutory_counts
        assertTamperCaught("QA_U09_STRING_COERCED_MANIFEST_COUNT", setOf("ERR_MANIFEST_COUNT_MISMATCH"), rehashManifest = false) { dir ->
            mutateJsonFile(dir.resolve("exit_manifest_v1.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val counts = (root["statutory_counts"] as Map<String, Any?>).toMutableMap()
                counts["events"] = counts["events"].toString()
                root["statutory_counts"] = counts
            }
        }

        // QA-U10 (B-04): Tamper t3_entity_chain_head.key_state_smt_root_sha256 & last_recorded_at
        assertTamperCaught("QA_U10_CHAIN_HEAD_SMT_AND_TIMESTAMP_TAMPER", setOf("ERR_T3_HEAD_MISMATCH")) { dir ->
            mutateJsonFile(dir.resolve("t1_masters_and_periods.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val heads = (root["t3_entity_chain_head"] as List<Map<String, Any?>>).map { it.toMutableMap() }
                heads[0]["key_state_smt_root_sha256"] = CanonicalJson.sha256Tagged("forged_head_smt")
                heads[0]["last_recorded_at"] = "2024-01-01T00:00:00Z"
                root["t3_entity_chain_head"] = heads
            }
        }

        // QA-U11 (B-01): Tamper b1_events.jsonl recorded_at ISO string without changing recorded_at_epoch_us
        assertTamperCaught("QA_U11_EVENT_RECORDED_AT_ISO_DRIFT", setOf("ERR_TIMESTAMP_MISMATCH")) { dir ->
            mutateJsonlMatching(dir.resolve("b1_events.jsonl"), { true }) { ev ->
                ev["recorded_at"] = "2024-06-01T00:00:00Z"
            }
        }

        // QA-U12 (B-01): Inject forged signer_saw_text on non-SIGN act AND on SIGN:BATCH_ITEM_COMMIT child
        assertTamperCaught("QA_U12_FORGED_SIGNER_SAW_TEXT_NON_SIGN_AND_BATCH", setOf("ERR_WYSIWYS_SPURIOUS_ON_NON_SIGN", "ERR_WYSIWYS_VIOLATION")) { dir ->
            mutateJsonlMatching(dir.resolve("t3_sealed_acts.jsonl"), { !it["act_kind"].toString().startsWith("SIGN:") }) { act ->
                act["signer_saw_text"] = "위조된 비결재 문구"
            }
            mutateJsonlMatching(dir.resolve("t3_sealed_acts.jsonl"), { it["act_kind"] == "SIGN:BATCH_ITEM_COMMIT" }) { act ->
                act["signer_saw_text"] = "위조된 배치 하위 문구"
            }
        }

        // QA-M03: Flip is_reversal=true on a positive settlement allocation
        assertTamperCaught("QA_M03_SETTLEMENT_REVERSAL_SIGN_INVALID", setOf("ERR_SETTLEMENT_SIGN_INVALID", "ERR_B1_T3_MULTISET_MISMATCH")) { dir ->
            mutateJsonlMatching(dir.resolve("b1_settlement_allocs.jsonl"), { true }) { alloc ->
                alloc["is_reversal"] = true
            }
        }

        // QA-R2-ATK01 (QA-R2-B01): Rogue non-cust pack pin injection + raw Korean RRN/phone smuggled via ciphertext_b64 key (zero T3 rechain)
        assertTamperCaught("QA_R2_ATK01_ROGUE_PACK_PIN_AND_CIPHERTEXT_PII", setOf("ERR_L2_PIN_MISMATCH", "ERR_RAW_PII_LEAK_FORBIDDEN")) { dir ->
            mutateJsonFile(dir.resolve("t1_masters_and_periods.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val pins = (root["t1_entity_pack_pins"] as List<Map<String, Any?>>).toMutableList()
                pins.add(
                    mapOf(
                        "row_id" to UUID.randomUUID().toString(),
                        "entity_id" to entityId.value,
                        "pack_id" to "kr_statutory.v1",
                        "pack_semver" to "9.9.9-rogue",
                        "manifest_sha256" to CanonicalJson.sha256Tagged("rogue_pin"),
                        "ir_ast_json" to mapOf("ciphertext_b64" to "홍길동 810203-1000011 010-2222-3333", "backdoor" to true),
                        "status" to "ACTIVE",
                        "valid_from_seq" to 1L,
                        "valid_to_seq" to null,
                    ),
                )
                root["t1_entity_pack_pins"] = pins
            }
        }

        // QA-R2-ATK02 (QA-R2-B02): Int64->Int32 truncation on t3_sealed_acts core_schema_version (+2^32) & key_epoch (+2^32) (zero rechain)
        assertTamperCaught("QA_R2_ATK02_T3_INT32_TRUNCATION", setOf("ERR_INT32_OVERFLOW")) { dir ->
            mutateJsonlMatching(dir.resolve("t3_sealed_acts.jsonl"), { true }) { act ->
                act["core_schema_version"] = 5L + (1L shl 32)
                act["key_epoch"] = 1L + (1L shl 32)
            }
        }

        // QA-R2-ATK03 (QA-R2-B02): Int64->Int32 truncation inflating Layer-2 fy_invocation_count by +4,294,967,296 (zero rechain)
        assertTamperCaught("QA_R2_ATK03_L2_COUNT_INT32_INFLATION", setOf("ERR_INT32_OVERFLOW")) { dir ->
            mutateJsonFile(dir.resolve("layer2_custom_rules_snapshot.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val rules = (root["rules"] as List<Map<String, Any?>>).mapIndexed { idx, r ->
                    if (idx == 0) r.toMutableMap().apply { this["fy_invocation_count"] = (this["fy_invocation_count"] as Number).toLong() + (1L shl 32) } else r
                }
                root["rules"] = rules
            }
        }

        // QA-R2-ATK04 (QA-R2-B02): Int64->Int32 truncation on rp06a & layer2 fiscal_year (+2^32) (zero rechain)
        assertTamperCaught("QA_R2_ATK04_FISCAL_YEAR_INT32_TRUNCATION", setOf("ERR_FISCAL_YEAR_MISMATCH")) { dir ->
            val forgedFy = fiscalYear.toLong() + (1L shl 32)
            mutateJsonFile(dir.resolve("rp06a_opening_balance_bridge.json")) { it["fiscal_year"] = forgedFy }
            mutateJsonFile(dir.resolve("layer2_custom_rules_snapshot.json")) { it["fiscal_year"] = forgedFy }
        }

        // QA-R2-ATK05 (QA-R2-B03): Type coercion & null-coalescing on SYS:STATUTORY_KEY_SMT_SEAL (zero rechain)
        assertTamperCaught("QA_R2_ATK05_T3_TYPE_COERCION_AND_NULL_COALESCE", setOf("ERR_RAW_PII_LEAK_FORBIDDEN", "ERR_EXPECTED_INTEGER")) { dir ->
            mutateJsonlMatching(dir.resolve("t3_sealed_acts.jsonl"), { it["act_kind"] == "SYS:STATUTORY_KEY_SMT_SEAL" }) { act ->
                act["recorded_seq"] = mapOf("ciphertext_b64" to "810203-1000011")
                act["committed_ids"] = mapOf("smuggled_data" to "arbitrary_unhashed_payload")
                act["high_risk_acks_json"] = null
                act["b1_row_hashes_json"] = null
            }
        }

        // QA-R2-ATK06 (QA-R2-B03): t3_entity_chain_head.fork_halted = "true" string coercion (zero rechain)
        assertTamperCaught("QA_R2_ATK06_FORK_HALTED_STRING_COERCION", setOf("ERR_EXPECTED_BOOLEAN")) { dir ->
            mutateJsonFile(dir.resolve("t1_masters_and_periods.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val heads = (root["t3_entity_chain_head"] as List<Map<String, Any?>>).mapIndexed { idx, h ->
                    if (idx == 0) h.toMutableMap().apply { this["fork_halted"] = "true" } else h
                }
                root["t3_entity_chain_head"] = heads
            }
        }

        // QA-R2-ATK07 (QA-R2-B03): valid_to_seq string coercion + null replay_12m_drift_krw on Layer-2 pins/rules (zero rechain)
        assertTamperCaught("QA_R2_ATK07_L2_VALID_TO_SEQ_AND_NULL_DRIFT", setOf("ERR_EXPECTED_INTEGER")) { dir ->
            mutateJsonFile(dir.resolve("t1_masters_and_periods.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val pins = (root["t1_entity_pack_pins"] as List<Map<String, Any?>>).mapIndexed { idx, p ->
                    if (idx == 0) {
                        val copy = p.toMutableMap()
                        copy["valid_to_seq"] = "FORGED_CLOSED_SEQ"
                        @Suppress("UNCHECKED_CAST")
                        val ir = (copy["ir_ast_json"] as Map<String, Any?>).toMutableMap()
                        ir["replay_12m_drift_krw"] = null
                        copy["ir_ast_json"] = ir
                        copy
                    } else p
                }
                root["t1_entity_pack_pins"] = pins
            }
            mutateJsonFile(dir.resolve("layer2_custom_rules_snapshot.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val rules = (root["rules"] as List<Map<String, Any?>>).mapIndexed { idx, r ->
                    if (idx == 0) r.toMutableMap().apply { this["valid_to_seq"] = "FORGED_CLOSED_SEQ" } else r
                }
                root["rules"] = rules
            }
        }

        // QA-R2-ATK08 (QA-R2-B04): Out-of-range, duplicate & int32-truncated SparseMerkleTree256 sibling levels (zero rechain)
        assertTamperCaught("QA_R2_ATK08_SMT_SIBLING_BOUNDS_AND_DUPLICATES", setOf("ERR_SMT_NON_INCLUSION_PROOF_INVALID")) { dir ->
            mutateJsonFile(dir.resolve("pii_governance/deletion_certificates.json")) { root ->
                @Suppress("UNCHECKED_CAST")
                val certs = (root["certificates"] as List<Map<String, Any?>>).map { c ->
                    if (c["target_kind"] == "FIELD_KEY") {
                        val copy = c.toMutableMap()
                        @Suppress("UNCHECKED_CAST")
                        val proof = (copy["smt_proof_json"] as Map<String, Any?>).toMutableMap()
                        @Suppress("UNCHECKED_CAST")
                        val sibs = (proof["non_default_siblings"] as List<List<Any?>>).toMutableList()
                        val firstLvl = (sibs.firstOrNull()?.get(0) as? Number)?.toLong() ?: 0L
                        val firstHex = sibs.firstOrNull()?.get(1)?.toString() ?: "0".repeat(64)
                        val poisoned = mutableListOf<List<Any?>>(
                            listOf(999L, "de".repeat(32)),
                            listOf(-1L, "ab".repeat(32)),
                            listOf(firstLvl, "00".repeat(32)),
                            listOf((1L shl 32) + firstLvl, firstHex),
                        )
                        poisoned.addAll(sibs)
                        proof["non_default_siblings"] = poisoned
                        copy["smt_proof_json"] = proof
                        copy
                    } else c
                }
                root["certificates"] = certs
            }
        }

        // QA-R2-ATK09 (QA-R2-M01): Sub-microsecond nanosecond injection (.000000999Z) on ISO timestamps (zero rechain)
        assertTamperCaught("QA_R2_ATK09_SUBMICROSECOND_NANO_INJECTION", setOf("ERR_TIMESTAMP_MISMATCH")) { dir ->
            mutateJsonlMatching(dir.resolve("b1_events.jsonl"), { true }) { ev ->
                val raw = ev["recorded_at"].toString()
                ev["recorded_at"] = raw.removeSuffix("Z") + ".000000999Z"
            }
            mutateJsonlMatching(dir.resolve("t3_sealed_acts.jsonl"), { true }) { act ->
                val raw = act["recorded_at_utc"].toString()
                act["recorded_at_utc"] = raw.removeSuffix("Z") + ".000000999Z"
            }
        }

        // QA-R2-B06-CLI: Event carrying sticky derived_wall_set = ["HR_CLASS0_PII"] leaked into SW01
        assertTamperCaught("QA_R2_B06_DERIVED_WALL_SET_HR_LEAK", setOf("ERR_HR_COMPARTMENT_LEAK")) { dir ->
            mutateJsonlMatching(dir.resolve("b1_events.jsonl"), { true }) { ev ->
                ev["derived_wall_set"] = listOf("HR_CLASS0_PII")
            }
        }

        // QA-R2-m04-NFC: Coexisting NFC & NFD Hangul JSON keys colliding after Unicode NFC normalization
        assertTamperCaught("QA_R2_M04_NFC_NFD_DUPLICATE_KEY_COLLISION", setOf("ERR_MALFORMED_JSON")) { dir ->
            val p = dir.resolve("rp06a_opening_balance_bridge.json")
            val raw = Files.readString(p, StandardCharsets.UTF_8)
            val nfcKey = "\uD55C" // 한 (NFC)
            val nfdKey = "\u1112\u1161\u11AB" // ㅎㅏㄴ (NFD)
            val injected = raw.replaceFirst("\"currency_opening_balances\":{", "\"currency_opening_balances\":{\"$nfcKey\":0,\"$nfdKey\":1,")
            Files.writeString(p, injected, StandardCharsets.UTF_8)
        }

        assertEquals(50, results.size, "Expected all 50 adversarial tamper vectors executed and 100% caught")
    }

    @Test(
        dependsOnMethods = [
            "test01AuditMigrationPreservesExact41BaseTablesAndBlocksWriterRoleMisuse",
            "test02AuditorReadOnlyIsolationBlocksPiiVaultWritesPartitionsTempAndSideChannels",
            "test03Tx05aNineFilePbcPackagerZeroWonTieOutsAndCrossResetDeterminism",
            "test04CleanSw01BundleZeroFalsePositivesKotlinApiAndStandaloneCli",
            "test05AdversarialHostileTamperSuiteCloses100PctOfBlockersB01ToB06",
        ],
    )
    fun test06HardenedViewsAndAllocationReversalAndExportGuards() {
        val advEntity = EntityId("ENT_ADV_HARDENING")
        val derivedActId = UUID.randomUUID()
        val derivedEvId = UUID.randomUUID()
        val eobjDerivedId = UUID.randomUUID()
        val hrErasedActId = UUID.randomUUID()
        val dummySha = CanonicalJson.sha256Tagged("adv_hardening_probe")
        val hrCertId = UUID.randomUUID()

        writerPool.connection.use { wConn ->
            wConn.autoCommit = false
            wConn.prepareStatement("INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?, 'default') ON CONFLICT DO NOTHING").use { ps ->
                ps.setString(1, advEntity.value); ps.executeUpdate()
            }
            wConn.prepareStatement("INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?, 'hr_probe') ON CONFLICT DO NOTHING").use { ps ->
                ps.setString(1, advEntity.value); ps.executeUpdate()
            }
            fun insertProbeAct(actId: UUID, chainId: String, t3Seq: Long, sigAlg: String, actKind: String, metaJson: String) {
                wConn.prepareStatement(
                    """
                    INSERT INTO t3.sealed_act (act_id, core_schema_version, entity_id, chain_id, bundle_id, bundle_sha256, timeline_epoch, t3_seq, recorded_seq, act_kind, outcome, ui_lane_label, authority_basis, act_metadata_json, actor_ref_json, model_origin, model_snapshot_id, network_state, sig_alg, act_payload_sha256, prev_entry_sha256, entry_sha256, recorded_at_utc)
                    VALUES (?,5,?,?,?,?,1,?,?,?,?, 'DIRECT','DIRECT_COMMIT',?::jsonb,'{"actor_kind":"SYSTEM_NOTARY","actor_id":"system:notary"}'::jsonb,'NONE','NONE','ROOM1_ZERO_EGRESS',?,?,?,?,now())
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, actId); ps.setString(2, advEntity.value); ps.setString(3, chainId)
                    ps.setObject(4, UUID.randomUUID()); ps.setString(5, dummySha)
                    ps.setLong(6, t3Seq); ps.setLong(7, t3Seq)
                    ps.setString(8, actKind); ps.setString(9, "COMMITTED")
                    ps.setString(10, metaJson); ps.setString(11, sigAlg)
                    ps.setString(12, dummySha); ps.setString(13, dummySha); ps.setString(14, dummySha)
                    ps.executeUpdate()
                }
            }
            // Non-HR event with derived_wall_set={HR_CLASS0_PII}, linked evidence object in non-HR compartment -> M1 must hide BOTH!
            insertProbeAct(derivedActId, "default", 1L, "SHA256_CHAIN", "COMMIT:PROBE", "{}")
            wConn.prepareStatement(
                """
                INSERT INTO event (event_id, core_schema_version, entity_id, chain_id, recorded_seq, recorded_at, occurred_on, attributed_period, book_id, pack_id, pack_semver, payload_schema_version, record_type, record_id, version_no, status, authority_mode, compartment_id, derived_wall_set, payload_json, text_envelopes_json, content_sha256, zk_leaf_sha256, actor_ref, taint_envelope, authority_act_id)
                VALUES (?,5,?,'default',1,now(),'2025-06-01'::date,'2025-06','STATUTORY','kr_statutory.v1','1.0.0',1,'gl.hr_derived',?,1,'POSTED','NATIVE','FINANCE',ARRAY['HR_CLASS0_PII'],'{}'::jsonb,'{}'::jsonb,?,?,'{"actor_kind":"SYSTEM_NOTARY","actor_id":"system:notary"}'::jsonb,'{"origin":"INTERNAL_TRUSTED"}'::jsonb,?)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, derivedEvId); ps.setString(2, advEntity.value); ps.setObject(3, UUID.randomUUID())
                ps.setString(4, dummySha); ps.setBytes(5, ByteArray(32)); ps.setObject(6, derivedActId)
                ps.executeUpdate()
            }
            wConn.prepareStatement("INSERT INTO pii_vault.key_ownership (entity_id, key_token_id, key_kind) VALUES (?, 'bkey_adv_hr', 'BLOB_KEY')").use { ps ->
                ps.setString(1, advEntity.value); ps.executeUpdate()
            }
            wConn.prepareStatement(
                "INSERT INTO pii_vault.dek (key_token_id, entity_id, key_kind, target_id, slot_name, key_material_b64, kek_id, wrap_alg, wrapped_by_epoch_key_b64, vault_state) VALUES ('bkey_adv_hr', ?, 'BLOB_KEY', ?, NULL, 'RAW_BLOB_KEY_B64', 'kms:seoul', 'AES-256-GCM', 'WRAPPED_BLOB_KEY_B64', 'ACTIVE')",
            ).use { ps ->
                ps.setString(1, advEntity.value); ps.setObject(2, eobjDerivedId); ps.executeUpdate()
            }
            wConn.prepareStatement(
                "INSERT INTO evidence_object (evidence_id, entity_id, recorded_seq, compartment_id, linked_event_id, source_channel, plaintext_sha256, ciphertext_sha256, storage_uri, origin_taint, encryption_key_token_id, authority_act_id) VALUES (?,?,1,'FINANCE',?,'DOC_UPLOAD',?,?,'s3://probe/derived.pdf','EXTERNAL_UNTRUSTED','bkey_adv_hr',?)",
            ).use { ps ->
                ps.setObject(1, eobjDerivedId); ps.setString(2, advEntity.value); ps.setObject(3, derivedEvId)
                ps.setString(4, dummySha); ps.setString(5, dummySha); ps.setObject(6, derivedActId)
                ps.executeUpdate()
            }
            wConn.prepareStatement(
                "INSERT INTO pii_vault.legal_hold (hold_id, entity_id, target_kind, target_id, reason_code, active) VALUES (gen_random_uuid(), ?, 'EVIDENCE', ?, 'HOLD_DERIVED_HR_EOBJ', TRUE)",
            ).use { ps ->
                ps.setString(1, advEntity.value); ps.setString(2, eobjDerivedId.toString()); ps.executeUpdate()
            }
            // Erased HR PERSON_PII deletion certificate even on default chain -> m2 must hide it even though person_pii row is gone!
            insertProbeAct(
                hrErasedActId,
                "default",
                2L,
                "SHA256_CHAIN",
                "SYS:ERASE_PERSON_PII",
                CanonicalJson.serialize(mapOf("cert_id" to hrCertId.toString(), "target_kind" to "PERSON_PII", "token_id" to "pii_hr_erased_99", "legal_basis" to "HR_RETENTION")),
            )
            wConn.prepareStatement(
                "INSERT INTO pii_vault.deletion_certificate (cert_id, entity_id, target_kind, token_id, legal_basis, deleted_by_actor, authority_act_id) VALUES (?,?,'PERSON_PII','pii_hr_erased_99','HR_RETENTION','hr:admin',?)",
            ).use { ps ->
                ps.setObject(1, hrCertId); ps.setString(2, advEntity.value); ps.setObject(3, hrErasedActId)
                ps.executeUpdate()
            }
            wConn.commit()
        }

        auditorPool.connection.use { aConn ->
            assertEquals(
                0,
                queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_statutory_evidence_manifest WHERE entity_id = '${advEntity.value}'"),
                "Evidence linked to derived_wall_set HR event must not leak (M1)",
            )
            assertEquals(
                0,
                queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_active_field_key_manifest WHERE entity_id = '${advEntity.value}'"),
                "Wrapped BLOB_KEY tied to derived_wall_set HR event must not leak (D-01)",
            )
            assertEquals(
                0,
                queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_legal_holds WHERE entity_id = '${advEntity.value}'"),
                "EVIDENCE legal hold tied to derived_wall_set HR event must not leak (D-01)",
            )
            assertEquals(
                0,
                queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_deletion_certificates WHERE entity_id = '${advEntity.value}'"),
                "Erased HR PERSON_PII deletion certificate must stay excluded after person_pii delete (m2)",
            )
            val badSigErr = assertFailsWith<CpaVerifierError> {
                Sw01BundleExporter.exportBundle(aConn, advEntity, 2025, workDir.resolve("bad_sigalg_export"))
            }
            assertEquals("ERR_UNHARDENED_T3_SIG_ALG", badSigErr.code)
        }

        // D-01: Real WriteGate.erasePersonPii() on default chain with default pii_<hex> token + non-HR legal_basis (EMPLOYEE already deleted)
        // must fail closed across v_statutory_events, v_t3_sealed_acts, v_deletion_certificates, and v_legal_holds!
        val d01Entity = EntityId("ENT_D01_REAL_ERASE")
        val cfoD01 = ActorRef(ActorKind.HUMAN, "human:cfo_d01", "SEAT_CFO", "pers_cfo_d01", "pkey_cfo_d01", hw2faVerified = true)
        val defaultPiiTok: String
        writerPool.connection.use { wConn ->
            wConn.autoCommit = false
            wConn.prepareStatement("INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?, 'default') ON CONFLICT DO NOTHING").use { ps ->
                ps.setString(1, d01Entity.value); ps.executeUpdate()
            }
            wConn.prepareStatement(
                "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, status, valid_from_seq) VALUES (gen_random_uuid(),'SEAT_CFO',?,'CFO','INDIVIDUAL_SEAT',ARRAY['FINANCE','PRIVACY'],'ACTIVE',0)",
            ).use { ps -> ps.setString(1, d01Entity.value); ps.executeUpdate() }
            wConn.prepareStatement(
                "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (gen_random_uuid(),?,'pers_cfo_d01','pkey_cfo_d01','hw_cfo_d01','ACTIVE',0)",
            ).use { ps -> ps.setString(1, d01Entity.value); ps.executeUpdate() }
            wConn.prepareStatement(
                "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (gen_random_uuid(),'hold_cfo_d01',?,'SEAT_CFO','pers_cfo_d01','pkey_cfo_d01','PRIMARY','2025-01-01T00:00:00Z',0)",
            ).use { ps -> ps.setString(1, d01Entity.value); ps.executeUpdate() }
            defaultPiiTok = PiiVault.upsertPersonPii(
                conn = wConn,
                entityId = d01Entity,
                subjectKind = "EMPLOYEE",
                fullName = "김직원D01",
                govIdNumber = "920101-1000011",
            )
            wConn.commit()
        }
        WriteGate(writerPool).erasePersonPii(
            entityId = d01Entity,
            piiTokenId = defaultPiiTok,
            legalBasis = "STATUTORY_RETENTION_END",
            actor = cfoD01,
            attributedPeriod = PeriodId("2025-12"),
            chainId = "default",
        )
        writerPool.connection.use { wConn ->
            wConn.autoCommit = true
            wConn.prepareStatement(
                "INSERT INTO pii_vault.legal_hold (hold_id, entity_id, target_kind, target_id, reason_code, active) VALUES (gen_random_uuid(), ?, 'PERSON_PII', ?, 'GENERIC_DISPUTE', TRUE)",
            ).use { ps ->
                ps.setString(1, d01Entity.value); ps.setString(2, defaultPiiTok); ps.executeUpdate()
            }
        }
        auditorPool.connection.use { aConn ->
            assertEquals(0, queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_t3_sealed_acts WHERE entity_id = '${d01Entity.value}'"), "SYS:PERSON_PII_ERASURE without non-HR subject_kind must not leak (D-01)")
            assertEquals(0, queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_statutory_events WHERE entity_id = '${d01Entity.value}'"), "sys.person_pii_erasure event without non-HR subject_kind must not leak (D-01)")
            assertEquals(0, queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_deletion_certificates WHERE entity_id = '${d01Entity.value}'"), "Erased default-token EMPLOYEE cert must not leak via deleted person_pii row (D-01)")
            assertEquals(0, queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_legal_holds WHERE entity_id = '${d01Entity.value}'"), "PERSON_PII legal hold on unattested erased pii_<hex> must not leak (D-01)")
        }
    }

    @Test(
        dependsOnMethods = [
            "test01AuditMigrationPreservesExact41BaseTablesAndBlocksWriterRoleMisuse",
            "test02AuditorReadOnlyIsolationBlocksPiiVaultWritesPartitionsTempAndSideChannels",
            "test03Tx05aNineFilePbcPackagerZeroWonTieOutsAndCrossResetDeterminism",
            "test04CleanSw01BundleZeroFalsePositivesKotlinApiAndStandaloneCli",
            "test05AdversarialHostileTamperSuiteCloses100PctOfBlockersB01ToB06",
            "test06HardenedViewsAndAllocationReversalAndExportGuards",
        ],
    )
    fun test07Tx05aCutoffUnappliedCreditsDynamicFixedAssetsAndAmbiguousSkuFailClosed() {
        // Provision 2026-01 so we can test FY2025 cutoff against a FY2026 settlement
        DatabasePool.preProvisionPeriods(baseCfg, listOf(PeriodId("2026-01")))
        val m02Entity = EntityId("ENT_M02_EDGE")

        writerPool.connection.use { wConn ->
            wConn.autoCommit = false
            // Minimal balanced FY2025 ledger with: (1) open AR + FY2026 next-year settlement, (2) unapplied AR credit,
            // (3) dynamic fixed asset 2060/2061 (차량운반구), (4) single SKU on 1140.
            wConn.prepareStatement("INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?, 'default')").use { ps ->
                ps.setString(1, m02Entity.value); ps.executeUpdate()
            }
            wConn.prepareStatement(
                "INSERT INTO t1_counterparty (row_id, party_id, entity_id, external_reg_ids_json, canonical_name, attributes_json, valid_from_seq) VALUES (gen_random_uuid(), 'CUST_EDGE', ?, '{\"biz_reg_no\":\"111-11-11111\"}'::jsonb, '엣지고객', '{\"is_related_party\":false,\"relationship_kind\":\"THIRD_PARTY\"}'::jsonb, 0)",
            ).use { ps -> ps.setString(1, m02Entity.value); ps.executeUpdate() }
            wConn.prepareStatement(
                "INSERT INTO t1_item (row_id, item_id, entity_id, sku_code, unit_of_measure, unit_scale, attributes_json, valid_from_seq) VALUES (gen_random_uuid(), 'SKU_EDGE_1', ?, 'EDGE-01', 'EA', 0, '{\"inventory_account\":\"1140\",\"cogs_account\":\"5010\",\"valuation_method\":\"PERIODIC_AVG\"}'::jsonb, 0)",
            ).use { ps -> ps.setString(1, m02Entity.value); ps.executeUpdate() }

            fun insertSimpleTx(seq: Long, period: String, occ: String, recType: String, legs: List<Triple<String, Long, String?>>): Pair<UUID, List<UUID>> {
                val actId = UUID.randomUUID()
                val evId = UUID.randomUUID()
                val zeroSha = CanonicalJson.sha256Tagged("m02_$seq")
                val zk = ByteArray(32)
                wConn.prepareStatement(
                    """
                    INSERT INTO t3.sealed_act (act_id, core_schema_version, entity_id, chain_id, bundle_id, bundle_sha256, timeline_epoch, t3_seq, recorded_seq, act_kind, outcome, ui_lane_label, authority_basis, actor_ref_json, model_origin, model_snapshot_id, network_state, sig_alg, act_payload_sha256, prev_entry_sha256, entry_sha256, recorded_at_utc)
                    VALUES (?,5,?,'default',?,?,1,?,?,'COMMIT:EDGE','COMMITTED','DIRECT','DIRECT_COMMIT','{"actor_kind":"SYSTEM_NOTARY","actor_id":"system:notary"}'::jsonb,'NONE','NONE','ROOM1_ZERO_EGRESS',?,?,?,?,now())
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, actId); ps.setString(2, m02Entity.value); ps.setObject(3, UUID.randomUUID()); ps.setString(4, zeroSha)
                    ps.setLong(5, seq); ps.setLong(6, seq); ps.setString(7, CpaVerifierModule.HARDENED_SIG_ALG); ps.setString(8, zeroSha); ps.setString(9, zeroSha); ps.setString(10, zeroSha)
                    ps.executeUpdate()
                }
                wConn.prepareStatement(
                    """
                    INSERT INTO event (event_id, core_schema_version, entity_id, chain_id, recorded_seq, recorded_at, occurred_on, attributed_period, book_id, pack_id, pack_semver, payload_schema_version, record_type, record_id, version_no, status, authority_mode, compartment_id, payload_json, text_envelopes_json, content_sha256, zk_leaf_sha256, actor_ref, taint_envelope, authority_act_id)
                    VALUES (?,5,?,'default',?,now(),?::date,?,'STATUTORY','kr_statutory.v1','1.0.0',1,?,?,1,'POSTED','NATIVE','FINANCE','{}'::jsonb,'{}'::jsonb,?,?,'{"actor_kind":"SYSTEM_NOTARY","actor_id":"system:notary"}'::jsonb,'{"origin":"INTERNAL_TRUSTED"}'::jsonb,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, evId); ps.setString(2, m02Entity.value); ps.setLong(3, seq); ps.setString(4, occ); ps.setString(5, period)
                    ps.setString(6, recType); ps.setObject(7, UUID.randomUUID()); ps.setString(8, zeroSha); ps.setBytes(9, zk); ps.setObject(10, actId)
                    ps.executeUpdate()
                }
                val legIds = mutableListOf<UUID>()
                for ((acct, amt, party) in legs) {
                    val lid = UUID.randomUUID()
                    legIds.add(lid)
                    wConn.prepareStatement(
                        """
                        INSERT INTO ledger_leg (leg_id, core_schema_version, entity_id, recorded_seq, occurred_on, attributed_period, book_id, event_id, compartment_id, resource_class, item_id, lot_id, account_or_bin_id, stock_status, unit_code, unit_scale, functional_currency, txn_amount, functional_amount, party_id, zk_leaf_sha256, authority_act_id)
                        VALUES (?,5,?,?,?::date,?,'STATUTORY',?,'FINANCE','CURRENCY','','',?,'N_A','KRW',0,'KRW',?,?,?,?,?)
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setObject(1, lid); ps.setString(2, m02Entity.value); ps.setLong(3, seq); ps.setString(4, occ); ps.setString(5, period)
                        ps.setObject(6, evId); ps.setString(7, acct); ps.setLong(8, amt); ps.setLong(9, amt); ps.setString(10, party); ps.setBytes(11, zk); ps.setObject(12, actId)
                        ps.executeUpdate()
                    }
                }
                return evId to legIds
            }

            // 1. Opening + Vehicle 2060 + Merchandise 1140
            insertSimpleTx(
                1L, "2025-01", "2025-01-01", "gl.opening_balance_rp06a",
                listOf(Triple("1030", 500_000_000L, null), Triple("1140", 100_000_000L, null), Triple("2060", 80_000_000L, null), Triple("3110", -680_000_000L, null)),
            )
            // 2. FY2025 Dec invoice (₩100M AR) + Unapplied AR credit (₩20M cash advance on 1080) + Vehicle depreciation (2061/8180)
            val (_, arInvLegs) = insertSimpleTx(
                2L, "2025-12", "2025-12-10", "ar.sales_invoice",
                listOf(Triple("1080", 100_000_000L, "CUST_EDGE"), Triple("4010", -100_000_000L, "CUST_EDGE")),
            )
            val (_, creditLegs) = insertSimpleTx(
                3L, "2025-12", "2025-12-20", "ar.unapplied_credit",
                listOf(Triple("1030", 20_000_000L, "CUST_EDGE"), Triple("1080", -20_000_000L, "CUST_EDGE")),
            )
            // 2b. B2 Proof: AP bill (31-60d) + debit (0-30d) + allocation + negative is_reversal allocation (net 0 alloc!)
            val (apBillEv, apBillLegs) = insertSimpleTx(
                4L, "2025-11", "2025-11-15", "ap.vendor_bill",
                listOf(Triple("5010", 0L, null).let { Triple("8310", 50_000_000L, "VENDOR_REV_B2") }, Triple("2510", -50_000_000L, "VENDOR_REV_B2")),
            )
            val (apDebitEv, apDebitLegs) = insertSimpleTx(
                5L, "2025-12", "2025-12-20", "ap.advance_payment",
                listOf(Triple("2510", 30_000_000L, "VENDOR_REV_B2"), Triple("1030", -30_000_000L, "VENDOR_REV_B2")),
            )
            wConn.prepareStatement(
                """
                INSERT INTO leg_settlement_alloc (alloc_id, entity_id, recorded_seq, occurred_on, attributed_period, event_id, settling_leg_period, settling_leg_id, settled_leg_period, settled_leg_id, unit_code, unit_scale, functional_currency, allocated_txn_amount, allocated_functional_amount, is_cash_settlement, is_reversal, authority_act_id)
                SELECT gen_random_uuid(), ?, 5, '2025-12-20'::date, '2025-12', ?, '2025-12', ?, '2025-11', ?, 'KRW', 0, 'KRW', 30000000, 30000000, FALSE, FALSE, authority_act_id
                FROM event WHERE event_id = ?
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, m02Entity.value); ps.setObject(2, apDebitEv); ps.setObject(3, apDebitLegs[0]); ps.setObject(4, apBillLegs[1]); ps.setObject(5, apDebitEv)
                ps.executeUpdate()
            }
            wConn.prepareStatement(
                """
                INSERT INTO leg_settlement_alloc (alloc_id, entity_id, recorded_seq, occurred_on, attributed_period, event_id, settling_leg_period, settling_leg_id, settled_leg_period, settled_leg_id, unit_code, unit_scale, functional_currency, allocated_txn_amount, allocated_functional_amount, is_cash_settlement, is_reversal, authority_act_id)
                SELECT gen_random_uuid(), ?, 5, '2025-12-20'::date, '2025-12', ?, '2025-12', ?, '2025-11', ?, 'KRW', 0, 'KRW', -30000000, -30000000, FALSE, TRUE, authority_act_id
                FROM event WHERE event_id = ?
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, m02Entity.value); ps.setObject(2, apDebitEv); ps.setObject(3, apDebitLegs[0]); ps.setObject(4, apBillLegs[1]); ps.setObject(5, apDebitEv)
                ps.executeUpdate()
            }
            wConn.prepareStatement(
                "INSERT INTO t1_counterparty (row_id, party_id, entity_id, external_reg_ids_json, canonical_name, attributes_json, valid_from_seq) VALUES (gen_random_uuid(), 'VENDOR_REV_B2', ?, '{\"biz_reg_no\":\"222-22-22222\"}'::jsonb, '역분개거래처', '{\"is_related_party\":false,\"relationship_kind\":\"THIRD_PARTY\"}'::jsonb, 0)",
            ).use { ps -> ps.setString(1, m02Entity.value); ps.executeUpdate() }
            wConn.prepareStatement(
                "INSERT INTO t1_counterparty (row_id, party_id, entity_id, external_reg_ids_json, canonical_name, attributes_json, valid_from_seq) VALUES (gen_random_uuid(), 'RP_REV_S398', ?, '{\"biz_reg_no\":\"333-33-33333\"}'::jsonb, '특수관계자역분개', '{\"is_related_party\":true,\"relationship_kind\":\"AFFILIATE\"}'::jsonb, 0)",
            ).use { ps -> ps.setString(1, m02Entity.value); ps.executeUpdate() }
            // D-03 Proof: REVERSED lg.board_resolution_s398 + reversed link must NOT satisfy related-party board resolution linkage in Tx05aPbcPackager!
            val revBoardActId = UUID.randomUUID()
            val revBoardEvId = UUID.randomUUID()
            val revBoardRecId = UUID.randomUUID()
            val revSha = CanonicalJson.sha256Tagged("rev_board_s398")
            wConn.prepareStatement(
                """
                INSERT INTO t3.sealed_act (act_id, core_schema_version, entity_id, chain_id, bundle_id, bundle_sha256, timeline_epoch, t3_seq, recorded_seq, act_kind, outcome, ui_lane_label, authority_basis, signer_saw_text, signer_saw_sha256, actor_ref_json, model_origin, model_snapshot_id, network_state, sig_alg, act_payload_sha256, prev_entry_sha256, entry_sha256, recorded_at_utc)
                VALUES (?,5,?,'default',?,?,1,90,90,'SIGN:BOARD_RES','COMMITTED','5D','DIRECT_COMMIT','이사회결의 취소',?,'{"actor_kind":"HUMAN","actor_id":"human:cfo_edge","seat_id":"SEAT_CFO","person_token_id":"pers_cfo_e","principal_key_id":"pkey_cfo_e"}'::jsonb,'NONE','NONE','ROOM1_ZERO_EGRESS',?,?,?,?,now())
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, revBoardActId); ps.setString(2, m02Entity.value); ps.setObject(3, UUID.randomUUID()); ps.setString(4, revSha)
                ps.setString(5, revSha); ps.setString(6, CpaVerifierModule.HARDENED_SIG_ALG); ps.setString(7, revSha); ps.setString(8, revSha); ps.setString(9, revSha)
                ps.executeUpdate()
            }
            wConn.prepareStatement(
                """
                INSERT INTO event (event_id, core_schema_version, entity_id, chain_id, recorded_seq, recorded_at, occurred_on, attributed_period, book_id, pack_id, pack_semver, payload_schema_version, record_type, record_id, version_no, status, authority_mode, compartment_id, payload_json, text_envelopes_json, content_sha256, zk_leaf_sha256, actor_ref, taint_envelope, authority_act_id)
                VALUES (?,5,?,'default',90,now(),'2025-12-01'::date,'2025-12','STATUTORY','kr_statutory.v1','1.0.0',1,'lg.board_resolution_s398',?,1,'REVERSED','NATIVE','FINANCE',?::jsonb,'{}'::jsonb,?,?,'{"actor_kind":"HUMAN","actor_id":"human:cfo_edge"}'::jsonb,'{"origin":"INTERNAL_TRUSTED"}'::jsonb,?)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, revBoardEvId); ps.setString(2, m02Entity.value); ps.setObject(3, revBoardRecId)
                ps.setString(4, CanonicalJson.serialize(mapOf("party_id" to "RP_REV_S398")))
                ps.setString(5, revSha); ps.setBytes(6, ByteArray(32)); ps.setObject(7, revBoardActId)
                ps.executeUpdate()
            }
            val (rpTxEv, _) = insertSimpleTx(
                91L, "2025-12", "2025-12-12", "ap.rp_fee",
                listOf(Triple("8310", 1_000_000L, "RP_REV_S398"), Triple("2510", -1_000_000L, "RP_REV_S398")),
            )
            wConn.prepareStatement(
                """
                INSERT INTO public.record_link (link_id, entity_id, recorded_seq, occurred_on, attributed_period, event_id, from_record_type, from_record_id, to_record_type, to_record_id, link_kind, is_reversal, compartment_id, authority_act_id)
                VALUES (gen_random_uuid(), ?, 91, '2025-12-12'::date, '2025-12', ?, 'ap.rp_fee', gen_random_uuid(), 'lg.board_resolution_s398', ?, 'BOARD_RESOLUTION_S398', FALSE, 'FINANCE', ?)
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, m02Entity.value); ps.setObject(2, rpTxEv); ps.setObject(3, revBoardRecId); ps.setObject(4, revBoardActId)
                ps.executeUpdate()
            }
            insertSimpleTx(
                6L, "2025-12", "2025-12-28", "fa.monthly_depreciation",
                listOf(Triple("8180", 5_000_000L, null), Triple("2061", -5_000_000L, null)),
            )
            // 3. FY2026-01 cash settlement against the FY2025-12 invoice (MUST NOT leak into FY2025 aging!)
            val (ev2026, legs2026) = insertSimpleTx(
                7L, "2026-01", "2026-01-10", "ar.cash_receipt",
                listOf(Triple("1030", 100_000_000L, "CUST_EDGE"), Triple("1080", -100_000_000L, "CUST_EDGE")),
            )
            wConn.prepareStatement(
                """
                INSERT INTO leg_settlement_alloc (alloc_id, entity_id, recorded_seq, occurred_on, attributed_period, event_id, settling_leg_period, settling_leg_id, settled_leg_period, settled_leg_id, unit_code, unit_scale, functional_currency, allocated_txn_amount, allocated_functional_amount, is_cash_settlement, authority_act_id)
                SELECT gen_random_uuid(), ?, 7, '2026-01-10'::date, '2026-01', ?, '2026-01', ?, '2025-12', ?, 'KRW', 0, 'KRW', 100000000, 100000000, TRUE, authority_act_id
                FROM event WHERE event_id = ?
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, m02Entity.value); ps.setObject(2, ev2026); ps.setObject(3, legs2026[1]); ps.setObject(4, arInvLegs[0]); ps.setObject(5, ev2026)
                ps.executeUpdate()
            }
            wConn.commit()
        }

        // Verify FY2025 PBC ties ₩0 across AR aging (net ₩80M = ₩100M open - ₩20M unapplied credit, ignoring FY2026 settlement) AND dynamic 2060/2061 FA!
        val m02OutDir = workDir.resolve("pbc_m02_edge")
        val m02Report = auditorPool.connection.use { aConn ->
            Tx05aPbcPackager.generatePackage(aConn, m02Entity, 2025, m02OutDir)
        }
        assertTrue(m02Report.allTieOutsZero(), "M-02 edge PBC must tie out ₩0: $m02Report")
        val faCsv = Files.readString(m02OutDir.resolve("08_fixed_assets_rollforward_유형자산명세서.csv"), StandardCharsets.UTF_8)
        assertTrue(faCsv.contains("2060,차량운반구,2061"), "Dynamic 2060/2061 fixed asset pair must appear in schedule 08")
        val agingCsv = Files.readString(m02OutDir.resolve("03_ar_ap_aging_채권채무연령분석.csv"), StandardCharsets.UTF_8)
        assertTrue(agingCsv.contains("CUST_EDGE,엣지고객,80000000,0,0,0,80000000"), "AR aging must reflect ₩80M net open balance unaffected by FY2026 settlement: $agingCsv")
        assertTrue(agingCsv.contains("VENDOR_REV_B2,역분개거래처,-30000000,50000000,0,0,20000000"), "Reversed allocation must net to ₩0 across buckets (0-30d=-30M, 31-60d=50M): $agingCsv")
        assertEquals(1, m02Report.relatedPartyTxCount)
        assertEquals(0, m02Report.relatedPartyBoardLinkedCount, "REVERSED lg.board_resolution_s398 must never satisfy S398 linkage (D-03)")

        // Now add a second SKU sharing inventory account 1140 without explicit item_id on leg -> MUST fail closed!
        writerPool.connection.use { wConn ->
            wConn.autoCommit = true
            wConn.prepareStatement(
                "INSERT INTO t1_item (row_id, item_id, entity_id, sku_code, unit_of_measure, unit_scale, attributes_json, valid_from_seq) VALUES (gen_random_uuid(), 'SKU_EDGE_2', ?, 'EDGE-02', 'EA', 0, '{\"inventory_account\":\"1140\",\"cogs_account\":\"5010\",\"valuation_method\":\"PERIODIC_AVG\"}'::jsonb, 0)",
            ).use { ps -> ps.setString(1, m02Entity.value); ps.executeUpdate() }
        }
        auditorPool.connection.use { aConn ->
            val err = assertFailsWith<CpaVerifierError> {
                Tx05aPbcPackager.generatePackage(aConn, m02Entity, 2025, workDir.resolve("pbc_m02_ambig"))
            }
            assertEquals("ERR_AMBIGUOUS_SKU_ACCOUNT", err.code)
        }
    }

    private fun queryInt(conn: java.sql.Connection, sql: String): Int =
        conn.prepareStatement(sql).use { ps -> ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) } }

    private fun assertDirectoryByteIdentical(dirA: Path, dirB: Path) {
        val filesA = Files.walk(dirA).use { s -> s.filter { Files.isRegularFile(it) }.map { dirA.relativize(it).toString() }.sorted().toList() }
        val filesB = Files.walk(dirB).use { s -> s.filter { Files.isRegularFile(it) }.map { dirB.relativize(it).toString() }.sorted().toList() }
        assertEquals(filesA, filesB)
        for (rel in filesA) {
            val bytesA = Files.readAllBytes(dirA.resolve(rel))
            val bytesB = Files.readAllBytes(dirB.resolve(rel))
            assertTrue(bytesA.contentEquals(bytesB), "Byte drift detected on $rel across clean PG resets")
        }
    }

    private fun cloneBundle(src: Path, dst: Path): Path {
        Files.createDirectories(dst)
        Files.walk(src).use { stream ->
            stream.forEach { p ->
                val rel = src.relativize(p)
                val target = dst.resolve(rel)
                if (Files.isDirectory(p)) {
                    Files.createDirectories(target)
                } else {
                    Files.createDirectories(target.parent)
                    Files.copy(p, target)
                }
            }
        }
        return dst
    }

    private fun rehashExitManifestFilesOnly(dir: Path) {
        val mPath = dir.resolve("exit_manifest_v1.json")
        @Suppress("UNCHECKED_CAST")
        val root = (Sw01CanonicalHash.jsonNodeToPlainValue(Sw01CanonicalHash.parseJsonStrictNoFloats(Files.readString(mPath), "manifest")) as Map<String, Any?>).toMutableMap()
        @Suppress("UNCHECKED_CAST")
        val files = (root["files"] as Map<String, Map<String, Any?>>).toMutableMap()
        for (rel in files.keys.toList()) {
            val bytes = Files.readAllBytes(dir.resolve(rel))
            files[rel] = mapOf("sha256" to CanonicalJson.sha256Tagged(bytes), "bytes" to bytes.size.toLong())
        }
        root["files"] = files
        Files.writeString(mPath, "${CanonicalJson.serialize(root)}\n", StandardCharsets.UTF_8)
    }

    private fun rehashExitManifestWithUpdatedCount(dir: Path, countKey: String, newCount: Int) {
        rehashExitManifestFilesOnly(dir)
        val mPath = dir.resolve("exit_manifest_v1.json")
        @Suppress("UNCHECKED_CAST")
        val root = (Sw01CanonicalHash.jsonNodeToPlainValue(Sw01CanonicalHash.parseJsonStrictNoFloats(Files.readString(mPath), "manifest")) as Map<String, Any?>).toMutableMap()
        @Suppress("UNCHECKED_CAST")
        val counts = (root["statutory_counts"] as Map<String, Any?>).toMutableMap()
        counts[countKey] = newCount.toLong()
        root["statutory_counts"] = counts
        Files.writeString(mPath, "${CanonicalJson.serialize(root)}\n", StandardCharsets.UTF_8)
    }

    private fun mutateJsonFile(path: Path, mutator: (MutableMap<String, Any?>) -> Unit) {
        @Suppress("UNCHECKED_CAST")
        val root = (Sw01CanonicalHash.jsonNodeToPlainValue(Sw01CanonicalHash.parseJsonStrictNoFloats(Files.readString(path), path.fileName.toString())) as Map<String, Any?>).toMutableMap()
        mutator(root)
        Files.writeString(path, "${CanonicalJson.serialize(root)}\n", StandardCharsets.UTF_8)
    }

    private fun mutateJsonlMatching(
        path: Path,
        predicate: (Map<String, Any?>) -> Boolean,
        mutator: (MutableMap<String, Any?>) -> Unit,
    ) {
        val lines = Files.readAllLines(path, StandardCharsets.UTF_8)
        var mutated = false
        val out = lines.map { line ->
            if (!mutated && line.isNotBlank()) {
                @Suppress("UNCHECKED_CAST")
                val row = (Sw01CanonicalHash.jsonNodeToPlainValue(Sw01CanonicalHash.parseJsonStrictNoFloats(line, path.fileName.toString())) as Map<String, Any?>).toMutableMap()
                if (predicate(row)) {
                    mutator(row)
                    mutated = true
                    CanonicalJson.serialize(row)
                } else {
                    line
                }
            } else {
                line
            }
        }
        assertTrue(mutated, "Expected at least one matching row in ${path.fileName}")
        Files.write(path, out, StandardCharsets.UTF_8)
    }

    private fun runOfflineCliSubprocess(bundleDir: Path): Pair<Int, String> {
        val javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val cp = System.getProperty("java.class.path")
        val proc = ProcessBuilder(javaBin, "-cp", cp, "kr.ai.os.cpa.Sw01VerifierCliMain", bundleDir.toString())
            .redirectErrorStream(true)
            .start()
        val output = proc.inputStream.bufferedReader(StandardCharsets.UTF_8).readText()
        val exitCode = proc.waitFor()
        return exitCode to output
    }
}
