package kr.ai.os.slice

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.accounting.KoreanAccounts
import kr.ai.os.accounting.Layer1AccountingModule
import kr.ai.os.accounting.Layer1AccountingSchema
import kr.ai.os.approval.ApprovalDeskRls
import kr.ai.os.approval.ApprovalDeskSchemaBootstrap
import kr.ai.os.approval.M4CfoScoreboardService
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.WriteGate
import kr.ai.os.cpa.CpaAuditSchemaBootstrap
import kr.ai.os.cpa.CpaAuditorPgConfig
import kr.ai.os.cpa.Sw01BundleExporter
import kr.ai.os.cpa.Tx05aPbcPackager
import kr.ai.os.memory.AssembleContextRequest
import kr.ai.os.memory.DeterministicHashEmbeddingProvider
import kr.ai.os.memory.MemoryDatabaseBootstrap
import kr.ai.os.memory.MemoryEngine
import kr.ai.os.memory.PlaybookCardCommand
import kr.ai.os.memory.PlaybookLifecycleState
import kr.ai.os.memory.PlaybookTier
import kr.ai.os.memory.PrecedentDomain
import kr.ai.os.memory.RatificationChannel
import kr.ai.os.memory.RecordMemoryEventRequest
import kr.ai.os.memory.SessionMode
import kr.ai.os.memory.StaffAiSession
import kr.ai.os.memory.WriteGateLane
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.sql.DriverManager
import java.sql.SQLException
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class Acc005CrossTenantAuditorIsolationAcceptanceLockedTest {
    private lateinit var baseCfg: PgConfig
    private lateinit var cfg: PgConfig
    private lateinit var cpaCfg: CpaAuditorPgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var readerPool: HikariDataSource
    private lateinit var auditorPool: HikariDataSource
    private lateinit var writeGate: WriteGate
    private lateinit var memEngine: MemoryEngine
    private lateinit var m4Scoreboard: M4CfoScoreboardService
    private lateinit var workDir: Path

    private val dbName = "os_acc005_locked_${UUID.randomUUID().toString().replace("-", "").take(16)}"
    private var dbCreated = false
    private val tenantA = EntityId("ENT_ACC005_TENANT_A")
    private val tenantB = EntityId("ENT_ACC005_TENANT_B")
    private val periodNov = PeriodId("2026-11")
    private val canaryRrn = "880101-1234567"
    private val canaryName = "홍길동대표이사"

    private val cfoA = ActorRef(ActorKind.HUMAN, "human:acc005_cfo_a", "SEAT_CFO_A", "pers_acc005_a", "pkey_acc005_a", hw2faVerified = true)
    private val cfoB = ActorRef(ActorKind.HUMAN, "human:acc005_cfo_b", "SEAT_CFO_B", "pers_acc005_b", "pkey_acc005_b", hw2faVerified = true)

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        workDir = Files.createTempDirectory("os-acc005-locked-")
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("CREATE DATABASE $dbName")
            }
        }
        dbCreated = true
        cfg = baseCfg.copy(database = dbName)
        cpaCfg = CpaAuditorPgConfig(base = cfg)

        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfg, listOf(PeriodId("2026-01"), periodNov, PeriodId("2026-12")))
        MemoryDatabaseBootstrap.bootstrapMemorySchema(cfg, resetMemorySchemas = false)
        Layer1AccountingSchema.bootstrap(cfg, resetLayer1 = false)
        ApprovalDeskSchemaBootstrap.bootstrap(cfg, resetApprovalSchema = false)
        CpaAuditSchemaBootstrap.applyMigration(cpaCfg)

        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "acc005-writer", maxPoolSize = 4)
        readerPool = DatabasePool.createPool(cfg, cfg.readerRole, cfg.readerPassword, "acc005-reader", maxPoolSize = 2, autoCommit = true)
        auditorPool = CpaAuditSchemaBootstrap.createAuditorReadOnlyPool(cpaCfg, poolName = "acc005-auditor", maxPoolSize = 2)
        writeGate = WriteGate(writerPool)
        memEngine = MemoryEngine(writerPool = writerPool, embeddingProvider = DeterministicHashEmbeddingProvider(), pgConfig = cfg)
        m4Scoreboard = M4CfoScoreboardService(readerPool, writerPool)

        seedTenant(tenantA, cfoA, "SEAT_CFO_A")
        seedTenant(tenantB, cfoB, "SEAT_CFO_B")
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::auditorPool.isInitialized) auditorPool.close()
        if (::readerPool.isInitialized) readerPool.close()
        if (::writerPool.isInitialized) writerPool.close()
        if (::workDir.isInitialized) workDir.toFile().deleteRecursively()
        if (dbCreated && ::baseCfg.isInitialized) {
            try {
                DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { it.execute("DROP DATABASE IF EXISTS $dbName WITH (FORCE)") }
                }
            } catch (ex: SQLException) {
                System.err.println("ACC-005 teardown warning for $dbName: ${ex.message}")
            }
        }
    }

    private fun seedTenant(entityId: EntityId, cfo: ActorRef, seatId: String) {
        writeGate.withEntityChainTx(entityId) { }
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement("INSERT INTO public.t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['vendor.kr_statutory.v1','vendor.finance.v1'],0)").use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate()
            }
            conn.prepareStatement("INSERT INTO public.t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, parent_edges_json, compartment_ids, role_tags, status, valid_from_seq) VALUES (?,?,?,'CFO','INDIVIDUAL_SEAT','[]'::jsonb,ARRAY['FINANCE','FIRM_PUBLIC','GOV'],ARRAY['CFO'],'ACTIVE',0)").use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, seatId); ps.setString(3, entityId.value); ps.executeUpdate()
            }
            conn.prepareStatement("INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, valid_from_seq) VALUES (?,?,?,?,?,?,0)").use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, "hold_${entityId.value}"); ps.setString(3, entityId.value); ps.setString(4, seatId); ps.setString(5, cfo.personTokenId!!); ps.setString(6, cfo.principalKeyId!!); ps.executeUpdate()
            }
            conn.prepareStatement("INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)").use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.setString(3, cfo.personTokenId!!); ps.setString(4, cfo.principalKeyId!!); ps.setString(5, "hw_${cfo.personTokenId}"); ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO public.entitlement_module (row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id, activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq) VALUES (?,?,'TX-01','vendor.finance.v1','gl',?,'LIVE','EXTERNAL_ORACLE','RUNG_3_AUTO_STATUTORY','ORACLE_ELIGIBLE',TRUE,0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.setString(3, seatId); ps.executeUpdate()
            }
            conn.commit()
        }
    }

    @Test
    fun test01_acc005CrossTenantRlsMemoryIsolationAndAuditorZeroPiiReadOnlyWalls() {
        val now = Instant.parse("2026-11-10T02:00:00Z")

        val tenantACommit = writeGate.submit(
            SubmitBundle(
                entityId = tenantA,
                actor = cfoA,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                recordType = "gl.journal_entry",
                occurredOn = LocalDate.of(2026, 11, 10),
                attributedPeriod = periodNov,
                compartmentId = "FINANCE",
                uiLaneLabel = "5D",
                payload = mapOf("memo_code" to "TENANT_A_SECRET_DEAL"),
                freeTextSlots = mapOf("memo" to "기밀계약 $canaryName $canaryRrn"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE, amount = MinorAmount(4_000_000L, "KRW", 0), partyId = "V_TENANT_A"),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.AP_TRADE, amount = MinorAmount(-4_000_000L, "KRW", 0), partyId = "V_TENANT_A"),
                ),
                nowUtc = now,
            ),
        )

        val tenantBCommit = writeGate.submit(
            SubmitBundle(
                entityId = tenantB,
                actor = cfoB,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                recordType = "gl.journal_entry",
                occurredOn = LocalDate.of(2026, 11, 10),
                attributedPeriod = periodNov,
                compartmentId = "FINANCE",
                uiLaneLabel = "5D",
                payload = mapOf("memo_code" to "TENANT_B_EXCLUDED_CANARY_999"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE, amount = MinorAmount(7_777_000L, "KRW", 0), partyId = "V_TENANT_B"),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.AP_TRADE, amount = MinorAmount(-7_777_000L, "KRW", 0), partyId = "V_TENANT_B"),
                ),
                nowUtc = now.plusSeconds(5),
            ),
        )
        assertTrue(tenantBCommit.eventId != null, "Distinct Tenant B statutory record must commit cleanly")

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, tenantA)
            conn.prepareStatement(
                "INSERT INTO approval_desk.entity_shadow_policy (entity_id, shadow_year_5a_simulate, bt03_diff_review_enabled) VALUES (?, TRUE, TRUE)",
            ).use { ps -> ps.setString(1, tenantA.value); ps.executeUpdate() }
            conn.commit()
        }

        memEngine.recordEvent(
            RecordMemoryEventRequest.RatifiedPlaybook(
                PlaybookCardCommand(
                    cardId = "CARD_TENANT_A_ONLY",
                    entityId = tenantA,
                    ruleCode = "TENANT-A-SECRET",
                    titleKo = "테넌트A 전용 원가배부 기준",
                    tier = PlaybookTier.TIER_A_STATUTORY_SAFETY,
                    lifecycleState = PlaybookLifecycleState.ACTIVE_RATIFIED,
                    ratificationChannel = RatificationChannel.FORMAL_POLICY_APPROVAL,
                    precedentDomain = PrecedentDomain.STATUTORY_POLICY,
                    compartmentIds = listOf("FIRM_PUBLIC"),
                    workflowTypes = listOf("FN-01"),
                    taintVerifiedClean = true,
                    proseRuleKo = "테넌트A 고유 배부규칙 SECRET_FORMULA_A",
                    writeGateLane = WriteGateLane.STAGE_5C_DEPT,
                    validFromKst = LocalDate.of(2026, 11, 1),
                    createdBySeatId = "SEAT_CFO_A",
                    sourceApprovalActId = tenantACommit.t3ActId,
                ),
            ),
        )

        val stagedA = writeGate.submit(
            SubmitBundle(
                entityId = tenantA,
                actor = cfoA,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                recordType = "gl.journal_entry",
                occurredOn = LocalDate.of(2026, 11, 10),
                attributedPeriod = periodNov,
                compartmentId = "FINANCE",
                stageAsProposal = true,
                uiLaneLabel = "5D",
                exposureMinor = 2_500_000L,
                payload = mapOf("pending_probe" to "TENANT_A_PENDING"),
                nowUtc = now.plusSeconds(10),
            ),
        )
        assertTrue(stagedA.stagedProposalId != null)

        // Verify PostgreSQL catalog enforces ENABLE + FORCE ROW LEVEL SECURITY across all tenant tables in approval_desk.
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            val unforcedTables = adminConn.prepareStatement(
                """
                SELECT c.relname
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'entity_id' AND NOT a.attisdropped
                WHERE n.nspname = 'approval_desk'
                  AND c.relkind IN ('r', 'p')
                  AND NOT (c.relrowsecurity AND c.relforcerowsecurity)
                """.trimIndent(),
            ).use { ps ->
                ps.executeQuery().use { rs ->
                    buildList { while (rs.next()) add(rs.getString(1)) }
                }
            }
            assertTrue(unforcedTables.isEmpty(), "All approval_desk tenant tables must enable FORCE ROW LEVEL SECURITY; missing=$unforcedTables")

            // Verify 0 table-level INSERT/UPDATE/DELETE/TRUNCATE and 0 column-level INSERT/UPDATE privileges for both read-only roles across all schemas.
            for (role in listOf("l0_auditor_readonly", "l0_pack_reader")) {
                val writeGrants = adminConn.prepareStatement(
                    """
                    SELECT n.nspname || '.' || c.relname
                    FROM pg_class c
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname IN ('public', 't3', 'pii_vault', 'approval_desk', 'core_memory', 'brain', 'l1_acct', 'audit_ro')
                      AND c.relkind IN ('r', 'p', 'v')
                      AND (
                          has_table_privilege(?, c.oid, 'INSERT')
                          OR has_table_privilege(?, c.oid, 'UPDATE')
                          OR has_table_privilege(?, c.oid, 'DELETE')
                          OR has_table_privilege(?, c.oid, 'TRUNCATE')
                      )
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, role)
                    ps.setString(2, role)
                    ps.setString(3, role)
                    ps.setString(4, role)
                    ps.executeQuery().use { rs ->
                        buildList { while (rs.next()) add(rs.getString(1)) }
                    }
                }
                assertTrue(writeGrants.isEmpty(), "Role $role must hold 0 INSERT/UPDATE/DELETE/TRUNCATE grants; found=$writeGrants")

                val colWriteGrants = adminConn.prepareStatement(
                    """
                    SELECT n.nspname || '.' || c.relname || '.' || a.attname
                    FROM pg_class c
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                    WHERE n.nspname IN ('public', 't3', 'pii_vault', 'approval_desk', 'core_memory', 'brain', 'l1_acct', 'audit_ro')
                      AND c.relkind IN ('r', 'p', 'v')
                      AND (
                          has_column_privilege(?, c.oid, a.attnum, 'INSERT')
                          OR has_column_privilege(?, c.oid, a.attnum, 'UPDATE')
                      )
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, role)
                    ps.setString(2, role)
                    ps.executeQuery().use { rs ->
                        buildList { while (rs.next()) add(rs.getString(1)) }
                    }
                }
                assertTrue(colWriteGrants.isEmpty(), "Role $role must hold 0 column-level INSERT/UPDATE grants; found=$colWriteGrants")
            }
        }

        // M4 CFO approval scoreboard: positive control for Tenant A vs strict isolation for Tenant B & auditor denial.
        val tenantAPending = m4Scoreboard.queryPendingPumeuiAndIgnoredQueue(tenantA, cfoA, now.plusSeconds(20))
        assertTrue(tenantAPending.any { it.entityId == tenantA.value && it.pendingCount >= 1L }, "Tenant A CFO must see Tenant A pending approval queue")
        val tenantBPending = m4Scoreboard.queryPendingPumeuiAndIgnoredQueue(tenantB, cfoB, now.plusSeconds(20))
        assertTrue(tenantBPending.none { it.entityId == tenantA.value }, "Tenant B CFO scoreboard must never leak Tenant A rows")
        assertFailsWith<Layer0Error>("Tenant B CFO must be blocked from querying Tenant A approval scoreboard") {
            m4Scoreboard.queryPendingPumeuiAndIgnoredQueue(tenantA, cfoB, now.plusSeconds(20))
        }

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            val unsetRows = conn.prepareStatement("SELECT COUNT(*) FROM approval_desk.entity_shadow_policy").use { ps ->
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            assertEquals(0, unsetRows, "FORCE RLS must return 0 rows when app.current_entity_id is unset")

            ApprovalDeskRls.setEntityContextInTx(conn, tenantA)
            val ownTenantRows = conn.prepareStatement("SELECT COUNT(*) FROM approval_desk.entity_shadow_policy").use { ps ->
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            assertEquals(1, ownTenantRows, "Positive control: Tenant A RLS context must see its own approval_desk shadow policy")

            ApprovalDeskRls.setEntityContextInTx(conn, tenantB)
            val crossTenantRows = conn.prepareStatement("SELECT COUNT(*) FROM approval_desk.entity_shadow_policy").use { ps ->
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            assertEquals(0, crossTenantRows, "Tenant B RLS context must never see Tenant A approval_desk rows")
            conn.rollback()
        }

        val tenantAContext = memEngine.assembleContext(
            AssembleContextRequest(
                session = StaffAiSession("sess_tenant_a", tenantA, cfoA, SessionMode.READ_ONLY_QUERY),
                queryText = "테넌트A 원가배부 SECRET_FORMULA_A",
                workflowType = "FN-01",
                nowUtc = now.plusSeconds(55),
            ),
        )
        assertTrue(
            tenantAContext.tierAPinnedCards.any { it.cardId == "CARD_TENANT_A_ONLY" },
            "Positive control: Tenant A must retrieve its own ratified playbook",
        )

        val tenantBContext = memEngine.assembleContext(
            AssembleContextRequest(
                session = StaffAiSession(
                    sessionId = "sess_tenant_b",
                    entityId = tenantB,
                    actor = cfoB,
                    mode = SessionMode.READ_ONLY_QUERY,
                ),
                queryText = "테넌트A 원가배부 SECRET_FORMULA_A",
                workflowType = "FN-01",
                nowUtc = now.plusSeconds(60),
            ),
        )
        assertTrue(
            tenantBContext.tierAPinnedCards.none { it.cardId == "CARD_TENANT_A_ONLY" },
            "Tenant B memory retrieval must never return Tenant A playbooks",
        )
        assertTrue(
            tenantBContext.retrievedDocs.none { it.searchText.contains("SECRET_FORMULA_A") },
            "Tenant B search retrieval must never leak Tenant A memory docs",
        )

        auditorPool.connection.use { aConn ->
            for (forbiddenTable in listOf(
                "pii_vault.person_pii",
                "pii_vault.dek",
                "public.event",
                "public.staged_proposal",
                "approval_desk.t1_webauthn_passkey",
                "approval_desk.v_m4_pending_pumeui_and_ignored_queue",
                "core_memory.b3b_playbook_card",
                "brain.memory_docs",
            )) {
                val ex = assertFailsWith<SQLException>("l0_auditor_readonly must be denied $forbiddenTable") {
                    aConn.createStatement().use { it.executeQuery("SELECT COUNT(*) FROM $forbiddenTable") }
                }
                assertEquals("42501", ex.sqlState)
            }
            for (forbiddenDml in listOf(
                "CREATE TEMP TABLE auditor_escape_probe (x INT)",
                "DELETE FROM audit_ro.v_statutory_events WHERE entity_id = '${tenantA.value}'",
                "INSERT INTO public.t1_legal_entity (row_id, entity_id, valid_from_seq) VALUES ('${UUID.randomUUID()}', '${tenantA.value}', 999)",
                "UPDATE audit_ro.v_statutory_events SET entity_id = '${tenantB.value}' WHERE entity_id = '${tenantA.value}'",
            )) {
                val ex = assertFailsWith<SQLException>("l0_auditor_readonly must block write/temp DDL: $forbiddenDml") {
                    aConn.createStatement().use { it.execute(forbiddenDml) }
                }
                assertTrue(ex.sqlState in setOf("25006", "42501", "0A000"), "Unexpected SQLSTATE ${ex.sqlState}")
            }

            // Positive control on audit_ro.*: auditor sees Tenant A statutory events with 0 raw PII leakage.
            val auditEventRows = aConn.prepareStatement("SELECT payload_json::text FROM audit_ro.v_statutory_events WHERE entity_id = ?").use { ps ->
                ps.setString(1, tenantA.value)
                ps.executeQuery().use { rs ->
                    buildList { while (rs.next()) add(rs.getString(1) ?: "") }
                }
            }
            assertTrue(auditEventRows.isNotEmpty(), "Positive control: audit_ro.v_statutory_events must return Tenant A statutory rows")
            assertTrue(auditEventRows.none { it.contains(canaryRrn) || it.contains(canaryName) }, "audit_ro view leaked raw PII")

            val pbcDir = workDir.resolve("acc005_pbc")
            val sw01Dir = workDir.resolve("acc005_sw01")
            val pbc = Tx05aPbcPackager.generatePackage(aConn, tenantA, 2026, pbcDir)
            assertEquals(9, pbc.files.size)
            assertTrue(pbc.totalStatutoryLegs >= 2L, "Positive control: PBC pack must include Tenant A statutory legs")
            assertTrue(pbc.allTieOutsZero())
            Sw01BundleExporter.exportBundle(aConn, tenantA, 2026, sw01Dir)

            for (dir in listOf(pbcDir, sw01Dir)) {
                Files.walk(dir).use { stream ->
                    stream.filter { Files.isRegularFile(it) }.forEach { f ->
                        val text = Files.readString(f, StandardCharsets.UTF_8)
                        assertFalse(text.contains(canaryRrn), "Exported auditor file ${f.fileName} leaked raw RRN")
                        assertFalse(text.contains(canaryName), "Exported auditor file ${f.fileName} leaked raw person PII")
                        assertFalse(text.contains(tenantB.value), "Tenant A auditor export ${f.fileName} leaked Tenant B entity_id")
                        assertFalse(text.contains("TENANT_B_EXCLUDED_CANARY_999"), "Tenant A auditor export ${f.fileName} leaked Tenant B payload")
                        assertFalse(text.contains("V_TENANT_B"), "Tenant A auditor export ${f.fileName} leaked Tenant B counterparty")
                        assertFalse(text.contains("7777000"), "Tenant A auditor export ${f.fileName} leaked Tenant B ledger amount")
                    }
                }
            }
        }

        readerPool.connection.use { rConn ->
            for (forbidden in listOf(
                "SELECT COUNT(*) FROM pii_vault.person_pii",
                "SELECT COUNT(*) FROM approval_desk.t1_webauthn_passkey",
                "SELECT COUNT(*) FROM approval_desk.entity_sso_config",
                "DELETE FROM public.event WHERE entity_id = '${tenantA.value}'",
            )) {
                val ex = assertFailsWith<SQLException>("l0_pack_reader must be denied: $forbidden") {
                    rConn.createStatement().use { it.execute(forbidden) }
                }
                assertEquals("42501", ex.sqlState)
            }
        }
    }
}
