package kr.ai.os.cpa

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.EvidenceInput
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.PiiVault
import kr.ai.os.core.SettlementAllocInput
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.WriteGate
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.nio.file.Files
import java.nio.file.Path
import java.sql.Connection
import java.sql.DriverManager
import java.sql.SQLException
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class AuditorEntityContextScopeTest {
    private lateinit var baseCfg: PgConfig
    private lateinit var cpaCfg: CpaAuditorPgConfig
    private lateinit var tenantACfg: CpaAuditorPgConfig
    private lateinit var tenantBCfg: CpaAuditorPgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var auditorPool: HikariDataSource
    private lateinit var tenantAPool: HikariDataSource
    private lateinit var tenantBPool: HikariDataSource
    private lateinit var workDir: Path

    private val tenantA = EntityId("ENT_SCOPE_TENANT_A")
    private val tenantB = EntityId("ENT_SCOPE_TENANT_B")
    private val specialCharEntity = EntityId("ENT_QUOTE\\'BACKSLASH_OK")
    private val periodId = PeriodId("2025-06")

    private val roleTenantA = "l0_auditor_scope_tenant_a"
    private val roleTenantB = "l0_auditor_scope_tenant_b"

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        cpaCfg = CpaAuditorPgConfig(base = baseCfg)
        workDir = Files.createTempDirectory("cpa_scope_test_")

        DatabasePool.bootstrapSchemaAndRoles(baseCfg, resetSchemas = true)
        DatabasePool.preProvisionPeriods(baseCfg, listOf(periodId))
        // Apply twice to prove idempotent migration with grant table, SECURITY DEFINER setter, and 22 views.
        CpaAuditSchemaBootstrap.applyMigration(cpaCfg)
        CpaAuditSchemaBootstrap.applyMigration(cpaCfg)

        writerPool = DatabasePool.createPool(baseCfg, baseCfg.writerRole, baseCfg.writerPassword, "scope-writer", maxPoolSize = 4)

        // Seed Tenant A, Tenant B, and special-char entity across ALL 22 audit_ro views via WriteGate + PiiVault (zero direct t3.* inserts).
        seedCompleteTenantViaWriteGate(tenantA, "Tenant A Corp", "111-81-10001")
        seedCompleteTenantViaWriteGate(tenantB, "Tenant B Corp", "222-82-20002")
        seedCompleteTenantViaWriteGate(specialCharEntity, "Special Char Corp", "333-83-30003")

        // Grant canonical l0_auditor_readonly access ONLY to Tenant A (never Tenant B) and specialCharEntity.
        CpaAuditSchemaBootstrap.grantAuditorEntityAccess(cpaCfg, tenantA)
        CpaAuditSchemaBootstrap.grantAuditorEntityAccess(cpaCfg, specialCharEntity)

        // Provision dedicated per-tenant auditor logins bound strictly to their own entity.
        tenantACfg = CpaAuditSchemaBootstrap.provisionScopedAuditorRole(
            cfg = cpaCfg,
            roleName = roleTenantA,
            password = "auditor_tenant_a_local_pw",
            grantedEntities = listOf(tenantA),
        )
        tenantBCfg = CpaAuditSchemaBootstrap.provisionScopedAuditorRole(
            cfg = cpaCfg,
            roleName = roleTenantB,
            password = "auditor_tenant_b_local_pw",
            grantedEntities = listOf(tenantB),
        )

        auditorPool = CpaAuditSchemaBootstrap.createAuditorReadOnlyPool(cpaCfg, poolName = "scope-auditor", maxPoolSize = 2)
        tenantAPool = CpaAuditSchemaBootstrap.createAuditorReadOnlyPool(tenantACfg, poolName = "scope-auditor-a", maxPoolSize = 2)
        tenantBPool = CpaAuditSchemaBootstrap.createAuditorReadOnlyPool(tenantBCfg, poolName = "scope-auditor-b", maxPoolSize = 2)
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::tenantBPool.isInitialized) tenantBPool.close()
        if (::tenantAPool.isInitialized) tenantAPool.close()
        if (::auditorPool.isInitialized) auditorPool.close()
        if (::writerPool.isInitialized) writerPool.close()
        if (::workDir.isInitialized) workDir.toFile().deleteRecursively()
    }

    @Test
    fun test01All22ViewsAuthorizedVisibilityAndDirectSqlSetCannotBypassDbEntityGrant() {
        val views = listAuditRoViews()
        assertEquals(22, views.size, "Expected exact 22 audit_ro views, got $views")

        // Confirm ALL 22 / 22 views return >= 1 authorized row for Tenant B's own auditor (proving 0 rows seen by
        // ungranted Tenant A auditors on every single view is denied access, never an unseeded empty view).
        tenantBPool.connection.use { bConn ->
            CpaAuditSchemaBootstrap.withAuditorEntityContext(bConn, tenantB, expectedRole = roleTenantB) {
                for (viewName in views) {
                    val observed = queryStringList(bConn, "SELECT entity_id FROM audit_ro.$viewName")
                    assertTrue(
                        observed.isNotEmpty(),
                        "Expected >= 1 authorized Tenant B row in audit_ro.$viewName before cross-entity denial check",
                    )
                    assertEquals(
                        setOf(tenantB.value),
                        observed.toSet(),
                        "Tenant B auditor must see ONLY Tenant B rows in audit_ro.$viewName, got $observed",
                    )
                }
                assertEquals(listOf("Tenant B Corp"), queryNames(bConn))
            }
        }

        // Direct SQL SET app.current_entity_id = Tenant B by Tenant A's auditor MUST return 0 rows on ALL 22 views.
        for ((label, pool) in listOf("l0_auditor_readonly" to auditorPool, roleTenantA to tenantAPool)) {
            pool.connection.use { aConn ->
                aConn.autoCommit = false
                try {
                    aConn.createStatement().use { st ->
                        st.execute("SET LOCAL app.current_entity_id = '${tenantB.value}'")
                    }
                    for (viewName in views) {
                        val cnt = queryCount(aConn, "SELECT COUNT(*) FROM audit_ro.$viewName")
                        assertEquals(
                            0,
                            cnt,
                            "DB-boundary grant breach: $label read $cnt rows from audit_ro.$viewName after SET app.current_entity_id='${tenantB.value}'",
                        )
                    }
                    // Security-barrier pushdown side-channel check against ungranted Tenant B rows must not trigger div-by-zero.
                    assertEquals(
                        0,
                        queryCount(
                            aConn,
                            "SELECT COUNT(*) FROM audit_ro.v_t1_counterparty WHERE (1 / CASE WHEN entity_id = '${tenantB.value}' THEN 0 ELSE 1 END) = 1",
                        ),
                    )
                } finally {
                    aConn.rollback()
                    aConn.autoCommit = true
                }

                // Direct SQL session-level SET app.current_entity_id = Tenant B must also return 0 rows.
                try {
                    aConn.createStatement().use { st ->
                        st.execute("SET app.current_entity_id = '${tenantB.value}'")
                    }
                    for (viewName in views) {
                        assertEquals(0, queryCount(aConn, "SELECT COUNT(*) FROM audit_ro.$viewName"))
                    }
                } finally {
                    aConn.createStatement().use { st -> st.execute("RESET app.current_entity_id") }
                }
            }
        }

        // Calling trusted SECURITY DEFINER setter for an ungranted entity fails closed with 42501 / ERR_AUDITOR_ENTITY_NOT_GRANTED.
        auditorPool.connection.use { aConn ->
            val err = assertFailsWith<CpaVerifierError> {
                CpaAuditSchemaBootstrap.withAuditorEntityContext(aConn, tenantB) {
                    queryNames(aConn)
                }
            }
            assertEquals("ERR_AUDITOR_ENTITY_NOT_GRANTED", err.code)
        }
        tenantAPool.connection.use { aConn ->
            val sqlEx = assertFailsWith<SQLException> {
                aConn.prepareStatement("SELECT audit_ro.fn_set_auditor_entity_context(?)").use { ps ->
                    ps.setString(1, tenantB.value)
                    ps.executeQuery().use { rs -> rs.next() }
                }
            }
            assertEquals("42501", sqlEx.sqlState)
        }
    }

    @Test
    fun test02RevocationTerminatesRepeatableReadSnapshotAndDedicatedAuditorExportsWork() {
        val views = listAuditRoViews()

        // 1. Dedicated provisioned auditor login succeeds on BOTH Sw01BundleExporter and Tx05aPbcPackager via CpaAuditorPgConfig.
        tenantBPool.connection.use { bConn ->
            val sw01Dir = workDir.resolve("scoped_b_sw01")
            val pbcDir = workDir.resolve("scoped_b_pbc")
            val sw01Summary = Sw01BundleExporter.exportBundle(bConn, tenantBCfg, tenantB, 2025, sw01Dir)
            assertEquals(tenantB.value, sw01Summary.entityId)
            assertTrue((sw01Summary.statutoryCounts["events"] ?: 0) >= 1)
            val pbcReport = Tx05aPbcPackager.generatePackage(bConn, tenantBCfg, tenantB, 2025, pbcDir)
            assertEquals(tenantB.value, pbcReport.entityId)
            assertTrue(pbcReport.allTieOutsZero())
        }

        // 2. Active tx with matching app.current_entity_id for an UNGRANTED entity MUST fail BEFORE callback / directory creation.
        val forbiddenExportDir = workDir.resolve("must_not_be_created_ungranted")
        tenantAPool.connection.use { aConn ->
            aConn.autoCommit = false
            try {
                aConn.createStatement().use { it.execute("SET LOCAL app.current_entity_id = '${tenantB.value}'") }
                val errSw01 = assertFailsWith<CpaVerifierError> {
                    Sw01BundleExporter.exportBundle(aConn, tenantACfg, tenantB, 2025, forbiddenExportDir)
                }
                assertEquals("ERR_AUDITOR_ENTITY_NOT_GRANTED", errSw01.code)
                assertFalse(Files.exists(forbiddenExportDir), "Export directory must NOT be created for ungranted entity")
            } finally {
                aConn.rollback()
                aConn.autoCommit = true
            }
        }

        // 3. Revocation terminates pre-existing REPEATABLE READ sessions so stale snapshots cannot read revoked grants.
        DriverManager.getConnection(baseCfg.jdbcUrl(), tenantACfg.auditorRole, tenantACfg.auditorPassword).use { rrConn ->
            rrConn.autoCommit = false
            rrConn.createStatement().use { st ->
                st.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                st.execute("SET LOCAL app.current_entity_id = '${tenantA.value}'")
            }
            // Establish REPEATABLE READ snapshot prior to revocation.
            assertEquals(1, queryCount(rrConn, "SELECT COUNT(*) FROM audit_ro.v_t1_counterparty"))

            // Revoke Tenant A access for roleTenantA -> commits revocation AND terminates active backends.
            CpaAuditSchemaBootstrap.revokeAuditorEntityAccess(cpaCfg, tenantA, roleName = roleTenantA)
            try {
                // Issuing a fresh query on the pre-revocation REPEATABLE READ connection MUST fail (terminated session).
                assertFailsWith<SQLException>("Pre-revocation REPEATABLE READ session must be terminated on revoke") {
                    queryCount(rrConn, "SELECT COUNT(*) FROM audit_ro.v_statutory_events")
                }

                // Fresh connection for roleTenantA also sees 0 rows across all 22 views after SET LOCAL.
                DriverManager.getConnection(baseCfg.jdbcUrl(), tenantACfg.auditorRole, tenantACfg.auditorPassword).use { freshConn ->
                    freshConn.autoCommit = false
                    try {
                        freshConn.createStatement().use { it.execute("SET LOCAL app.current_entity_id = '${tenantA.value}'") }
                        for (viewName in views) {
                            assertEquals(0, queryCount(freshConn, "SELECT COUNT(*) FROM audit_ro.$viewName"))
                        }
                    } finally {
                        freshConn.rollback()
                    }
                }
            } finally {
                CpaAuditSchemaBootstrap.grantAuditorEntityAccess(cpaCfg, tenantA, roleName = roleTenantA)
            }
        }
    }

    @Test
    fun test03ReprovisioningReplacesGrantsHandlesDollarQuotesAndRejectsElevatedRoles() {
        // 1. Reject pre-existing role with elevated attribute (BYPASSRLS) before assigning credentials.
        val elevatedRole = "l0_auditor_elevated_probe"
        val memberRole = "l0_auditor_member_probe"
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { adminConn ->
            adminConn.autoCommit = true
            adminConn.createStatement().use { st ->
                st.execute("DROP ROLE IF EXISTS $elevatedRole")
                st.execute("CREATE ROLE $elevatedRole LOGIN BYPASSRLS")
                st.execute("DROP ROLE IF EXISTS $memberRole")
                st.execute("CREATE ROLE $memberRole LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS")
                st.execute("GRANT l0_core_writer TO $memberRole")
            }
        }
        try {
            val elevatedErr = assertFailsWith<CpaVerifierError> {
                CpaAuditSchemaBootstrap.provisionScopedAuditorRole(cpaCfg, elevatedRole, "safe_pw_1", listOf(tenantA))
            }
            assertEquals("ERR_ELEVATED_AUDITOR_ROLE", elevatedErr.code)

            val memberErr = assertFailsWith<CpaVerifierError> {
                CpaAuditSchemaBootstrap.provisionScopedAuditorRole(cpaCfg, memberRole, "safe_pw_2", listOf(tenantA))
            }
            assertEquals("ERR_ELEVATED_AUDITOR_ROLE", memberErr.code)
        } finally {
            DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { adminConn ->
                adminConn.autoCommit = true
                adminConn.createStatement().use { st ->
                    st.execute("DROP ROLE IF EXISTS $elevatedRole")
                    st.execute("DROP ROLE IF EXISTS $memberRole")
                }
            }
        }

        // 2. Provisioning with a password containing $$ + single quote + backslash succeeds AND reprovisioning atomically replaces grants.
        val rotateRole = "l0_auditor_rotate_probe"
        val dollarQuotePassword = "pw\$\$quote'slash\\ok_1"
        val rotatedPassword = "pw\$\$rotated'slash\\ok_2"
        val cfg1 = CpaAuditSchemaBootstrap.provisionScopedAuditorRole(cpaCfg, rotateRole, dollarQuotePassword, listOf(tenantA))
        DriverManager.getConnection(baseCfg.jdbcUrl(), cfg1.auditorRole, cfg1.auditorPassword).use { conn1 ->
            val names = CpaAuditSchemaBootstrap.withAuditorEntityContext(conn1, tenantA, expectedRole = rotateRole) {
                queryNames(conn1)
            }
            assertEquals(listOf("Tenant A Corp"), names)
        }

        // Reprovision rotateRole for tenantB ONLY -> tenantA grant MUST be atomically revoked!
        val cfg2 = CpaAuditSchemaBootstrap.provisionScopedAuditorRole(cpaCfg, rotateRole, rotatedPassword, listOf(tenantB))
        DriverManager.getConnection(baseCfg.jdbcUrl(), cfg2.auditorRole, cfg2.auditorPassword).use { conn2 ->
            // Tenant B is now authorized.
            val namesB = CpaAuditSchemaBootstrap.withAuditorEntityContext(conn2, tenantB, expectedRole = rotateRole) {
                queryNames(conn2)
            }
            assertEquals(listOf("Tenant B Corp"), namesB)

            // Tenant A MUST be denied (both via fn_set_auditor_entity_context and direct SET LOCAL).
            val deniedA = assertFailsWith<CpaVerifierError> {
                CpaAuditSchemaBootstrap.withAuditorEntityContext(conn2, tenantA, expectedRole = rotateRole) {
                    queryNames(conn2)
                }
            }
            assertEquals("ERR_AUDITOR_ENTITY_NOT_GRANTED", deniedA.code)

            conn2.autoCommit = false
            try {
                conn2.createStatement().use { it.execute("SET LOCAL app.current_entity_id = '${tenantA.value}'") }
                assertEquals(0, queryCount(conn2, "SELECT COUNT(*) FROM audit_ro.v_t1_counterparty"))
            } finally {
                conn2.rollback()
                conn2.autoCommit = true
            }
        }
    }

    @Test
    fun test04BoundContextSetterIsImmuneToBackslashQuoteInjectionAndCleansUpState() {
        // 1. Granted entity containing both single quote and backslash succeeds cleanly via bound parameter (zero SQL interpolation).
        auditorPool.connection.use { aConn ->
            val names = CpaAuditSchemaBootstrap.withAuditorEntityContext(aConn, specialCharEntity) {
                queryNames(aConn)
            }
            assertEquals(listOf("Special Char Corp"), names)
            assertEquals(true, aConn.autoCommit, "autoCommit must be restored to true")
            assertEquals(0, queryCount(aConn, "SELECT COUNT(*) FROM audit_ro.v_t1_counterparty"))
        }

        // 2. Hostile backslash+quote payload fails closed cleanly via bound parameter with ERR_AUDITOR_ENTITY_NOT_GRANTED.
        auditorPool.connection.use { aConn ->
            val hostileId = EntityId("ENT_X\\' ; SELECT 1--")
            val err = assertFailsWith<CpaVerifierError> {
                CpaAuditSchemaBootstrap.withAuditorEntityContext(aConn, hostileId) {
                    queryNames(aConn)
                }
            }
            assertEquals("ERR_AUDITOR_ENTITY_NOT_GRANTED", err.code)
            assertEquals(0, queryCount(aConn, "SELECT COUNT(*) FROM audit_ro.v_t1_counterparty"))
        }

        // 3. Active non-autoCommit transaction: refuses cross-entity widening and clears GUC on exit.
        auditorPool.connection.use { aConn ->
            aConn.autoCommit = false
            try {
                val namesA = CpaAuditSchemaBootstrap.withAuditorEntityContext(aConn, tenantA) {
                    val mismatch = assertFailsWith<CpaVerifierError> {
                        CpaAuditSchemaBootstrap.withAuditorEntityContext(aConn, specialCharEntity) {
                            queryNames(aConn)
                        }
                    }
                    assertEquals("ERR_ENTITY_CONTEXT_MISMATCH", mismatch.code)
                    queryNames(aConn)
                }
                assertEquals(listOf("Tenant A Corp"), namesA)
                assertEquals(0, queryCount(aConn, "SELECT COUNT(*) FROM audit_ro.v_t1_counterparty"))
            } finally {
                aConn.rollback()
                aConn.autoCommit = true
            }
        }

        // 4. Rejects control characters and non-auditor roles.
        auditorPool.connection.use { aConn ->
            val bad = assertFailsWith<CpaVerifierError> {
                CpaAuditSchemaBootstrap.withAuditorEntityContext(aConn, EntityId("ENT_BAD\nSET")) {
                    queryNames(aConn)
                }
            }
            assertEquals("ERR_INVALID_ENTITY_CONTEXT", bad.code)
        }
        writerPool.connection.use { wConn ->
            val badRole = assertFailsWith<CpaVerifierError> {
                CpaAuditSchemaBootstrap.withAuditorEntityContext(wConn, tenantA) {
                    queryNames(wConn)
                }
            }
            assertEquals("ERR_AUDITOR_ROLE_REQUIRED", badRole.code)
        }
    }

    @Test
    fun test05ColumnAndTablePrivilegesZeroWriteGrantsAndIsolated42501BaseTableDenials() {
        // Catalog audit: ZERO table-level OR column-level INSERT/UPDATE/DELETE/TRUNCATE grants for any read-only role.
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { adminConn ->
            val writeTableGrants = adminConn.prepareStatement(
                """
                SELECT r.role_name || ':' || n.nspname || '.' || c.relname || ':' || p.priv
                FROM (VALUES ('l0_auditor_readonly'), ('l0_pack_reader'), ('$roleTenantA'), ('$roleTenantB')) AS r(role_name)
                CROSS JOIN (VALUES ('INSERT'), ('UPDATE'), ('DELETE'), ('TRUNCATE')) AS p(priv)
                JOIN pg_class c ON c.relkind IN ('r', 'p', 'v', 'm')
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname IN ('audit_ro', 'public', 't3', 'pii_vault')
                  AND has_table_privilege(r.role_name, c.oid, p.priv)
                ORDER BY 1
                """.trimIndent(),
            ).use { ps ->
                ps.executeQuery().use { rs ->
                    buildList { while (rs.next()) add(rs.getString(1)) }
                }
            }
            assertTrue(writeTableGrants.isEmpty(), "Forbidden table write grants: $writeTableGrants")

            val writeColumnGrants = adminConn.prepareStatement(
                """
                SELECT r.role_name || ':' || n.nspname || '.' || c.relname || ':' || p.priv
                FROM (VALUES ('l0_auditor_readonly'), ('l0_pack_reader'), ('$roleTenantA'), ('$roleTenantB')) AS r(role_name)
                CROSS JOIN (VALUES ('INSERT'), ('UPDATE')) AS p(priv)
                JOIN pg_class c ON c.relkind IN ('r', 'p', 'v', 'm')
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname IN ('audit_ro', 'public', 't3', 'pii_vault')
                  AND has_any_column_privilege(r.role_name, c.oid, p.priv)
                ORDER BY 1
                """.trimIndent(),
            ).use { ps ->
                ps.executeQuery().use { rs ->
                    buildList { while (rs.next()) add(rs.getString(1)) }
                }
            }
            assertTrue(writeColumnGrants.isEmpty(), "Forbidden column-level INSERT/UPDATE grants: $writeColumnGrants")
        }

        // Isolated per-probe scoped transactions verify exact 42501 on every protected table including audit_ro.auditor_entity_grant.
        auditorPool.connection.use { aConn ->
            for (blockedTarget in listOf(
                "pii_vault.person_pii",
                "pii_vault.dek",
                "public.event",
                "public.t1_counterparty",
                "t3.sealed_act",
                "audit_ro.auditor_entity_grant",
            )) {
                CpaAuditSchemaBootstrap.withAuditorEntityContext(aConn, tenantA) {
                    val ex = assertFailsWith<SQLException>("Expected 42501 on $blockedTarget") {
                        aConn.createStatement().use { it.executeQuery("SELECT * FROM $blockedTarget LIMIT 1") }
                    }
                    assertEquals("42501", ex.sqlState)
                }
            }

            // Self-grant mutation probe against audit_ro.auditor_entity_grant in an explicitly READ WRITE tx must fail with 42501.
            aConn.autoCommit = false
            try {
                aConn.createStatement().use { it.execute("SET TRANSACTION READ WRITE") }
                aConn.prepareStatement("SELECT audit_ro.fn_set_auditor_entity_context(?)").use { ps ->
                    ps.setString(1, tenantA.value)
                    ps.executeQuery().use { rs -> rs.next() }
                }
                val ex = assertFailsWith<SQLException>("Expected self-grant INSERT blocked with 42501") {
                    aConn.createStatement().use {
                        it.execute("INSERT INTO audit_ro.auditor_entity_grant (role_name, entity_id) VALUES ('l0_auditor_readonly', '${tenantB.value}')")
                    }
                }
                assertEquals("42501", ex.sqlState, "Expected permission denied 42501 in READ WRITE tx, got ${ex.sqlState}: ${ex.message}")
            } finally {
                aConn.rollback()
                aConn.autoCommit = true
            }
        }
    }

    private fun seedCompleteTenantViaWriteGate(entityId: EntityId, counterpartyName: String, bizRegNo: String) {
        val tag = Math.abs(entityId.value.hashCode())
        val actor = ActorRef(
            actorKind = ActorKind.HUMAN,
            actorId = "human:cfo_$tag",
            seatId = "SEAT_CFO",
            personTokenId = "pers_cfo_$tag",
            principalKeyId = "pkey_cfo_$tag",
            hw2faVerified = true,
        )
        val writeGate = WriteGate(writerPool)
        val blobKeyTok: String
        val shredBlobKeyTok: String

        // Seed T1/B3a static master catalogs (ZERO direct writes to t3.*, public.event, public.ledger_leg, or pii_vault.*).
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO public.t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, external_reg_ids_json, required_packs, valid_from_seq) VALUES (?, ?, 'KR', 'KRW', ?::jsonb, ARRAY['sys.core'], 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.setString(3, """{"biz_reg_no":"$bizRegNo"}""")
                ps.executeUpdate()
            }
            conn.prepareStatement(
                """
                INSERT INTO public.t1_counterparty
                  (row_id, party_id, entity_id, external_reg_ids_json, canonical_name, alias_names, party_roles, attributes_json, valid_from_seq)
                VALUES (?, 'CP_01', ?, ?::jsonb, ?, ARRAY['ALIAS_01'], ARRAY['VENDOR'], '{"is_related_party":false,"relationship_kind":"THIRD_PARTY"}'::jsonb, 0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.setString(3, """{"biz_reg_no":"$bizRegNo"}""")
                ps.setString(4, counterpartyName)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                """
                INSERT INTO public.t1_item
                  (row_id, item_id, entity_id, sku_code, unit_of_measure, unit_scale, attributes_json, valid_from_seq)
                VALUES (?, 'SKU_01', ?, 'SKU-CODE-01', 'EA', 0, '{"inventory_account":"1140","cogs_account":"5010","valuation_method":"PERIODIC_AVG"}'::jsonb, 0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO public.t1_book (row_id, entity_id, book_id, book_kind, currency_code, valid_from_seq) VALUES (?, ?, 'STATUTORY', 'STATUTORY', 'KRW', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO public.period (row_id, entity_id, book_id, period_id, start_on, end_on, state, valid_from_seq) VALUES (?, ?, 'STATUTORY', ?, DATE '2025-06-01', DATE '2025-06-30', 'OPEN', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.setString(3, periodId.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO public.t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?, ?, ?, 'CFO', 'INDIVIDUAL_SEAT', ARRAY['FINANCE','PRIVACY'], ARRAY['CFO'], 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, actor.seatId!!)
                ps.setString(3, entityId.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?, ?, ?, ?, ?, 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.setString(3, actor.personTokenId!!)
                ps.setString(4, actor.principalKeyId!!)
                ps.setString(5, "hw_${actor.personTokenId}")
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?, ?, ?, ?, ?, ?, 'PRIMARY', '2025-01-01T00:00:00Z', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, "hold_$tag")
                ps.setString(3, entityId.value)
                ps.setString(4, actor.seatId!!)
                ps.setString(5, actor.personTokenId!!)
                ps.setString(6, actor.principalKeyId!!)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO public.t1_entity_pack_pin (row_id, entity_id, pack_id, pack_semver, manifest_sha256, ir_ast_json, status, valid_from_seq) VALUES (?, ?, 'sys.core', '1.0.0', ?, '{}'::jsonb, 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.setString(3, CanonicalJson.sha256Tagged("pin:${entityId.value}"))
                ps.executeUpdate()
            }
            conn.prepareStatement(
                """
                INSERT INTO public.b3a_policy_rule
                  (row_id, rule_id, entity_id, tier, law_or_crutch_tag, hardness, lifecycle_state, ratification_channel,
                   compartment_ids, write_gate_lane, effective_occurred_from, predicate_json, effect_json, phase_rank, valid_from_seq)
                VALUES (?, ?, ?, 'TIER_2_SECURITY_FENCE', 'LAW', 'POLICY_HARD', 'ACTIVE', 'FORMAL_POLICY_APPROVAL',
                        ARRAY['FINANCE'], 'COMMIT_5A', DATE '2025-01-01', '{}'::jsonb, '{}'::jsonb, 10, 0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, "rule_$tag")
                ps.setString(3, entityId.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                """
                INSERT INTO public.entitlement_module
                    (row_id, entity_id, module_id, pack_id, owner_seat_id, activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq)
                VALUES (?, ?, 'CORE', 'sys.core', 'SEAT_CFO', 'LIVE', 'EXTERNAL_ORACLE', 'RUNG_3_AUTO_STATUTORY', 'ORACLE_ELIGIBLE', TRUE, 0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                """
                INSERT INTO public.b3a_authority_matrix
                    (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale, valid_from_seq)
                VALUES (?, ?, 'SEAT_CFO', 'sys.core', 'ap.inventory_purchase', 500000000, 1000000000, 'KRW', 0, 0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            blobKeyTok = PiiVault.registerBlobKey(conn, entityId).first
            shredBlobKeyTok = PiiVault.registerBlobKey(conn, entityId).first
            conn.commit()
        }

        // Commit balanced statutory event, legs, evidence, active field DEK, record link, and settlement alloc strictly via WriteGate!
        val ev1 = writeGate.submit(
            SubmitBundle(
                entityId = entityId,
                actor = actor,
                packId = "sys.core",
                moduleId = "CORE",
                recordType = "ap.inventory_purchase",
                occurredOn = LocalDate.of(2025, 6, 15),
                attributedPeriod = periodId,
                compartmentId = "FINANCE",
                payload = mapOf("item_id" to "SKU_01", "memo" to "scoped-audit-proof"),
                freeTextSlots = mapOf("memo_slot" to "Statutory voucher note for ${entityId.value}"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "1140", amount = MinorAmount(500_000L), partyId = "CP_01"),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2510", amount = MinorAmount(-500_000L), partyId = "CP_01"),
                ),
                evidence = listOf(
                    EvidenceInput(
                        evidenceId = UUID.randomUUID(),
                        compartmentId = "FINANCE",
                        sourceChannel = "TAX_FEED",
                        plaintextSha256 = CanonicalJson.sha256Tagged("plain:${entityId.value}"),
                        ciphertextSha256 = CanonicalJson.sha256Tagged("cipher:${entityId.value}"),
                        storageUri = "s3://synthetic-worm/$tag.xml",
                        encryptionKeyTokenId = blobKeyTok,
                    ),
                ),
                nowUtc = Instant.parse("2025-06-15T09:00:00Z"),
            ),
        )
        assertEquals("COMMITTED", ev1.outcome)
        val committedEventId = requireNotNull(ev1.eventId)
        val committedActId = ev1.t3ActId

        writeGate.withEntityChainTx(entityId) { tx ->
            val seq = tx.currentRecordedSeq()
            tx.insertRecordLink(
                recordedSeq = seq,
                occurredOn = LocalDate.of(2025, 6, 15),
                attributedPeriod = periodId,
                eventId = committedEventId,
                fromRecordType = "ap.inventory_purchase",
                fromRecordId = UUID.randomUUID(),
                toRecordType = "po.order",
                toRecordId = UUID.randomUUID(),
                linkKind = "SUPPORTS",
                compartmentId = "FINANCE",
                authorityActId = committedActId,
            )
            val legs = tx.queryReadOnly(
                "SELECT leg_id, event_id FROM public.ledger_leg WHERE entity_id = ? ORDER BY functional_amount DESC",
                { ps -> ps.setString(1, entityId.value) },
            ) { rs ->
                buildList {
                    while (rs.next()) add((rs.getObject(1) as UUID) to (rs.getObject(2) as UUID))
                }
            }
            tx.insertSettlementAlloc(
                recordedSeq = seq,
                occurredOn = LocalDate.of(2025, 6, 15),
                attributedPeriod = periodId,
                eventId = committedEventId,
                alloc = SettlementAllocInput(
                    settlingLegPeriod = periodId.value,
                    settlingLegId = legs.last().first,
                    settledLegPeriod = periodId.value,
                    settledLegId = legs.first().first,
                    unitCode = "KRW",
                    unitScale = 0,
                    allocatedTxnAmount = 500_000L,
                    allocatedFunctionalAmount = 500_000L,
                ),
                authorityActId = committedActId,
            )
        }

        // Seed deletion certificate via WriteGate.shredBlobKey, plus legal hold, read-access log, and lot_genealogy row.
        writeGate.shredBlobKey(
            entityId = entityId,
            keyTokenId = shredBlobKeyTok,
            legalBasis = "STATUTORY_RETENTION_END",
            actor = actor,
            attributedPeriod = periodId,
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            PiiVault.placeLegalHold(conn, entityId, "EVENT", committedEventId.toString(), "AUDIT_SAMPLE_HOLD")
            PiiVault.recordReadAccess(
                conn = conn,
                entityId = entityId,
                actor = actor,
                targetKind = "FIELD_ENVELOPE",
                targetIds = listOf(committedEventId.toString()),
                piiVaultRefs = emptyList(),
                accessAction = "VIEW",
                nowUtc = Instant.parse("2025-06-15T10:00:00Z"),
            )
            conn.prepareStatement(
                """
                INSERT INTO public.lot_genealogy
                  (edge_id, entity_id, recorded_seq, occurred_on, attributed_period, event_id,
                   consumed_item_id, consumed_lot_id, produced_item_id, produced_lot_id, consumed_qty, produced_qty)
                VALUES (?, ?, 1, DATE '2025-06-15', ?, ?, 'SKU_01', 'LOT_IN_1', 'SKU_01', 'LOT_OUT_1', 10, 10)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.setString(3, periodId.value)
                ps.setObject(4, committedEventId)
                ps.executeUpdate()
            }
            conn.commit()
        }
    }

    private fun listAuditRoViews(): Set<String> =
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { adminConn ->
            adminConn.prepareStatement(
                "SELECT table_name FROM information_schema.views WHERE table_schema = 'audit_ro' ORDER BY table_name ASC",
            ).use { ps ->
                ps.executeQuery().use { rs ->
                    linkedSetOf<String>().apply { while (rs.next()) add(rs.getString(1)) }
                }
            }
        }

    private fun queryCount(conn: Connection, sql: String): Int =
        conn.createStatement().use { st ->
            st.executeQuery(sql).use { rs ->
                rs.next()
                rs.getInt(1)
            }
        }

    private fun queryStringList(conn: Connection, sql: String): List<String> =
        conn.createStatement().use { st ->
            st.executeQuery(sql).use { rs ->
                buildList { while (rs.next()) add(rs.getString(1)) }
            }
        }

    private fun queryNames(conn: Connection): List<String> =
        conn.createStatement().use { st ->
            st.executeQuery("SELECT canonical_name FROM audit_ro.v_t1_counterparty ORDER BY canonical_name").use { rs ->
                buildList { while (rs.next()) add(rs.getString(1)) }
            }
        }
}
