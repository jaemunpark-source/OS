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
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.WriteGate
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.sql.Connection
import java.sql.DriverManager
import java.sql.SQLException
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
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

        DatabasePool.bootstrapSchemaAndRoles(baseCfg, resetSchemas = true)
        DatabasePool.preProvisionPeriods(baseCfg, listOf(periodId))
        // Apply twice to prove idempotent migration with grant table, SECURITY DEFINER setter, and 22 views.
        CpaAuditSchemaBootstrap.applyMigration(cpaCfg)
        CpaAuditSchemaBootstrap.applyMigration(cpaCfg)

        writerPool = DatabasePool.createPool(baseCfg, baseCfg.writerRole, baseCfg.writerPassword, "scope-writer", maxPoolSize = 4)

        // Seed Tenant A, Tenant B, and special-char entity using WriteGate for statutory events/legs/seals/evidence.
        seedTenantViaWriteGate(tenantA, "Tenant A Corp", "111-81-10001")
        seedTenantViaWriteGate(tenantB, "Tenant B Corp", "222-82-20002")
        seedTenantViaWriteGate(specialCharEntity, "Special Char Corp", "333-83-30003")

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
    }

    @Test
    fun test01DirectSqlSetCannotBypassDbEntityGrantAcrossAll22AuditRoViews() {
        val views = listAuditRoViews()
        assertEquals(22, views.size, "Expected exact 22 audit_ro views, got $views")

        // Confirm Tenant B actually has live rows visible to Tenant B's authorized auditor
        // (proving 0 rows seen by Tenant A / ungranted auditor is denied access, not missing data).
        tenantBPool.connection.use { bConn ->
            CpaAuditSchemaBootstrap.withAuditorEntityContext(bConn, tenantB, expectedRole = roleTenantB) {
                assertEquals(1, queryCount(bConn, "SELECT COUNT(*) FROM audit_ro.v_t1_counterparty"))
                assertEquals(1, queryCount(bConn, "SELECT COUNT(*) FROM audit_ro.v_statutory_events"))
                assertEquals(2, queryCount(bConn, "SELECT COUNT(*) FROM audit_ro.v_statutory_ledger_legs"))
                assertEquals(1, queryCount(bConn, "SELECT COUNT(*) FROM audit_ro.v_statutory_evidence_manifest"))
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
                    assertEquals(0, queryCount(aConn, "SELECT COUNT(*) FROM audit_ro.v_t1_counterparty"))
                    assertEquals(0, queryCount(aConn, "SELECT COUNT(*) FROM audit_ro.v_statutory_events"))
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

        // Revoking Tenant A grant immediately drops all 22 views to 0 rows even if SET app.current_entity_id = Tenant A.
        CpaAuditSchemaBootstrap.revokeAuditorEntityAccess(cpaCfg, tenantA, roleName = roleTenantA)
        try {
            tenantAPool.connection.use { aConn ->
                aConn.autoCommit = false
                try {
                    aConn.createStatement().use { st ->
                        st.execute("SET LOCAL app.current_entity_id = '${tenantA.value}'")
                    }
                    for (viewName in views) {
                        assertEquals(0, queryCount(aConn, "SELECT COUNT(*) FROM audit_ro.$viewName"))
                    }
                } finally {
                    aConn.rollback()
                    aConn.autoCommit = true
                }
            }
        } finally {
            CpaAuditSchemaBootstrap.grantAuditorEntityAccess(cpaCfg, tenantA, roleName = roleTenantA)
        }
    }

    @Test
    fun test02BoundContextSetterIsImmuneToBackslashQuoteInjectionAndCleansUpState() {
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
    fun test03ColumnAndTablePrivilegesZeroWriteGrantsAndIsolated42501BaseTableDenials() {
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

            // Self-grant mutation probe against audit_ro.auditor_entity_grant must fail closed.
            CpaAuditSchemaBootstrap.withAuditorEntityContext(aConn, tenantA) {
                val ex = assertFailsWith<SQLException>("Expected self-grant INSERT blocked") {
                    aConn.createStatement().use {
                        it.execute("INSERT INTO audit_ro.auditor_entity_grant (role_name, entity_id) VALUES ('l0_auditor_readonly', '${tenantB.value}')")
                    }
                }
                assertTrue(ex.sqlState in setOf("42501", "25006"), "Got ${ex.sqlState}: ${ex.message}")
            }
        }
    }

    private fun seedTenantViaWriteGate(entityId: EntityId, counterpartyName: String, bizRegNo: String) {
        val actor = ActorRef(
            actorKind = ActorKind.HUMAN,
            actorId = "human:cfo_${entityId.value.hashCode()}",
            seatId = "SEAT_CFO",
            personTokenId = "pers_cfo_${entityId.value.hashCode()}",
            principalKeyId = "pkey_cfo_${entityId.value.hashCode()}",
            hw2faVerified = true,
        )
        val blobKeyTok: String
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement("INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?, 'default') ON CONFLICT DO NOTHING").use { ps ->
                ps.setString(1, entityId.value)
                ps.executeUpdate()
            }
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
                VALUES (?, 'CP_01', ?, ?::jsonb, ?, ARRAY['ALIAS_01'], ARRAY['VENDOR'], '{}'::jsonb, 0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.setString(3, """{"biz_reg_no":"$bizRegNo"}""")
                ps.setString(4, counterpartyName)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO public.t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?, ?, ?, 'CFO', 'INDIVIDUAL_SEAT', ARRAY['FINANCE'], ARRAY['CFO'], 'ACTIVE', 0)",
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
                ps.setString(2, "hold_${entityId.value.hashCode()}")
                ps.setString(3, entityId.value)
                ps.setString(4, actor.seatId!!)
                ps.setString(5, actor.personTokenId!!)
                ps.setString(6, actor.principalKeyId!!)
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
            conn.commit()
        }

        val submitRes = WriteGate(writerPool).submit(
            SubmitBundle(
                entityId = entityId,
                actor = actor,
                packId = "sys.core",
                moduleId = "CORE",
                recordType = "ap.inventory_purchase",
                occurredOn = LocalDate.of(2025, 6, 15),
                attributedPeriod = periodId,
                compartmentId = "FINANCE",
                payload = mapOf("memo" to "scoped-audit-proof"),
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
                        storageUri = "s3://synthetic-worm/${entityId.value.hashCode()}.xml",
                        encryptionKeyTokenId = blobKeyTok,
                    ),
                ),
                nowUtc = Instant.parse("2025-06-15T09:00:00Z"),
            ),
        )
        assertEquals("COMMITTED", submitRes.outcome)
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

    private fun queryNames(conn: Connection): List<String> =
        conn.createStatement().use { st ->
            st.executeQuery("SELECT canonical_name FROM audit_ro.v_t1_counterparty ORDER BY canonical_name").use { rs ->
                buildList { while (rs.next()) add(rs.getString(1)) }
            }
        }
}
