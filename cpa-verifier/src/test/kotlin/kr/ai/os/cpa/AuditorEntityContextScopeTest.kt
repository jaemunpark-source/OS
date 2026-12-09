package kr.ai.os.cpa

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.sql.SQLException
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class AuditorEntityContextScopeTest {
    private lateinit var baseCfg: PgConfig
    private lateinit var cpaCfg: CpaAuditorPgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var auditorPool: HikariDataSource

    private val tenantA = EntityId("ENT_SCOPE_TENANT_A")
    private val tenantB = EntityId("ENT_SCOPE_TENANT_B")

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        cpaCfg = CpaAuditorPgConfig(base = baseCfg)

        DatabasePool.bootstrapSchemaAndRoles(baseCfg, resetSchemas = true)
        DatabasePool.preProvisionPeriods(baseCfg, listOf(PeriodId("2025-06")))
        // Apply twice to prove idempotent view re-creation with entity scoping
        CpaAuditSchemaBootstrap.applyMigration(cpaCfg)
        CpaAuditSchemaBootstrap.applyMigration(cpaCfg)

        writerPool = DatabasePool.createPool(baseCfg, baseCfg.writerRole, baseCfg.writerPassword, "scope-writer", maxPoolSize = 2)
        auditorPool = CpaAuditSchemaBootstrap.createAuditorReadOnlyPool(cpaCfg, poolName = "scope-auditor", maxPoolSize = 2)

        writerPool.connection.use { wConn ->
            wConn.autoCommit = false
            for ((eid, name) in listOf(tenantA.value to "Tenant A Corp", tenantB.value to "Tenant B Corp")) {
                wConn.prepareStatement(
                    """
                    INSERT INTO public.t1_counterparty
                      (row_id, party_id, entity_id, external_reg_ids_json, canonical_name, alias_names, party_roles, attributes_json, valid_from_seq)
                    VALUES (?, 'CP_01', ?, '{"biz_reg_no":"100-00-00001"}'::jsonb, ?, ARRAY['ALIAS_1'], ARRAY['VENDOR'], '{}'::jsonb, 1)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, eid)
                    ps.setString(3, name)
                    ps.executeUpdate()
                }
            }
            wConn.commit()
        }
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::auditorPool.isInitialized) auditorPool.close()
        if (::writerPool.isInitialized) writerPool.close()
    }

    @Test
    fun testWithAuditorEntityContextScopesAndCleansUpForAutoCommitAndActiveTx() {
        // 1. AutoCommit connection: scoped inside block, fail-closed immediately after
        auditorPool.connection.use { aConn ->
            assertEquals(0, queryCount(aConn, "SELECT COUNT(*) FROM audit_ro.v_t1_counterparty"))

            val namesA = CpaAuditSchemaBootstrap.withAuditorEntityContext(aConn, tenantA) {
                queryNames(aConn)
            }
            assertEquals(listOf("Tenant A Corp"), namesA)
            assertEquals(true, aConn.autoCommit, "autoCommit must be restored to true")
            assertEquals(0, queryCount(aConn, "SELECT COUNT(*) FROM audit_ro.v_t1_counterparty"))

            val namesB = CpaAuditSchemaBootstrap.withAuditorEntityContext(aConn, tenantB) {
                queryNames(aConn)
            }
            assertEquals(listOf("Tenant B Corp"), namesB)
            assertEquals(0, queryCount(aConn, "SELECT COUNT(*) FROM audit_ro.v_t1_counterparty"))
        }

        // 2. Non-autoCommit transaction: refuses cross-entity widening and restores empty context
        auditorPool.connection.use { aConn ->
            aConn.autoCommit = false
            try {
                val namesA = CpaAuditSchemaBootstrap.withAuditorEntityContext(aConn, tenantA) {
                    val mismatch = assertFailsWith<CpaVerifierError> {
                        CpaAuditSchemaBootstrap.withAuditorEntityContext(aConn, tenantB) {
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

        // 3. Rejects control characters in entityId and non-auditor roles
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
    fun testDirectBaseTableReadsFailWith42501UnderScopedAuditorContext() {
        auditorPool.connection.use { aConn ->
            for (blockedTarget in listOf(
                "pii_vault.person_pii",
                "pii_vault.dek",
                "public.event",
                "public.t1_counterparty",
                "t3.sealed_act",
            )) {
                CpaAuditSchemaBootstrap.withAuditorEntityContext(aConn, tenantA) {
                    val ex = assertFailsWith<SQLException>("Expected 42501 on $blockedTarget") {
                        aConn.createStatement().use { it.executeQuery("SELECT * FROM $blockedTarget LIMIT 1") }
                    }
                    assertEquals("42501", ex.sqlState)
                }
            }
        }
    }

    private fun queryCount(conn: java.sql.Connection, sql: String): Int =
        conn.createStatement().use { st ->
            st.executeQuery(sql).use { rs ->
                rs.next()
                rs.getInt(1)
            }
        }

    private fun queryNames(conn: java.sql.Connection): List<String> =
        conn.createStatement().use { st ->
            st.executeQuery("SELECT canonical_name FROM audit_ro.v_t1_counterparty ORDER BY canonical_name").use { rs ->
                buildList { while (rs.next()) add(rs.getString(1)) }
            }
        }
}
