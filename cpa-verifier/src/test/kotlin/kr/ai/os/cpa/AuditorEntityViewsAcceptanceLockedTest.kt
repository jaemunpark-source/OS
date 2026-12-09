package kr.ai.os.cpa

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.sql.Connection
import java.sql.DriverManager
import java.sql.SQLException
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Clean-room locked behavioral acceptance test for ACC-005 (Cross-tenant & auditor isolation)
 * and Breaker #6 (Entity-scoped `audit_ro.*` database views in `:cpa-verifier`).
 *
 * Verifies against real local PostgreSQL 18 with two seeded legal entities (Tenant A and Tenant B)
 * that direct SQL reads through `l0_auditor_readonly` enforce fail-closed entity scoping via
 * `app.current_entity_id`, prevent cross-tenant and PII/HR side-channel leaks, and block all
 * write/delete privileges for both `l0_auditor_readonly` and `l0_pack_reader`.
 */
class AuditorEntityViewsAcceptanceLockedTest {
    private lateinit var baseCfg: PgConfig
    private lateinit var cpaCfg: CpaAuditorPgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var auditorPool: HikariDataSource
    private lateinit var packReaderPool: HikariDataSource

    private val tenantA = "ENT_ACC005_TENANT_A"
    private val tenantB = "ENT_ACC005_TENANT_B"
    private val outsiderTenant = "ENT_ACC005_OUTSIDER"
    private val periodId = "2025-06"

    private data class TenantFixtureIds(
        val entityId: String,
        val statutoryActId: UUID,
        val statutoryEventId: UUID,
        val hrActId: UUID,
        val hrEventId: UUID,
        val counterpartyPartyId: String,
        val counterpartyName: String,
        val counterpartyAlias: String,
        val counterpartyBizRegNo: String,
        val legalEntityBizRegNo: String,
        val activeFieldKeyToken: String,
        val activeBlobKeyToken: String,
        val hrFieldKeyToken: String,
        val rawPersonFullName: String,
        val rawPersonGovId: String,
        val rawPersonBankAcct: String,
    )

    private lateinit var fixtureA: TenantFixtureIds
    private lateinit var fixtureB: TenantFixtureIds

    private val expectedAuditRoViews: Set<String> = linkedSetOf(
        "v_statutory_events",
        "v_statutory_ledger_legs",
        "v_statutory_lot_genealogy",
        "v_statutory_settlement_alloc",
        "v_statutory_record_links",
        "v_statutory_evidence_manifest",
        "v_t3_entity_chain_head",
        "v_t3_sealed_acts",
        "v_t1_legal_entity",
        "v_t1_counterparty",
        "v_t1_item",
        "v_t1_book",
        "v_periods",
        "v_t1_org_seats",
        "v_t1_seat_holdings",
        "v_t1_entity_pack_pins",
        "v_b3a_policy_rules",
        "v_b3a_authority_matrix",
        "v_active_field_key_manifest",
        "v_deletion_certificates",
        "v_legal_holds",
        "v_read_access_merkle_leaves",
    )

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        cpaCfg = CpaAuditorPgConfig(base = baseCfg)

        DatabasePool.bootstrapSchemaAndRoles(baseCfg, resetSchemas = true)
        DatabasePool.preProvisionPeriods(
            baseCfg,
            listOf(PeriodId("2025-01"), PeriodId(periodId), PeriodId("2025-12")),
        )
        CpaAuditSchemaBootstrap.applyMigration(cpaCfg)

        writerPool = DatabasePool.createPool(
            cfg = baseCfg,
            username = baseCfg.writerRole,
            password = baseCfg.writerPassword,
            poolName = "acc005-writer",
            maxPoolSize = 4,
        )
        auditorPool = CpaAuditSchemaBootstrap.createAuditorReadOnlyPool(
            cfg = cpaCfg,
            poolName = "acc005-auditor",
            maxPoolSize = 4,
        )
        packReaderPool = DatabasePool.createPool(
            cfg = baseCfg,
            username = baseCfg.readerRole,
            password = baseCfg.readerPassword,
            poolName = "acc005-pack-reader",
            maxPoolSize = 4,
            autoCommit = true,
        )

        writerPool.connection.use { wConn ->
            wConn.autoCommit = false
            fixtureA = seedCompleteTenant(
                conn = wConn,
                entityId = tenantA,
                counterpartyPartyId = "CP_ALPHA_01",
                counterpartyName = "Alpha Precision Trading Ltd",
                counterpartyAlias = "ALPHA_SECRET_ALIAS",
                counterpartyBizRegNo = "111-81-10001",
                legalEntityBizRegNo = "110-81-55111",
                rawPersonFullName = "Kim Alpha Confidential",
                rawPersonGovId = "880101-1234561",
                rawPersonBankAcct = "110-999-111111",
            )
            fixtureB = seedCompleteTenant(
                conn = wConn,
                entityId = tenantB,
                counterpartyPartyId = "CP_BETA_02",
                counterpartyName = "Beta Logistics Corp",
                counterpartyAlias = "BETA_SECRET_ALIAS",
                counterpartyBizRegNo = "222-82-20002",
                legalEntityBizRegNo = "220-82-66222",
                rawPersonFullName = "Lee Beta Confidential",
                rawPersonGovId = "900202-2345672",
                rawPersonBankAcct = "220-888-222222",
            )
            wConn.commit()
        }
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::packReaderPool.isInitialized) packReaderPool.close()
        if (::auditorPool.isInitialized) auditorPool.close()
        if (::writerPool.isInitialized) writerPool.close()
    }

    @Test
    fun test01AllAuditRoViewsFailClosedWhenEntityContextUnsetBlankOrMismatched() {
        val discoveredViews = listAuditRoViews()
        assertTrue(
            discoveredViews.containsAll(expectedAuditRoViews),
            "Missing expected audit_ro views: ${expectedAuditRoViews - discoveredViews}",
        )

        auditorPool.connection.use { aConn ->
            // Unset session context must return 0 rows across every audit_ro.* view.
            aConn.createStatement().use { it.execute("RESET app.current_entity_id") }
            for (viewName in discoveredViews) {
                val count = queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.$viewName")
                assertEquals(
                    0,
                    count,
                    "ACC-005 fail-closed breach: audit_ro.$viewName returned $count rows with unset app.current_entity_id",
                )
            }

            // Blank entity context ('') must return 0 rows across every audit_ro.* view.
            withScopedAuditorTx(aConn, "") {
                for (viewName in discoveredViews) {
                    val count = queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.$viewName")
                    assertEquals(
                        0,
                        count,
                        "ACC-005 fail-closed breach: audit_ro.$viewName returned $count rows with empty app.current_entity_id",
                    )
                }
            }

            // Unknown / mismatched entity context must return 0 rows across every audit_ro.* view.
            withScopedAuditorTx(aConn, outsiderTenant) {
                for (viewName in discoveredViews) {
                    val count = queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.$viewName")
                    assertEquals(
                        0,
                        count,
                        "ACC-005 fail-closed breach: audit_ro.$viewName returned $count rows for unauthorized entity '$outsiderTenant'",
                    )
                }
            }
        }
    }

    @Test
    fun test02DirectAuditorSqlReadsStrictlyScopedToAuthorizedEntityAcrossAllAuditRoViews() {
        val discoveredViews = listAuditRoViews()
        assertTrue(discoveredViews.containsAll(expectedAuditRoViews))

        auditorPool.connection.use { aConn ->
            // Tenant A transaction context: every audit_ro.* view returns ONLY Tenant A rows and 0 Tenant B rows.
            withScopedAuditorTx(aConn, tenantA) {
                for (viewName in discoveredViews) {
                    val observedEntities = queryStringList(aConn, "SELECT entity_id FROM audit_ro.$viewName")
                    assertTrue(
                        observedEntities.isNotEmpty(),
                        "Expected >= 1 Tenant A row in audit_ro.$viewName when app.current_entity_id='$tenantA'",
                    )
                    assertEquals(
                        setOf(tenantA),
                        observedEntities.toSet(),
                        "Cross-tenant leak in audit_ro.$viewName under Tenant A context: observed entities=$observedEntities",
                    )
                }

                // Direct counterparty read without WHERE clause must expose only Tenant A name, alias, and registration.
                val cpRowsA = queryCounterpartyRows(aConn)
                assertEquals(1, cpRowsA.size, "Tenant A context must see exactly 1 counterparty row")
                assertEquals(tenantA, cpRowsA.single().entityId)
                assertEquals(fixtureA.counterpartyName, cpRowsA.single().canonicalName)
                assertTrue(fixtureA.counterpartyAlias in cpRowsA.single().aliases)
                assertTrue(cpRowsA.single().externalRegJson.contains(fixtureA.counterpartyBizRegNo))
                assertFalse(cpRowsA.single().externalRegJson.contains(fixtureB.counterpartyBizRegNo))

                // Explicit adversarial filter targeting Tenant B must return 0 rows.
                assertEquals(
                    0,
                    queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_t1_counterparty WHERE entity_id = '$tenantB'"),
                    "Tenant A session must never read Tenant B counterparties even with explicit WHERE entity_id",
                )
                assertEquals(
                    0,
                    queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_statutory_events WHERE entity_id = '$tenantB'"),
                    "Tenant A session must never read Tenant B statutory events even with explicit WHERE entity_id",
                )
                assertEquals(
                    0,
                    queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_t1_legal_entity WHERE entity_id = '$tenantB'"),
                    "Tenant A session must never read Tenant B legal entity registrations",
                )

                val leRegA = queryStringList(aConn, "SELECT external_reg_ids_json::text FROM audit_ro.v_t1_legal_entity")
                assertEquals(1, leRegA.size)
                assertTrue(leRegA.single().contains(fixtureA.legalEntityBizRegNo))
                assertFalse(leRegA.single().contains(fixtureB.legalEntityBizRegNo))

                val eventIdsA = queryStringList(aConn, "SELECT event_id::text FROM audit_ro.v_statutory_events")
                assertTrue(fixtureA.statutoryEventId.toString() in eventIdsA)
                assertFalse(fixtureB.statutoryEventId.toString() in eventIdsA)
            }

            // Transaction-local scope must not persist after transaction ends (fail-closed pooled reuse).
            assertEquals(
                0,
                queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_t1_counterparty"),
                "After SET LOCAL transaction ends, pooled auditor connection must fail closed with 0 rows",
            )
            assertEquals(
                0,
                queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_statutory_events"),
                "After SET LOCAL transaction ends, pooled auditor connection must fail closed with 0 events",
            )

            // Tenant B transaction context: every audit_ro.* view returns ONLY Tenant B rows and 0 Tenant A rows.
            withScopedAuditorTx(aConn, tenantB) {
                for (viewName in discoveredViews) {
                    val observedEntities = queryStringList(aConn, "SELECT entity_id FROM audit_ro.$viewName")
                    assertTrue(
                        observedEntities.isNotEmpty(),
                        "Expected >= 1 Tenant B row in audit_ro.$viewName when app.current_entity_id='$tenantB'",
                    )
                    assertEquals(
                        setOf(tenantB),
                        observedEntities.toSet(),
                        "Cross-tenant leak in audit_ro.$viewName under Tenant B context: observed entities=$observedEntities",
                    )
                }

                val cpRowsB = queryCounterpartyRows(aConn)
                assertEquals(1, cpRowsB.size, "Tenant B context must see exactly 1 counterparty row")
                assertEquals(tenantB, cpRowsB.single().entityId)
                assertEquals(fixtureB.counterpartyName, cpRowsB.single().canonicalName)
                assertTrue(fixtureB.counterpartyAlias in cpRowsB.single().aliases)
                assertTrue(cpRowsB.single().externalRegJson.contains(fixtureB.counterpartyBizRegNo))
                assertFalse(cpRowsB.single().externalRegJson.contains(fixtureA.counterpartyBizRegNo))

                assertEquals(
                    0,
                    queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_t1_counterparty WHERE entity_id = '$tenantA'"),
                    "Tenant B session must never read Tenant A counterparties",
                )
                assertEquals(
                    0,
                    queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_statutory_events WHERE entity_id = '$tenantA'"),
                    "Tenant B session must never read Tenant A statutory events",
                )
            }

            // Session-level SET + RESET lifecycle also enforces entity scoping and fail-closed reset.
            try {
                aConn.createStatement().use { it.execute("SET app.current_entity_id = '$tenantA'") }
                val sessionEntities = queryStringList(aConn, "SELECT DISTINCT entity_id FROM audit_ro.v_t1_counterparty")
                assertEquals(listOf(tenantA), sessionEntities)
            } finally {
                aConn.createStatement().use { it.execute("RESET app.current_entity_id") }
            }
            assertEquals(
                0,
                queryInt(aConn, "SELECT COUNT(*) FROM audit_ro.v_t1_counterparty"),
                "RESET app.current_entity_id must immediately fail closed to 0 rows",
            )
        }
    }

    @Test
    fun test03SecurityBarrierBlocksCrossTenantSideChannelsAndZeroRawPiiExposure() {
        val discoveredViews = listAuditRoViews()

        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { adminConn ->
            // Every audit_ro.* view must enforce security_barrier=true so entity & PII predicates execute first.
            for (viewName in discoveredViews) {
                val options = adminConn.prepareStatement(
                    """
                    SELECT COALESCE(array_to_string(c.reloptions, ','), '')
                    FROM pg_class c
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'audit_ro' AND c.relname = ? AND c.relkind = 'v'
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, viewName)
                    ps.executeQuery().use { rs ->
                        assertTrue(rs.next(), "View audit_ro.$viewName not found in pg_class")
                        rs.getString(1)
                    }
                }
                assertTrue(
                    options.contains("security_barrier=true"),
                    "View audit_ro.$viewName must set security_barrier=true, got reloptions='$options'",
                )
            }

            // Zero raw PII or secret key columns may appear in any audit_ro.* view projection.
            val forbiddenColumns = setOf(
                "gov_id_number",
                "personal_bank_acct",
                "full_name",
                "email",
                "phone",
                "key_material_b64",
                "pii_contact_tokens",
                "pii_vault_refs",
                "session_or_ip",
            )
            val leakedCols = adminConn.prepareStatement(
                """
                SELECT table_name || '.' || column_name
                FROM information_schema.columns
                WHERE table_schema = 'audit_ro'
                """.trimIndent(),
            ).use { ps ->
                ps.executeQuery().use { rs ->
                    buildList {
                        while (rs.next()) {
                            val fqCol = rs.getString(1)
                            val colName = fqCol.substringAfter('.')
                            if (colName in forbiddenColumns) add(fqCol)
                        }
                    }
                }
            }
            assertTrue(
                leakedCols.isEmpty(),
                "ACC-005 raw PII column leak in audit_ro views: $leakedCols",
            )
        }

        auditorPool.connection.use { aConn ->
            withScopedAuditorTx(aConn, tenantA) {
                // Security-barrier pushdown side-channel check: division-by-zero on Tenant B rows must NOT trigger.
                val safeEventCount = queryInt(
                    aConn,
                    "SELECT COUNT(*) FROM audit_ro.v_statutory_events WHERE (1 / CASE WHEN entity_id = '$tenantB' OR compartment_id = 'HR_CLASS0_PII' THEN 0 ELSE 1 END) = 1",
                )
                assertEquals(1, safeEventCount, "Tenant A must see only its 1 non-HR event without evaluating side-channel against Tenant B or HR rows")

                val safeCpCount = queryInt(
                    aConn,
                    "SELECT COUNT(*) FROM audit_ro.v_t1_counterparty WHERE (1 / CASE WHEN entity_id = '$tenantB' THEN 0 ELSE 1 END) = 1",
                )
                assertEquals(1, safeCpCount, "v_t1_counterparty security_barrier must block cross-tenant side-channel pushdown")

                val safeLeCount = queryInt(
                    aConn,
                    "SELECT COUNT(*) FROM audit_ro.v_t1_legal_entity WHERE (1 / CASE WHEN entity_id = '$tenantB' THEN 0 ELSE 1 END) = 1",
                )
                assertEquals(1, safeLeCount, "v_t1_legal_entity security_barrier must block cross-tenant side-channel pushdown")

                val safeDekCount = queryInt(
                    aConn,
                    "SELECT COUNT(*) FROM audit_ro.v_active_field_key_manifest WHERE (1 / CASE WHEN entity_id = '$tenantB' OR key_token_id = '${fixtureA.hrFieldKeyToken}' THEN 0 ELSE 1 END) = 1",
                )
                assertEquals(2, safeDekCount, "Tenant A must see only its 2 non-HR active keys (1 FIELD_KEY + 1 BLOB_KEY)")

                // HR Class-0 PII rows of Tenant A must remain hidden even under Tenant A context.
                val visibleEventIds = queryStringList(aConn, "SELECT event_id::text FROM audit_ro.v_statutory_events")
                assertFalse(fixtureA.hrEventId.toString() in visibleEventIds, "Tenant A HR event must never appear in audit_ro.v_statutory_events")
                val visibleActIds = queryStringList(aConn, "SELECT act_id::text FROM audit_ro.v_t3_sealed_acts")
                assertFalse(fixtureA.hrActId.toString() in visibleActIds, "Tenant A HR act must never appear in audit_ro.v_t3_sealed_acts")
                val visibleKeys = queryStringList(aConn, "SELECT key_token_id FROM audit_ro.v_active_field_key_manifest")
                assertFalse(fixtureA.hrFieldKeyToken in visibleKeys, "Tenant A HR DEK must never appear in audit_ro.v_active_field_key_manifest")
                assertFalse(fixtureB.activeFieldKeyToken in visibleKeys, "Tenant B DEK must never appear under Tenant A context")

                // Direct reads to pii_vault and base tables remain blocked even when entity context is set.
                for (blockedTarget in listOf(
                    "pii_vault.person_pii",
                    "pii_vault.dek",
                    "public.event",
                    "public.t1_counterparty",
                    "t3.sealed_act",
                )) {
                    val ex = assertFailsWith<SQLException>("Expected 42501 on direct SELECT $blockedTarget") {
                        aConn.createStatement().use { it.executeQuery("SELECT * FROM $blockedTarget LIMIT 1") }
                    }
                    assertEquals("42501", ex.sqlState, "Expected 42501 on $blockedTarget, got ${ex.sqlState}")
                }
            }
        }
    }

    @Test
    fun test04AuditorAndPackReaderHaveZeroWriteDeleteGrantsAndFailClosedOnMutations() {
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { adminConn ->
            // Role hardening check: neither l0_auditor_readonly nor l0_pack_reader may bypass RLS or hold superuser.
            for (roleName in listOf("l0_auditor_readonly", "l0_pack_reader")) {
                adminConn.prepareStatement(
                    "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = ?",
                ).use { ps ->
                    ps.setString(1, roleName)
                    ps.executeQuery().use { rs ->
                        assertTrue(rs.next(), "Role $roleName must exist")
                        assertFalse(rs.getBoolean("rolsuper"), "$roleName must not be superuser")
                        assertFalse(rs.getBoolean("rolbypassrls"), "$roleName must have NOBYPASSRLS")
                    }
                }
            }

            // Confirm l0_auditor_readonly has default_transaction_read_only=on at role level.
            val auditorConfig = adminConn.prepareStatement(
                "SELECT COALESCE(array_to_string(rolconfig, ','), '') FROM pg_roles WHERE rolname = 'l0_auditor_readonly'",
            ).use { ps ->
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    rs.getString(1)
                }
            }
            assertTrue(
                auditorConfig.contains("default_transaction_read_only=on"),
                "l0_auditor_readonly must enforce default_transaction_read_only=on, got '$auditorConfig'",
            )

            // Catalog privilege audit: ZERO INSERT/UPDATE/DELETE/TRUNCATE grants for l0_auditor_readonly or l0_pack_reader.
            val writeGrants = adminConn.prepareStatement(
                """
                SELECT r.role_name || ':' || n.nspname || '.' || c.relname || ':' || p.priv
                FROM (VALUES ('l0_auditor_readonly'), ('l0_pack_reader')) AS r(role_name)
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
            assertTrue(
                writeGrants.isEmpty(),
                "ACC-005 forbidden write/delete grants detected for read-only roles: $writeGrants",
            )
        }

        // Live write/delete/DDL failure probes for l0_auditor_readonly under authorized entity context.
        auditorPool.connection.use { aConn ->
            val auditorMutations = listOf(
                "DELETE FROM audit_ro.v_statutory_events",
                "DELETE FROM audit_ro.v_t1_counterparty",
                "UPDATE audit_ro.v_t1_counterparty SET canonical_name = 'TAMPERED'",
                "INSERT INTO audit_ro.v_t1_counterparty (row_id, party_id, entity_id, canonical_name, valid_from_seq) VALUES (gen_random_uuid(), 'X', '$tenantA', 'ROGUE', 1)",
                "DELETE FROM public.t1_counterparty",
                "UPDATE public.event SET status = 'TAMPERED'",
                "DELETE FROM pii_vault.person_pii",
                "TRUNCATE public.ledger_leg",
                "DROP VIEW audit_ro.v_t1_counterparty",
                "CREATE TABLE audit_ro.rogue_probe(id int)",
            )
            for (sql in auditorMutations) {
                withScopedAuditorTx(aConn, tenantA) {
                    val ex = assertFailsWith<SQLException>("Expected l0_auditor_readonly mutation blocked: $sql") {
                        aConn.createStatement().use { it.execute(sql) }
                    }
                    assertTrue(
                        ex.sqlState in setOf("42501", "25006", "55000", "0A000"),
                        "Expected fail-closed privilege/read-only SQLSTATE on '$sql', got ${ex.sqlState}: ${ex.message}",
                    )
                }
            }
        }

        // Live write/delete and cross-schema read probes for l0_pack_reader.
        packReaderPool.connection.use { rConn ->
            val packReaderBlockedSql = listOf(
                "DELETE FROM public.record_head",
                "UPDATE public.record_head SET status = 'TAMPERED'",
                "INSERT INTO public.record_head (entity_id, record_type, record_id, head_event_id, head_attributed_period, version_no, status, compartment_id, content_sha256, updated_at_seq) VALUES ('$tenantA', 'x', gen_random_uuid(), gen_random_uuid(), '$periodId', 1, 'POSTED', 'FINANCE', 'sha256:0', 1)",
                "DELETE FROM public.balance_current",
                "TRUNCATE public.record_link",
                "DELETE FROM pii_vault.person_pii",
                "SELECT * FROM pii_vault.person_pii LIMIT 1",
                "SELECT * FROM t3.sealed_act LIMIT 1",
                "SELECT * FROM audit_ro.v_statutory_events LIMIT 1",
                "SELECT * FROM audit_ro.v_t1_counterparty LIMIT 1",
            )
            for (sql in packReaderBlockedSql) {
                val ex = assertFailsWith<SQLException>("Expected l0_pack_reader SQL blocked: $sql") {
                    rConn.createStatement().use { it.execute(sql) }
                }
                assertEquals(
                    "42501",
                    ex.sqlState,
                    "Expected 42501 permission denied for l0_pack_reader on '$sql', got ${ex.sqlState}: ${ex.message}",
                )
            }
        }
    }

    private data class CounterpartyRow(
        val entityId: String,
        val partyId: String,
        val canonicalName: String,
        val aliases: List<String>,
        val externalRegJson: String,
    )

    private fun queryCounterpartyRows(conn: Connection): List<CounterpartyRow> {
        val sql = """
            SELECT entity_id, party_id, canonical_name, alias_names, external_reg_ids_json::text
            FROM audit_ro.v_t1_counterparty
            ORDER BY entity_id ASC, party_id ASC
        """.trimIndent()
        return conn.prepareStatement(sql).use { ps ->
            ps.executeQuery().use { rs ->
                buildList {
                    while (rs.next()) {
                        val arr = rs.getArray(4)?.array as? Array<*>
                        val aliases = arr?.map { it.toString() } ?: emptyList()
                        add(
                            CounterpartyRow(
                                entityId = rs.getString(1),
                                partyId = rs.getString(2),
                                canonicalName = rs.getString(3),
                                aliases = aliases,
                                externalRegJson = rs.getString(5),
                            ),
                        )
                    }
                }
            }
        }
    }

    private fun listAuditRoViews(): Set<String> =
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { adminConn ->
            adminConn.prepareStatement(
                """
                SELECT table_name
                FROM information_schema.views
                WHERE table_schema = 'audit_ro'
                ORDER BY table_name ASC
                """.trimIndent(),
            ).use { ps ->
                ps.executeQuery().use { rs ->
                    linkedSetOf<String>().apply {
                        while (rs.next()) add(rs.getString(1))
                    }
                }
            }
        }

    private fun withScopedAuditorTx(conn: Connection, entityIdValue: String, block: () -> Unit) {
        val prevAutoCommit = conn.autoCommit
        conn.autoCommit = false
        try {
            val escaped = entityIdValue.replace("'", "''")
            conn.createStatement().use { st ->
                st.execute("SET LOCAL app.current_entity_id = '$escaped'")
            }
            block()
        } finally {
            conn.rollback()
            conn.autoCommit = prevAutoCommit
        }
    }

    private fun queryInt(conn: Connection, sql: String): Int =
        conn.createStatement().use { st ->
            st.executeQuery(sql).use { rs ->
                assertTrue(rs.next())
                rs.getInt(1)
            }
        }

    private fun queryStringList(conn: Connection, sql: String): List<String> =
        conn.createStatement().use { st ->
            st.executeQuery(sql).use { rs ->
                buildList {
                    while (rs.next()) add(rs.getString(1))
                }
            }
        }

    private fun seedCompleteTenant(
        conn: Connection,
        entityId: String,
        counterpartyPartyId: String,
        counterpartyName: String,
        counterpartyAlias: String,
        counterpartyBizRegNo: String,
        legalEntityBizRegNo: String,
        rawPersonFullName: String,
        rawPersonGovId: String,
        rawPersonBankAcct: String,
    ): TenantFixtureIds {
        val ts = Timestamp.from(Instant.parse("2025-06-15T09:00:00Z"))
        val occurredOn = LocalDate.of(2025, 6, 15)
        val actorJson = """{"actor_kind":"SYSTEM_NOTARY","actor_id":"system:notary"}"""
        val taintJson = """{"origin":"INTERNAL_TRUSTED","verified":true,"fence_tags":[],"overlay_ids":[]}"""
        val sha = CanonicalJson.sha256Tagged("acc005:$entityId")
        val zkLeaf = ByteArray(32) { idx -> ((idx + entityId.hashCode()) and 0xFF).toByte() }

        // Chain heads: statutory default + HR Class-0 PII canary
        for (chainId in listOf("default", "hr_class0_pii")) {
            conn.prepareStatement(
                "INSERT INTO t3.entity_chain_head (entity_id, chain_id, last_recorded_seq, last_t3_seq, last_recorded_at, last_entry_sha256) VALUES (?, ?, 1, 1, ?, ?)",
            ).use { ps ->
                ps.setString(1, entityId)
                ps.setString(2, chainId)
                ps.setTimestamp(3, ts)
                ps.setString(4, sha)
                ps.executeUpdate()
            }
        }

        // Statutory sealed act + HR sealed act
        val statutoryActId = UUID.randomUUID()
        val hrActId = UUID.randomUUID()
        insertSealedAct(conn, statutoryActId, entityId, "default", 1L, 1L, sha, actorJson, ts)
        insertSealedAct(conn, hrActId, entityId, "hr_class0_pii", 1L, 1L, sha, actorJson, ts)

        // Statutory event + HR Class-0 PII event
        val statutoryEventId = UUID.randomUUID()
        val hrEventId = UUID.randomUUID()
        insertEvent(
            conn = conn,
            eventId = statutoryEventId,
            entityId = entityId,
            chainId = "default",
            recordedSeq = 1L,
            occurredOn = occurredOn,
            periodId = periodId,
            compartmentId = "FINANCE",
            fenceTags = emptyArray(),
            recordType = "ap.inventory_purchase",
            sha = sha,
            zkLeaf = zkLeaf,
            actorJson = actorJson,
            taintJson = taintJson,
            authorityActId = statutoryActId,
            ts = ts,
        )
        insertEvent(
            conn = conn,
            eventId = hrEventId,
            entityId = entityId,
            chainId = "hr_class0_pii",
            recordedSeq = 1L,
            occurredOn = occurredOn,
            periodId = periodId,
            compartmentId = "HR_CLASS0_PII",
            fenceTags = arrayOf("CLASS0_HR_PII"),
            recordType = "hr.employee_confidential",
            sha = sha,
            zkLeaf = zkLeaf,
            actorJson = actorJson,
            taintJson = taintJson,
            authorityActId = hrActId,
            ts = ts,
        )

        // Ledger legs (2 balanced statutory legs) + settlement allocation + lot genealogy + record link
        val debitLegId = UUID.randomUUID()
        val creditLegId = UUID.randomUUID()
        insertLedgerLeg(conn, debitLegId, entityId, statutoryEventId, statutoryActId, "1140", 1_000_000L, counterpartyPartyId, occurredOn, zkLeaf)
        insertLedgerLeg(conn, creditLegId, entityId, statutoryEventId, statutoryActId, "2510", -1_000_000L, counterpartyPartyId, occurredOn, zkLeaf)

        conn.prepareStatement(
            """
            INSERT INTO public.lot_genealogy
              (edge_id, entity_id, recorded_seq, occurred_on, attributed_period, event_id,
               consumed_item_id, consumed_lot_id, produced_item_id, produced_lot_id, consumed_qty, produced_qty)
            VALUES (?,?,1,?,?,?,'SKU_RAW','LOT_R1','SKU_FIN','LOT_F1',10,5)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setString(2, entityId)
            ps.setObject(3, occurredOn)
            ps.setString(4, periodId)
            ps.setObject(5, statutoryEventId)
            ps.executeUpdate()
        }

        conn.prepareStatement(
            """
            INSERT INTO public.leg_settlement_alloc
              (alloc_id, entity_id, recorded_seq, occurred_on, attributed_period, event_id,
               settling_leg_period, settling_leg_id, settled_leg_period, settled_leg_id,
               unit_code, allocated_txn_amount, allocated_functional_amount, authority_act_id)
            VALUES (?,?,1,?,?,?,?,?,?,?,'KRW',1000000,1000000,?)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setString(2, entityId)
            ps.setObject(3, occurredOn)
            ps.setString(4, periodId)
            ps.setObject(5, statutoryEventId)
            ps.setString(6, periodId)
            ps.setObject(7, creditLegId)
            ps.setString(8, periodId)
            ps.setObject(9, debitLegId)
            ps.setObject(10, statutoryActId)
            ps.executeUpdate()
        }

        conn.prepareStatement(
            """
            INSERT INTO public.record_link
              (link_id, entity_id, recorded_seq, occurred_on, attributed_period, event_id,
               from_record_type, from_record_id, to_record_type, to_record_id, link_kind, compartment_id, authority_act_id)
            VALUES (?,?,1,?,?,?,'ap.inventory_purchase',?,'po.order',?,'SUPPORTS','FINANCE',?)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setString(2, entityId)
            ps.setObject(3, occurredOn)
            ps.setString(4, periodId)
            ps.setObject(5, statutoryEventId)
            ps.setObject(6, statutoryEventId)
            ps.setObject(7, UUID.randomUUID())
            ps.setObject(8, statutoryActId)
            ps.executeUpdate()
        }

        // Key ownership + active wrapped DEKs (statutory FIELD_KEY, statutory BLOB_KEY, HR FIELD_KEY)
        val activeFieldKeyToken = "fkey_${entityId.lowercase()}_stat"
        val activeBlobKeyToken = "bkey_${entityId.lowercase()}_stat"
        val hrFieldKeyToken = "fkey_${entityId.lowercase()}_hr"

        insertKeyOwnershipAndDek(conn, entityId, activeFieldKeyToken, "FIELD_KEY", statutoryEventId, "memo", ts)
        insertKeyOwnershipAndDek(conn, entityId, activeBlobKeyToken, "BLOB_KEY", null, null, ts)
        insertKeyOwnershipAndDek(conn, entityId, hrFieldKeyToken, "FIELD_KEY", hrEventId, "hr_note", ts)

        // Statutory evidence object bound to activeBlobKeyToken
        conn.prepareStatement(
            """
            INSERT INTO public.evidence_object
              (evidence_id, entity_id, recorded_seq, compartment_id, linked_event_id, source_channel,
               plaintext_sha256, ciphertext_sha256, storage_uri, origin_taint, encryption_key_token_id, authority_act_id)
            VALUES (?,?,1,'FINANCE',?,'TAX_FEED',?,?,'s3://synthetic-worm/voucher.xml','EXTERNAL_ORACLE_VERIFIED',?,?)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setString(2, entityId)
            ps.setObject(3, statutoryEventId)
            ps.setString(4, sha)
            ps.setString(5, sha)
            ps.setString(6, activeBlobKeyToken)
            ps.setObject(7, statutoryActId)
            ps.executeUpdate()
        }

        // T1 & B3a master/policy tables
        conn.prepareStatement(
            """
            INSERT INTO public.t1_legal_entity
              (row_id, entity_id, external_reg_ids_json, required_packs, attributes_json, valid_from_seq)
            VALUES (?,?,?::jsonb,ARRAY['kr_statutory.v1'],?::jsonb,1)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setString(2, entityId)
            ps.setString(3, CanonicalJson.serialize(mapOf("biz_reg_no" to legalEntityBizRegNo)))
            ps.setString(4, CanonicalJson.serialize(mapOf("entity_label" to entityId)))
            ps.executeUpdate()
        }

        conn.prepareStatement(
            """
            INSERT INTO public.t1_counterparty
              (row_id, party_id, entity_id, external_reg_ids_json, canonical_name, alias_names, party_roles,
               bank_master_ref, attributes_json, pii_contact_tokens, valid_from_seq)
            VALUES (?,?,?,?::jsonb,?,ARRAY[?],ARRAY['VENDOR'],?,?::jsonb,ARRAY['pii_hidden_contact'],1)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setString(2, counterpartyPartyId)
            ps.setString(3, entityId)
            ps.setString(4, CanonicalJson.serialize(mapOf("biz_reg_no" to counterpartyBizRegNo)))
            ps.setString(5, counterpartyName)
            ps.setString(6, counterpartyAlias)
            ps.setString(7, "BANK-REF-$counterpartyPartyId")
            ps.setString(8, CanonicalJson.serialize(mapOf("is_related_party" to false)))
            ps.executeUpdate()
        }

        conn.prepareStatement(
            """
            INSERT INTO public.t1_item (row_id, item_id, entity_id, sku_code, valid_from_seq)
            VALUES (?,?,?,'SKU-001',1)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setString(2, "ITEM_${entityId.takeLast(6)}")
            ps.setString(3, entityId)
            ps.executeUpdate()
        }

        conn.prepareStatement(
            """
            INSERT INTO public.t1_book (row_id, entity_id, book_id, book_kind, currency_code, valid_from_seq)
            VALUES (?,?,'STATUTORY','STATUTORY','KRW',1)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setString(2, entityId)
            ps.executeUpdate()
        }

        conn.prepareStatement(
            """
            INSERT INTO public.period (row_id, entity_id, book_id, period_id, start_on, end_on, state, valid_from_seq)
            VALUES (?,?,'STATUTORY',?,?,?,'OPEN',1)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setString(2, entityId)
            ps.setString(3, periodId)
            ps.setObject(4, LocalDate.of(2025, 6, 1))
            ps.setObject(5, LocalDate.of(2025, 6, 30))
            ps.executeUpdate()
        }

        conn.prepareStatement(
            """
            INSERT INTO public.t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, status, valid_from_seq)
            VALUES (?,'SEAT_CFO',?,'CFO','INDIVIDUAL_SEAT',ARRAY['FINANCE'],'ACTIVE',1)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setString(2, entityId)
            ps.executeUpdate()
        }

        conn.prepareStatement(
            """
            INSERT INTO public.t1_seat_holding
              (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, valid_from_seq)
            VALUES (?,'HOLD_CFO',?,'SEAT_CFO','pers_cfo','pkey_cfo',1)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setString(2, entityId)
            ps.executeUpdate()
        }

        conn.prepareStatement(
            """
            INSERT INTO public.t1_entity_pack_pin
              (row_id, entity_id, pack_id, pack_semver, manifest_sha256, status, valid_from_seq)
            VALUES (?,?,'kr_statutory.v1','1.0.0',?,'ACTIVE',1)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setString(2, entityId)
            ps.setString(3, sha)
            ps.executeUpdate()
        }

        conn.prepareStatement(
            """
            INSERT INTO public.b3a_policy_rule
              (row_id, rule_id, entity_id, tier, lifecycle_state, compartment_ids, predicate_json, effect_json, valid_from_seq)
            VALUES (?,'RULE_FIN_01',?,'TIER_1_LAW','ACTIVE',ARRAY['FINANCE'],'{}'::jsonb,'{}'::jsonb,1)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setString(2, entityId)
            ps.executeUpdate()
        }

        conn.prepareStatement(
            """
            INSERT INTO public.b3a_authority_matrix
              (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, valid_from_seq)
            VALUES (?,?,'SEAT_CFO','kr_statutory.v1','ap.inventory_purchase',500000000,1)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setString(2, entityId)
            ps.executeUpdate()
        }

        // PII vault rows: raw person PII (non-HR & HR), attested deletion certificate, legal hold, read access log
        val piiTokenContact = "pii_${entityId.lowercase()}_contact"
        val piiTokenHr = "pii_${entityId.lowercase()}_hr_emp"
        conn.prepareStatement(
            """
            INSERT INTO pii_vault.person_pii
              (pii_token_id, entity_id, subject_kind, full_name, gov_id_number, phone, personal_bank_acct, created_at_utc)
            VALUES (?,?,'VENDOR_CONTACT',?,?,?,?,?)
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, piiTokenContact)
            ps.setString(2, entityId)
            ps.setString(3, rawPersonFullName)
            ps.setString(4, rawPersonGovId)
            ps.setString(5, "010-1234-5678")
            ps.setString(6, rawPersonBankAcct)
            ps.setTimestamp(7, ts)
            ps.executeUpdate()
        }
        conn.prepareStatement(
            """
            INSERT INTO pii_vault.person_pii
              (pii_token_id, entity_id, subject_kind, full_name, gov_id_number, phone, personal_bank_acct, created_at_utc)
            VALUES (?,?,'HR_EMPLOYEE',?,?,?,?,?)
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, piiTokenHr)
            ps.setString(2, entityId)
            ps.setString(3, "$rawPersonFullName HR")
            ps.setString(4, rawPersonGovId)
            ps.setString(5, "010-9999-0000")
            ps.setString(6, rawPersonBankAcct)
            ps.setTimestamp(7, ts)
            ps.executeUpdate()
        }

        conn.prepareStatement(
            """
            INSERT INTO pii_vault.deletion_certificate
              (cert_id, entity_id, target_kind, token_id, deleted_at_utc, legal_basis, deleted_by_actor, authority_act_id)
            VALUES (?,?,'FIELD_KEY',?,?,'PIPA_21_RETENTION_EXPIRED','human:cfo',?)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setString(2, entityId)
            ps.setString(3, "fkey_shredded_${entityId.lowercase()}")
            ps.setTimestamp(4, ts)
            ps.setObject(5, statutoryActId)
            ps.executeUpdate()
        }

        conn.prepareStatement(
            """
            INSERT INTO pii_vault.legal_hold
              (hold_id, entity_id, target_kind, target_id, reason_code, active, created_at_utc)
            VALUES (?,?,'EVENT',?,'NTS_AUDIT_HOLD',TRUE,?)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setString(2, entityId)
            ps.setString(3, statutoryEventId.toString())
            ps.setTimestamp(4, ts)
            ps.executeUpdate()
        }

        conn.prepareStatement(
            """
            INSERT INTO pii_vault.read_access_log
              (log_id, entity_id, sealed_hour_bucket, actor_ref_json, target_kind, access_action, accessed_at_utc, entry_sha256)
            VALUES (?,?,'2025-06-15T09',?::jsonb,'PERSON_PII','VIEW',?,?)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setString(2, entityId)
            ps.setString(3, actorJson)
            ps.setTimestamp(4, ts)
            ps.setString(5, sha)
            ps.executeUpdate()
        }

        return TenantFixtureIds(
            entityId = entityId,
            statutoryActId = statutoryActId,
            statutoryEventId = statutoryEventId,
            hrActId = hrActId,
            hrEventId = hrEventId,
            counterpartyPartyId = counterpartyPartyId,
            counterpartyName = counterpartyName,
            counterpartyAlias = counterpartyAlias,
            counterpartyBizRegNo = counterpartyBizRegNo,
            legalEntityBizRegNo = legalEntityBizRegNo,
            activeFieldKeyToken = activeFieldKeyToken,
            activeBlobKeyToken = activeBlobKeyToken,
            hrFieldKeyToken = hrFieldKeyToken,
            rawPersonFullName = rawPersonFullName,
            rawPersonGovId = rawPersonGovId,
            rawPersonBankAcct = rawPersonBankAcct,
        )
    }

    private fun insertSealedAct(
        conn: Connection,
        actId: UUID,
        entityId: String,
        chainId: String,
        t3Seq: Long,
        recordedSeq: Long,
        sha: String,
        actorJson: String,
        ts: Timestamp,
    ) {
        conn.prepareStatement(
            """
            INSERT INTO t3.sealed_act
              (act_id, core_schema_version, entity_id, chain_id, bundle_id, bundle_sha256, timeline_epoch,
               t3_seq, recorded_seq, act_kind, outcome, ui_lane_label, authority_basis, actor_ref_json,
               model_origin, model_snapshot_id, network_state, sig_alg, act_payload_sha256,
               prev_entry_sha256, entry_sha256, recorded_at_utc)
            VALUES (?,5,?,?,?, ?,1,?,?,'COMMIT:TEST','COMMITTED','DIRECT','DIRECT_COMMIT',?::jsonb,
                    'NONE','NONE','ROOM1_ZERO_EGRESS',?,?,?,?,?)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, actId)
            ps.setString(2, entityId)
            ps.setString(3, chainId)
            ps.setObject(4, UUID.randomUUID())
            ps.setString(5, sha)
            ps.setLong(6, t3Seq)
            ps.setLong(7, recordedSeq)
            ps.setString(8, actorJson)
            ps.setString(9, CpaVerifierModule.HARDENED_SIG_ALG)
            ps.setString(10, sha)
            ps.setString(11, Sw01CanonicalHash.GENESIS_HASH)
            ps.setString(12, sha)
            ps.setTimestamp(13, ts)
            ps.executeUpdate()
        }
    }

    private fun insertEvent(
        conn: Connection,
        eventId: UUID,
        entityId: String,
        chainId: String,
        recordedSeq: Long,
        occurredOn: LocalDate,
        periodId: String,
        compartmentId: String,
        fenceTags: Array<String>,
        recordType: String,
        sha: String,
        zkLeaf: ByteArray,
        actorJson: String,
        taintJson: String,
        authorityActId: UUID,
        ts: Timestamp,
    ) {
        conn.prepareStatement(
            """
            INSERT INTO public.event
              (event_id, core_schema_version, entity_id, chain_id, recorded_seq, recorded_at, occurred_on,
               attributed_period, book_id, pack_id, pack_semver, payload_schema_version, record_type,
               record_id, version_no, status, authority_mode, compartment_id, security_fence_tags,
               payload_json, text_envelopes_json, content_sha256, zk_leaf_sha256, actor_ref,
               taint_envelope, authority_act_id)
            VALUES (?,5,?,?,?, ?,?,?,'STATUTORY','kr_statutory.v1','1.0.0',1,?,?,1,'POSTED','NATIVE',?,?,
                    '{}'::jsonb,'{}'::jsonb,?,?,?::jsonb,?::jsonb,?)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, eventId)
            ps.setString(2, entityId)
            ps.setString(3, chainId)
            ps.setLong(4, recordedSeq)
            ps.setTimestamp(5, ts)
            ps.setObject(6, occurredOn)
            ps.setString(7, periodId)
            ps.setString(8, recordType)
            ps.setObject(9, UUID.randomUUID())
            ps.setString(10, compartmentId)
            ps.setArray(11, conn.createArrayOf("text", fenceTags))
            ps.setString(12, sha)
            ps.setBytes(13, zkLeaf)
            ps.setString(14, actorJson)
            ps.setString(15, taintJson)
            ps.setObject(16, authorityActId)
            ps.executeUpdate()
        }
    }

    private fun insertLedgerLeg(
        conn: Connection,
        legId: UUID,
        entityId: String,
        eventId: UUID,
        actId: UUID,
        accountId: String,
        amountKrw: Long,
        partyId: String,
        occurredOn: LocalDate,
        zkLeaf: ByteArray,
    ) {
        conn.prepareStatement(
            """
            INSERT INTO public.ledger_leg
              (leg_id, entity_id, recorded_seq, occurred_on, attributed_period, book_id, event_id,
               compartment_id, resource_class, account_or_bin_id, stock_status, unit_code, unit_scale,
               functional_currency, txn_amount, functional_amount, party_id, zk_leaf_sha256, authority_act_id)
            VALUES (?,?,1,?,?,'STATUTORY',?,'FINANCE','CURRENCY',?,'N_A','KRW',0,'KRW',?,?,?,?,?)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, legId)
            ps.setString(2, entityId)
            ps.setObject(3, occurredOn)
            ps.setString(4, periodId)
            ps.setObject(5, eventId)
            ps.setString(6, accountId)
            ps.setLong(7, amountKrw)
            ps.setLong(8, amountKrw)
            ps.setString(9, partyId)
            ps.setBytes(10, zkLeaf)
            ps.setObject(11, actId)
            ps.executeUpdate()
        }
    }

    private fun insertKeyOwnershipAndDek(
        conn: Connection,
        entityId: String,
        keyTokenId: String,
        keyKind: String,
        targetId: UUID?,
        slotName: String?,
        ts: Timestamp,
    ) {
        conn.prepareStatement(
            "INSERT INTO pii_vault.key_ownership (entity_id, key_token_id, key_kind, created_at_utc) VALUES (?,?,?,?)",
        ).use { ps ->
            ps.setString(1, entityId)
            ps.setString(2, keyTokenId)
            ps.setString(3, keyKind)
            ps.setTimestamp(4, ts)
            ps.executeUpdate()
        }
        conn.prepareStatement(
            """
            INSERT INTO pii_vault.dek
              (key_token_id, entity_id, key_kind, target_id, slot_name, key_material_b64,
               kek_id, wrap_alg, backup_wrap_epoch_id, wrapped_by_epoch_key_b64, vault_state, created_at_utc)
            VALUES (?,?,?,?,?,'U1lOVEhfS0VZX01BVEVSSUFM','kms:seoul-test','AES-256-GCM','epoch_wrap_1','U1lOVEhfV1JBUFBFRF9ERUs=','ACTIVE',?)
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, keyTokenId)
            ps.setString(2, entityId)
            ps.setString(3, keyKind)
            if (targetId != null) ps.setObject(4, targetId) else ps.setNull(4, java.sql.Types.OTHER)
            if (slotName != null) ps.setString(5, slotName) else ps.setNull(5, java.sql.Types.VARCHAR)
            ps.setTimestamp(6, ts)
            ps.executeUpdate()
        }
    }
}
