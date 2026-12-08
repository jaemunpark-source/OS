package kr.ai.os.onboarding

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.sql.Connection
import java.sql.Date
import java.sql.DriverManager
import java.sql.SQLException
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * 1-Day Phase-2 Stored-Shape DB Probe (`G9`) — strictly read-only against live PG18 `schema_v52.sql`.
 * Zero `core-layer0/` schema edits, zero Phase-2 feature code in core; every dry-run probe runs inside an explicit
 * rolled-back transaction (`ROLLBACK`) and verifies exact column, FK, partition, and `CHECK` compatibility for:
 *   1. `HR-03` Payroll (`pii_vault.person_pii`, `public.ledger_leg`, `public.event`)
 *   2. `TX-07` Consolidation (`public.ledger_leg` & `public.event` `cross_entity_corr_id`, `counterparty_entity_id`)
 *   3. `R2-02` FTA Origin `RVC` (`public.lot_genealogy` `consumed_*`, `produced_*`, `qty_ratio`, `spec_or_recipe_event_id`,
 *      `import_declaration_ref`, `export_declaration_ref`)
 *   4. `Turn-7`/`N5` Tiny Day-1 Single-Firm Bilateral Protocol Envelope (`public.event` + `public.evidence_object`
 *      `source_channel IN ('INTER_ENTITY_ATTEST', 'ESIGN_BILATERAL')`).
 */
class Phase2StoredShapeProbeTest {
    private lateinit var baseCfg: PgConfig
    private lateinit var cfg: PgConfig
    private lateinit var writerPool: HikariDataSource

    private val probeDbName = "os_g9_phase2_shape_probe_test"
    private val probePeriod = "2026-11"
    private val probeDate = LocalDate.of(2026, 11, 20)
    private val probeNow = Instant.parse("2026-11-20T09:00:00Z")
    private val zeroHash32 = ByteArray(32) { 0x1A }

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        cfg = baseCfg.copy(database = probeDbName)
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("DROP DATABASE IF EXISTS $probeDbName WITH (FORCE)")
                st.execute("CREATE DATABASE $probeDbName")
            }
        }
        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfg, listOf(PeriodId(probePeriod)))
        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "g9-probe-writer", maxPoolSize = 2)
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::writerPool.isInitialized) writerPool.close()
        if (::baseCfg.isInitialized) {
            runCatching {
                DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { st ->
                        st.execute("DROP DATABASE IF EXISTS $probeDbName WITH (FORCE)")
                    }
                }
            }
        }
    }

    private fun readColumnTypes(conn: Connection, schema: String, table: String): Map<String, String> {
        val out = linkedMapOf<String, String>()
        conn.prepareStatement(
            """
            SELECT column_name, data_type
            FROM information_schema.columns
            WHERE table_schema = ? AND table_name = ?
            ORDER BY ordinal_position
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, schema)
            ps.setString(2, table)
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    out[rs.getString("column_name")] = rs.getString("data_type")
                }
            }
        }
        return out
    }

    private fun seedRolledBackSealedAct(conn: Connection, entityId: String, seq: Long): UUID {
        val actId = UUID.randomUUID()
        val bundleId = UUID.randomUUID()
        conn.prepareStatement(
            """
            INSERT INTO t3.sealed_act (
                act_id, entity_id, chain_id, bundle_id, bundle_sha256,
                t3_seq, recorded_seq, act_kind, outcome, actor_ref_json,
                model_origin, network_state, act_payload_sha256, prev_entry_sha256,
                entry_sha256, recorded_at_utc
            ) VALUES (
                ?, ?, 'default', ?, 'sha256:bundle',
                ?, ?, 'PROBE:PHASE2_SHAPE', 'COMMITTED', '{"actor_kind":"HUMAN","actor_id":"human:probe"}'::jsonb,
                'NONE', 'ROOM1_ZERO_EGRESS', 'sha256:payload', 'sha256:prev',
                'sha256:entry', ?
            )
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, actId)
            ps.setString(2, entityId)
            ps.setObject(3, bundleId)
            ps.setLong(4, seq)
            ps.setLong(5, seq)
            ps.setTimestamp(6, Timestamp.from(probeNow))
            ps.executeUpdate()
        }
        return actId
    }

    private fun insertRolledBackEvent(
        conn: Connection,
        entityId: String,
        actId: UUID,
        seq: Long,
        recordType: String,
        crossEntityCorrId: UUID? = null,
        counterpartyEntityId: String? = null,
        taintEnvelopeJson: String = """{"origin":"INTERNAL_TRUSTED","verified":true,"fence_tags":[],"overlay_ids":[]}""",
        payloadJson: String = """{"probe":true}""",
    ): UUID {
        val eventId = UUID.randomUUID()
        val recordId = UUID.randomUUID()
        conn.prepareStatement(
            """
            INSERT INTO public.event (
                event_id, entity_id, recorded_seq, recorded_at, occurred_on, attributed_period,
                book_id, pack_id, record_type, record_id, version_no, status, compartment_id,
                cross_entity_corr_id, counterparty_entity_id,
                payload_json, content_sha256, zk_leaf_sha256, actor_ref, taint_envelope, authority_act_id
            ) VALUES (
                ?, ?, ?, ?, ?, ?,
                'STATUTORY', 'vendor.probe.v1', ?, ?, 1, 'POSTED', 'FINANCE',
                ?, ?,
                ?::jsonb, 'sha256:content', ?, '{"actor_kind":"HUMAN","actor_id":"human:probe"}'::jsonb,
                ?::jsonb, ?
            )
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, eventId)
            ps.setString(2, entityId)
            ps.setLong(3, seq)
            ps.setTimestamp(4, Timestamp.from(probeNow))
            ps.setDate(5, Date.valueOf(probeDate))
            ps.setString(6, probePeriod)
            ps.setString(7, recordType)
            ps.setObject(8, recordId)
            if (crossEntityCorrId != null) ps.setObject(9, crossEntityCorrId) else ps.setNull(9, java.sql.Types.OTHER)
            ps.setString(10, counterpartyEntityId)
            ps.setString(11, payloadJson)
            ps.setBytes(12, zeroHash32)
            ps.setString(13, taintEnvelopeJson)
            ps.setObject(14, actId)
            ps.executeUpdate()
        }
        return eventId
    }

    private fun insertRolledBackCurrencyLeg(
        conn: Connection,
        entityId: String,
        eventId: UUID,
        actId: UUID,
        seq: Long,
        accountId: String,
        amountKrw: Long,
        partyId: String? = null,
        crossEntityCorrId: UUID? = null,
        counterpartyEntityId: String? = null,
    ) {
        conn.prepareStatement(
            """
            INSERT INTO public.ledger_leg (
                leg_id, entity_id, recorded_seq, occurred_on, attributed_period,
                book_id, event_id, compartment_id, resource_class, account_or_bin_id,
                stock_status, unit_code, unit_scale, functional_currency,
                txn_amount, functional_amount, party_id,
                cross_entity_corr_id, counterparty_entity_id, zk_leaf_sha256, authority_act_id
            ) VALUES (
                ?, ?, ?, ?, ?,
                'STATUTORY', ?, 'FINANCE', 'CURRENCY', ?,
                'N_A', 'KRW', 0, 'KRW',
                ?, ?, ?,
                ?, ?, ?, ?
            )
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setString(2, entityId)
            ps.setLong(3, seq)
            ps.setDate(4, Date.valueOf(probeDate))
            ps.setString(5, probePeriod)
            ps.setObject(6, eventId)
            ps.setString(7, accountId)
            ps.setLong(8, amountKrw)
            ps.setLong(9, amountKrw)
            ps.setString(10, partyId)
            if (crossEntityCorrId != null) ps.setObject(11, crossEntityCorrId) else ps.setNull(11, java.sql.Types.OTHER)
            ps.setString(12, counterpartyEntityId)
            ps.setBytes(13, zeroHash32)
            ps.setObject(14, actId)
            ps.executeUpdate()
        }
    }

    // =========================================================================
    // PROBE 1: HR-03 Payroll (pii_vault.person_pii, public.ledger_leg, public.event)
    // =========================================================================

    @Test
    fun test01ProbeHr03PayrollStoredShapeCompatibility() {
        assertEquals(41, DatabasePool.countBaseTables(writerPool).values.sum())
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val piiCols = readColumnTypes(conn, "pii_vault", "person_pii")
                assertEquals("text", piiCols["pii_token_id"])
                assertEquals("text", piiCols["subject_kind"])
                assertEquals("text", piiCols["gov_id_number"])
                assertEquals("text", piiCols["personal_bank_acct"])
                assertEquals("text", piiCols["vault_state"])
                assertEquals("date", piiCols["retention_until"])

                val legCols = readColumnTypes(conn, "public", "ledger_leg")
                assertEquals("bigint", legCols["txn_amount"])
                assertEquals("bigint", legCols["functional_amount"])
                assertEquals("text", legCols["party_id"])
                assertEquals("text", legCols["cost_center_id"])

                val entityId = "ENT_PROBE_HR03"
                val empToken = "PII_EMP_PROBE_001"
                conn.prepareStatement(
                    """
                    INSERT INTO pii_vault.person_pii (
                        pii_token_id, entity_id, subject_kind, full_name, gov_id_number,
                        personal_bank_acct, vault_state, retention_until
                    ) VALUES (?, ?, 'EMPLOYEE_PAYROLL', 'SYNTH_EMP_001', 'TOK_RRN_SYNTH_001',
                              'TOK_BANK_SYNTH_001', 'ACTIVE', DATE '2031-12-31')
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, empToken)
                    ps.setString(2, entityId)
                    ps.executeUpdate()
                }

                // Verify CHECK constraint rejects invalid vault_state.
                val sp = conn.setSavepoint("hr03_chk")
                val badVaultEx = assertFailsWith<SQLException> {
                    conn.prepareStatement(
                        "INSERT INTO pii_vault.person_pii (pii_token_id, entity_id, subject_kind, full_name, vault_state) VALUES ('PII_BAD', ?, 'EMPLOYEE_PAYROLL', 'BAD', 'INVALID_STATE')",
                    ).use { ps ->
                        ps.setString(1, entityId)
                        ps.executeUpdate()
                    }
                }
                assertEquals("23514", badVaultEx.sqlState)
                conn.rollback(sp)

                // Balanced HR-03 payroll run: Gross 5,000,000 = Net 4,200,000 + WHT 450,000 + 4-Ins 350,000 (sum ₩0).
                val actId = seedRolledBackSealedAct(conn, entityId, 1L)
                val evId = insertRolledBackEvent(
                    conn = conn,
                    entityId = entityId,
                    actId = actId,
                    seq = 1L,
                    recordType = "hr.payroll_run_probe",
                    payloadJson = """{"payroll_cycle":"2026-11","employee_token":"$empToken"}""",
                )
                insertRolledBackCurrencyLeg(conn, entityId, evId, actId, 1L, "80100_WAGE_EXPENSE", +5_000_000L, partyId = empToken)
                insertRolledBackCurrencyLeg(conn, entityId, evId, actId, 1L, "25400_WHT_PAYABLE", -450_000L, partyId = empToken)
                insertRolledBackCurrencyLeg(conn, entityId, evId, actId, 1L, "25410_SOCIAL_INS_PAYABLE", -350_000L, partyId = empToken)
                insertRolledBackCurrencyLeg(conn, entityId, evId, actId, 1L, "25300_NET_WAGE_PAYABLE", -4_200_000L, partyId = empToken)

                // Verify partition routing + exact ₩0 sum + zero-PII join to pii_vault via token.
                conn.prepareStatement(
                    """
                    SELECT SUM(l.functional_amount) AS net_sum, COUNT(*) AS leg_cnt,
                           MIN(p.subject_kind) AS subj_kind
                    FROM public.ledger_leg_p_2026_11 l
                    JOIN pii_vault.person_pii p ON p.entity_id = l.entity_id AND p.pii_token_id = l.party_id
                    WHERE l.entity_id = ? AND l.event_id = ?
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId)
                    ps.setObject(2, evId)
                    ps.executeQuery().use { rs ->
                        assertTrue(rs.next())
                        assertEquals(0L, rs.getLong("net_sum"))
                        assertEquals(4, rs.getInt("leg_cnt"))
                        assertEquals("EMPLOYEE_PAYROLL", rs.getString("subj_kind"))
                    }
                }
            } finally {
                conn.rollback()
            }
        }
        assertEquals(41, DatabasePool.countBaseTables(writerPool).values.sum())
    }

    // =========================================================================
    // PROBE 2: TX-07 Consolidation (cross_entity_corr_id, counterparty_entity_id)
    // =========================================================================

    @Test
    fun test02ProbeTx07ConsolidationCrossEntityStoredShapeCompatibility() {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val evCols = readColumnTypes(conn, "public", "event")
                val legCols = readColumnTypes(conn, "public", "ledger_leg")
                assertEquals("uuid", evCols["cross_entity_corr_id"])
                assertEquals("text", evCols["counterparty_entity_id"])
                assertEquals("uuid", legCols["cross_entity_corr_id"])
                assertEquals("text", legCols["counterparty_entity_id"])

                val corrId = UUID.randomUUID()
                val parentEntity = "ENT_TX07_PARENT"
                val subEntity = "ENT_TX07_SUB"

                val parentAct = seedRolledBackSealedAct(conn, parentEntity, 1L)
                val parentEv = insertRolledBackEvent(
                    conn = conn,
                    entityId = parentEntity,
                    actId = parentAct,
                    seq = 1L,
                    recordType = "ic.revenue_probe",
                    crossEntityCorrId = corrId,
                    counterpartyEntityId = subEntity,
                )
                insertRolledBackCurrencyLeg(conn, parentEntity, parentEv, parentAct, 1L, "10890_IC_AR", +10_000_000L, crossEntityCorrId = corrId, counterpartyEntityId = subEntity)
                insertRolledBackCurrencyLeg(conn, parentEntity, parentEv, parentAct, 1L, "40190_IC_REV", -10_000_000L, crossEntityCorrId = corrId, counterpartyEntityId = subEntity)

                val subAct = seedRolledBackSealedAct(conn, subEntity, 1L)
                val subEv = insertRolledBackEvent(
                    conn = conn,
                    entityId = subEntity,
                    actId = subAct,
                    seq = 1L,
                    recordType = "ic.purchase_probe",
                    crossEntityCorrId = corrId,
                    counterpartyEntityId = parentEntity,
                )
                insertRolledBackCurrencyLeg(conn, subEntity, subEv, subAct, 1L, "50190_IC_COGS", +10_000_000L, crossEntityCorrId = corrId, counterpartyEntityId = parentEntity)
                insertRolledBackCurrencyLeg(conn, subEntity, subEv, subAct, 1L, "25190_IC_AP", -10_000_000L, crossEntityCorrId = corrId, counterpartyEntityId = parentEntity)

                // Intercompany elimination query joining parent & subsidiary on cross_entity_corr_id proves ₩0 net balance.
                conn.prepareStatement(
                    """
                    SELECT COUNT(DISTINCT entity_id) AS entities,
                           SUM(CASE WHEN account_or_bin_id IN ('10890_IC_AR', '25190_IC_AP') THEN functional_amount ELSE 0 END) AS ic_ar_ap_net,
                           SUM(CASE WHEN account_or_bin_id IN ('40190_IC_REV', '50190_IC_COGS') THEN functional_amount ELSE 0 END) AS ic_pnl_net
                    FROM public.ledger_leg
                    WHERE attributed_period = ? AND cross_entity_corr_id = ?
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, probePeriod)
                    ps.setObject(2, corrId)
                    ps.executeQuery().use { rs ->
                        assertTrue(rs.next())
                        assertEquals(2, rs.getInt("entities"))
                        assertEquals(0L, rs.getLong("ic_ar_ap_net"), "Consolidated IC AR + AP must eliminate to ₩0")
                        assertEquals(0L, rs.getLong("ic_pnl_net"), "Consolidated IC Revenue + COGS must eliminate to ₩0")
                    }
                }
            } finally {
                conn.rollback()
            }
        }
    }

    // =========================================================================
    // PROBE 3: R2-02 FTA Origin (RVC) on public.lot_genealogy
    // =========================================================================

    @Test
    fun test03ProbeR202FtaOriginRvcLotGenealogyStoredShapeCompatibility() {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val genCols = readColumnTypes(conn, "public", "lot_genealogy")
                val requiredCols = mapOf(
                    "consumed_item_id" to "text",
                    "consumed_lot_id" to "text",
                    "consumed_unit_code" to "text",
                    "consumed_unit_scale" to "smallint",
                    "consumed_qty" to "bigint",
                    "produced_item_id" to "text",
                    "produced_lot_id" to "text",
                    "produced_unit_code" to "text",
                    "produced_unit_scale" to "smallint",
                    "produced_qty" to "bigint",
                    "qty_ratio" to "jsonb",
                    "spec_or_recipe_event_id" to "uuid",
                    "import_declaration_ref" to "text",
                    "export_declaration_ref" to "text",
                )
                for ((col, expectedType) in requiredCols) {
                    assertEquals(expectedType, genCols[col], "lot_genealogy.$col must have type $expectedType")
                }

                val entityId = "ENT_PROBE_R202_FTA"
                val actId = seedRolledBackSealedAct(conn, entityId, 1L)
                val recipeEvId = insertRolledBackEvent(conn, entityId, actId, 1L, "bom.recipe_probe")
                val stage1EvId = insertRolledBackEvent(conn, entityId, actId, 2L, "mfg.stage1_probe")
                val stage2EvId = insertRolledBackEvent(conn, entityId, actId, 3L, "mfg.stage2_probe")

                val insEdge = """
                    INSERT INTO public.lot_genealogy (
                        edge_id, entity_id, recorded_seq, occurred_on, attributed_period, event_id,
                        consumed_item_id, consumed_lot_id, consumed_unit_code, consumed_unit_scale, consumed_qty,
                        produced_item_id, produced_lot_id, produced_unit_code, produced_unit_scale, produced_qty,
                        qty_ratio, spec_or_recipe_event_id, import_declaration_ref, export_declaration_ref
                    ) VALUES (
                        ?, ?, ?, ?, ?, ?,
                        ?, ?, 'KG', 3, ?,
                        ?, ?, 'EA', 0, ?,
                        ?::jsonb, ?, ?, ?
                    )
                """.trimIndent()

                // Stage 1: Imported raw alloy lot -> Intermediate sub-assembly lot
                conn.prepareStatement(insEdge).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId)
                    ps.setLong(3, 2L)
                    ps.setDate(4, Date.valueOf(probeDate))
                    ps.setString(5, probePeriod)
                    ps.setObject(6, stage1EvId)
                    ps.setString(7, "RAW_ALLOY_HS7208")
                    ps.setString(8, "LOT-IMP-001")
                    ps.setLong(9, 2500L)
                    ps.setString(10, "SUB_HOUSING_01")
                    ps.setString(11, "LOT-WIP-101")
                    ps.setLong(12, 100L)
                    ps.setString(13, CanonicalJson.serialize(mapOf("v" to "25", "scale" to 0)))
                    ps.setObject(14, recipeEvId)
                    ps.setString(15, "IMP-DECL-KR-2026-88001")
                    ps.setString(16, null)
                    ps.executeUpdate()
                }
                // Stage 2: Intermediate sub-assembly lot -> Exported finished module lot
                conn.prepareStatement(insEdge).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId)
                    ps.setLong(3, 3L)
                    ps.setDate(4, Date.valueOf(probeDate))
                    ps.setString(5, probePeriod)
                    ps.setObject(6, stage2EvId)
                    ps.setString(7, "SUB_HOUSING_01")
                    ps.setString(8, "LOT-WIP-101")
                    ps.setLong(9, 100L)
                    ps.setString(10, "FG_EXPORT_MOD_A")
                    ps.setString(11, "LOT-EXP-901")
                    ps.setLong(12, 100L)
                    ps.setString(13, CanonicalJson.serialize(mapOf("v" to "1", "scale" to 0)))
                    ps.setObject(14, recipeEvId)
                    ps.setString(15, null)
                    ps.setString(16, "EXP-DECL-KR-2026-99002")
                    ps.executeUpdate()
                }

                // Recursive CTE tracing exported lot back to imported raw-material declaration ref for RVC calculation.
                conn.prepareStatement(
                    """
                    WITH RECURSIVE origin_chain AS (
                        SELECT consumed_item_id, consumed_lot_id, produced_item_id, produced_lot_id,
                               import_declaration_ref, export_declaration_ref, spec_or_recipe_event_id, 1 AS depth
                        FROM public.lot_genealogy
                        WHERE entity_id = ? AND attributed_period = ? AND export_declaration_ref = 'EXP-DECL-KR-2026-99002'
                        UNION ALL
                        SELECT g.consumed_item_id, g.consumed_lot_id, g.produced_item_id, g.produced_lot_id,
                               g.import_declaration_ref, g.export_declaration_ref, g.spec_or_recipe_event_id, c.depth + 1
                        FROM public.lot_genealogy g
                        JOIN origin_chain c
                          ON g.entity_id = ? AND g.attributed_period = ?
                         AND g.produced_item_id = c.consumed_item_id
                         AND g.produced_lot_id = c.consumed_lot_id
                    )
                    SELECT import_declaration_ref, depth, spec_or_recipe_event_id
                    FROM origin_chain
                    WHERE import_declaration_ref IS NOT NULL
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId)
                    ps.setString(2, probePeriod)
                    ps.setString(3, entityId)
                    ps.setString(4, probePeriod)
                    ps.executeQuery().use { rs ->
                        assertTrue(rs.next())
                        assertEquals("IMP-DECL-KR-2026-88001", rs.getString("import_declaration_ref"))
                        assertEquals(2, rs.getInt("depth"))
                        assertEquals(recipeEvId, rs.getObject("spec_or_recipe_event_id"))
                    }
                }

                // Negative CHECK probe: reversal_of_edge_id non-null with is_reversal = FALSE must fail SQLSTATE 23514.
                val sp = conn.setSavepoint("gen_rev_chk")
                val revEx = assertFailsWith<SQLException> {
                    conn.prepareStatement(
                        """
                        INSERT INTO public.lot_genealogy (
                            edge_id, entity_id, recorded_seq, occurred_on, attributed_period, event_id,
                            consumed_item_id, consumed_lot_id, produced_item_id, produced_lot_id,
                            consumed_qty, produced_qty, is_reversal, reversal_of_edge_id
                        ) VALUES (?, ?, 4, ?, ?, ?, 'A', 'L1', 'B', 'L2', 1, 1, FALSE, ?)
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setObject(1, UUID.randomUUID())
                        ps.setString(2, entityId)
                        ps.setDate(3, Date.valueOf(probeDate))
                        ps.setString(4, probePeriod)
                        ps.setObject(5, stage2EvId)
                        ps.setObject(6, UUID.randomUUID())
                        ps.executeUpdate()
                    }
                }
                assertEquals("23514", revEx.sqlState)
                conn.rollback(sp)
            } finally {
                conn.rollback()
            }
        }
    }

    // =========================================================================
    // PROBE 4: Turn-7 / N5 Bilateral Protocol Envelope
    // =========================================================================

    @Test
    fun test04ProbeTurn7N5BilateralProtocolEnvelopeEventAndEvidenceChannelChecks() {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val evCols = readColumnTypes(conn, "public", "event")
                assertEquals("text", evCols["counterparty_entity_id"])
                assertEquals("uuid", evCols["cross_entity_corr_id"])
                assertEquals("jsonb", evCols["taint_envelope"])

                val eobjCols = readColumnTypes(conn, "public", "evidence_object")
                assertEquals("text", eobjCols["source_channel"])
                assertEquals("text", eobjCols["origin_taint"])
                assertEquals("jsonb", eobjCols["attestation_json"])
                assertEquals("text", eobjCols["document_link_uri"])
                assertEquals("date", eobjCols["retention_until_on"])

                // Verify pg_constraint definitions explicitly include INTER_ENTITY_ATTEST and ESIGN_BILATERAL.
                var constraintDefs = ""
                conn.prepareStatement(
                    """
                    SELECT pg_get_constraintdef(c.oid) AS def
                    FROM pg_constraint c
                    JOIN pg_class r ON r.oid = c.conrelid
                    JOIN pg_namespace n ON n.oid = r.relnamespace
                    WHERE n.nspname = 'public' AND r.relname = 'evidence_object' AND c.contype = 'c'
                    """.trimIndent(),
                ).use { ps ->
                    ps.executeQuery().use { rs ->
                        while (rs.next()) {
                            constraintDefs += rs.getString("def") + "\n"
                        }
                    }
                }
                assertTrue(constraintDefs.contains("INTER_ENTITY_ATTEST"))
                assertTrue(constraintDefs.contains("ESIGN_BILATERAL"))
                assertTrue(constraintDefs.contains("EXTERNAL_ORACLE_VERIFIED"))

                val entityId = "ENT_PROBE_N5_BILATERAL"
                val corrId = UUID.randomUUID()
                val keyTok = "KEY_BLOB_N5_001"
                conn.prepareStatement(
                    "INSERT INTO pii_vault.key_ownership (entity_id, key_token_id, key_kind) VALUES (?, ?, 'BLOB_KEY')",
                ).use { ps ->
                    ps.setString(1, entityId)
                    ps.setString(2, keyTok)
                    ps.executeUpdate()
                }

                val actId = seedRolledBackSealedAct(conn, entityId, 1L)
                val evId = insertRolledBackEvent(
                    conn = conn,
                    entityId = entityId,
                    actId = actId,
                    seq = 1L,
                    recordType = "bilateral.attest_probe",
                    crossEntityCorrId = corrId,
                    counterpartyEntityId = "COUNTERPARTY_KR_FIRM_B",
                    taintEnvelopeJson = """{"origin":"EXTERNAL_ORACLE_VERIFIED","verified":true,"fence_tags":["BILATERAL_N5"],"overlay_ids":[]}""",
                )

                val insEobj = """
                    INSERT INTO public.evidence_object (
                        evidence_id, entity_id, recorded_seq, compartment_id, linked_event_id,
                        source_channel, plaintext_sha256, ciphertext_sha256, storage_uri,
                        origin_taint, encryption_key_token_id, attestation_json,
                        authority_act_id, document_link_uri, retention_until_on
                    ) VALUES (
                        ?, ?, ?, 'FINANCE', ?,
                        ?, 'sha256:pt', 'sha256:ct', 's3://seoul-probe/bilateral.bin',
                        ?, ?, '{"protocol":"N5_DAY1_BILATERAL"}'::jsonb,
                        ?, 'https://docs.os.kr/bilateral/1', DATE '2036-11-20'
                    )
                """.trimIndent()

                // Both bilateral channels succeed strictly under EXTERNAL_ORACLE_VERIFIED.
                for ((idx, channel) in listOf("INTER_ENTITY_ATTEST", "ESIGN_BILATERAL").withIndex()) {
                    conn.prepareStatement(insEobj).use { ps ->
                        ps.setObject(1, UUID.randomUUID())
                        ps.setString(2, entityId)
                        ps.setLong(3, (idx + 1).toLong())
                        ps.setObject(4, evId)
                        ps.setString(5, channel)
                        ps.setString(6, "EXTERNAL_ORACLE_VERIFIED")
                        ps.setString(7, keyTok)
                        ps.setObject(8, actId)
                        ps.executeUpdate()
                    }
                }

                // Negative CHECK probe: taint downgrade (INTER_ENTITY_ATTEST with INTERNAL_TRUSTED) must fail SQLSTATE 23514.
                val sp1 = conn.setSavepoint("n5_taint_chk")
                val taintEx = assertFailsWith<SQLException> {
                    conn.prepareStatement(insEobj).use { ps ->
                        ps.setObject(1, UUID.randomUUID())
                        ps.setString(2, entityId)
                        ps.setLong(3, 3L)
                        ps.setObject(4, evId)
                        ps.setString(5, "INTER_ENTITY_ATTEST")
                        ps.setString(6, "INTERNAL_TRUSTED")
                        ps.setString(7, keyTok)
                        ps.setObject(8, actId)
                        ps.executeUpdate()
                    }
                }
                assertEquals("23514", taintEx.sqlState, "Bilateral channel taint downgrade must fail CHECK 23514")
                conn.rollback(sp1)

                // Negative CHECK probe: unallowlisted channel must fail SQLSTATE 23514.
                val sp2 = conn.setSavepoint("n5_chan_chk")
                val chanEx = assertFailsWith<SQLException> {
                    conn.prepareStatement(insEobj).use { ps ->
                        ps.setObject(1, UUID.randomUUID())
                        ps.setString(2, entityId)
                        ps.setLong(3, 4L)
                        ps.setObject(4, evId)
                        ps.setString(5, "UNTRUSTED_CUSTOM_CHANNEL")
                        ps.setString(6, "EXTERNAL_ORACLE_VERIFIED")
                        ps.setString(7, keyTok)
                        ps.setObject(8, actId)
                        ps.executeUpdate()
                    }
                }
                assertEquals("23514", chanEx.sqlState)
                conn.rollback(sp2)
            } finally {
                conn.rollback()
            }
        }
        assertEquals(41, DatabasePool.countBaseTables(writerPool).values.sum())
    }
}
