package kr.ai.os.approval

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.MemoryDeskTestSupportLoader
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.WriteGate
import org.testng.annotations.Test
import java.sql.DriverManager
import java.sql.SQLException
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import kotlin.random.Random
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class SplittingCapPropertyTest {
    private data class LedgerEntry(
        val cp: String,
        val contract: String,
        val amountKrw: Long,
        val ts: Instant,
    )

    @Test
    fun test01_seededRolling24hAnd30dSplittingCapMatchesIndependentReferenceOracle() {
        val baseCfg = PgConfig()
        val dbName = "os_prop_split_${UUID.randomUUID().toString().replace("-", "").take(8)}"
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("DROP DATABASE IF EXISTS $dbName WITH (FORCE)")
                st.execute("CREATE DATABASE $dbName")
            }
        }
        val cfg = baseCfg.copy(database = dbName)
        var writerPool: HikariDataSource? = null
        try {
            DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
            DatabasePool.preProvisionPeriods(cfg, listOf(PeriodId("2026-11"), PeriodId("2026-12")))
            ApprovalDeskSchemaBootstrap.bootstrap(cfg, resetApprovalSchema = false)
            MemoryDeskTestSupportLoader.load().bootstrapMemorySchema(cfg, resetSchemas = false)

            val pool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "prop-split-w", maxPoolSize = 2)
            writerPool = pool
            val entity = EntityId("ENT_PROP_SPLIT")
            val humanActor = ActorRef(ActorKind.HUMAN, "human:prop_split", "SEAT_FIN", "pers_ps", "pkey_ps")
            val agentActor = ActorRef(ActorKind.AGENT, "agent:prop_split", agentId = "AG_PS", sponsorSeatId = "SEAT_FIN")
            val writeGate = WriteGate(pool)

            pool.connection.use { conn ->
                conn.autoCommit = false
                conn.prepareStatement("INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,'default') ON CONFLICT DO NOTHING").use { ps ->
                    ps.setString(1, entity.value); ps.executeUpdate()
                }
                conn.prepareStatement("INSERT INTO public.t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['vendor.finance.v1'],0)").use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value); ps.executeUpdate()
                }
                conn.prepareStatement("INSERT INTO public.t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, status, valid_from_seq) VALUES (?,'SEAT_FIN',?,'FIN','INDIVIDUAL_SEAT',ARRAY['FINANCE'],'ACTIVE',0)").use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value); ps.executeUpdate()
                }
                conn.prepareStatement("INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, valid_from_seq) VALUES (?,'hold_ps',?,'SEAT_FIN','pers_ps','pkey_ps',0)").use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value); ps.executeUpdate()
                }
                conn.prepareStatement("INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,'pers_ps','pkey_ps','hw_ps','ACTIVE',0)").use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value); ps.executeUpdate()
                }
                conn.commit()
            }
            val seedAuthorityActId = writeGate.submit(
                SubmitBundle(
                    entityId = entity,
                    actor = humanActor,
                    packId = "sys.core",
                    moduleId = "CORE",
                    recordType = "sys.prop_split_anchor",
                    occurredOn = LocalDate.of(2026, 11, 1),
                    attributedPeriod = PeriodId("2026-11"),
                    compartmentId = "FINANCE",
                    uiLaneLabel = "5C",
                    payload = mapOf("anchor" to "prop_split"),
                    nowUtc = Instant.parse("2026-11-01T00:00:00Z"),
                ),
            ).t3ActId

            val rng = Random(20261209L)
            val counterparties = listOf("CP_ALPHA", "CP_BETA", "CP_GAMMA", "CP_DELTA")
            val contracts = listOf("CTR_01", "CTR_02", null)
            val cap24h = 20_000_000L
            val cap30d = 45_000_000L

            val oracleLedger = mutableListOf<LedgerEntry>()
            var clock = Instant.parse("2026-11-01T00:00:00Z")
            var acceptedCount = 0
            var blockedCount = 0

            for (step in 1..60) {
                val deltaHours = when (step % 6) {
                    0 -> rng.nextLong(25L, 96L)
                    else -> rng.nextLong(1L, 10L)
                }
                clock = clock.plusSeconds(deltaHours * 3600L)
                val cp = counterparties[rng.nextInt(counterparties.size)]
                val rawCtr = contracts[rng.nextInt(contracts.size)]
                val normCtr = rawCtr ?: "__NO_CONTRACT__"
                val amount = rng.nextLong(3_000_000L, 14_000_000L)
                val actor = if (step % 7 == 0) agentActor else humanActor

                val prior24h = oracleLedger.filter {
                    it.cp == cp && it.contract == normCtr &&
                        !it.ts.isBefore(clock.minusSeconds(86_400L)) && !it.ts.isAfter(clock)
                }.sumOf { it.amountKrw }
                val prior30d = oracleLedger.filter {
                    it.cp == cp && it.contract == normCtr &&
                        !it.ts.isBefore(clock.minusSeconds(30L * 86_400L)) && !it.ts.isAfter(clock)
                }.sumOf { it.amountKrw }
                val expectedAllowed = (prior24h + amount <= cap24h) && (prior30d + amount <= cap30d)

                pool.connection.use { conn ->
                    conn.autoCommit = false
                    ApprovalDeskRls.setEntityContextInTx(conn, entity)
                    if (expectedAllowed) {
                        StaffAiAndSplittingGuard.assertNoTransactionSplitting(
                            conn = conn,
                            entityId = entity,
                            counterpartyId = cp,
                            contractId = rawCtr,
                            functionalKrwMinor = amount,
                            rolling24hCapMinor = cap24h,
                            rolling30dCapMinor = cap30d,
                            actor = actor,
                            nowUtc = clock,
                        )
                        StaffAiAndSplittingGuard.recordSpendInTx(
                            conn = conn,
                            entityId = entity,
                            counterpartyId = cp,
                            contractId = rawCtr,
                            recordType = "fin.ap_voucher",
                            functionalKrwMinor = amount,
                            recordedAtUtc = clock,
                            eventId = null,
                            stagedProposalId = null,
                            authorityActId = seedAuthorityActId,
                        )
                        conn.commit()
                        oracleLedger.add(LedgerEntry(cp, normCtr, amount, clock))
                        acceptedCount++
                    } else {
                        val err = assertFailsWith<Layer0Error>("Step #$step expected split block for ($cp, $normCtr) amt=$amount") {
                            StaffAiAndSplittingGuard.assertNoTransactionSplitting(
                                conn = conn,
                                entityId = entity,
                                counterpartyId = cp,
                                contractId = rawCtr,
                                functionalKrwMinor = amount,
                                rolling24hCapMinor = cap24h,
                                rolling30dCapMinor = cap30d,
                                actor = actor,
                                nowUtc = clock,
                            )
                        }
                        assertEquals("ERR_TRANSACTION_SPLITTING_BLOCKED", err.code)
                        if (actor.actorKind == ActorKind.AGENT) {
                            assertTrue(err.message.contains("HIGH_SEV_AI_SPLITTING_DEFECT"))
                        }
                        conn.rollback()
                        blockedCount++
                    }
                }
            }

            assertTrue(acceptedCount > 0 && blockedCount > 0, "Seeded run must exercise both accepts ($acceptedCount) and blocks ($blockedCount)")

            pool.connection.use { conn ->
                conn.autoCommit = false
                ApprovalDeskRls.setEntityContextInTx(conn, entity)
                val persistedCount = conn.prepareStatement("SELECT COUNT(*) FROM approval_desk.splitting_spend_ledger WHERE entity_id = ?").use { ps ->
                    ps.setString(1, entity.value)
                    ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                }
                assertEquals(acceptedCount, persistedCount, "Blocked split attempts must persist 0 rows")

                val liveRecent = oracleLedger.last()
                val overflowErr = assertFailsWith<Layer0Error>("Long.MAX_VALUE cumulative spend must fail closed without overflow wrap") {
                    StaffAiAndSplittingGuard.assertNoTransactionSplitting(
                        conn = conn,
                        entityId = entity,
                        counterpartyId = liveRecent.cp,
                        contractId = liveRecent.contract,
                        functionalKrwMinor = Long.MAX_VALUE - 1L,
                        rolling24hCapMinor = Long.MAX_VALUE,
                        rolling30dCapMinor = Long.MAX_VALUE,
                        actor = humanActor,
                        nowUtc = clock,
                    )
                }
                assertEquals("ERR_TRANSACTION_SPLITTING_BLOCKED", overflowErr.code)
                conn.rollback()
            }
        } finally {
            writerPool?.close()
            try {
                DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { it.execute("DROP DATABASE IF EXISTS $dbName WITH (FORCE)") }
                }
            } catch (ex: SQLException) {
                System.err.println("Splitting property teardown warning for $dbName: ${ex.message}")
            }
        }
    }
}
