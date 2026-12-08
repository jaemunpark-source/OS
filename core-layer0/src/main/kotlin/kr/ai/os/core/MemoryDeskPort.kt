package kr.ai.os.core

import com.zaxxer.hikari.HikariDataSource
import java.sql.Array as SqlArray
import java.sql.PreparedStatement
import java.sql.ResultSet
import java.time.Instant
import java.time.LocalDate
import java.util.ServiceLoader
import java.util.UUID

/**
 * Narrow transactional SQL surface exposed by [WriteGate.WriteGateTx] so module services
 * can perform read-only lookups and writes strictly scoped to their own schema without
 * ever obtaining direct access to the raw JDBC [java.sql.Connection].
 */
interface ModuleTxExecutor {
    val entityId: EntityId
    val effNow: Instant

    fun <T> queryReadOnly(
        sql: String,
        binder: (PreparedStatement) -> Unit = {},
        mapper: (ResultSet) -> T,
    ): T

    fun executeModuleOwnedWrite(
        allowedSchema: String,
        sql: String,
        binder: (PreparedStatement) -> Unit = {},
    ): Int

    fun <T> queryModuleOwnedWriteReturning(
        allowedSchema: String,
        sql: String,
        binder: (PreparedStatement) -> Unit = {},
        mapper: (ResultSet) -> T,
    ): T

    fun createArrayOf(typeName: String, elements: Array<out Any?>): SqlArray

    fun advisoryXactLock(namespace: String, key: String)
}

typealias ModuleUnwindPurgeHook = (ModuleTxExecutor, EntityId, List<UUID>, List<String>) -> Int

data class PrecedentCommitCommand(
    val cardId: String,
    val entityId: EntityId,
    val workflowCategory: String,
    val moduleId: String,
    val compartmentId: String,
    val scopeFilter: Map<String, String>,
    val validFromKst: LocalDate,
    val validToKst: LocalDate,
    val structuredDiffField: String,
    val structuredDiffValue: String,
    val proseRuleText: String,
    val writeGateLane: String,
    val createdBySeatId: String,
    val sourceApprovalActId: UUID,
    val sourceEventId: UUID?,
    val recordedSeq: Long,
)

data class PrecedentCardSnapshot(
    val rowId: UUID,
    val cardId: String,
    val entityId: String,
    val workflowCategory: String,
    val moduleId: String,
    val lifecycleState: String,
    val ratificationChannel: String,
    val compartmentId: String,
    val scopeFilter: Map<String, String>,
    val validFromKst: LocalDate,
    val validToKst: LocalDate?,
    val proseRuleText: String,
    val createdBySeatId: String?,
    val sourceApprovalActId: UUID?,
    val sourceEventId: UUID?,
    val revokedByActId: UUID?,
)

data class Card5tDisputeCommand(
    val disputeId: UUID,
    val entityId: EntityId,
    val compartmentId: String,
    val contractId: String,
    val partyId: String,
    val sourceEventId: UUID?,
    val claimChannel: String,
    val originTaint: OriginTaint,
    val signedAmountMinor: Long,
    val claimedAmountMinor: Long,
    val wonGapMinor: Long,
    val claimSummaryText: String,
    val disposition: String,
    val rationaleCode: String,
    val signedAmendmentActId: UUID?,
    val authorityActId: UUID,
    val recordedAtUtc: Instant,
)

/**
 * Pure domain-agnostic SPI port decoupling cross-module memory persistence (`core_memory.*`, `brain.*`)
 * from consumer modules without creating Gradle compile cycles or raw-connection leaks.
 */
interface MemoryDeskPort {
    fun commitOneTapPrecedent(exec: ModuleTxExecutor, cmd: PrecedentCommitCommand): String

    fun loadActivePrecedentForUpdate(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        cardId: String,
    ): PrecedentCardSnapshot?

    fun revertOneTapPrecedent(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        cardId: String,
        revokeSeq: Long,
        revokeActId: UUID,
    ): Boolean

    fun queryWeeklyPrecedentDigest(
        pool: HikariDataSource,
        entityId: EntityId,
        sinceUtc: Instant,
    ): List<PrecedentCardSnapshot>

    fun recordCard5tDispute(exec: ModuleTxExecutor, cmd: Card5tDisputeCommand): UUID

    fun findActivePrecedentsBySources(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        eventIds: List<UUID>,
        actIds: List<UUID>,
    ): List<String>

    fun quarantineTaintedPrecedentsByEvents(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        cardIds: List<String>,
        revokeSeq: Long,
        revokeActId: UUID,
    ): List<String>

    fun purgeUnwoundMemoryDocs(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        eventIds: List<UUID>,
        cardIds: List<String>,
    ): Int

    fun bootstrapMemorySchemaForTest(cfg: PgConfig, resetSchemas: Boolean = false)

    fun seedActivePrecedentForTest(exec: ModuleTxExecutor, cmd: PrecedentCommitCommand)

    fun seedMemoryDocWithEmbeddingForTest(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        docId: UUID,
        sourceEventId: UUID,
        compartmentId: String,
        searchText: String,
    )

    fun inspectMemoryDocForTest(
        pool: HikariDataSource,
        entityId: EntityId,
        docId: UUID,
    ): Pair<String, Boolean>?

    fun countEmbeddingsForTest(
        pool: HikariDataSource,
        entityId: EntityId,
        docId: UUID,
    ): Int
}

object MemoryDeskPortLoader {
    fun loadOrNull(classLoader: ClassLoader = MemoryDeskPort::class.java.classLoader): MemoryDeskPort? {
        val loader = ServiceLoader.load(MemoryDeskPort::class.java, classLoader)
        return loader.firstOrNull()
    }

    fun load(classLoader: ClassLoader = MemoryDeskPort::class.java.classLoader): MemoryDeskPort =
        loadOrNull(classLoader)
            ?: throw Layer0Error(
                "ERR_MEMORY_PORT_UNAVAILABLE",
                "No kr.ai.os.core.MemoryDeskPort ServiceLoader implementation found on runtime classpath",
            )
}
