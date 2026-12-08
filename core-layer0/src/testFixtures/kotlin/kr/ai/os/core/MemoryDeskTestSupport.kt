package kr.ai.os.core

import com.zaxxer.hikari.HikariDataSource
import java.util.ServiceLoader
import java.util.UUID

/**
 * Dedicated test-support SPI separated cleanly from production [MemoryDeskPort]
 * so production interfaces carry zero `*ForTest` helper methods.
 */
interface MemoryDeskTestSupport {
    fun bootstrapMemorySchema(cfg: PgConfig, resetSchemas: Boolean = false)

    fun seedActivePrecedent(exec: ModuleTxExecutor, cmd: PrecedentCommitCommand)

    fun seedMemoryDocWithEmbedding(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        docId: UUID,
        sourceEventId: UUID,
        compartmentId: String,
        searchText: String,
    )

    fun inspectMemoryDoc(
        pool: HikariDataSource,
        entityId: EntityId,
        docId: UUID,
    ): Pair<String, Boolean>?

    fun countEmbeddings(
        pool: HikariDataSource,
        entityId: EntityId,
        docId: UUID,
    ): Int
}

object MemoryDeskTestSupportLoader {
    fun load(classLoader: ClassLoader = MemoryDeskTestSupport::class.java.classLoader): MemoryDeskTestSupport =
        ServiceLoader.load(MemoryDeskTestSupport::class.java, classLoader).firstOrNull()
            ?: throw Layer0Error(
                "ERR_MEMORY_TEST_SUPPORT_UNAVAILABLE",
                "No kr.ai.os.core.MemoryDeskTestSupport ServiceLoader implementation found on runtime classpath",
            )
}
