package kr.ai.os.memory

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.EntityId
import kr.ai.os.core.MemoryDeskTestSupport
import kr.ai.os.core.ModuleTxExecutor
import kr.ai.os.core.PgConfig
import kr.ai.os.core.PrecedentCommitCommand
import java.util.UUID

/**
 * Dedicated test-support SPI implementation backing [MemoryDeskTestSupport],
 * cleanly separated from production [ApprovalMemoryAdapter].
 */
class ApprovalMemoryTestSupportAdapter : MemoryDeskTestSupport {
    private val prodAdapter = ApprovalMemoryAdapter()

    override fun bootstrapMemorySchema(cfg: PgConfig, resetSchemas: Boolean) {
        MemoryDatabaseBootstrap.bootstrapMemorySchema(cfg, resetMemorySchemas = resetSchemas)
    }

    override fun seedActivePrecedent(exec: ModuleTxExecutor, cmd: PrecedentCommitCommand) {
        prodAdapter.commitOneTapPrecedent(exec, cmd)
    }

    override fun seedMemoryDocWithEmbedding(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        docId: UUID,
        sourceEventId: UUID,
        compartmentId: String,
        searchText: String,
    ) {
        exec.executeModuleOwnedWrite(
            allowedSchema = "brain",
            sql = """
                INSERT INTO brain.memory_docs (
                    doc_id, entity_id, source_kind, source_event_id, compartment_id,
                    doc_status, ai_discoverable, occurred_at_kst, search_text
                ) VALUES (?,?,'EVENT_NOTE',?,?,'ACTIVE',TRUE,now(),?)
            """.trimIndent(),
            binder = { ps ->
                ps.setObject(1, docId)
                ps.setString(2, entityId.value)
                ps.setObject(3, sourceEventId)
                ps.setString(4, compartmentId)
                ps.setString(5, searchText)
            },
        )
        exec.executeModuleOwnedWrite(
            allowedSchema = "brain",
            sql = """
                INSERT INTO brain.memory_embeddings (doc_id, model_id, entity_id, embedding_dim, embedding)
                VALUES (?,'test-embed-v1',?,2,ARRAY[1,0]::DOUBLE PRECISION[])
            """.trimIndent(),
            binder = { ps ->
                ps.setObject(1, docId)
                ps.setString(2, entityId.value)
            },
        )
    }

    override fun inspectMemoryDoc(
        pool: HikariDataSource,
        entityId: EntityId,
        docId: UUID,
    ): Pair<String, Boolean>? {
        pool.connection.use { conn ->
            conn.autoCommit = false
            try {
                conn.prepareStatement("SELECT set_config('app.current_entity_id', ?, true)").use { ps ->
                    ps.setString(1, entityId.value)
                    ps.execute()
                }
                val res = conn.prepareStatement(
                    "SELECT doc_status, ai_discoverable FROM brain.memory_docs WHERE entity_id = ? AND doc_id = ?",
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setObject(2, docId)
                    ps.executeQuery().use { rs ->
                        if (!rs.next()) null else rs.getString(1) to rs.getBoolean(2)
                    }
                }
                conn.commit()
                return res
            } catch (e: Throwable) {
                runCatching { conn.rollback() }.onFailure { e.addSuppressed(it) }
                throw e
            }
        }
    }

    override fun countEmbeddings(
        pool: HikariDataSource,
        entityId: EntityId,
        docId: UUID,
    ): Int {
        pool.connection.use { conn ->
            conn.autoCommit = false
            try {
                conn.prepareStatement("SELECT set_config('app.current_entity_id', ?, true)").use { ps ->
                    ps.setString(1, entityId.value)
                    ps.execute()
                }
                val cnt = conn.prepareStatement(
                    "SELECT COUNT(*) FROM brain.memory_embeddings WHERE entity_id = ? AND doc_id = ?",
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setObject(2, docId)
                    ps.executeQuery().use { rs ->
                        rs.next()
                        rs.getInt(1)
                    }
                }
                conn.commit()
                return cnt
            } catch (e: Throwable) {
                runCatching { conn.rollback() }.onFailure { e.addSuppressed(it) }
                throw e
            }
        }
    }
}
