package kr.ai.os.memory

import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.ModuleTxExecutor
import kr.ai.os.core.ModuleUnwindPurgeHook
import java.sql.Connection
import java.util.UUID

/**
 * Thin compiled Kotlin port for atomic Graph-C Band-2 memory projection purge during r2d cascade unwinds.
 * Executes strictly on the caller-supplied transaction executor or JDBC connection (zero separate pool connections)
 * without introducing cross-module sealed interface coupling (AGENTS.md).
 */
interface MemoryPurgePort {
    fun purgeForUnwindInTx(
        conn: Connection,
        entityId: EntityId,
        impactedEventIds: List<UUID>,
        taintedCardIds: List<String> = emptyList(),
    ): Int

    fun purgeForUnwindInTx(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        impactedEventIds: List<UUID>,
        taintedCardIds: List<String> = emptyList(),
    ): Int

    fun asModuleUnwindPurgeHook(): ModuleUnwindPurgeHook = { exec, entId, eventIds, cardIds ->
        purgeForUnwindInTx(exec, entId, eventIds, cardIds)
    }
}

/**
 * PostgreSQL Graph-C `MemoryPurgePort` adapter revoking `brain.memory_docs` lineage rows and
 * physically deleting `brain.memory_embeddings` inside the caller's existing transaction.
 */
class PgMemoryPurgeAdapter : MemoryPurgePort {
    override fun purgeForUnwindInTx(
        conn: Connection,
        entityId: EntityId,
        impactedEventIds: List<UUID>,
        taintedCardIds: List<String>,
    ): Int {
        if (impactedEventIds.isEmpty() && taintedCardIds.isEmpty()) return 0
        val brainExists = conn.prepareStatement("SELECT to_regclass('brain.memory_docs') IS NOT NULL").use { ps ->
            ps.executeQuery().use { rs -> rs.next() && rs.getBoolean(1) }
        }
        if (!brainExists) return 0

        val eventIdsArr = conn.createArrayOf("uuid", impactedEventIds.distinct().toTypedArray())
        val cardIdsArr = conn.createArrayOf("text", taintedCardIds.map { it.trim() }.filter { it.isNotEmpty() }.distinct().toTypedArray())

        val targetDocIds = linkedSetOf<UUID>()
        val lineageSql = """
            WITH RECURSIVE unwind_docs(doc_id, path) AS (
                SELECT d.doc_id, ARRAY[d.doc_id]
                FROM brain.memory_docs d
                WHERE d.entity_id = ?
                  AND d.source_kind <> 'REVERSAL_NOTICE'
                  AND (
                    (cardinality(?::UUID[]) > 0 AND (d.source_event_id = ANY(?::UUID[]) OR d.cited_event_ids && ?::UUID[]))
                    OR (cardinality(?::TEXT[]) > 0 AND d.source_card_id = ANY(?::TEXT[]))
                  )
                UNION ALL
                SELECT c.doc_id, ud.path || c.doc_id
                FROM brain.memory_docs c
                JOIN unwind_docs ud ON c.parent_doc_id = ud.doc_id
                WHERE c.entity_id = ?
                  AND c.source_kind <> 'REVERSAL_NOTICE'
                  AND NOT (c.doc_id = ANY(ud.path))
            )
            SELECT DISTINCT doc_id FROM unwind_docs
        """.trimIndent()
        conn.prepareStatement(lineageSql).use { ps ->
            ps.setString(1, entityId.value)
            ps.setArray(2, eventIdsArr)
            ps.setArray(3, eventIdsArr)
            ps.setArray(4, eventIdsArr)
            ps.setArray(5, cardIdsArr)
            ps.setArray(6, cardIdsArr)
            ps.setString(7, entityId.value)
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    targetDocIds.add(rs.getObject(1) as UUID)
                }
            }
        }
        if (targetDocIds.isEmpty()) return 0

        val docUuidArr = conn.createArrayOf("uuid", targetDocIds.toTypedArray())
        val revokedDocs = conn.prepareStatement(
            "UPDATE brain.memory_docs SET doc_status = 'REVOKED', ai_discoverable = FALSE WHERE entity_id = ? AND doc_id = ANY(?::UUID[]) AND doc_status <> 'REVOKED'",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setArray(2, docUuidArr)
            ps.executeUpdate()
        }
        conn.prepareStatement(
            "DELETE FROM brain.memory_embeddings WHERE entity_id = ? AND doc_id = ANY(?::UUID[])",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setArray(2, docUuidArr)
            ps.executeUpdate()
        }
        return revokedDocs
    }

    override fun purgeForUnwindInTx(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        impactedEventIds: List<UUID>,
        taintedCardIds: List<String>,
    ): Int {
        if (impactedEventIds.isEmpty() && taintedCardIds.isEmpty()) return 0
        val brainExists = exec.queryReadOnly(
            sql = "SELECT to_regclass('brain.memory_docs') IS NOT NULL",
            mapper = { rs -> rs.next() && rs.getBoolean(1) },
        )
        if (!brainExists) return 0

        val distinctEventIds = impactedEventIds.distinct().toTypedArray()
        val distinctCardIds = taintedCardIds.map { it.trim() }.filter { it.isNotEmpty() }.distinct().toTypedArray()

        val lineageSql = """
            WITH RECURSIVE unwind_docs(doc_id, path) AS (
                SELECT d.doc_id, ARRAY[d.doc_id]
                FROM brain.memory_docs d
                WHERE d.entity_id = ?
                  AND d.source_kind <> 'REVERSAL_NOTICE'
                  AND (
                    (cardinality(?::UUID[]) > 0 AND (d.source_event_id = ANY(?::UUID[]) OR d.cited_event_ids && ?::UUID[]))
                    OR (cardinality(?::TEXT[]) > 0 AND d.source_card_id = ANY(?::TEXT[]))
                  )
                UNION ALL
                SELECT c.doc_id, ud.path || c.doc_id
                FROM brain.memory_docs c
                JOIN unwind_docs ud ON c.parent_doc_id = ud.doc_id
                WHERE c.entity_id = ?
                  AND c.source_kind <> 'REVERSAL_NOTICE'
                  AND NOT (c.doc_id = ANY(ud.path))
            )
            SELECT DISTINCT doc_id FROM unwind_docs
        """.trimIndent()
        val targetDocIds = exec.queryReadOnly(
            sql = lineageSql,
            binder = { ps ->
                val eventIdsArr = exec.createArrayOf("uuid", distinctEventIds)
                val cardIdsArr = exec.createArrayOf("text", distinctCardIds)
                ps.setString(1, entityId.value)
                ps.setArray(2, eventIdsArr)
                ps.setArray(3, eventIdsArr)
                ps.setArray(4, eventIdsArr)
                ps.setArray(5, cardIdsArr)
                ps.setArray(6, cardIdsArr)
                ps.setString(7, entityId.value)
            },
            mapper = { rs ->
                val ids = linkedSetOf<UUID>()
                while (rs.next()) ids.add(rs.getObject(1) as UUID)
                ids
            },
        )
        if (targetDocIds.isEmpty()) return 0

        val docUuidArray = targetDocIds.toTypedArray()
        val revokedDocs = exec.executeModuleOwnedWrite(
            allowedSchema = "brain",
            sql = "UPDATE brain.memory_docs SET doc_status = 'REVOKED', ai_discoverable = FALSE WHERE entity_id = ? AND doc_id = ANY(?::UUID[]) AND doc_status <> 'REVOKED'",
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setArray(2, exec.createArrayOf("uuid", docUuidArray))
            },
        )
        exec.executeModuleOwnedWrite(
            allowedSchema = "brain",
            sql = "DELETE FROM brain.memory_embeddings WHERE entity_id = ? AND doc_id = ANY(?::UUID[])",
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setArray(2, exec.createArrayOf("uuid", docUuidArray))
            },
        )
        return revokedDocs
    }
}

/**
 * Deterministic `pgvector` text literal serializer & HNSW indexed dimension catalog.
 */
object PgVectorCodec {
    val HNSW_INDEXED_DIMENSIONS: Set<Int> = setOf(32, 64, 256, 512, 768, 1024, 1536)

    fun toVectorLiteral(vec: DoubleArray): String {
        if (vec.isEmpty() || vec.size > 2000) {
            throw Layer0Error("ERR_INVALID_EMBEDDING_DIMENSION", "pgvector dimension must be in 1..2000, got ${vec.size}")
        }
        val sb = StringBuilder(vec.size * 10 + 2)
        sb.append('[')
        for (i in vec.indices) {
            val v = vec[i]
            if (!v.isFinite()) {
                throw Layer0Error("ERR_INVALID_EMBEDDING_VALUE", "Embedding contains non-finite value at index $i")
            }
            if (i > 0) sb.append(',')
            sb.append(v)
        }
        sb.append(']')
        return sb.toString()
    }
}
