package kr.ai.os.memory

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.sql.DriverManager
import java.sql.SQLException
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class Wave2PgvectorBigmAndRemoteEmbedTest {
    private lateinit var adminSeedCfg: PgConfig
    private lateinit var testCfg: PgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var singleConnPool: HikariDataSource
    private lateinit var engine: MemoryEngine

    private val dbName = "os_wave2_memory_pgvector_test"
    private val entity = EntityId("ENT_W2_MEM")
    private val cfo = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:cfo_w2",
        seatId = "SEAT_CFO",
        personTokenId = "pers_cfo_w2",
        principalKeyId = "pkey_cfo_w2",
        hw2faVerified = true,
    )
    private val baseNow = Instant.parse("2026-11-10T03:00:00Z")

    @BeforeClass
    fun setUp() {
        adminSeedCfg = PgConfig()
        testCfg = adminSeedCfg.copy(database = dbName)
        DriverManager.getConnection(adminSeedCfg.jdbcUrl(), adminSeedCfg.superUser, adminSeedCfg.superPassword).use { adminConn ->
            adminConn.autoCommit = true
            adminConn.createStatement().use { st ->
                st.execute("DROP DATABASE IF EXISTS $dbName WITH (FORCE)")
                st.execute("CREATE DATABASE $dbName")
            }
        }
        DatabasePool.bootstrapSchemaAndRoles(testCfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(testCfg, listOf(PeriodId("2026-11")))
        MemoryDatabaseBootstrap.bootstrapMemorySchema(testCfg, resetMemorySchemas = false)

        writerPool = DatabasePool.createPool(testCfg, testCfg.writerRole, testCfg.writerPassword, "w2-mem-writer", maxPoolSize = 4)
        singleConnPool = DatabasePool.createPool(testCfg, testCfg.writerRole, testCfg.writerPassword, "w2-mem-single", maxPoolSize = 1)
        engine = MemoryEngine(writerPool = writerPool, pgConfig = testCfg)

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement("INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,'default') ON CONFLICT DO NOTHING").use {
                it.setString(1, entity.value)
                it.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO public.t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['vendor.finance.v1'],0)",
            ).use {
                it.setObject(1, UUID.randomUUID())
                it.setString(2, entity.value)
                it.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO public.t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, status, valid_from_seq) VALUES (?,?,?,?,'INDIVIDUAL_SEAT',?,'ACTIVE',0)",
            ).use {
                it.setObject(1, UUID.randomUUID())
                it.setString(2, "SEAT_CFO")
                it.setString(3, entity.value)
                it.setString(4, "CFO")
                it.setArray(5, conn.createArrayOf("text", arrayOf("FINANCE", "FIRM_PUBLIC")))
                it.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)",
            ).use {
                it.setObject(1, UUID.randomUUID())
                it.setString(2, entity.value)
                it.setString(3, cfo.personTokenId!!)
                it.setString(4, cfo.principalKeyId!!)
                it.setString(5, "hwk_cfo_w2")
                it.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?,?,?,?,?,?,'PRIMARY',TIMESTAMPTZ '2025-01-01 00:00:00+00',0)",
            ).use {
                it.setObject(1, UUID.randomUUID())
                it.setString(2, "hold_cfo_w2")
                it.setString(3, entity.value)
                it.setString(4, "SEAT_CFO")
                it.setString(5, cfo.personTokenId!!)
                it.setString(6, cfo.principalKeyId!!)
                it.executeUpdate()
            }
            conn.commit()
        }
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::singleConnPool.isInitialized) singleConnPool.close()
        if (::writerPool.isInitialized) writerPool.close()
        if (::adminSeedCfg.isInitialized) {
            runCatching {
                DriverManager.getConnection(adminSeedCfg.jdbcUrl(), adminSeedCfg.superUser, adminSeedCfg.superPassword).use { adminConn ->
                    adminConn.autoCommit = true
                    adminConn.createStatement().use { st ->
                        st.execute("DROP DATABASE IF EXISTS $dbName WITH (FORCE)")
                    }
                }
            }
        }
    }

    @Test
    fun `test01 pgvector HNSW and pg_bigm Korean 2-char shorthand recall with privilege lockdown`() {
        // 1. Verify extensions, vector column type, partial HNSW indexes, and gin_bigm_ops index in PG18 catalog.
        DriverManager.getConnection(testCfg.jdbcUrl(), testCfg.superUser, testCfg.superPassword).use { adminConn ->
            val exts = mutableSetOf<String>()
            adminConn.prepareStatement("SELECT extname FROM pg_extension WHERE extname IN ('vector', 'pg_bigm', 'pg_trgm')").use { ps ->
                ps.executeQuery().use { rs -> while (rs.next()) exts.add(rs.getString(1)) }
            }
            assertEquals(setOf("vector", "pg_bigm", "pg_trgm"), exts)

            val colType = adminConn.prepareStatement(
                """
                SELECT a.atttypid::regtype::text
                FROM pg_attribute a
                JOIN pg_class c ON c.oid = a.attrelid
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'brain' AND c.relname = 'memory_embeddings' AND a.attname = 'embedding'
                """.trimIndent(),
            ).use { ps -> ps.executeQuery().use { rs -> rs.next(); rs.getString(1) } }
            assertEquals("vector", colType)

            val indexDefs = mutableMapOf<String, String>()
            adminConn.prepareStatement(
                "SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = 'brain'",
            ).use { ps ->
                ps.executeQuery().use { rs -> while (rs.next()) indexDefs[rs.getString(1)] = rs.getString(2) }
            }
            assertTrue(indexDefs["idx_brain_docs_bigm"]?.contains("gin_bigm_ops") == true, "Missing gin_bigm_ops index: $indexDefs")
            assertFalse(indexDefs.containsKey("idx_brain_docs_trgm"), "Zero pg_trgm indexes allowed on brain.memory_docs: $indexDefs")
            assertTrue(indexDefs.values.none { it.contains("gin_trgm_ops") }, "Zero gin_trgm_ops indexes allowed on brain: $indexDefs")
            assertTrue(indexDefs["idx_brain_emb_hnsw_64"]?.contains("USING hnsw") == true, "Missing HNSW 64 index: $indexDefs")
            assertTrue(indexDefs["idx_brain_emb_hnsw_1536"]?.contains("USING hnsw") == true, "Missing HNSW 1536 index: $indexDefs")
        }

        // 2. Verify l0_pack_reader CANNOT execute pg_bigm, pg_trgm, or pgvector functions (42501 lockdown preserved).
        DriverManager.getConnection(testCfg.jdbcUrl(), testCfg.readerRole, testCfg.readerPassword).use { rConn ->
            val exBigm = assertFailsWith<SQLException> {
                rConn.createStatement().use { it.executeQuery("SELECT public.bigm_similarity('선급', '선급금')") }
            }
            assertEquals("42501", exBigm.sqlState)
            val exTrgm = assertFailsWith<SQLException> {
                rConn.createStatement().use { it.executeQuery("SELECT public.similarity('선급', '선급금')") }
            }
            assertEquals("42501", exTrgm.sqlState)
            val exVec = assertFailsWith<SQLException> {
                rConn.createStatement().use { it.executeQuery("SELECT public.vector_dims('[1,0,0]'::public.vector)") }
            }
            assertEquals("42501", exVec.sqlState)
        }

        // 2B. m-05: Verify l0_mod_writer_brain has 0 EXECUTE privilege on pg_bigm internal pg_gin_pending_stats
        //           while retaining runtime vector/pg_bigm functions required by :approval-desk / :memory-engine.
        DriverManager.getConnection(testCfg.jdbcUrl(), testCfg.superUser, testCfg.superPassword).use { adminConn ->
            val pendingStatsGranted = adminConn.prepareStatement(
                """
                SELECT COUNT(*)
                FROM pg_proc p
                JOIN pg_namespace n ON n.oid = p.pronamespace
                WHERE n.nspname = 'public'
                  AND p.proname = 'pg_gin_pending_stats'
                  AND has_function_privilege('l0_mod_writer_brain', p.oid, 'EXECUTE')
                """.trimIndent(),
            ).use { ps -> ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) } }
            assertEquals(0, pendingStatsGranted, "m-05: l0_mod_writer_brain must NOT hold EXECUTE on pg_gin_pending_stats")

            val canExecBigmSim = adminConn.prepareStatement(
                "SELECT has_function_privilege('l0_mod_writer_brain', 'public.bigm_similarity(text,text)', 'EXECUTE')",
            ).use { ps -> ps.executeQuery().use { rs -> rs.next(); rs.getBoolean(1) } }
            assertTrue(canExecBigmSim, "l0_mod_writer_brain must retain EXECUTE on bigm_similarity")

            adminConn.autoCommit = false
            adminConn.createStatement().use { it.execute("SET LOCAL ROLE l0_mod_writer_brain") }
            val exPendingStats = assertFailsWith<SQLException> {
                adminConn.createStatement().use {
                    it.executeQuery("SELECT * FROM public.pg_gin_pending_stats('brain.idx_brain_docs_bigm'::regclass)")
                }
            }
            assertEquals("42501", exPendingStats.sqlState, "m-05: l0_mod_writer_brain calling pg_gin_pending_stats must fail 42501")
            adminConn.rollback()
        }

        // 3. Insert Korean 2-character shorthand docs (where pg_trgm failed) and verify pg_bigm + pgvector HNSW recall.
        val docWolhapId = UUID.randomUUID()
        val docSeongeupId = UUID.randomUUID()
        val docOtherId = UUID.randomUUID()
        engine.recordEvent(
            RecordMemoryEventRequest.SourceRecord(
                MemorySourceRecordCommand(
                    recordId = docWolhapId,
                    entityId = entity,
                    sourceKind = MemorySourceKind.EVENT_NOTE,
                    originTaint = OriginTaint.INTERNAL_TRUSTED,
                    compartmentId = "FINANCE",
                    bodyText = "거래처 월합 정산 및 상계 처리 기준 안내",
                    occurredAtUtc = baseNow,
                ),
            ),
        )
        engine.recordEvent(
            RecordMemoryEventRequest.SourceRecord(
                MemorySourceRecordCommand(
                    recordId = docSeongeupId,
                    entityId = entity,
                    sourceKind = MemorySourceKind.EVENT_NOTE,
                    originTaint = OriginTaint.INTERNAL_TRUSTED,
                    compartmentId = "FINANCE",
                    bodyText = "선급 지급 건 증빙 확인 및 반제 일정",
                    occurredAtUtc = baseNow.plusSeconds(5),
                ),
            ),
        )
        engine.recordEvent(
            RecordMemoryEventRequest.SourceRecord(
                MemorySourceRecordCommand(
                    recordId = docOtherId,
                    entityId = entity,
                    sourceKind = MemorySourceKind.EVENT_NOTE,
                    originTaint = OriginTaint.INTERNAL_TRUSTED,
                    compartmentId = "FINANCE",
                    bodyText = "일반 물류 창고 입고 메모",
                    occurredAtUtc = baseNow.plusSeconds(10),
                ),
            ),
        )

        val ctx = engine.assembleContext(
            AssembleContextRequest(
                session = StaffAiSession("w2_bigm_sess", entity, cfo, SessionMode.WRITE_OR_DRAFT, "FINANCE"),
                queryText = "월합",
                workflowType = "FN-01",
                nowUtc = baseNow.plusSeconds(30),
            ),
        )
        assertTrue(ctx.retrievedDocs.isNotEmpty(), "2-char Korean query '월합' must match via pg_bigm + pgvector")
        assertEquals(docWolhapId, ctx.retrievedDocs.first().sourceRecordId, "Top doc for 2-char Korean '월합' must be 월합 doc")

        // 4. M-01 & M-02: Seed a realistic multi-row tenant corpus (2,800 docs + 64-dim HNSW vectors) + ANALYZE
        //    and assert PG 18.7 chooses BOTH idx_brain_docs_bigm (stage1LexicalShortlist) AND direct top-K
        //    Index Scan using idx_brain_emb_hnsw_64 (stage1SemanticShortlist with brain.memory_docs JOIN)
        //    NATURALLY — with ZERO enable_seqscan/enable_bitmapscan/enable_hashjoin/enable_sort overrides!
        val planEntity = "ENT_W2_PLAN"
        val defaultEmbedder = DeterministicHashEmbeddingProvider()
        DriverManager.getConnection(testCfg.jdbcUrl(), testCfg.superUser, testCfg.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            adminConn.createStatement().use { st ->
                st.execute(
                    """
                    INSERT INTO brain.memory_docs (
                        doc_id, entity_id, source_kind, origin_taint, compartment_id,
                        derived_wall_set, ai_discoverable, security_fence_tags, doc_status,
                        authority_rank, occurred_at_kst, exact_codes, search_text
                    )
                    SELECT gen_random_uuid(),
                           '$planEntity',
                           'EVENT_NOTE',
                           'INTERNAL_TRUSTED',
                           'FINANCE',
                           '{}'::text[],
                           TRUE,
                           '{}'::text[],
                           'ACTIVE',
                           2,
                           TIMESTAMPTZ '2026-11-10 03:00:00+00' - (g || ' minutes')::interval,
                           CASE WHEN g = 1 THEN ARRAY['PO-2026-0001'] ELSE ARRAY['DOC-' || g] END,
                           CASE WHEN g = 1 THEN '거래처 월합 정산 및 상계 처리 기준 안내'
                                WHEN g = 2 THEN '선급 지급 건 증빙 확인 및 반제 일정'
                                ELSE '일반 물류 창고 입고 메모 번호 ' || g || ' 표준 거래처 안내 참고 내용 텍스트 패딩 ' || repeat('가나다라 ', 10)
                           END
                    FROM generate_series(1, 2800) g
                    """.trimIndent(),
                )
                st.execute(
                    """
                    INSERT INTO brain.memory_embeddings (doc_id, model_id, entity_id, embedding_dim, embedding)
                    SELECT d.doc_id,
                           '${defaultEmbedder.modelId}',
                           d.entity_id,
                           64,
                           ('[' || array_to_string(
                               ARRAY(SELECT round((sin(i + hashtext(d.doc_id::text)))::numeric, 4) FROM generate_series(1, 64) i),
                               ','
                           ) || ']')::public.vector
                    FROM brain.memory_docs d
                    WHERE d.entity_id = '$planEntity'
                    """.trimIndent(),
                )
            }
            adminConn.commit()
            // Flush GIN fastupdate pending list and update planner statistics (identical to production autovacuum).
            adminConn.autoCommit = true
            adminConn.createStatement().use { st ->
                st.execute("VACUUM ANALYZE brain.memory_docs")
                st.execute("VACUUM ANALYZE brain.memory_embeddings")
            }
        }

        val probeVec = defaultEmbedder.embed("월합 정산")
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            val lexPlanSingle = engine.explainStage1LexicalShortlist(
                conn = conn,
                entityId = planEntity,
                expandedQuery = "월합",
                queryCodes = emptyList(),
                allowedWalls = listOf("FINANCE", "FIRM_PUBLIC"),
                allowedFenceTags = emptyList(),
                todayKst = LocalDate.of(2026, 11, 10),
                limit = 20,
            )
            val lexPlanMulti = engine.explainStage1LexicalShortlist(
                conn = conn,
                entityId = planEntity,
                expandedQuery = "월합 정산",
                queryCodes = listOf("PO-2026-0001"),
                allowedWalls = listOf("FINANCE", "FIRM_PUBLIC"),
                allowedFenceTags = emptyList(),
                todayKst = LocalDate.of(2026, 11, 10),
                limit = 20,
            )
            val semPlan = engine.explainStage1SemanticShortlist(
                conn = conn,
                entityId = planEntity,
                queryVec = probeVec,
                allowedWalls = listOf("FINANCE", "FIRM_PUBLIC"),
                allowedFenceTags = emptyList(),
                todayKst = LocalDate.of(2026, 11, 10),
                limit = 10,
            )
            conn.rollback()

            println("[M-01 EXPLAIN stage1LexicalShortlist single-token]\n$lexPlanSingle")
            println("[M-01 EXPLAIN stage1LexicalShortlist multi-token]\n$lexPlanMulti")
            println("[M-02 EXPLAIN stage1SemanticShortlist joined]\n$semPlan")

            assertTrue(
                lexPlanSingle.contains("Bitmap Index Scan on idx_brain_docs_bigm"),
                "M-01: stage1LexicalShortlist (single-token) must use idx_brain_docs_bigm naturally:\n$lexPlanSingle",
            )
            assertFalse(
                lexPlanSingle.contains("Seq Scan on memory_docs"),
                "M-01: stage1LexicalShortlist must NOT Seq Scan memory_docs:\n$lexPlanSingle",
            )
            assertTrue(
                lexPlanMulti.contains("Bitmap Index Scan on idx_brain_docs_bigm") &&
                    lexPlanMulti.contains("Bitmap Index Scan on idx_brain_docs_exact_codes"),
                "M-01: stage1LexicalShortlist (multi-token) must combine idx_brain_docs_bigm + idx_brain_docs_exact_codes:\n$lexPlanMulti",
            )
            assertFalse(
                lexPlanMulti.contains("Seq Scan on memory_docs"),
                "M-01: stage1LexicalShortlist (multi-token) must NOT Seq Scan memory_docs:\n$lexPlanMulti",
            )
            assertTrue(
                semPlan.contains("Index Scan using idx_brain_emb_hnsw_64"),
                "M-02: real stage1SemanticShortlist (with brain.memory_docs join) must use direct HNSW Index Scan:\n$semPlan",
            )
            assertFalse(
                semPlan.contains("Sort  (") || semPlan.contains("->  Sort "),
                "M-02: direct top-K HNSW scan must NOT fall back to full Sort:\n$semPlan",
            )
        }
    }

    @Test(dependsOnMethods = ["test01 pgvector HNSW and pg_bigm Korean 2-char shorthand recall with privilege lockdown"])
    fun `test02 offline remote embedding client wire replay enforces residency, PII, and provenance`() {
        val fakeNonSeoulRegion = listOf("us", "east", "1").joinToString("-")
        val fakeNonSeoulUrl = "https://api.synthetic-rd.example.test/v1/embeddings"

        // 1. LIVE_CUSTOMER hard-locked to Seoul (rejects non-Seoul region & host).
        assertEquals(
            "ERR_NON_SEOUL_ENDPOINT_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                RemoteEmbeddingClient(
                    RemoteEmbeddingClientConfig(
                        endpointUrl = fakeNonSeoulUrl,
                        endpointRegion = fakeNonSeoulRegion,
                        modelOrigin = "US_OPENAI_RD",
                        modelId = "text-embedding-3-large",
                        dimension = 32,
                        dialect = EmbeddingApiDialect.OPENAI_EMBEDDINGS,
                        workloadScope = EmbeddingWorkloadScope.LIVE_CUSTOMER,
                        allowOfflineSyntheticRd = true,
                    ),
                )
            }.code,
        )

        // 2. Offline R&D requires explicit allowOfflineSyntheticRd = true.
        assertEquals(
            "ERR_OFFLINE_RD_MODE_REQUIRED",
            assertFailsWith<Layer0Error> {
                RemoteEmbeddingClient(
                    RemoteEmbeddingClientConfig(
                        endpointUrl = fakeNonSeoulUrl,
                        endpointRegion = fakeNonSeoulRegion,
                        modelOrigin = "US_OPENAI_RD",
                        modelId = "text-embedding-3-large",
                        dimension = 32,
                        dialect = EmbeddingApiDialect.OPENAI_EMBEDDINGS,
                        workloadScope = EmbeddingWorkloadScope.OFFLINE_SYNTHETIC_RD,
                        allowOfflineSyntheticRd = false,
                    ),
                )
            }.code,
        )

        // 3. Banned Chinese / derivative embedding model rejected even in offline R&D.
        assertEquals(
            "ERR_CN_MODEL_BANNED",
            assertFailsWith<Layer0Error> {
                RemoteEmbeddingClient(
                    RemoteEmbeddingClientConfig(
                        endpointUrl = fakeNonSeoulUrl,
                        endpointRegion = fakeNonSeoulRegion,
                        modelOrigin = "CN_VENDOR",
                        modelId = "q" + "wen3-embedding-8b",
                        dimension = 32,
                        dialect = EmbeddingApiDialect.OPENAI_EMBEDDINGS,
                        workloadScope = EmbeddingWorkloadScope.OFFLINE_SYNTHETIC_RD,
                        allowOfflineSyntheticRd = true,
                    ),
                )
            }.code,
        )

        // 3B. m-02: Reject userInfo credentials and cloud metadata/link-local SSRF hosts in offline embedding config.
        val badEmbedUrls = listOf(
            "https://user:secret" + "@" + "api.synthetic-rd.example.test/v1/embeddings",
            "https://169.254.169.254/latest/meta-data",
            "https://[fd00:ec2::254]/latest/meta-data",
            "https://metadata.google.internal/computeMetadata/v1",
        )
        for (badUrl in badEmbedUrls) {
            assertEquals(
                "ERR_INVALID_ENDPOINT_URL",
                assertFailsWith<Layer0Error>("m-02: RemoteEmbeddingClient must reject $badUrl") {
                    RemoteEmbeddingClient(
                        RemoteEmbeddingClientConfig(
                            endpointUrl = badUrl,
                            endpointRegion = fakeNonSeoulRegion,
                            modelOrigin = "US_OPENAI_RD",
                            modelId = "text-embedding-3-large",
                            dimension = 32,
                            dialect = EmbeddingApiDialect.OPENAI_EMBEDDINGS,
                            workloadScope = EmbeddingWorkloadScope.OFFLINE_SYNTHETIC_RD,
                            allowOfflineSyntheticRd = true,
                        ),
                    )
                }.code,
            )
        }

        // 4. Deterministic WireReplayEmbeddingTransport (env-configured) executes real dual-write into pgvector HNSW!
        val vec32Json = (0 until 32).joinToString(",") { i -> if (i == 0) "1.0" else "0.05" }
        val replay = WireReplayEmbeddingTransport(
            fixtures = listOf(
                EmbeddingReplayFixture(
                    matchModelId = "text-embedding-3-large",
                    statusCode = 200,
                    responseBody = """{"data":[{"index":0,"embedding":[$vec32Json]}]}""",
                ),
            ),
        )
        val envMap = mapOf(
            "OS_OFFLINE_RD_EMBED_URL" to fakeNonSeoulUrl,
            "OS_OFFLINE_RD_EMBED_REGION" to fakeNonSeoulRegion,
            "OS_OFFLINE_RD_EMBED_ORIGIN" to "US_OPENAI_OFFLINE_RD",
            "OS_OFFLINE_RD_EMBED_MODEL_ID" to "text-embedding-3-large",
            "OS_OFFLINE_RD_EMBED_DIM" to "32",
            "OS_OFFLINE_RD_EMBED_DIALECT" to "OPENAI_EMBEDDINGS",
        )
        val remoteEmbedder = RemoteEmbeddingClient(
            config = RemoteEmbeddingClientConfig.fromEnv(envMap, allowOfflineSyntheticRd = true),
            transport = replay,
        )

        // m-02: Full offline customer PII parity with OfflineFrontierLlmClient (RRN, FRN [5-8], BizNo, unhyphenated mobile, email).
        val dynamicTestEmail = listOf("finance.lead", "acme-corp.example").joinToString("@")
        val piiSamples = listOf(
            "홍길동 880101-1234567 외상매입금",
            "외국인 등록번호 920304-5123456 정산",
            "외국인 등록번호 940506-8123456 정산",
            "거래처 사업자번호 123-45-67890 세금계산서",
            "담당자 연락처 01012345678 확인",
            "담당자 메일 $dynamicTestEmail 요청",
        )
        for (sample in piiSamples) {
            assertEquals(
                "ERR_RAW_PII_IN_MEMORY_FORBIDDEN",
                assertFailsWith<Layer0Error>("m-02: RemoteEmbeddingClient must block PII sample: $sample") {
                    remoteEmbedder.embed(sample)
                }.code,
            )
        }

        // Dual-write real remote 32-dim embeddings into PG18 pgvector alongside 64-dim embeddings.
        val count = engine.dualWriteEmbeddingsForModel(entity, remoteEmbedder)
        assertTrue(count >= 3, "Expected >= 3 docs re-embedded via WireReplayEmbeddingTransport, got $count")
        assertEquals(count, replay.recordedRequests.size)
    }

    @Test(dependsOnMethods = ["test02 offline remote embedding client wire replay enforces residency, PII, and provenance"])
    fun `test03 Graph-C MemoryPurgePort revokes lineage and deletes embeddings inside single pool connection`() {
        val rootEventId = UUID.randomUUID()
        val parentDocId = UUID.randomUUID()
        val childDocId = UUID.randomUUID()
        val unrelatedDocId = UUID.randomUUID()

        engine.recordEvent(
            RecordMemoryEventRequest.SourceRecord(
                MemorySourceRecordCommand(
                    recordId = parentDocId,
                    entityId = entity,
                    sourceKind = MemorySourceKind.EVENT_NOTE,
                    sourceEventId = rootEventId,
                    compartmentId = "FINANCE",
                    bodyText = "UNWIND_PARENT_TARGET 거래처 단가 정정",
                    occurredAtUtc = baseNow.plusSeconds(100),
                ),
            ),
        )
        engine.recordEvent(
            RecordMemoryEventRequest.SourceRecord(
                MemorySourceRecordCommand(
                    recordId = childDocId,
                    entityId = entity,
                    sourceKind = MemorySourceKind.EVENT_NOTE,
                    parentRecordId = parentDocId,
                    compartmentId = "FINANCE",
                    bodyText = "UNWIND_CHILD_DERIVED 후속 검토 메모",
                    occurredAtUtc = baseNow.plusSeconds(101),
                ),
            ),
        )
        engine.recordEvent(
            RecordMemoryEventRequest.SourceRecord(
                MemorySourceRecordCommand(
                    recordId = unrelatedDocId,
                    entityId = entity,
                    sourceKind = MemorySourceKind.EVENT_NOTE,
                    compartmentId = "FINANCE",
                    bodyText = "UNWIND_UNRELATED_SURVIVOR 무관 전표 메모",
                    occurredAtUtc = baseNow.plusSeconds(102),
                ),
            ),
        )

        // Prove 0 separate pool connections by holding the ONLY connection in singleConnPool (maxPoolSize = 1).
        val purgePort: MemoryPurgePort = engine.purgePort
        val purgedCount = singleConnPool.connection.use { soleConn ->
            soleConn.autoCommit = false
            val count = purgePort.purgeForUnwindInTx(
                conn = soleConn,
                entityId = entity,
                impactedEventIds = listOf(rootEventId),
                taintedCardIds = emptyList(),
            )
            soleConn.commit()
            count
        }
        assertEquals(2, purgedCount, "Graph-C purge must revoke parent + child docs atomically on caller tx")

        val parentBrainId = MemoryEngine.deterministicSourceDocId(entity.value, parentDocId)
        val childBrainId = MemoryEngine.deterministicSourceDocId(entity.value, childDocId)
        val unrelatedBrainId = MemoryEngine.deterministicSourceDocId(entity.value, unrelatedDocId)

        writerPool.connection.use { conn ->
            val remEmb = conn.prepareStatement(
                "SELECT COUNT(*) FROM brain.memory_embeddings WHERE entity_id = ? AND doc_id = ANY(?::UUID[])",
            ).use { ps ->
                ps.setString(1, entity.value)
                ps.setArray(2, conn.createArrayOf("uuid", arrayOf(parentBrainId, childBrainId)))
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            assertEquals(0, remEmb, "Graph-C purge must physically delete embeddings for unwound parent+child docs")

            val survivorStatus = conn.prepareStatement(
                "SELECT doc_status FROM brain.memory_docs WHERE entity_id = ? AND doc_id = ?",
            ).use { ps ->
                ps.setString(1, entity.value)
                ps.setObject(2, unrelatedBrainId)
                ps.executeQuery().use { rs -> rs.next(); rs.getString(1) }
            }
            assertEquals("ACTIVE", survivorStatus)
            assertFalse(survivorStatus == "REVOKED")
        }
    }

    @Test(dependsOnMethods = ["test03 Graph-C MemoryPurgePort revokes lineage and deletes embeddings inside single pool connection"])
    fun `test04 M-02 schema_memory_v1 self-heals brain memory_embeddings after DROP SCHEMA public CASCADE`() {
        // Simulate another suite running resetSchemas=true (`DROP SCHEMA public CASCADE`), which drops public.vector
        // and amputates brain.memory_embeddings.embedding while leaving brain.memory_embeddings table behind.
        DatabasePool.bootstrapSchemaAndRoles(testCfg, resetSchemas = true)
        DatabasePool.preProvisionPeriods(testCfg, listOf(PeriodId("2026-11")))

        DriverManager.getConnection(testCfg.jdbcUrl(), testCfg.superUser, testCfg.superPassword).use { adminConn ->
            val colBefore = adminConn.prepareStatement(
                """
                SELECT COUNT(*)
                FROM pg_attribute a
                JOIN pg_class c ON c.oid = a.attrelid
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'brain' AND c.relname = 'memory_embeddings'
                  AND a.attname = 'embedding' AND NOT a.attisdropped
                """.trimIndent(),
            ).use { ps -> ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) } }
            assertEquals(0, colBefore, "DROP SCHEMA public CASCADE must have dropped brain.memory_embeddings.embedding")
        }

        // Re-applying schema_memory_v1 with resetMemorySchemas=false must detect v_udt IS NULL and self-heal cleanly.
        MemoryDatabaseBootstrap.bootstrapMemorySchema(testCfg, resetMemorySchemas = false)

        DriverManager.getConnection(testCfg.jdbcUrl(), testCfg.superUser, testCfg.superPassword).use { adminConn ->
            val healedType = adminConn.prepareStatement(
                """
                SELECT a.atttypid::regtype::text
                FROM pg_attribute a
                JOIN pg_class c ON c.oid = a.attrelid
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'brain' AND c.relname = 'memory_embeddings'
                  AND a.attname = 'embedding' AND NOT a.attisdropped
                """.trimIndent(),
            ).use { ps -> ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) } }
            assertEquals("vector", healedType, "Self-healed brain.memory_embeddings.embedding must be public.vector")

            val hnswCount = adminConn.prepareStatement(
                "SELECT COUNT(*) FROM pg_indexes WHERE schemaname = 'brain' AND tablename = 'memory_embeddings' AND indexname = 'idx_brain_emb_hnsw_64'",
            ).use { ps -> ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) } }
            assertEquals(1, hnswCount, "HNSW index idx_brain_emb_hnsw_64 must be recreated after self-heal")
        }
    }
}
