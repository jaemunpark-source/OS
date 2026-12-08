package kr.ai.os.ingest

import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.PgConfig
import kr.ai.os.core.SourceChannel
import kr.ai.os.core.TaintEnvelope
import org.testng.annotations.Test
import java.lang.reflect.Proxy
import java.sql.Connection
import java.sql.DriverManager
import java.util.Base64
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * BT-02 Runtime Refusal Off-Switch & OCR Quarantine Verification Suite.
 * Proves:
 * 1. All image/PDF/OCR intake calls fail closed with `Layer0Error(ERR_BT02_OCR_INTAKE_DISABLED_VERIFIED)`
 *    under the default `DISABLED_VERIFIED` policy.
 * 2. ZERO model/OCR calls are invoked (`modelCalls == 0`).
 * 3. ZERO database rows are written (`dbSinkCalls == 0`, strict JDBC spy untouched, and live PG18
 *    row counts across `public.event`, `public.evidence_object`, `public.staged_proposal`, and
 *    `t3.sealed_act` remain unchanged at 0).
 * 4. Magic-byte spoofed PDF/PNG/JPEG files disguised as `.csv`/`.xlsx` fail closed.
 * 5. Post-eval OCR outputs remain strictly wrapped in `TaintedPayload<T>` / `STAGED_UNVERIFIED`
 *    with anti-downgrade invariants enforced by Kotlin types.
 */
class Bt02IngestRefusalOffTests {
    private val samplePngBytes: ByteArray = Base64.getDecoder().decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
    )
    private val samplePdfBytes: ByteArray = "%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n".toByteArray(Charsets.US_ASCII)
    private val sampleJpegBytes: ByteArray = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte(), 0x00, 0x10)
    private val sampleTiffBytes: ByteArray = byteArrayOf(0x49, 0x49, 0x2A, 0x00, 0x08, 0x00, 0x00, 0x00)
    private val sampleWebpBytes: ByteArray = "RIFF\u0010\u0000\u0000\u0000WEBPVP8 ".toByteArray(Charsets.ISO_8859_1)
    private val sampleBmpBytes: ByteArray = byteArrayOf(
        'B'.code.toByte(), 'M'.code.toByte(),
        54, 0, 0, 0, // declared file size = 54
        0, 0, 0, 0, // reserved = 0
        54, 0, 0, 0, // pixel data offset = 54
    )

    private fun failOnAnySqlConnectionProxy(sqlAttempts: AtomicInteger): Connection {
        return Proxy.newProxyInstance(
            Connection::class.java.classLoader,
            arrayOf(Connection::class.java),
        ) { _, method, _ ->
            sqlAttempts.incrementAndGet()
            throw AssertionError("BT-02 DISABLED_VERIFIED must NEVER touch JDBC Connection (called ${method.name})")
        } as Connection
    }

    @Test
    fun `test01 bt02 disabled verified refuses all image and pdf formats with zero model calls and zero db writes`() {
        val entityId = EntityId("ENT-BT02-OFF-${UUID.randomUUID().toString().take(8)}")
        val modelCalls = AtomicInteger(0)
        val dbSinkCalls = AtomicInteger(0)
        val sqlAttempts = AtomicInteger(0)
        val guardConn = failOnAnySqlConnectionProxy(sqlAttempts)

        val countingOcrInvoker = OcrModelInvoker { req ->
            modelCalls.incrementAndGet()
            OcrRawExtraction(extractedText = "MUST_NEVER_RUN_${req.fileName}", pageCount = 1, engineId = "TEST_OCR")
        }
        val dbWritingSink = IntakePersistenceSink { payload ->
            dbSinkCalls.incrementAndGet()
            guardConn.prepareStatement("SELECT 1 /* ${payload.contentSha256} */").execute()
        }

        val cases = listOf(
            "receipt_scan.pdf" to samplePdfBytes,
            "tax_invoice_photo.png" to samplePngBytes,
            "phone_snap.jpg" to sampleJpegBytes,
            "multipage_scan.tiff" to sampleTiffBytes,
            "mobile_upload.webp" to sampleWebpBytes,
            "fax_capture.bmp" to sampleBmpBytes,
        )

        for ((fileName, bytes) in cases) {
            val err = assertFailsWith<Layer0Error>("Expected fail-closed BT-02 refusal for '$fileName'") {
                Bt02OcrIntakeGateway.intakeImageOrPdf(
                    entityId = entityId,
                    fileName = fileName,
                    rawBytes = bytes,
                    claimedSourceChannel = "PDF_UPLOAD",
                    policy = Bt02IntakePolicy.DEFAULT_DISABLED,
                    ocrModelInvoker = countingOcrInvoker,
                    persistenceSink = dbWritingSink,
                )
            }
            assertEquals(Bt02OcrIntakeGateway.ERR_DISABLED_VERIFIED, err.code)
        }

        assertEquals(0, modelCalls.get(), "BT-02 DISABLED_VERIFIED must invoke 0 OCR/LLM model calls")
        assertEquals(0, dbSinkCalls.get(), "BT-02 DISABLED_VERIFIED must invoke 0 persistence sinks")
        assertEquals(0, sqlAttempts.get(), "BT-02 DISABLED_VERIFIED must execute 0 JDBC operations")
    }

    @Test
    fun `test02 bt02 blocks extension spoofed pdf and image bytes disguised as flat csv or xlsx`() {
        val spoofedCases = listOf(
            "disguised_invoice.csv" to samplePdfBytes,
            "disguised_ledger.xlsx" to samplePngBytes,
            "disguised_voucher.xml" to sampleJpegBytes,
        )
        for ((fakeName, magicBytes) in spoofedCases) {
            val err = assertFailsWith<Layer0Error>("Expected BT-02 magic-byte block for '$fakeName'") {
                Bt02OcrIntakeGateway.assertFlatExportAllowed(fakeName, magicBytes)
            }
            assertEquals(Bt02OcrIntakeGateway.ERR_DISABLED_VERIFIED, err.code)
        }

        // Direct Cp949ApParser entry point also blocks PDF magic disguised as CSV bytes.
        val csvErr = assertFailsWith<Layer0Error> {
            Cp949ApParser.parseDirtyCsvBytesStrict(samplePdfBytes)
        }
        assertEquals(Bt02OcrIntakeGateway.ERR_DISABLED_VERIFIED, csvErr.code)
    }

    @Test
    fun `test03 bt02 live pg18 proof verifies zero db rows written across core tables on refused intake`() {
        val cfg = PgConfig()
        val entityId = EntityId("ENT-BT02-PG18-${UUID.randomUUID().toString().take(8)}")
        val modelCalls = AtomicInteger(0)
        val sinkCalls = AtomicInteger(0)

        // Ensure core tables exist idempotently without resetting schemas owned by parallel tests.
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            val hasEventTable = conn.prepareStatement("SELECT to_regclass('public.event') IS NOT NULL").use { ps ->
                ps.executeQuery().use { rs -> rs.next() && rs.getBoolean(1) }
            }
            if (!hasEventTable) {
                DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
            }
        }

        fun countEntityRows(conn: Connection): Map<String, Long> {
            val queries = linkedMapOf(
                "public.event" to "SELECT COUNT(*) FROM public.event WHERE entity_id = ?",
                "public.evidence_object" to "SELECT COUNT(*) FROM public.evidence_object WHERE entity_id = ?",
                "public.staged_proposal" to "SELECT COUNT(*) FROM public.staged_proposal WHERE entity_id = ?",
                "t3.sealed_act" to "SELECT COUNT(*) FROM t3.sealed_act WHERE entity_id = ?",
            )
            return queries.mapValues { (_, sql) ->
                conn.prepareStatement(sql).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.executeQuery().use { rs -> if (rs.next()) rs.getLong(1) else 0L }
                }
            }
        }

        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            val beforeCounts = countEntityRows(adminConn)
            assertTrue(beforeCounts.values.all { it == 0L }, "Expected clean baseline for unique entity: $beforeCounts")

            val err = assertFailsWith<Layer0Error> {
                Bt02OcrIntakeGateway.intakeImageOrPdf(
                    entityId = entityId,
                    fileName = "live_pg18_scan_refusal.pdf",
                    rawBytes = samplePdfBytes,
                    claimedSourceChannel = "PDF_UPLOAD",
                    policy = Bt02IntakePolicy.DEFAULT_DISABLED,
                    ocrModelInvoker = {
                        modelCalls.incrementAndGet()
                        OcrRawExtraction("SHOULD_NEVER_EXECUTE", 1, "BLOCKED_OCR")
                    },
                    persistenceSink = {
                        sinkCalls.incrementAndGet()
                        throw AssertionError("Persistence sink must never execute while BT-02 DISABLED_VERIFIED")
                    },
                )
            }
            assertEquals(Bt02OcrIntakeGateway.ERR_DISABLED_VERIFIED, err.code)
            assertEquals(0, modelCalls.get())
            assertEquals(0, sinkCalls.get())

            val afterCounts = countEntityRows(adminConn)
            assertEquals(beforeCounts, afterCounts, "Expected 0 DB rows written across all core tables")
            assertTrue(afterCounts.values.all { it == 0L })
        }
    }

    @Test
    fun `test04 bt02 post-eval contract mandates valid receipt external channel and immutable tainted staged unverified payload`() {
        val entityId = EntityId("ENT-BT02-TAINT-01")

        // Enabling without a valid SHA-256 scan-eval receipt fails closed.
        assertEquals(
            "ERR_BT02_EVAL_RECEIPT_REQUIRED",
            assertFailsWith<Layer0Error> {
                Bt02IntakePolicy(gateState = Bt02GateState.SCAN_EVAL_PASSED_STAGED_ONLY, scanEvalReceiptSha256 = null)
            }.code,
        )
        assertEquals(
            "ERR_BT02_EVAL_RECEIPT_REQUIRED",
            assertFailsWith<Layer0Error> {
                Bt02IntakePolicy(gateState = Bt02GateState.SCAN_EVAL_PASSED_STAGED_ONLY, scanEvalReceiptSha256 = "not-a-sha")
            }.code,
        )

        val validPolicy = Bt02IntakePolicy(
            gateState = Bt02GateState.SCAN_EVAL_PASSED_STAGED_ONLY,
            scanEvalReceiptSha256 = "sha256:" + "a".repeat(64),
        )

        // Claiming an internal trusted channel on OCR intake fails closed with taint downgrade error.
        val modelCalls = AtomicInteger(0)
        assertEquals(
            "ERR_TAINT_DOWNGRADE_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                Bt02OcrIntakeGateway.intakeImageOrPdf(
                    entityId = entityId,
                    fileName = "receipt.png",
                    rawBytes = samplePngBytes,
                    claimedSourceChannel = "MANUAL_FORM",
                    policy = validPolicy,
                    ocrModelInvoker = {
                        modelCalls.incrementAndGet()
                        OcrRawExtraction("x", 1, "OCR")
                    },
                )
            }.code,
        )
        assertEquals(0, modelCalls.get())

        // Valid gated execution wraps pixel text in TaintedPayload<OcrExtractedDocument> / STAGED_UNVERIFIED.
        val staged = Bt02OcrIntakeGateway.intakeImageOrPdf(
            entityId = entityId,
            fileName = "receipt.png",
            rawBytes = samplePngBytes,
            claimedSourceChannel = "PDF_UPLOAD",
            policy = validPolicy,
            ocrModelInvoker = {
                modelCalls.incrementAndGet()
                OcrRawExtraction("합성 영수증 스캔 금액 150,000원", 1, "SEOUL_OCR_V1")
            },
        )
        assertEquals(1, modelCalls.get())
        assertEquals("STAGED_UNVERIFIED", staged.lifecycleState)
        assertEquals(OriginTaint.EXTERNAL_UNTRUSTED, staged.originTaint)
        assertEquals(SourceChannel.PDF_UPLOAD, staged.sourceChannel)
        assertFalse(staged.taintEnvelope.verified)
        assertTrue(TaintedPayload.BT02_FENCE_TAG in staged.taintEnvelope.fenceTags)

        // Attempting to construct a downgraded TaintedPayload fails closed at type construction.
        assertEquals(
            "ERR_BT02_TAINT_DOWNGRADE_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                TaintedPayload(
                    value = staged.value,
                    lifecycleState = "ACTIVE_RATIFIED",
                    originTaint = OriginTaint.EXTERNAL_UNTRUSTED,
                    sourceChannel = SourceChannel.PDF_UPLOAD,
                    taintEnvelope = TaintEnvelope(origin = OriginTaint.EXTERNAL_UNTRUSTED, verified = false),
                    contentSha256 = staged.contentSha256,
                    quarantineReason = "bad",
                )
            }.code,
        )
        assertEquals(
            "ERR_BT02_TAINT_DOWNGRADE_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                TaintedPayload(
                    value = staged.value,
                    lifecycleState = "STAGED_UNVERIFIED",
                    originTaint = OriginTaint.EXTERNAL_UNTRUSTED,
                    sourceChannel = SourceChannel.PDF_UPLOAD,
                    taintEnvelope = TaintEnvelope(origin = OriginTaint.EXTERNAL_UNTRUSTED, verified = true),
                    contentSha256 = staged.contentSha256,
                    quarantineReason = "bad",
                )
            }.code,
        )
    }

    @Test
    fun `test05 bt02 avoids false positive on bm prefixed flat csv while blocking offset padded pdf magic`() {
        val legitimateBmCsv = "BM_CODE,DATE,AMOUNT\r\nBM01,2026-11-01,100000\r\n".toByteArray(Charsets.UTF_8)
        assertEquals(
            DocumentIntakeFormat.CSV,
            Bt02OcrIntakeGateway.assertFlatExportAllowed("bm_ledger.csv", legitimateBmCsv),
        )

        val paddedPdf = byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte(), '\n'.code.toByte()) + samplePdfBytes
        assertEquals(
            Bt02OcrIntakeGateway.ERR_DISABLED_VERIFIED,
            assertFailsWith<Layer0Error> {
                Bt02OcrIntakeGateway.assertFlatExportAllowed("disguised_bom.csv", paddedPdf)
            }.code,
        )
    }
}
