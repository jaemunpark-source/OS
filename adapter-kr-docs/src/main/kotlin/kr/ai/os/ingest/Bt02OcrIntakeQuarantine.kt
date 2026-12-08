package kr.ai.os.ingest

import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.SourceChannel
import kr.ai.os.core.TaintEnvelope

/**
 * Supported intake document formats partitioned strictly by `BT-02` / `CS-021`:
 * - Flat deterministic formats (`isPixelOrPdf = false`): enabled in Weeks 1-2 without AI OCR.
 * - Image / PDF / OCR formats (`isPixelOrPdf = true`): owned exclusively by `:adapter-kr-docs`,
 *   kept `DISABLED_VERIFIED` until scan evals pass, and tagged `TaintedPayload<T>` / `STAGED_UNVERIFIED` pre-LLM.
 */
enum class DocumentIntakeFormat(val isPixelOrPdf: Boolean) {
    CSV(false),
    XLSX(false),
    XLS(false),
    XML(false),
    HWPX(false),
    HWP(false),
    JSON(false),

    PDF(true),
    PNG(true),
    JPEG(true),
    TIFF(true),
    WEBP(true),
    BMP(true),
    HEIC(true),
    ;

    companion object {
        private val PIXEL_OR_PDF_EXTS = mapOf(
            "pdf" to PDF,
            "png" to PNG,
            "jpg" to JPEG,
            "jpeg" to JPEG,
            "tif" to TIFF,
            "tiff" to TIFF,
            "webp" to WEBP,
            "bmp" to BMP,
            "heic" to HEIC,
            "heif" to HEIC,
        )

        private val FLAT_EXTS = mapOf(
            "csv" to CSV,
            "xlsx" to XLSX,
            "xls" to XLS,
            "xml" to XML,
            "hwpx" to HWPX,
            "hwp" to HWP,
            "json" to JSON,
        )

        /**
         * Sniffs binary magic headers first (defeating extension-spoofing attacks such as a PDF or PNG
         * renamed to `.csv` or `.xlsx`), then falls back to file extension classification.
         */
        fun detectFormatStrict(fileName: String, bytes: ByteArray): DocumentIntakeFormat {
            val magicFormat = detectPixelOrPdfMagic(bytes)
            if (magicFormat != null) return magicFormat

            val ext = fileName.substringAfterLast('.', "").lowercase()
            PIXEL_OR_PDF_EXTS[ext]?.let { return it }
            FLAT_EXTS[ext]?.let { return it }
            throw Layer0Error("ERR_UNSUPPORTED_DOC_FORMAT", "Unsupported document format for '$fileName'")
        }

        fun detectPixelOrPdfMagic(bytes: ByteArray): DocumentIntakeFormat? {
            val pdfWindowLen = minOf(bytes.size, 1024)
            for (i in 0..(pdfWindowLen - 5)) {
                if (bytes[i] == '%'.code.toByte() &&
                    bytes[i + 1] == 'P'.code.toByte() &&
                    bytes[i + 2] == 'D'.code.toByte() &&
                    bytes[i + 3] == 'F'.code.toByte() &&
                    bytes[i + 4] == '-'.code.toByte()
                ) {
                    return PDF
                }
            }
            if (bytes.size >= 8 &&
                bytes[0] == 0x89.toByte() &&
                bytes[1] == 0x50.toByte() &&
                bytes[2] == 0x4E.toByte() &&
                bytes[3] == 0x47.toByte() &&
                bytes[4] == 0x0D.toByte() &&
                bytes[5] == 0x0A.toByte() &&
                bytes[6] == 0x1A.toByte() &&
                bytes[7] == 0x0A.toByte()
            ) {
                return PNG
            }
            if (bytes.size >= 3 &&
                bytes[0] == 0xFF.toByte() &&
                bytes[1] == 0xD8.toByte() &&
                bytes[2] == 0xFF.toByte()
            ) {
                return JPEG
            }
            if (bytes.size >= 4 &&
                ((bytes[0] == 0x49.toByte() && bytes[1] == 0x49.toByte() && bytes[2] == 0x2A.toByte() && bytes[3] == 0x00.toByte()) ||
                    (bytes[0] == 0x4D.toByte() && bytes[1] == 0x4D.toByte() && bytes[2] == 0x00.toByte() && bytes[3] == 0x2A.toByte()))
            ) {
                return TIFF
            }
            if (bytes.size >= 12 &&
                bytes[0] == 'R'.code.toByte() && bytes[1] == 'I'.code.toByte() && bytes[2] == 'F'.code.toByte() && bytes[3] == 'F'.code.toByte() &&
                bytes[8] == 'W'.code.toByte() && bytes[9] == 'E'.code.toByte() && bytes[10] == 'B'.code.toByte() && bytes[11] == 'P'.code.toByte()
            ) {
                return WEBP
            }
            // Validate 14-byte BITMAPFILEHEADER (magic 'BM', reserved bytes 6..9 == 0, valid size & pixel offset)
            // so legitimate flat CSV headers like "BM_CODE,..." never collide with BMP magic.
            if (bytes.size >= 14 &&
                bytes[0] == 'B'.code.toByte() &&
                bytes[1] == 'M'.code.toByte() &&
                bytes[6] == 0.toByte() &&
                bytes[7] == 0.toByte() &&
                bytes[8] == 0.toByte() &&
                bytes[9] == 0.toByte()
            ) {
                val declaredSize = (bytes[2].toInt() and 0xFF) or
                    ((bytes[3].toInt() and 0xFF) shl 8) or
                    ((bytes[4].toInt() and 0xFF) shl 16) or
                    ((bytes[5].toInt() and 0xFF) shl 24)
                val dataOffset = (bytes[10].toInt() and 0xFF) or
                    ((bytes[11].toInt() and 0xFF) shl 8) or
                    ((bytes[12].toInt() and 0xFF) shl 16) or
                    ((bytes[13].toInt() and 0xFF) shl 24)
                if (declaredSize >= 14 && dataOffset in 14..10_000_000) {
                    return BMP
                }
            }
            if (bytes.size >= 12 &&
                bytes[4] == 'f'.code.toByte() && bytes[5] == 't'.code.toByte() && bytes[6] == 'y'.code.toByte() && bytes[7] == 'p'.code.toByte() &&
                (String(bytes, 8, 4, Charsets.US_ASCII) in setOf("heic", "heix", "mif1"))
            ) {
                return HEIC
            }
            return null
        }
    }
}

enum class Bt02GateState {
    DISABLED_VERIFIED,
    SCAN_EVAL_PASSED_STAGED_ONLY,
}

data class Bt02IntakePolicy(
    val gateState: Bt02GateState = Bt02GateState.DISABLED_VERIFIED,
    val scanEvalReceiptSha256: String? = null,
) {
    init {
        if (gateState == Bt02GateState.SCAN_EVAL_PASSED_STAGED_ONLY) {
            val receipt = scanEvalReceiptSha256
            if (receipt == null || !SHA256_TAGGED_RX.matches(receipt)) {
                throw Layer0Error(
                    "ERR_BT02_EVAL_RECEIPT_REQUIRED",
                    "Enabling BT-02 OCR intake requires a valid sha256:<64-hex> scan eval receipt",
                )
            }
        }
    }

    companion object {
        private val SHA256_TAGGED_RX = Regex("^sha256:[0-9a-f]{64}$")
        val DEFAULT_DISABLED = Bt02IntakePolicy(gateState = Bt02GateState.DISABLED_VERIFIED)
    }
}

/**
 * Mandatory BT-02 pre-LLM quarantine envelope.
 * Pixel/OCR outputs MUST enter as `TaintedPayload<T>` with `STAGED_UNVERIFIED`,
 * `OriginTaint.EXTERNAL_UNTRUSTED`, and `taintEnvelope.verified == false` so illegal taint
 * downgrade is unrepresentable in Kotlin types.
 */
data class TaintedPayload<T>(
    val value: T,
    val lifecycleState: String = LIFECYCLE_STAGED_UNVERIFIED,
    val originTaint: OriginTaint = OriginTaint.EXTERNAL_UNTRUSTED,
    val sourceChannel: SourceChannel,
    val taintEnvelope: TaintEnvelope,
    val contentSha256: String,
    val quarantineReason: String,
) {
    init {
        if (lifecycleState != LIFECYCLE_STAGED_UNVERIFIED) {
            throw Layer0Error(
                "ERR_BT02_TAINT_DOWNGRADE_FORBIDDEN",
                "BT-02 pixel/OCR output MUST stay '$LIFECYCLE_STAGED_UNVERIFIED', got '$lifecycleState'",
            )
        }
        if (originTaint != OriginTaint.EXTERNAL_UNTRUSTED) {
            throw Layer0Error(
                "ERR_BT02_TAINT_DOWNGRADE_FORBIDDEN",
                "BT-02 pixel/OCR output MUST stay EXTERNAL_UNTRUSTED, got '$originTaint'",
            )
        }
        if (taintEnvelope.origin != OriginTaint.EXTERNAL_UNTRUSTED || taintEnvelope.verified) {
            throw Layer0Error(
                "ERR_BT02_TAINT_DOWNGRADE_FORBIDDEN",
                "BT-02 TaintEnvelope must have origin=EXTERNAL_UNTRUSTED and verified=false",
            )
        }
        if (sourceChannel.originTaint != OriginTaint.EXTERNAL_UNTRUSTED) {
            throw Layer0Error(
                "ERR_BT02_CHANNEL_TAINT_MISMATCH",
                "BT-02 OCR intake cannot claim trusted channel '${sourceChannel.name}'",
            )
        }
    }

    companion object {
        const val LIFECYCLE_STAGED_UNVERIFIED = "STAGED_UNVERIFIED"
        const val BT02_FENCE_TAG = "BT02_OCR_PIXEL_TAINTED"
    }
}

data class PixelOcrRequest(
    val entityId: EntityId,
    val fileName: String,
    val detectedFormat: DocumentIntakeFormat,
    val sourceChannel: SourceChannel,
    val contentSha256: String,
    val rawBytes: ByteArray,
)

data class OcrRawExtraction(
    val extractedText: String,
    val pageCount: Int,
    val engineId: String,
)

data class OcrExtractedDocument(
    val entityId: EntityId,
    val fileName: String,
    val detectedFormat: DocumentIntakeFormat,
    val normalizedText: String,
    val pageCount: Int,
    val engineId: String,
)

fun interface OcrModelInvoker {
    fun extractPixels(request: PixelOcrRequest): OcrRawExtraction
}

fun interface IntakePersistenceSink {
    fun stagePayload(payload: TaintedPayload<OcrExtractedDocument>)
}

/**
 * Exclusive `:adapter-kr-docs` runtime entry point for image/PDF/OCR intake (`BT-02`, `CS-021`).
 * Defaults fail-closed (`DISABLED_VERIFIED`): throws [Layer0Error] before invoking ANY OCR/LLM
 * model call or writing ANY database row.
 */
object Bt02OcrIntakeGateway {
    const val ERR_DISABLED_VERIFIED = "ERR_BT02_OCR_INTAKE_DISABLED_VERIFIED"

    /**
     * Enforces the Weeks 1-2 flat-export wall (`CS-021` + `BT-02`): rejects any image or PDF file
     * (including magic-byte-spoofed files renamed to `.csv`/`.xlsx`) fail-closed before parsing.
     */
    fun assertFlatExportAllowed(
        fileName: String,
        rawBytes: ByteArray,
        policy: Bt02IntakePolicy = Bt02IntakePolicy.DEFAULT_DISABLED,
    ): DocumentIntakeFormat {
        val detected = DocumentIntakeFormat.detectFormatStrict(fileName, rawBytes)
        if (detected.isPixelOrPdf && policy.gateState == Bt02GateState.DISABLED_VERIFIED) {
            throw Layer0Error(
                ERR_DISABLED_VERIFIED,
                "BT-02 image/PDF/OCR intake is DISABLED_VERIFIED (detected=${detected.name}, file='$fileName')",
            )
        }
        return detected
    }

    /**
     * Runtime image/PDF/OCR intake entry point.
     * - When `policy.gateState == DISABLED_VERIFIED` (the mandatory default): refuses fail-closed
     *   with `Layer0Error(ERR_BT02_OCR_INTAKE_DISABLED_VERIFIED)`, invoking ZERO model calls and
     *   writing ZERO DB rows.
     * - When explicitly unlocked post-scan-eval with a valid SHA-256 receipt: enforces external-only
     *   `SourceChannel`, invokes OCR, and unconditionally wraps output in `TaintedPayload`
     *   (`STAGED_UNVERIFIED` + `EXTERNAL_UNTRUSTED` + `verified = false`) pre-LLM.
     */
    fun intakeImageOrPdf(
        entityId: EntityId,
        fileName: String,
        rawBytes: ByteArray,
        claimedSourceChannel: String = "PDF_UPLOAD",
        policy: Bt02IntakePolicy = Bt02IntakePolicy.DEFAULT_DISABLED,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
        ocrModelInvoker: OcrModelInvoker,
        persistenceSink: IntakePersistenceSink? = null,
    ): TaintedPayload<OcrExtractedDocument> {
        // Fail-closed gate executes FIRST before touching OCR models or any DB connection.
        if (policy.gateState == Bt02GateState.DISABLED_VERIFIED) {
            throw Layer0Error(
                ERR_DISABLED_VERIFIED,
                "BT-02 image/PDF/OCR intake is DISABLED_VERIFIED behind Weeks 1-2 flat exports (CS-021); refused '$fileName'",
            )
        }
        if (rawBytes.size.toLong() > limits.maxTotalUncompressedBytes) {
            throw Layer0Error(
                "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                "Image/PDF payload '$fileName' exceeds cap=${limits.maxTotalUncompressedBytes}",
            )
        }
        val detected = DocumentIntakeFormat.detectFormatStrict(fileName, rawBytes)
        if (!detected.isPixelOrPdf) {
            throw Layer0Error(
                "ERR_BT02_NON_PIXEL_FORMAT",
                "Flat format '${detected.name}' must use deterministic Kotlin parser, not OCR gateway",
            )
        }
        val channel = SourceChannel.parseStrict(claimedSourceChannel, OriginTaint.EXTERNAL_UNTRUSTED)
        val sha256 = CanonicalJson.sha256Tagged(rawBytes)
        val rawOcr = ocrModelInvoker.extractPixels(
            PixelOcrRequest(
                entityId = entityId,
                fileName = fileName,
                detectedFormat = detected,
                sourceChannel = channel,
                contentSha256 = sha256,
                rawBytes = rawBytes,
            ),
        )
        val doc = OcrExtractedDocument(
            entityId = entityId,
            fileName = CanonicalJson.normalizeNfc(fileName),
            detectedFormat = detected,
            normalizedText = CanonicalJson.normalizeNfc(rawOcr.extractedText),
            pageCount = rawOcr.pageCount,
            engineId = CanonicalJson.normalizeNfc(rawOcr.engineId),
        )
        val tainted = TaintedPayload(
            value = doc,
            lifecycleState = TaintedPayload.LIFECYCLE_STAGED_UNVERIFIED,
            originTaint = OriginTaint.EXTERNAL_UNTRUSTED,
            sourceChannel = channel,
            taintEnvelope = TaintEnvelope(
                origin = OriginTaint.EXTERNAL_UNTRUSTED,
                verified = false,
                fenceTags = listOf(TaintedPayload.BT02_FENCE_TAG, TaintedPayload.LIFECYCLE_STAGED_UNVERIFIED),
            ),
            contentSha256 = sha256,
            quarantineReason = "BT-02 pixel/OCR output quarantined as STAGED_UNVERIFIED pre-LLM",
        )
        persistenceSink?.stagePayload(tainted)
        return tainted
    }
}
