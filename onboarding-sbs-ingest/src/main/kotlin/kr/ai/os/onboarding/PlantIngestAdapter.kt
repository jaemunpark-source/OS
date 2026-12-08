package kr.ai.os.onboarding

import com.fasterxml.jackson.databind.JsonNode
import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.PeriodId
import kr.ai.os.core.SourceChannel
import kr.ai.os.core.WriteGate
import java.nio.charset.StandardCharsets
import java.sql.Date
import java.sql.Timestamp
import java.text.Normalizer
import java.time.Instant
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.util.UUID

enum class PlantInputFormat { CSV, SFTP_BATCH, REST_JSON, OPC_UA_JSON }

enum class PlantMovementKind {
    MATERIAL_ISSUE,
    WIP_CONSUME,
    FINISHED_GOODS_RECEIPT,
    SCRAP_YIELD,
    OVERHEAD_ALLOC,
}

enum class PlantIngestStatus { STAGED, IDEMPOTENT_REPLAY }

data class PlantIngestRequest(
    val entityId: EntityId,
    val batchId: String,
    val inputFormat: PlantInputFormat,
    val transportVerb: String,
    val sourceUri: String,
    val payloadBytes: ByteArray,
    val expectedDropSha256: String? = null,
    val requestMetadata: Map<String, String> = emptyMap(),
    val ingestedAtUtc: Instant = Instant.now(),
)

data class NormalizedPlantCogsLotRow(
    val stagingId: UUID = UUID.randomUUID(),
    val batchId: String,
    val workOrderNo: String,
    val plantCode: String,
    val lineCode: String,
    val occurredOn: LocalDate,
    val attributedPeriod: PeriodId,
    val itemId: String,
    val lotId: String,
    val parentLotId: String?,
    val movementKind: PlantMovementKind,
    val qtyMinor: Long,
    val unitCode: String,
    val unitScale: Short,
    val scrapQtyMinor: Long,
    val materialCostKrw: Long,
    val laborCostKrw: Long,
    val overheadCostKrw: Long,
    val totalCogsKrw: Long,
    val sourceLineNo: Int,
)

data class Tx03aPlantStagingBatchRef(
    val stagingBatchRef: String,
    val ingestUuid: UUID,
    val entityId: EntityId,
    val batchId: String,
    val attributedPeriods: List<PeriodId>,
    val rowCount: Int,
    val totalCogsKrw: Long,
    val payloadSha256: String,
)

data class PlantIngestResult(
    val ingestUuid: UUID,
    val entityId: EntityId,
    val batchId: String,
    val inputFormat: PlantInputFormat,
    val transportMode: String,
    val sourceChannel: SourceChannel,
    val status: PlantIngestStatus,
    val payloadSha256: String,
    val rows: List<NormalizedPlantCogsLotRow>,
    val totalCogsKrw: Long,
    val watermarkStampedUtc: Instant,
    val tx03aStagingBatchRef: Tx03aPlantStagingBatchRef? = null,
)

object PlantExH04WriteControlFirewall {
    private val ALLOWED_READ_ONLY_VERBS_BY_FORMAT: Map<PlantInputFormat, Set<String>> = mapOf(
        PlantInputFormat.CSV to setOf("READ_ONLY_FILE", "FILE_READ", "SNAPSHOT_READ"),
        PlantInputFormat.SFTP_BATCH to setOf("SFTP_PULL_READONLY", "SFTP_GET", "SFTP_PULL"),
        PlantInputFormat.REST_JSON to setOf("GET", "HTTP_GET_READONLY"),
        PlantInputFormat.OPC_UA_JSON to setOf("OPCUA_READ_ONLY", "READ_RESPONSE", "SUBSCRIBE_READONLY", "SNAPSHOT_READ"),
    )

    private val FORBIDDEN_WRITE_VERBS = setOf(
        "POST", "PUT", "PATCH", "DELETE", "SFTP_PUT", "SFTP_WRITE", "SFTP_UPLOAD",
        "OPCUA_WRITE", "OPCUA_CALL_METHOD", "MODBUS_WRITE", "PLC_WRITE", "MES_WRITEBACK",
        "WRITE", "CONTROL", "COMMAND", "EXECUTE", "MUTATE", "WRITEBACK",
    )

    private val FORBIDDEN_WRITE_COMPACT_MARKERS = listOf(
        "writerequest", "callmethodrequest", "writenode", "writevalue",
        "writeregister", "writecoil", "writeholdingregister", "setpoint",
        "writesingleregister", "writesinglecoil", "writemultipleregisters", "writemultiplecoils",
        "callmethod", "methodcall",
        "plcwrite", "meswriteback", "machinecommand", "actuator",
        "startmachine", "stopmachine", "emergencystop", "overridespeed",
        "controlcmd", "controlcommand", "recipepush", "valveopen",
        "conveyorspeed", "targetrpm", "opcuawrite", "writebacktarget",
        "modbuswrite", "sftpput", "sftpwrite", "sftpupload",
        "plccommand", "plccmd", "mescommand", "writeback",
        "설비제어", "제어명령", "쓰기명령", "긴급정지", "운전정지",
        "밸브개방", "레시피전송", "설정값변경",
    )

    private val CONTROL_FIELD_KEYS_COMPACT = setOf(
        "messagetype", "operation", "op", "action", "method", "command", "cmd", "mode", "direction", "verb",
    )

    private val FORBIDDEN_CSV_WRITE_HEADERS_COMPACT = setOf(
        "command", "cmd", "action", "op", "operation", "writeback", "setpoint",
        "actuator", "control", "controlcmd", "plc", "recipe", "targetrpm", "speedoverride",
    )

    private val COMPACT_SEP_REGEX = Regex("""[\p{P}\p{S}\p{Z}\s]+""")
    private val BARE_SEP_NORM_REGEX = Regex("""[‐‑‒–—./:·;|,=+!?_\\-]+""")
    private val FORMAT_OR_COMBINING_REGEX = Regex("""[\p{Cf}\p{Mn}\u180E\u3164\uFFA0\u115F\u1160]+""")
    private val CAMEL_BOUNDARY_1 = Regex("""(?<=[a-z])(?=[A-Z])""")
    private val CAMEL_BOUNDARY_2 = Regex("""(?<=[A-Z])(?=[A-Z][a-z])""")
    private val BARE_WRITE_VERB_WORD_REGEX = Regex("""(?<![A-Z0-9])(WRITE|COMMAND|CONTROL|EXECUTE|MUTATE)(?![A-Z0-9])""")

    private fun hexVal(ch: Char): Int = when (ch) {
        in '0'..'9' -> ch - '0'
        in 'a'..'f' -> ch - 'a' + 10
        in 'A'..'F' -> ch - 'A' + 10
        else -> -1
    }

    internal fun decodePercentEscapesUpTo3Rounds(input: String): String {
        var cur = input
        repeat(3) {
            if (!cur.contains('%')) return cur
            val out = StringBuilder(cur.length)
            var i = 0
            var changed = false
            while (i < cur.length) {
                if (cur[i] == '%' && i + 2 < cur.length && hexVal(cur[i + 1]) >= 0 && hexVal(cur[i + 2]) >= 0) {
                    val bytes = java.io.ByteArrayOutputStream()
                    while (i + 2 < cur.length && cur[i] == '%' && hexVal(cur[i + 1]) >= 0 && hexVal(cur[i + 2]) >= 0) {
                        val b = (hexVal(cur[i + 1]) shl 4) or hexVal(cur[i + 2])
                        bytes.write(b)
                        i += 3
                        changed = true
                    }
                    out.append(String(bytes.toByteArray(), StandardCharsets.UTF_8))
                } else {
                    out.append(cur[i])
                    i++
                }
            }
            if (!changed) return cur
            val next = out.toString()
            if (next == cur) return cur
            cur = next
        }
        return cur
    }

    private fun rawAndPercentDecoded(input: String): List<String> {
        val decoded = decodePercentEscapesUpTo3Rounds(input)
        val foldedDecoded = decodePercentEscapesUpTo3Rounds(foldAndNormalize(input))
        return linkedSetOf(input, decoded, foldedDecoded).toList()
    }

    internal fun foldAndNormalize(input: String): String {
        val nfkc = Normalizer.normalize(input, Normalizer.Form.NFKC)
        val nfdStripped = Normalizer.normalize(nfkc, Normalizer.Form.NFD).replace(FORMAT_OR_COMBINING_REGEX, "")
        return CanonicalJson.normalizeNfc(nfdStripped)
    }

    internal fun normalizeCompact(input: String): String =
        foldAndNormalize(input).lowercase().replace(COMPACT_SEP_REGEX, "")

    internal fun findBareWriteVerb(input: String): String? {
        for (variant in rawAndPercentDecoded(input)) {
            val folded = foldAndNormalize(variant).replace(BARE_SEP_NORM_REGEX, " ")
            val split = folded
                .replace(CAMEL_BOUNDARY_1, " ")
                .replace(CAMEL_BOUNDARY_2, " ")
                .uppercase()
            BARE_WRITE_VERB_WORD_REGEX.find(split)?.groupValues?.get(1)?.let { return it }
        }
        return null
    }

    private fun findForbiddenCompactMarker(input: String): String? {
        for (variant in rawAndPercentDecoded(input)) {
            val compact = normalizeCompact(variant)
            for (marker in FORBIDDEN_WRITE_COMPACT_MARKERS) {
                if (compact.contains(marker)) return marker
            }
        }
        return null
    }

    fun enforceReadOnlyEnvelope(request: PlantIngestRequest): String {
        val verbUpper = foldAndNormalize(request.transportVerb).trim().uppercase()
        for (verbVariant in rawAndPercentDecoded(request.transportVerb)) {
            val vu = foldAndNormalize(verbVariant).trim().uppercase()
            if (vu in FORBIDDEN_WRITE_VERBS ||
                findForbiddenCompactMarker(verbVariant) != null ||
                findBareWriteVerb(verbVariant) != null
            ) {
                throw OnboardingError(
                    "ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN",
                    "EX-H04 hard-blocked non-read-only plant transport verb '$vu' on format ${request.inputFormat}",
                )
            }
        }
        val allowedVerbs = ALLOWED_READ_ONLY_VERBS_BY_FORMAT.getValue(request.inputFormat)
        if (verbUpper !in allowedVerbs) {
            throw OnboardingError(
                "ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN",
                "EX-H04 requires strict read-only transport verb in $allowedVerbs for ${request.inputFormat}; got '$verbUpper'",
            )
        }

        for (uriVariant in rawAndPercentDecoded(request.sourceUri)) {
            val uriNorm = foldAndNormalize(uriVariant).trim()
            if (uriNorm.contains("..") || uriNorm.contains("\\")) {
                throw OnboardingError("ERR_PLANT_UNSAFE_SOURCE_URI", "Unsafe path traversal in plant sourceUri: '$uriNorm'")
            }
            findBareWriteVerb(uriNorm)?.let { verb ->
                throw OnboardingError(
                    "ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN",
                    "EX-H04 hard-blocked bare write-control verb '$verb' in sourceUri",
                )
            }
            findForbiddenCompactMarker(uriNorm)?.let { marker ->
                throw OnboardingError(
                    "ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN",
                    "EX-H04 hard-blocked machine write-control / PLC / MES writeback marker '$marker' in sourceUri",
                )
            }
        }
        for ((k, v) in request.requestMetadata) {
            for (kv in rawAndPercentDecoded(k)) {
                val kUpper = foldAndNormalize(kv).trim().uppercase()
                if (kUpper in FORBIDDEN_WRITE_VERBS) {
                    throw OnboardingError(
                        "ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN",
                        "EX-H04 hard-blocked write-control verb '$kUpper' in request metadata key",
                    )
                }
                findBareWriteVerb(kv)?.let { verb ->
                    throw OnboardingError(
                        "ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN",
                        "EX-H04 hard-blocked bare write-control verb '$verb' in request metadata key '$k'",
                    )
                }
                findForbiddenCompactMarker(kv)?.let { marker ->
                    throw OnboardingError(
                        "ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN",
                        "EX-H04 hard-blocked machine write-control / PLC / MES writeback marker '$marker' in request metadata",
                    )
                }
            }
            for (vv in rawAndPercentDecoded(v)) {
                val vUpper = foldAndNormalize(vv).trim().uppercase()
                if (vUpper in FORBIDDEN_WRITE_VERBS) {
                    throw OnboardingError(
                        "ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN",
                        "EX-H04 hard-blocked write-control verb '$k=$vUpper' in request metadata",
                    )
                }
                findBareWriteVerb(vv)?.let { verb ->
                    throw OnboardingError(
                        "ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN",
                        "EX-H04 hard-blocked bare write-control verb '$verb' in request metadata value '$k'",
                    )
                }
                findForbiddenCompactMarker(vv)?.let { marker ->
                    throw OnboardingError(
                        "ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN",
                        "EX-H04 hard-blocked machine write-control / PLC / MES writeback marker '$marker' in request metadata",
                    )
                }
            }
        }

        return when (request.inputFormat) {
            PlantInputFormat.CSV -> "READ_ONLY_FILE"
            PlantInputFormat.SFTP_BATCH -> "SFTP_PULL_READONLY"
            PlantInputFormat.REST_JSON -> "HTTP_GET_READONLY"
            PlantInputFormat.OPC_UA_JSON -> "OPCUA_READ_ONLY"
        }
    }

    fun assertNoWriteControlInJson(node: JsonNode, path: String = "$") {
        when {
            node.isObject -> {
                val fields = node.fields()
                while (fields.hasNext()) {
                    val (k, v) = fields.next()
                    val kCompact = normalizeCompact(k)
                    findBareWriteVerb(k)?.let { verb ->
                        throw OnboardingError(
                            "ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN",
                            "EX-H04 hard-blocked bare write-control verb '$verb' in JSON key '$k' at $path",
                        )
                    }
                    findForbiddenCompactMarker(k)?.let { marker ->
                        throw OnboardingError(
                            "ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN",
                            "EX-H04 hard-blocked write-control key '$k' (marker '$marker') at $path",
                        )
                    }
                    if (rawAndPercentDecoded(k).any { normalizeCompact(it) in CONTROL_FIELD_KEYS_COMPACT } && v.isTextual) {
                        for (valVariant in rawAndPercentDecoded(v.asText())) {
                            val vl = foldAndNormalize(valVariant).trim().uppercase()
                            if (vl in FORBIDDEN_WRITE_VERBS ||
                                findForbiddenCompactMarker(valVariant) != null ||
                                findBareWriteVerb(valVariant) != null
                            ) {
                                throw OnboardingError(
                                    "ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN",
                                    "EX-H04 hard-blocked write-control operation '$k=$vl' at $path",
                                )
                            }
                        }
                    }
                    assertNoWriteControlInJson(v, "$path.$k")
                }
            }
            node.isArray -> {
                for (i in 0 until node.size()) {
                    assertNoWriteControlInJson(node[i], "$path[$i]")
                }
            }
            node.isTextual -> {
                val textVal = node.asText()
                findBareWriteVerb(textVal)?.let { verb ->
                    throw OnboardingError(
                        "ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN",
                        "EX-H04 hard-blocked bare write-control verb '$verb' in JSON scalar at $path",
                    )
                }
                findForbiddenCompactMarker(textVal)?.let { marker ->
                    throw OnboardingError(
                        "ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN",
                        "EX-H04 hard-blocked write-control payload token '$marker' at $path",
                    )
                }
            }
        }
    }

    fun assertNoWriteControlInFlatText(text: String) {
        findForbiddenCompactMarker(text)?.let { marker ->
            throw OnboardingError(
                "ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN",
                "EX-H04 hard-blocked write-control command token '$marker' inside flat plant file",
            )
        }
    }

    fun assertNoWriteControlCsvHeaders(headers: List<String>) {
        for (h in headers) {
            for (hv in rawAndPercentDecoded(h)) {
                val hc = normalizeCompact(hv)
                if (hc in FORBIDDEN_CSV_WRITE_HEADERS_COMPACT ||
                    findForbiddenCompactMarker(hv) != null ||
                    findBareWriteVerb(hv) != null
                ) {
                    throw OnboardingError(
                        "ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN",
                        "EX-H04 hard-blocked write-control CSV header column '$h'",
                    )
                }
            }
        }
    }

    fun assertNoWriteControlCsvCells(cols: List<String>, lineNo: Int) {
        for (c in cols) {
            val trimmed = foldAndNormalize(c).trim()
            if (trimmed.isEmpty()) continue
            findBareWriteVerb(c)?.let { verb ->
                throw OnboardingError(
                    "ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN",
                    "EX-H04 hard-blocked bare write-control verb '$verb' in CSV cell at line #$lineNo",
                )
            }
            findForbiddenCompactMarker(c)?.let { marker ->
                throw OnboardingError(
                    "ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN",
                    "EX-H04 hard-blocked write-control marker '$marker' in CSV cell at line #$lineNo",
                )
            }
        }
    }
}

object PlantPayloadNormalizer {
    private val PERIOD_FMT: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM")

    fun normalize(request: PlantIngestRequest): Pair<String, List<NormalizedPlantCogsLotRow>> {
        val transportMode = PlantExH04WriteControlFirewall.enforceReadOnlyEnvelope(request)
        if (request.batchId.isBlank() || request.batchId.length > 96) {
            throw OnboardingError("ERR_PLANT_INVALID_BATCH_ID", "Invalid plant batchId '${request.batchId}'")
        }
        if (request.payloadBytes.isEmpty()) {
            throw OnboardingError("ERR_PLANT_EMPTY_PAYLOAD", "Plant ingest payload is empty")
        }
        if (request.expectedDropSha256 != null) {
            val actualSha = CanonicalJson.sha256Tagged(request.payloadBytes)
            if (actualSha != request.expectedDropSha256) {
                throw OnboardingError(
                    "ERR_PLANT_DROP_CHECKSUM_MISMATCH",
                    "SFTP/file drop SHA-256 mismatch (expected ${request.expectedDropSha256}, actual $actualSha)",
                )
            }
        }

        val rows = when (request.inputFormat) {
            PlantInputFormat.CSV -> parsePlantCsv(request.batchId, request.payloadBytes)
            PlantInputFormat.SFTP_BATCH -> {
                val (text, _, _) = Sw00LocalPiiScrubber.decodeFlatTextStrict(request.payloadBytes)
                val trimmed = text.trimStart()
                if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
                    parseRestJson(request.batchId, request.payloadBytes)
                } else {
                    parsePlantCsv(request.batchId, request.payloadBytes)
                }
            }
            PlantInputFormat.REST_JSON -> parseRestJson(request.batchId, request.payloadBytes)
            PlantInputFormat.OPC_UA_JSON -> parseOpcUaJson(request.batchId, request.payloadBytes)
        }

        if (rows.isEmpty()) {
            throw OnboardingError("ERR_PLANT_EMPTY_PAYLOAD", "Normalized plant payload produced 0 COGS/lot rows")
        }
        return transportMode to rows
    }

    private fun parsePlantCsv(batchId: String, bytes: ByteArray): List<NormalizedPlantCogsLotRow> {
        val (text, _, _) = Sw00LocalPiiScrubber.decodeFlatTextStrict(bytes)
        PlantExH04WriteControlFirewall.assertNoWriteControlInFlatText(text)
        val records = Sw00LocalPiiScrubber.parseDelimitedRecords(text, ',')
            .filter { (_, cols) -> cols.any { it.isNotBlank() } }
        if (records.size < 2) {
            throw OnboardingError("ERR_PLANT_EMPTY_PAYLOAD", "Plant CSV requires header and >=1 data row")
        }
        val headers = records[0].second.map { CanonicalJson.normalizeNfc(it).trim().lowercase() }
        PlantExH04WriteControlFirewall.assertNoWriteControlCsvHeaders(headers)
        val idxByName = headers.withIndex().associate { (i, h) -> h to i }

        fun cell(cols: List<String>, vararg keys: String): String {
            for (k in keys) {
                val idx = idxByName[k] ?: continue
                val v = cols.getOrNull(idx)?.trim() ?: ""
                if (v.isNotEmpty()) return CanonicalJson.normalizeNfc(v)
            }
            return ""
        }

        val out = ArrayList<NormalizedPlantCogsLotRow>(records.size - 1)
        for (i in 1 until records.size) {
            val (lineNo, cols) = records[i]
            PlantExH04WriteControlFirewall.assertNoWriteControlCsvCells(cols, lineNo)
            val workOrder = cell(cols, "work_order_no", "work_order", "wo_no").ifBlank {
                throw OnboardingError("ERR_PLANT_MISSING_FIELD", "Missing work_order_no at CSV line $lineNo")
            }
            val plantCode = cell(cols, "plant_code", "plant").ifBlank { "PLANT-01" }
            val lineCode = cell(cols, "line_code", "line")
            val occurredOn = Sw00ErpNormalizer.parseFlexibleDate(cell(cols, "occurred_on", "production_date", "date"))
                ?: throw OnboardingError("ERR_PLANT_INVALID_DATE", "Invalid occurred_on at CSV line $lineNo")
            val periodRaw = cell(cols, "attributed_period", "period").ifBlank { occurredOn.format(PERIOD_FMT) }
            val period = PeriodId(periodRaw)
            val itemId = cell(cols, "item_id", "sku_code", "item_code").ifBlank {
                throw OnboardingError("ERR_PLANT_MISSING_FIELD", "Missing item_id at CSV line $lineNo")
            }
            val lotId = cell(cols, "lot_id", "lot_no").ifBlank {
                throw OnboardingError("ERR_PLANT_MISSING_FIELD", "Missing lot_id at CSV line $lineNo")
            }
            val parentLot = cell(cols, "parent_lot_id", "consumed_lot_id").ifBlank { null }
            val movementKind = parseMovementKind(cell(cols, "movement_kind", "event_kind"), lineNo)
            val qtyMinor = Sw00ErpNormalizer.parseStrictIntegerKrw(cell(cols, "qty_minor", "qty"), "qty_minor@line:$lineNo")
            val unitCode = cell(cols, "unit_code", "uom").ifBlank { "EA" }
            val unitScale = parseStrictUnitScale(
                Sw00ErpNormalizer.parseStrictIntegerKrw(
                    cell(cols, "unit_scale").ifBlank { "0" },
                    "unit_scale@line:$lineNo",
                ),
                "CSV line #$lineNo",
            )
            val scrapQty = Sw00ErpNormalizer.parseStrictIntegerKrw(
                cell(cols, "scrap_qty_minor", "scrap_qty").ifBlank { "0" },
                "scrap_qty_minor@line:$lineNo",
            )
            val matCost = Sw00ErpNormalizer.parseStrictIntegerKrw(
                cell(cols, "material_cost_krw").ifBlank { "0" },
                "material_cost_krw@line:$lineNo",
            )
            val laborCost = Sw00ErpNormalizer.parseStrictIntegerKrw(
                cell(cols, "labor_cost_krw").ifBlank { "0" },
                "labor_cost_krw@line:$lineNo",
            )
            val ovhCost = Sw00ErpNormalizer.parseStrictIntegerKrw(
                cell(cols, "overhead_cost_krw").ifBlank { "0" },
                "overhead_cost_krw@line:$lineNo",
            )
            val statedTotalRaw = cell(cols, "total_cogs_krw")
            val computedTotal = addExactKrw(
                addExactKrw(matCost, laborCost, "csv.cogs.mat+labor@line:$lineNo"),
                ovhCost,
                "csv.cogs.total@line:$lineNo",
            )
            if (statedTotalRaw.isNotBlank()) {
                val stated = Sw00ErpNormalizer.parseStrictIntegerKrw(statedTotalRaw, "total_cogs_krw@line:$lineNo")
                if (stated != computedTotal) {
                    throw OnboardingError(
                        "ERR_PLANT_COGS_SUM_MISMATCH",
                        "Line $lineNo total_cogs_krw=$stated != material+labor+overhead=$computedTotal",
                    )
                }
            }
            validateRowBounds(qtyMinor, unitScale, scrapQty, matCost, laborCost, ovhCost, lineNo)
            out.add(
                NormalizedPlantCogsLotRow(
                    batchId = batchId,
                    workOrderNo = workOrder,
                    plantCode = plantCode,
                    lineCode = lineCode,
                    occurredOn = occurredOn,
                    attributedPeriod = period,
                    itemId = itemId,
                    lotId = lotId,
                    parentLotId = parentLot,
                    movementKind = movementKind,
                    qtyMinor = qtyMinor,
                    unitCode = unitCode,
                    unitScale = unitScale,
                    scrapQtyMinor = scrapQty,
                    materialCostKrw = matCost,
                    laborCostKrw = laborCost,
                    overheadCostKrw = ovhCost,
                    totalCogsKrw = computedTotal,
                    sourceLineNo = lineNo,
                ),
            )
        }
        return out
    }

    private fun parseRestJson(batchId: String, bytes: ByteArray): List<NormalizedPlantCogsLotRow> {
        val root = parseAndGuardJson(bytes)
        val recordsNode = when {
            root.isArray -> root
            root.has("records") && root["records"].isArray -> root["records"]
            root.has("lots") && root["lots"].isArray -> root["lots"]
            root.has("items") && root["items"].isArray -> root["items"]
            else -> throw OnboardingError("ERR_PLANT_SCHEMA_INVALID", "REST JSON requires records[]/lots[]/items[] array")
        }
        val defaultPlant = root.path("plant_code").asText("PLANT-01")
        val out = ArrayList<NormalizedPlantCogsLotRow>(recordsNode.size())
        for (i in 0 until recordsNode.size()) {
            val rec = recordsNode[i]
            val lineNo = i + 1
            val workOrder = requireText(rec, "work_order_no", lineNo)
            val plantCode = rec.path("plant_code").asText(defaultPlant).ifBlank { defaultPlant }
            val lineCode = rec.path("line_code").asText("")
            val occurredOn = Sw00ErpNormalizer.parseFlexibleDate(requireText(rec, "occurred_on", lineNo))
                ?: throw OnboardingError("ERR_PLANT_INVALID_DATE", "Invalid occurred_on at REST record #$lineNo")
            val period = PeriodId(rec.path("attributed_period").asText(occurredOn.format(PERIOD_FMT)))
            val itemId = requireText(rec, "item_id", lineNo)
            val lotId = requireText(rec, "lot_id", lineNo)
            val parentLot = rec.path("parent_lot_id").takeIf { !it.isMissingNode && !it.isNull && it.asText().isNotBlank() }?.asText()
            val movementKind = parseMovementKind(rec.path("movement_kind").asText("FINISHED_GOODS_RECEIPT"), lineNo)
            val (qtyMinor, unitScale) = extractExactQtyAndScale(rec, lineNo)
            val unitCode = rec.path("unit_code").asText("EA").ifBlank { "EA" }
            val scrapQty = extractOptionalLong(rec, "scrap_qty_minor", lineNo)
            val matCost = extractOptionalLong(rec, "material_cost_krw", lineNo)
            val laborCost = extractOptionalLong(rec, "labor_cost_krw", lineNo)
            val ovhCost = extractOptionalLong(rec, "overhead_cost_krw", lineNo)
            val computedTotal = addExactKrw(
                addExactKrw(matCost, laborCost, "rest.cogs.mat+labor#$lineNo"),
                ovhCost,
                "rest.cogs.total#$lineNo",
            )
            if (rec.has("total_cogs_krw") && !rec["total_cogs_krw"].isNull) {
                val stated = extractOptionalLong(rec, "total_cogs_krw", lineNo)
                if (stated != computedTotal) {
                    throw OnboardingError("ERR_PLANT_COGS_SUM_MISMATCH", "REST record #$lineNo total_cogs_krw=$stated != $computedTotal")
                }
            }
            validateRowBounds(qtyMinor, unitScale, scrapQty, matCost, laborCost, ovhCost, lineNo)
            out.add(
                NormalizedPlantCogsLotRow(
                    batchId = batchId,
                    workOrderNo = workOrder,
                    plantCode = plantCode,
                    lineCode = lineCode,
                    occurredOn = occurredOn,
                    attributedPeriod = period,
                    itemId = itemId,
                    lotId = lotId,
                    parentLotId = parentLot,
                    movementKind = movementKind,
                    qtyMinor = qtyMinor,
                    unitCode = unitCode,
                    unitScale = unitScale,
                    scrapQtyMinor = scrapQty,
                    materialCostKrw = matCost,
                    laborCostKrw = laborCost,
                    overheadCostKrw = ovhCost,
                    totalCogsKrw = computedTotal,
                    sourceLineNo = lineNo,
                ),
            )
        }
        return out
    }

    private fun parseOpcUaJson(batchId: String, bytes: ByteArray): List<NormalizedPlantCogsLotRow> {
        val root = parseAndGuardJson(bytes)
        val msgType = root.path("messageType").asText(root.path("MessageType").asText("")).trim()
        val allowedMsgTypes = setOf("ReadResponse", "DataSetMessage", "Snapshot", "ua-data")
        if (msgType.isEmpty() || msgType !in allowedMsgTypes) {
            throw OnboardingError(
                "ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN",
                "OPC-UA JSON must declare read-only messageType in $allowedMsgTypes; got '$msgType'",
            )
        }

        val defaultPlant = root.path("plantCode").asText(root.path("plant_code").asText("PLANT-OPCUA"))
        val messagesNode = when {
            root.has("messages") && root["messages"].isArray -> root["messages"]
            root.has("Messages") && root["Messages"].isArray -> root["Messages"]
            root.has("nodes") && root["nodes"].isArray -> root["nodes"]
            else -> throw OnboardingError("ERR_PLANT_SCHEMA_INVALID", "OPC-UA JSON requires messages[]/nodes[] array")
        }

        val out = ArrayList<NormalizedPlantCogsLotRow>(messagesNode.size())
        for (i in 0 until messagesNode.size()) {
            val msg = messagesNode[i]
            val lineNo = i + 1
            val payload = if (msg.has("payload") && msg["payload"].isObject) msg["payload"] else msg
            val values = flattenOpcUaPayload(payload)

            val workOrder = values["work_order_no"] ?: values["workorder"]
                ?: throw OnboardingError("ERR_PLANT_MISSING_FIELD", "OPC-UA message #$lineNo missing work_order_no")
            val plantCode = values["plant_code"] ?: defaultPlant
            val lineCode = values["line_code"] ?: ""
            val occurredRaw = values["occurred_on"] ?: values["timestamp"]?.take(10)
                ?: throw OnboardingError("ERR_PLANT_INVALID_DATE", "OPC-UA message #$lineNo missing occurred_on/timestamp")
            val occurredOn = Sw00ErpNormalizer.parseFlexibleDate(occurredRaw)
                ?: throw OnboardingError("ERR_PLANT_INVALID_DATE", "Invalid date '$occurredRaw' in OPC-UA message #$lineNo")
            val period = PeriodId(values["attributed_period"] ?: occurredOn.format(PERIOD_FMT))
            val itemId = values["item_id"] ?: values["sku"]
                ?: throw OnboardingError("ERR_PLANT_MISSING_FIELD", "OPC-UA message #$lineNo missing item_id")
            val lotId = values["lot_id"] ?: values["lot"]
                ?: throw OnboardingError("ERR_PLANT_MISSING_FIELD", "OPC-UA message #$lineNo missing lot_id")
            val parentLot = values["parent_lot_id"]?.takeIf { it.isNotBlank() }
            val movementKind = parseMovementKind(values["movement_kind"] ?: "FINISHED_GOODS_RECEIPT", lineNo)
            val qtyMinor = Sw00ErpNormalizer.parseStrictIntegerKrw(
                values["qty_minor"] ?: values["good_qty_minor"] ?: values["qty"] ?: "0",
                "opcua.qty_minor#$lineNo",
            )
            val unitCode = values["unit_code"] ?: "EA"
            val unitScale = parseStrictUnitScale(
                Sw00ErpNormalizer.parseStrictIntegerKrw(values["unit_scale"] ?: "0", "opcua.unit_scale#$lineNo"),
                "OPC-UA message #$lineNo",
            )
            val scrapQty = Sw00ErpNormalizer.parseStrictIntegerKrw(values["scrap_qty_minor"] ?: "0", "opcua.scrap_qty#$lineNo")
            val matCost = Sw00ErpNormalizer.parseStrictIntegerKrw(values["material_cost_krw"] ?: "0", "opcua.material_cost#$lineNo")
            val laborCost = Sw00ErpNormalizer.parseStrictIntegerKrw(values["labor_cost_krw"] ?: "0", "opcua.labor_cost#$lineNo")
            val ovhCost = Sw00ErpNormalizer.parseStrictIntegerKrw(values["overhead_cost_krw"] ?: "0", "opcua.overhead_cost#$lineNo")
            val totalCogs = addExactKrw(
                addExactKrw(matCost, laborCost, "opcua.cogs.mat+labor#$lineNo"),
                ovhCost,
                "opcua.cogs.total#$lineNo",
            )
            val statedTotalRaw = values["total_cogs_krw"]
            if (!statedTotalRaw.isNullOrBlank()) {
                val statedTotal = Sw00ErpNormalizer.parseStrictIntegerKrw(statedTotalRaw, "opcua.total_cogs_krw#$lineNo")
                if (statedTotal != totalCogs) {
                    throw OnboardingError(
                        "ERR_PLANT_COGS_SUM_MISMATCH",
                        "OPC-UA message #$lineNo total_cogs_krw=$statedTotal != material+labor+overhead=$totalCogs",
                    )
                }
            }
            validateRowBounds(qtyMinor, unitScale, scrapQty, matCost, laborCost, ovhCost, lineNo)

            out.add(
                NormalizedPlantCogsLotRow(
                    batchId = batchId,
                    workOrderNo = workOrder,
                    plantCode = plantCode,
                    lineCode = lineCode,
                    occurredOn = occurredOn,
                    attributedPeriod = period,
                    itemId = itemId,
                    lotId = lotId,
                    parentLotId = parentLot,
                    movementKind = movementKind,
                    qtyMinor = qtyMinor,
                    unitCode = unitCode,
                    unitScale = unitScale,
                    scrapQtyMinor = scrapQty,
                    materialCostKrw = matCost,
                    laborCostKrw = laborCost,
                    overheadCostKrw = ovhCost,
                    totalCogsKrw = totalCogs,
                    sourceLineNo = lineNo,
                ),
            )
        }
        return out
    }

    private fun parseAndGuardJson(bytes: ByteArray): JsonNode {
        val text = String(bytes, StandardCharsets.UTF_8)
        val root = try {
            CanonicalJson.mapper.readTree(text)
        } catch (ex: Exception) {
            throw OnboardingError("ERR_PLANT_INVALID_JSON", "Malformed JSON payload: ${ex.message}")
        }
        PlantExH04WriteControlFirewall.assertNoWriteControlInJson(root)
        try {
            CanonicalJson.assertNoFloats(root)
        } catch (ex: Layer0Error) {
            throw OnboardingError(ex.code, ex.message)
        }
        return root
    }

    private fun flattenOpcUaPayload(payload: JsonNode): Map<String, String> {
        val out = linkedMapOf<String, String>()
        val fields = payload.fields()
        while (fields.hasNext()) {
            val (rawKey, node) = fields.next()
            // Normalize OPC-UA NodeId keys like "ns=2;s=Line1.lot_id" -> "lot_id"
            val normKey = rawKey.substringAfterLast(';').substringAfter("s=").substringAfterLast('.').lowercase()
            val unwrapped = when {
                node.isObject && node.has("Value") -> node["Value"]
                node.isObject && node.has("value") -> node["value"]
                else -> node
            }
            val valueStr = if (unwrapped.isObject && unwrapped.has("v") && unwrapped.has("scale")) {
                if (normKey == "qty_minor" || normKey == "good_qty_minor" || normKey == "qty") {
                    out["unit_scale"] = unwrapped["scale"].asText()
                }
                unwrapped["v"].asText()
            } else {
                unwrapped.asText()
            }
            out[normKey] = CanonicalJson.normalizeNfc(valueStr).trim()
        }
        return out
    }

    private fun extractExactQtyAndScale(rec: JsonNode, lineNo: Int): Pair<Long, Short> {
        val qtyScaled = rec["qty_scaled"]
        if (qtyScaled != null && qtyScaled.isObject) {
            val vNode = qtyScaled["v"]
            if (vNode == null || vNode.isNull || vNode.asText().isBlank()) {
                throw OnboardingError("ERR_PLANT_MISSING_FIELD", "Missing non-blank qty_scaled.v at record #$lineNo")
            }
            val v = Sw00ErpNormalizer.parseStrictIntegerKrw(vNode.asText(), "qty_scaled.v#$lineNo")
            val scaleRaw = qtyScaled.path("scale").asText("0").ifBlank { "0" }
            val s = parseStrictUnitScale(
                Sw00ErpNormalizer.parseStrictIntegerKrw(scaleRaw, "qty_scaled.scale#$lineNo"),
                "REST record #$lineNo qty_scaled",
            )
            return v to s
        }
        val qty = extractOptionalLong(rec, "qty_minor", lineNo)
        val scale = parseStrictUnitScale(extractOptionalLong(rec, "unit_scale", lineNo), "REST record #$lineNo")
        return qty to scale
    }

    private fun parseStrictUnitScale(rawScale: Long, context: String): Short {
        if (rawScale !in 0L..18L) {
            throw OnboardingError("ERR_INVALID_UNIT_SCALE", "unit_scale must be 0..18 at $context, got $rawScale")
        }
        return rawScale.toShort()
    }

    private fun extractOptionalLong(rec: JsonNode, field: String, lineNo: Int): Long {
        val node = rec[field] ?: return 0L
        if (node.isNull || node.isMissingNode) return 0L
        if (node.isFloatingPointNumber) {
            throw OnboardingError("ERR_FLOAT_FORBIDDEN", "Floating-point value forbidden in $field at record #$lineNo")
        }
        if (node.isIntegralNumber) return node.asLong()
        return Sw00ErpNormalizer.parseStrictIntegerKrw(node.asText(), "$field#$lineNo")
    }

    private fun requireText(rec: JsonNode, field: String, lineNo: Int): String {
        val v = CanonicalJson.normalizeNfc(rec.path(field).asText("")).trim()
        if (v.isEmpty()) throw OnboardingError("ERR_PLANT_MISSING_FIELD", "Missing required field '$field' at record #$lineNo")
        return v
    }

    private fun parseMovementKind(raw: String, lineNo: Int): PlantMovementKind =
        PlantMovementKind.entries.firstOrNull { it.name == raw.trim().uppercase() }
            ?: throw OnboardingError("ERR_PLANT_INVALID_MOVEMENT_KIND", "Unknown movement_kind '$raw' at line #$lineNo")

    private fun validateRowBounds(
        qtyMinor: Long,
        unitScale: Short,
        scrapQty: Long,
        matCost: Long,
        laborCost: Long,
        ovhCost: Long,
        lineNo: Int,
    ) {
        if (qtyMinor < 0L || scrapQty < 0L || matCost < 0L || laborCost < 0L || ovhCost < 0L) {
            throw OnboardingError("ERR_PLANT_NEGATIVE_VALUE", "Negative quantity or cost forbidden at line #$lineNo")
        }
        if (qtyMinor == 0L) {
            throw OnboardingError("ERR_PLANT_INVALID_QTY", "qty_minor must be > 0 at line #$lineNo")
        }
        if (scrapQty > qtyMinor) {
            throw OnboardingError(
                "ERR_PLANT_SCRAP_EXCEEDS_QTY",
                "scrap_qty_minor=$scrapQty exceeds qty_minor=$qtyMinor at line #$lineNo",
            )
        }
        if (unitScale !in 0..18) {
            throw OnboardingError("ERR_INVALID_UNIT_SCALE", "unit_scale must be 0..18 at line #$lineNo, got $unitScale")
        }
    }
}

class PlantIngestService(
    private val writerPool: HikariDataSource,
    private val watermarkPort: MirrorWatermarkPort = WriteGateMirrorWatermarkPort,
    private val shadowScope: Firm1ShadowScopeConfig? = null,
    private val requireExplicitOpenPeriodRow: Boolean = false,
    private val writeGate: WriteGate = WriteGate(writerPool),
) {
    /**
     * Read-only IN07B plant ingest across CSV, SFTP_BATCH, REST_JSON, and OPC_UA_JSON.
     * Enforces BT-05 shadow scope (when wired), EX-H04 write-control hard block, WR-01 OPEN period check,
     * atomic idempotent `(entity_id, batch_id)` deduplication with read-only TX-03a staging batch linkage,
     * and monotonic UTC `mirror_sync_watermark('IN07B_PLANT_COGS')` stamping via `MirrorWatermarkPort`.
     */
    fun ingestReadOnlyBatch(
        request: PlantIngestRequest,
        workflowCode: String = "TX03B_PLANT_STANDARD_COSTING",
    ): PlantIngestResult {
        shadowScope?.let { scope ->
            Bt05ShadowScopeGate.assertEntityAndWorkflowInScope(scope, listOf(request.entityId), workflowCode)
        }
        val (transportMode, rows) = PlantPayloadNormalizer.normalize(request)
        val payloadSha = CanonicalJson.sha256Tagged(request.payloadBytes)
        val totalCogs = rows.fold(0L) { acc, r ->
            addExactKrw(acc, r.totalCogsKrw, "plant.batch.totalCogsKrw")
        }
        val sourceChannel = SourceChannel.EXTERNAL_SYSTEM_SNAPSHOT_READ
        val distinctPeriods = rows.map { it.attributedPeriod }.distinct().sortedBy { it.value }
        val tx03aBatchRefId = "TX03A:${request.entityId.value}:${request.batchId}:${payloadSha.removePrefix("sha256:").take(16)}"

        return writeGate.withEntityChainTx(
            entityId = request.entityId,
            requestedNowUtc = null,
        ) { tx ->
            assertPeriodsOpenInTx(tx, request.entityId, distinctPeriods)
            val exec = tx.moduleExecutor()

            val candidateUuid = UUID.randomUUID()
            val insertedUuid = exec.queryModuleOwnedWriteReturning(
                allowedSchema = OnboardingDatabaseBootstrap.SCHEMA_NAME,
                sql = """
                    INSERT INTO onboarding.plant_ingest_batch (
                        ingest_uuid, entity_id, batch_id, input_format, transport_mode,
                        source_channel, origin_taint, source_uri, payload_sha256,
                        row_count, total_cogs_krw, tx03a_staging_batch_ref, ingested_at_utc
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT (entity_id, batch_id) DO NOTHING
                    RETURNING ingest_uuid
                """.trimIndent(),
                binder = { ps ->
                    ps.setObject(1, candidateUuid)
                    ps.setString(2, request.entityId.value)
                    ps.setString(3, request.batchId)
                    ps.setString(4, request.inputFormat.name)
                    ps.setString(5, transportMode)
                    ps.setString(6, sourceChannel.name)
                    ps.setString(7, sourceChannel.originTaint.name)
                    ps.setString(8, CanonicalJson.normalizeNfc(request.sourceUri))
                    ps.setString(9, payloadSha)
                    ps.setInt(10, rows.size)
                    ps.setLong(11, totalCogs)
                    ps.setString(12, tx03aBatchRefId)
                    ps.setTimestamp(13, Timestamp.from(request.ingestedAtUtc))
                },
                mapper = { rs -> if (rs.next()) rs.getObject(1) as UUID else null },
            )

            if (insertedUuid == null) {
                val existing = tx.queryReadOnly(
                    sql = """
                        SELECT ingest_uuid, payload_sha256, ingested_at_utc, tx03a_staging_batch_ref
                        FROM onboarding.plant_ingest_batch
                        WHERE entity_id = ? AND batch_id = ?
                    """.trimIndent(),
                    binder = { ps ->
                        ps.setString(1, request.entityId.value)
                        ps.setString(2, request.batchId)
                    },
                    mapper = { rs ->
                        if (rs.next()) {
                            arrayOf(
                                rs.getObject("ingest_uuid") as UUID,
                                rs.getString("payload_sha256"),
                                rs.getTimestamp("ingested_at_utc").toInstant(),
                                rs.getString("tx03a_staging_batch_ref"),
                            )
                        } else {
                            null
                        }
                    },
                ) ?: throw OnboardingError(
                    "ERR_PLANT_BATCH_CONFLICT",
                    "Concurrent batch '${request.batchId}' vanished after conflict",
                )

                val existingUuid = existing[0] as UUID
                val existingSha = existing[1] as String
                val existingTs = existing[2] as Instant
                val existingTx03aRef = (existing[3] as? String)?.ifBlank { null } ?: tx03aBatchRefId
                if (existingSha != payloadSha) {
                    throw OnboardingError(
                        "ERR_PLANT_BATCH_CONFLICT",
                        "Batch '${request.batchId}' already staged with different payload SHA-256",
                    )
                }
                val currentWatermark = tx.queryReadOnly(
                    sql = """
                        SELECT synced_through_ts
                        FROM public.mirror_sync_watermark
                        WHERE entity_id = ? AND subledger_domain = ?
                    """.trimIndent(),
                    binder = { ps ->
                        ps.setString(1, request.entityId.value)
                        ps.setString(2, OnboardingSbsIngestModule.SUBLEDGER_IN07B_PLANT_COGS)
                    },
                    mapper = { rs -> if (rs.next()) rs.getTimestamp(1).toInstant() else existingTs },
                )
                return@withEntityChainTx PlantIngestResult(
                    ingestUuid = existingUuid,
                    entityId = request.entityId,
                    batchId = request.batchId,
                    inputFormat = request.inputFormat,
                    transportMode = transportMode,
                    sourceChannel = sourceChannel,
                    status = PlantIngestStatus.IDEMPOTENT_REPLAY,
                    payloadSha256 = payloadSha,
                    rows = rows,
                    totalCogsKrw = totalCogs,
                    watermarkStampedUtc = currentWatermark,
                    tx03aStagingBatchRef = Tx03aPlantStagingBatchRef(
                        stagingBatchRef = existingTx03aRef,
                        ingestUuid = existingUuid,
                        entityId = request.entityId,
                        batchId = request.batchId,
                        attributedPeriods = distinctPeriods,
                        rowCount = rows.size,
                        totalCogsKrw = totalCogs,
                        payloadSha256 = payloadSha,
                    ),
                )
            }

            val insRow = """
                INSERT INTO onboarding.plant_cogs_lot_staging (
                    staging_id, ingest_uuid, entity_id, batch_id, work_order_no,
                    plant_code, line_code, occurred_on, attributed_period,
                    item_id, lot_id, parent_lot_id, movement_kind,
                    qty_minor, unit_code, unit_scale, scrap_qty_minor,
                    material_cost_krw, labor_cost_krw, overhead_cost_krw,
                    total_cogs_krw, source_line_no, created_at_utc
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """.trimIndent()
            for (r in rows) {
                exec.executeModuleOwnedWrite(
                    allowedSchema = OnboardingDatabaseBootstrap.SCHEMA_NAME,
                    sql = insRow,
                    binder = { ps ->
                        ps.setObject(1, r.stagingId)
                        ps.setObject(2, insertedUuid)
                        ps.setString(3, request.entityId.value)
                        ps.setString(4, r.batchId)
                        ps.setString(5, r.workOrderNo)
                        ps.setString(6, r.plantCode)
                        ps.setString(7, r.lineCode)
                        ps.setDate(8, Date.valueOf(r.occurredOn))
                        ps.setString(9, r.attributedPeriod.value)
                        ps.setString(10, r.itemId)
                        ps.setString(11, r.lotId)
                        ps.setString(12, r.parentLotId)
                        ps.setString(13, r.movementKind.name)
                        ps.setLong(14, r.qtyMinor)
                        ps.setString(15, r.unitCode)
                        ps.setShort(16, r.unitScale)
                        ps.setLong(17, r.scrapQtyMinor)
                        ps.setLong(18, r.materialCostKrw)
                        ps.setLong(19, r.laborCostKrw)
                        ps.setLong(20, r.overheadCostKrw)
                        ps.setLong(21, r.totalCogsKrw)
                        ps.setInt(22, r.sourceLineNo)
                        ps.setTimestamp(23, Timestamp.from(request.ingestedAtUtc))
                    },
                )
            }

            val stampedUtc = watermarkPort.upsertMirrorSyncWatermarkUtc(
                tx = tx,
                subledgerDomain = OnboardingSbsIngestModule.SUBLEDGER_IN07B_PLANT_COGS,
                syncedThroughUtc = request.ingestedAtUtc,
            )

            PlantIngestResult(
                ingestUuid = insertedUuid,
                entityId = request.entityId,
                batchId = request.batchId,
                inputFormat = request.inputFormat,
                transportMode = transportMode,
                sourceChannel = sourceChannel,
                status = PlantIngestStatus.STAGED,
                payloadSha256 = payloadSha,
                rows = rows,
                totalCogsKrw = totalCogs,
                watermarkStampedUtc = stampedUtc,
                tx03aStagingBatchRef = Tx03aPlantStagingBatchRef(
                    stagingBatchRef = tx03aBatchRefId,
                    ingestUuid = insertedUuid,
                    entityId = request.entityId,
                    batchId = request.batchId,
                    attributedPeriods = distinctPeriods,
                    rowCount = rows.size,
                    totalCogsKrw = totalCogs,
                    payloadSha256 = payloadSha,
                ),
            )
        }
    }

    private fun assertPeriodsOpenInTx(
        tx: WriteGate.WriteGateTx,
        entityId: EntityId,
        periods: List<PeriodId>,
    ) {
        val entityHasExplicitCalendar = tx.queryReadOnly(
            sql = """
                SELECT 1 FROM public.period
                WHERE entity_id = ? AND book_id = 'STATUTORY' AND valid_to_seq IS NULL
                LIMIT 1
            """.trimIndent(),
            binder = { ps -> ps.setString(1, entityId.value) },
            mapper = { rs -> rs.next() },
        )

        for (period in periods) {
            val provisioned = tx.queryReadOnly(
                sql = "SELECT public.fn_period_partitions_provisioned(?)",
                binder = { ps -> ps.setString(1, period.value) },
                mapper = { rs -> rs.next() && rs.getBoolean(1) },
            )
            if (!provisioned) {
                throw OnboardingError(
                    "ERR_WR01_PERIOD_NOT_PROVISIONED",
                    "WR-01 rejected plant staging into unprovisioned period '${period.value}' for entity '${entityId.value}'",
                )
            }

            val periodState = tx.queryReadOnly(
                sql = """
                    SELECT state FROM public.period
                    WHERE entity_id = ? AND book_id = 'STATUTORY' AND period_id = ? AND valid_to_seq IS NULL
                    ORDER BY valid_from_seq DESC LIMIT 1
                """.trimIndent(),
                binder = { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, period.value)
                },
                mapper = { rs -> if (rs.next()) rs.getString(1) else null },
            )

            if (periodState != null) {
                if (periodState != "OPEN") {
                    throw OnboardingError(
                        "ERR_WR01_PERIOD_NOT_OPEN",
                        "WR-01 rejected plant staging into non-OPEN period '${period.value}' (state=$periodState) for entity '${entityId.value}'",
                    )
                }
            } else if (requireExplicitOpenPeriodRow || entityHasExplicitCalendar) {
                throw OnboardingError(
                    "ERR_WR01_PERIOD_NOT_OPEN",
                    "WR-01 rejected plant staging into unlisted period '${period.value}' for entity '${entityId.value}' (no OPEN row in public.period)",
                )
            }
        }
    }
}
