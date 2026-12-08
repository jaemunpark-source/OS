package kr.ai.os.ingest

import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.Layer0Error
import java.io.File
import java.nio.ByteBuffer
import java.nio.charset.Charset
import java.nio.charset.CodingErrorAction
import java.time.LocalDate

data class ParsedApVoucher(
    val voucherNo: String,
    val occurredOn: LocalDate,
    val vendorName: String,
    val vendorKind: String,
    val supplyAmountKrw: Long,
    val vatAmountKrw: Long,
    val totalAmountKrw: Long,
    val bankMemo20ByteSafe: String,
    val bankMemoCp949Bytes: Int,
    val rawMemoField: String,
    val rawFullMemo: String,
    val extractedRrn: String?,
    val extractedMobile: String?,
    val extractedBankAcct: String?,
)

data class Cp949ParseResult(
    val vouchers: List<ParsedApVoucher>,
    val mojibakeCount: Int,
    val maxBankMemoCp949Bytes: Int,
    val odd19ByteTruncations: Int,
    val even20ByteTruncations: Int,
    val formulaInjectionNeutralizedCount: Int = 0,
)

object Cp949ApParser {
    val CP949: Charset = Charset.forName("x-windows-949")
    private val RRN_REGEX = Regex("""\b\d{6}-[1-4]\d{6}\b""")
    private val MOBILE_REGEX = Regex("""\b01[016789]-\d{3,4}-\d{4}\b""")
    private val BANK_ACCT_REGEX = Regex("""\b\d{3}-\d{2,6}-\d{4,7}\b""")

    /**
     * Truncates a string to at most [maxBytes] in CP949 strictly on Unicode character boundaries
     * so 2-byte Hangul syllables are never split into mojibake when exported to legacy Korean banks.
     */
    fun truncateCp949BytesSafe(input: String, maxBytes: Int = 20): String {
        val norm = CanonicalJson.normalizeNfc(input)
        val sb = StringBuilder()
        var usedBytes = 0
        for (ch in norm) {
            val chBytes = ch.toString().toByteArray(CP949).size
            if (usedBytes + chBytes > maxBytes) break
            sb.append(ch)
            usedBytes += chBytes
        }
        return sb.toString()
    }

    /**
     * Generates a synthetic dirty CP949 CSV with embedded sole-proprietor patterns,
     * CP949-extended Hangul characters (㈜, 똠, 샾, 뷁), messy quoting, and >20-byte 적요 strings.
     */
    fun generateSyntheticDirtyCsv(outFile: File, rowCount: Int = 500): File {
        outFile.parentFile?.mkdirs()
        val lines = ArrayList<String>(rowCount + 1)
        lines.add("전표번호,거래일자,거래처명,사업자유형,공급가액,부가세,적요,비고_담당자연락처")

        val vendors = listOf(
            "㈜가온정밀기계" to "CORP",
            "김가온(개인사업자·똠방공구)" to "SOLE_PROP",
            "서준테크㈜" to "CORP",
            "이도현(개인사업자·샾용접)" to "SOLE_PROP",
            "대한소재산업㈜" to "CORP",
            "정수진(개인사업자·뷁운송)" to "SOLE_PROP",
            "서울물류센터㈜" to "CORP",
            "최동욱(개인사업자·정밀가공)" to "SOLE_PROP",
        )
        for (i in 1..rowCount) {
            val (vendorName, kind) = vendors[(i - 1) % vendors.size]
            val day = ((i - 1) % 28) + 1
            val dateStr = String.format("2026-11-%02d", day)
            val supply = 150_000L + (i.toLong() * 13_700L)
            val vat = supply / 10L
            val voucherNo = String.format("AP202611-%04d", i)
            val prefix = if (i % 2 == 0) "A" else "11"
            val longMemo = "${prefix}_${vendorName}_11월원자재매입대금정산_발주#$i"
            val dirtyNote = if (kind == "SOLE_PROP") {
                val rrn = String.format("%02d%02d%02d-%d%06d", 75 + (i % 20), (i % 12) + 1, day, (i % 2) + 1, 100_000 + i)
                val phone = String.format("010-%04d-%04d", 2000 + i, 5000 + i)
                val acct = String.format("110-%03d-%06d", 300 + (i % 500), 400_000 + i)
                "\"대표자 주민번호 $rrn / 휴대폰 $phone / 입금계좌 $acct (세금계산서 확인요망)\""
            } else {
                "\"정기매입, 세금계산서 수취완료 (#$i)\""
            }
            lines.add("$voucherNo,$dateStr,\"$vendorName\",$kind,$supply,$vat,\"$longMemo\",$dirtyNote")
        }
        val cp949Bytes = lines.joinToString("\r\n").toByteArray(CP949)
        outFile.writeBytes(cp949Bytes)
        return outFile
    }

    /**
     * Neutralizes formula injection triggers in a CSV cell and RFC-4180 quotes it for safe export.
     */
    fun sanitizeCsvExportCell(raw: String): String = CsvSecuritySanitizer.formatSafeCsvCell(raw)

    fun parseDirtyCsvStrict(
        csvFile: File,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): Cp949ParseResult {
        val rawBytes = ArchiveXmlSecurityGuard.readBoundedFileBytes(csvFile, limits.maxCsvBytes)
        Bt02OcrIntakeGateway.assertFlatExportAllowed(csvFile.name, rawBytes)
        return parseDirtyCsvBytesStrict(rawBytes, limits)
    }

    fun parseDirtyCsvBytesStrict(
        rawBytes: ByteArray,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): Cp949ParseResult {
        if (rawBytes.size.toLong() > limits.maxCsvBytes) {
            throw Layer0Error("ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED", "CP949 CSV byte length=${rawBytes.size} exceeds cap=${limits.maxCsvBytes}")
        }
        if (DocumentIntakeFormat.detectPixelOrPdfMagic(rawBytes) != null) {
            throw Layer0Error(
                Bt02OcrIntakeGateway.ERR_DISABLED_VERIFIED,
                "Disguised image/PDF payload rejected by BT-02 flat CSV wall",
            )
        }
        val decoder = CP949.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        val decoded = CanonicalJson.normalizeNfc(decoder.decode(ByteBuffer.wrap(rawBytes)).toString())
        var mojibakeCount = decoded.count { it == '\uFFFD' }

        val parsedRecords = CsvSecuritySanitizer.parseCsvRecordsStrict(decoded, limits)
        val rows = ArrayList<ParsedApVoucher>(maxOf(0, parsedRecords.size - 1))
        var maxBytes = 0
        var odd19Count = 0
        var even20Count = 0
        var formulaNeutralized = 0

        fun sanitizeField(raw: String): String {
            val res = CsvSecuritySanitizer.neutralizeCell(raw, limits.maxCellChars)
            if (res.wasNeutralized) formulaNeutralized++
            return res.sanitized
        }

        for (idx in 1 until parsedRecords.size) {
            val cols = parsedRecords[idx]
            require(cols.size == 8) { "Malformed CP949 CSV row #$idx: expected 8 cols, got ${cols.size}" }
            val voucherNo = sanitizeField(cols[0].trim())
            val occurredOn = LocalDate.parse(cols[1].trim())
            val vendorName = sanitizeField(cols[2].trim())
            val vendorKind = sanitizeField(cols[3].trim())
            val supply = KoreanAmountParser.parseKoreanAmountMinor(cols[4])
            val vat = KoreanAmountParser.parseKoreanAmountMinor(cols[5])
            val total = try {
                Math.addExact(supply, vat)
            } catch (ex: ArithmeticException) {
                throw Layer0Error("ERR_INVALID_KOREAN_AMOUNT", "Int64 overflow computing totalAmountKrw at row #$idx")
            }
            val rawMemo = sanitizeField(cols[6])
            val rawNote = sanitizeField(cols[7])

            val combinedFreeText = "$rawMemo | $rawNote"
            val rrn = RRN_REGEX.find(combinedFreeText)?.value
            val mobile = MOBILE_REGEX.find(combinedFreeText)?.value
            val bankAcct = BANK_ACCT_REGEX.find(combinedFreeText)?.value

            val safeBankMemo = truncateCp949BytesSafe(rawMemo, 20)
            val safeBytes = safeBankMemo.toByteArray(CP949)
            // Round-trip re-decode proves zero mid-character corruption on legacy bank memo cutoff.
            val roundTripped = decoder.reset().decode(ByteBuffer.wrap(safeBytes)).toString()
            if (roundTripped != safeBankMemo || roundTripped.contains('\uFFFD')) {
                mojibakeCount++
            }
            if (safeBytes.size > maxBytes) maxBytes = safeBytes.size
            if (safeBytes.size == 19) odd19Count++
            if (safeBytes.size == 20) even20Count++

            rows.add(
                ParsedApVoucher(
                    voucherNo = voucherNo,
                    occurredOn = occurredOn,
                    vendorName = vendorName,
                    vendorKind = vendorKind,
                    supplyAmountKrw = supply,
                    vatAmountKrw = vat,
                    totalAmountKrw = total,
                    bankMemo20ByteSafe = safeBankMemo,
                    bankMemoCp949Bytes = safeBytes.size,
                    rawMemoField = rawMemo,
                    rawFullMemo = combinedFreeText,
                    extractedRrn = rrn,
                    extractedMobile = mobile,
                    extractedBankAcct = bankAcct,
                ),
            )
        }
        return Cp949ParseResult(
            vouchers = rows,
            mojibakeCount = mojibakeCount,
            maxBankMemoCp949Bytes = maxBytes,
            odd19ByteTruncations = odd19Count,
            even20ByteTruncations = even20Count,
            formulaInjectionNeutralizedCount = formulaNeutralized,
        )
    }
}
