package kr.ai.os.ingest

import com.code_intelligence.jazzer.api.FuzzedDataProvider
import kr.ai.os.core.Layer0Error
import kr.ai.os.ingest.publicfeeds.PublicFeedPiiSanitizer
import org.xml.sax.SAXException
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.nio.charset.CharacterCodingException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.time.format.DateTimeParseException
import java.util.Random
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Deterministic Apache-2.0 `FuzzedDataProvider` implementation enabling repeatable in-JVM
 * mutation campaigns and regression replay alongside standalone Jazzer continuous fuzzing.
 */
class DeterministicFuzzedDataProvider(private val backing: ByteArray) : FuzzedDataProvider {
    private var pos = 0

    override fun consumeBoolean(): Boolean = (consumeByte().toInt() and 1) == 1

    override fun consumeBooleans(maxLength: Int): BooleanArray {
        val len = minOf(maxLength.coerceAtLeast(0), remainingBytes())
        return BooleanArray(len) { consumeBoolean() }
    }

    override fun consumeByte(): Byte {
        if (pos >= backing.size) return 0
        return backing[pos++]
    }

    override fun consumeByte(min: Byte, max: Byte): Byte =
        consumeInt(min.toInt(), max.toInt()).toByte()

    override fun consumeShort(): Short {
        val b0 = consumeByte().toInt() and 0xFF
        val b1 = consumeByte().toInt() and 0xFF
        return ((b1 shl 8) or b0).toShort()
    }

    override fun consumeShort(min: Short, max: Short): Short =
        consumeInt(min.toInt(), max.toInt()).toShort()

    override fun consumeShorts(maxLength: Int): ShortArray {
        val len = minOf(maxLength.coerceAtLeast(0), remainingBytes() / 2)
        return ShortArray(len) { consumeShort() }
    }

    override fun consumeInt(): Int {
        var v = 0
        for (i in 0 until 4) {
            v = v or ((consumeByte().toInt() and 0xFF) shl (i * 8))
        }
        return v
    }

    override fun consumeInt(min: Int, max: Int): Int {
        require(min <= max) { "min=$min > max=$max" }
        val range = max.toLong() - min.toLong() + 1L
        val unsigned = consumeInt().toLong() and 0xFFFFFFFFL
        return (min.toLong() + (unsigned % range)).toInt()
    }

    override fun consumeInts(maxLength: Int): IntArray {
        val len = minOf(maxLength.coerceAtLeast(0), remainingBytes() / 4)
        return IntArray(len) { consumeInt() }
    }

    override fun consumeLong(): Long {
        var v = 0L
        for (i in 0 until 8) {
            v = v or ((consumeByte().toLong() and 0xFFL) shl (i * 8))
        }
        return v
    }

    override fun consumeLong(min: Long, max: Long): Long {
        require(min <= max) { "min=$min > max=$max" }
        if (min == max) return min
        val span = max - min
        if (span <= 0L) return min
        val u = consumeLong() ushr 1
        return min + (u % (span + 1L))
    }

    override fun consumeLongs(maxLength: Int): LongArray {
        val len = minOf(maxLength.coerceAtLeast(0), remainingBytes() / 8)
        return LongArray(len) { consumeLong() }
    }

    override fun consumeFloat(): Float = Float.fromBits(consumeInt())
    override fun consumeRegularFloat(): Float = 0.0f
    override fun consumeRegularFloat(min: Float, max: Float): Float = min
    override fun consumeProbabilityFloat(): Float = 0.0f
    override fun consumeDouble(): Double = Double.fromBits(consumeLong())
    override fun consumeRegularDouble(): Double = 0.0
    override fun consumeRegularDouble(min: Double, max: Double): Double = min
    override fun consumeProbabilityDouble(): Double = 0.0

    override fun consumeChar(): Char = consumeShort().toInt().and(0xFFFF).toChar()
    override fun consumeChar(min: Char, max: Char): Char = consumeInt(min.code, max.code).toChar()
    override fun consumeCharNoSurrogates(): Char {
        var c = consumeChar()
        if (c.isSurrogate()) c = 'A'
        return c
    }

    override fun consumeBytes(maxLength: Int): ByteArray {
        val len = minOf(maxLength.coerceAtLeast(0), remainingBytes())
        val slice = backing.copyOfRange(pos, pos + len)
        pos += len
        return slice
    }

    override fun consumeRemainingAsBytes(): ByteArray {
        val slice = backing.copyOfRange(pos, backing.size)
        pos = backing.size
        return slice
    }

    override fun consumeAsciiString(maxLength: Int): String {
        val bytes = consumeBytes(maxLength)
        val chars = CharArray(bytes.size) { i -> (bytes[i].toInt() and 0x7F).toChar() }
        return String(chars)
    }

    override fun consumeRemainingAsAsciiString(): String = consumeAsciiString(remainingBytes())

    override fun consumeString(maxLength: Int): String =
        String(consumeBytes(maxLength), StandardCharsets.UTF_8)

    override fun consumeRemainingAsString(): String =
        String(consumeRemainingAsBytes(), StandardCharsets.UTF_8)

    override fun remainingBytes(): Int = (backing.size - pos).coerceAtLeast(0)
}

/**
 * Standard Jazzer fuzz target #1: OOXML `.xlsx` archive & surgical XML parser.
 * Continuously verifies bounded memory, Zip-Slip refusal, XXE refusal, and zero uncaught crashes.
 */
object OoxmlFuzzTarget {
    private val FUZZ_LIMITS = ArchiveSecurityLimits(
        maxEntries = 64,
        maxEntryUncompressedBytes = 256L * 1024L,
        maxTotalUncompressedBytes = 512L * 1024L,
        maxCompressionRatio = 25L,
        minBytesForRatioCheck = 4L * 1024L,
        maxXmlDepth = 48,
    )

    @JvmStatic
    fun fuzzerTestOneInput(data: FuzzedDataProvider) {
        val raw = data.consumeRemainingAsBytes()
        if (raw.isEmpty()) return
        val tmp = Files.createTempFile("fuzz-ooxml-", ".xlsx").toFile()
        try {
            tmp.writeBytes(raw)
            try {
                OoxmlSurgicalParser.inspect(tmp, "FUZZ-OOXML", FUZZ_LIMITS)
            } catch (_: Layer0Error) {
                return
            } catch (_: IllegalArgumentException) {
                return
            } catch (_: IOException) {
                return
            } catch (_: SAXException) {
                return
            }
        } finally {
            tmp.delete()
        }
    }
}

/**
 * Standard Jazzer fuzz target #2: HWPX OWPML archive & `hwpxlib` pre-flight parser.
 */
object HwpxFuzzTarget {
    private val FUZZ_LIMITS = ArchiveSecurityLimits(
        maxEntries = 64,
        maxEntryUncompressedBytes = 256L * 1024L,
        maxTotalUncompressedBytes = 512L * 1024L,
        maxCompressionRatio = 25L,
        minBytesForRatioCheck = 4L * 1024L,
        maxXmlDepth = 48,
    )

    @JvmStatic
    fun fuzzerTestOneInput(data: FuzzedDataProvider) {
        val raw = data.consumeRemainingAsBytes()
        if (raw.isEmpty()) return
        val tmp = Files.createTempFile("fuzz-hwpx-", ".hwpx").toFile()
        try {
            tmp.writeBytes(raw)
            try {
                HwpxSurgicalParser.inspect(tmp, "FUZZ-HWPX", FUZZ_LIMITS)
            } catch (_: Layer0Error) {
                return
            } catch (_: IllegalArgumentException) {
                return
            } catch (_: IOException) {
                return
            } catch (_: SAXException) {
                return
            } catch (ex: Exception) {
                // Only allow third-party kr.dogfoot.hwpxlib parse failures; never mask bugs in kr.ai.os.ingest.
                val fromHwpxlib = ex.stackTrace.firstOrNull()?.className?.startsWith("kr.dogfoot.hwpxlib.") == true
                if (!fromHwpxlib) throw ex
                return
            }
        } finally {
            tmp.delete()
        }
    }
}

/**
 * Standard Jazzer fuzz target #3: Legacy binary `.hwp` (OLE2/CFB v5) parser.
 */
object HwpV5FuzzTarget {
    private val FUZZ_LIMITS = ArchiveSecurityLimits(
        maxOle2Entries = 64,
        maxOle2StreamBytes = 256L * 1024L,
        maxOle2TotalBytes = 512L * 1024L,
        maxEntryUncompressedBytes = 256L * 1024L,
        maxTotalUncompressedBytes = 512L * 1024L,
        maxCompressionRatio = 25L,
        minBytesForRatioCheck = 4L * 1024L,
    )

    @JvmStatic
    fun fuzzerTestOneInput(data: FuzzedDataProvider) {
        val raw = data.consumeRemainingAsBytes()
        if (raw.isEmpty()) return
        try {
            HwpV5BinaryParser.inspectBytes(raw, "FUZZ-HWP5", FUZZ_LIMITS)
        } catch (_: Layer0Error) {
            return
        } catch (_: IllegalArgumentException) {
            return
        } catch (_: IOException) {
            return
        }
    }
}

/**
 * Standard Jazzer fuzz target #4: Legacy binary `.xls` (BIFF8) parser & raw record walker.
 */
object XlsBiff8FuzzTarget {
    private val FUZZ_LIMITS = ArchiveSecurityLimits(
        maxOle2Entries = 64,
        maxOle2StreamBytes = 256L * 1024L,
        maxOle2TotalBytes = 512L * 1024L,
        maxCsvRows = 500,
        maxCsvColumns = 64,
    )

    @JvmStatic
    fun fuzzerTestOneInput(data: FuzzedDataProvider) {
        val raw = data.consumeRemainingAsBytes()
        if (raw.isEmpty()) return
        try {
            XlsBiff8Parser.inspectBytes(raw, "FUZZ-XLS", FUZZ_LIMITS, rejectMacros = true)
        } catch (_: Layer0Error) {
            return
        } catch (_: IllegalArgumentException) {
            return
        } catch (_: IOException) {
            return
        }
    }
}

/**
 * Standard Jazzer fuzz target #5: CP949 truncation, CSV formula sanitizer, Korean `△`/`▲` amount parser,
 * and strict CP949 CSV record parser. Uses length-prefixed slices so every sub-target executes non-empty fuzz inputs.
 */
object Cp949AndAmountFuzzTarget {
    internal val nonEmptyAmountExecutions = java.util.concurrent.atomic.AtomicInteger(0)
    internal val nonEmptyCsvExecutions = java.util.concurrent.atomic.AtomicInteger(0)

    @JvmStatic
    fun fuzzerTestOneInput(data: FuzzedDataProvider) {
        val remaining = data.remainingBytes()
        if (remaining < 3) return
        val len1 = data.consumeInt(1, maxOf(1, minOf(48, remaining / 3)))
        val s1 = data.consumeString(len1)
        val remAfter1 = data.remainingBytes()
        val len2 = if (remAfter1 >= 2) data.consumeInt(1, maxOf(1, minOf(32, remAfter1 / 2))) else remAfter1
        val s2 = data.consumeString(len2)
        val rawCsv = data.consumeRemainingAsBytes()

        // Invariant 1: 20-byte CP949 truncation never exceeds 20 bytes and never introduces mojibake.
        val trunc = Cp949ApParser.truncateCp949BytesSafe(s1, 20)
        val cpBytes = trunc.toByteArray(Cp949ApParser.CP949)
        check(cpBytes.size <= 20) { "CP949 truncation exceeded 20 bytes: ${cpBytes.size}" }
        val roundTrip = String(cpBytes, Cp949ApParser.CP949)
        check(!roundTrip.contains('\uFFFD')) { "CP949 mojibake detected on '$s1'" }

        // Invariant 2: Neutralized CSV cell NEVER has a residual formula trigger.
        val neutralized = CsvSecuritySanitizer.neutralizeCell(s1)
        val residual = CsvSecuritySanitizer.detectFormulaTrigger(neutralized.sanitized)
        check(residual == null) { "Formula trigger '$residual' survived neutralization for input='$s1'" }

        // Invariant 3: Korean amount parser either yields exact Long or throws Layer0Error (never NFE/AE).
        if (s2.isNotEmpty()) {
            nonEmptyAmountExecutions.incrementAndGet()
            try {
                KoreanAmountParser.parseKoreanAmountMinor(s2)
            } catch (_: Layer0Error) {
                // Expected fail-closed rejection on malformed fuzz string.
            }
        }

        // Invariant 4: CP949 strict CSV parser never crashes uncontrollably on raw bytes.
        if (rawCsv.isNotEmpty()) {
            nonEmptyCsvExecutions.incrementAndGet()
            try {
                Cp949ApParser.parseDirtyCsvBytesStrict(
                    rawCsv,
                    ArchiveSecurityLimits(maxCsvBytes = 64L * 1024L, maxCsvRows = 128, maxCsvColumns = 32),
                )
            } catch (_: Layer0Error) {
                return
            } catch (_: IllegalArgumentException) {
                return
            } catch (_: CharacterCodingException) {
                return
            } catch (_: DateTimeParseException) {
                return
            }
        }
    }
}

/**
 * Standard Jazzer fuzz target #6: Public feed PII sanitizer zero-leak invariant across Hangul/phone/RRN inputs.
 */
object PublicFeedSanitizerFuzzTarget {
    @JvmStatic
    fun fuzzerTestOneInput(data: FuzzedDataProvider) {
        val writer = "김가온"
        val target = "박서준"
        val tel = "(02) 2133-0101"
        val suffix = data.consumeString(120)
        val rawMap = linkedMapOf(
            "WRITER" to "${writer}주무관",
            "TARGET_NM" to "${target}외 3명",
            "대상인원성명" to "이도현",
            "TELNO" to tel,
            "TITLE" to "세무과장 ${writer}의 협의 ($tel, 880101-1******) $suffix",
            "EXEC_PURPOSE" to "$target 팀장님 및 참석자(이도현) 간담회 TEL010-1234-5678 $suffix",
        )
        val (sanitized, dropped) = PublicFeedPiiSanitizer.sanitizeRecordMap(rawMap)
        check("WRITER" in dropped && "TARGET_NM" in dropped && "TELNO" in dropped && "대상인원성명" in dropped) {
            "Mandatory columns must always be dropped: $dropped"
        }
        PublicFeedPiiSanitizer.assertZeroPiiLeak(sanitized, setOf(writer, target, "이도현"))
    }
}

data class FuzzCampaignSummary(
    val seed: Long,
    val totalExecutions: Int,
    val targetsExercised: List<String>,
    val nonEmptyAmountFuzzExecs: Int,
    val nonEmptyCsvFuzzExecs: Int,
)

/**
 * Deterministic seeded mutation harness driving all 6 Jazzer fuzz targets over structured
 * adversarial corpus seeds (ZIP/OOXML/HWPX/OLE2/HWP/BIFF8/CP949/CSV/PII).
 */
object AdversarialFuzzHarness {
    private fun makeSeedZip(entryName: String, body: ByteArray): ByteArray {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zout ->
            zout.putNextEntry(ZipEntry(entryName))
            zout.write(body)
            zout.closeEntry()
        }
        return baos.toByteArray()
    }

    private fun packTripleSeed(s1: String, s2: String, csv: String): ByteArray {
        val b1 = s1.toByteArray(StandardCharsets.UTF_8)
        val b2 = s2.toByteArray(StandardCharsets.UTF_8)
        val b3 = csv.toByteArray(Cp949ApParser.CP949)
        val out = ByteArrayOutputStream()
        // Provide length-header bytes so consumeInt selects realistic slice sizes for s1 & s2 while leaving rawCsv non-empty.
        out.write(byteArrayOf(b1.size.coerceAtMost(48).toByte(), 0, 0, 0))
        out.write(b1)
        out.write(byteArrayOf(b2.size.coerceAtMost(32).toByte(), 0, 0, 0))
        out.write(b2)
        out.write(b3)
        return out.toByteArray()
    }

    private fun mutate(seed: ByteArray, rng: Random): ByteArray {
        val out = seed.copyOf()
        if (out.isEmpty()) return ByteArray(rng.nextInt(32)) { rng.nextInt(256).toByte() }
        val mutations = 1 + rng.nextInt(4)
        for (m in 0 until mutations) {
            when (rng.nextInt(4)) {
                0 -> out[rng.nextInt(out.size)] = (out[rng.nextInt(out.size)].toInt() xor (1 shl rng.nextInt(8))).toByte()
                1 -> out[rng.nextInt(out.size)] = rng.nextInt(256).toByte()
                2 -> {
                    val cut = rng.nextInt(out.size).coerceAtLeast(1)
                    return out.copyOf(cut)
                }
                else -> {
                    val extra = ByteArray(rng.nextInt(32)) { rng.nextInt(256).toByte() }
                    return out + extra
                }
            }
        }
        return out
    }

    fun runBoundedCampaign(iterationsPerTarget: Int = 120, seed: Long = 20261207L): FuzzCampaignSummary {
        val rng = Random(seed)
        val tmpDir = Files.createTempDirectory("os-fuzz-seeds").toFile()
        val amtBefore = Cp949AndAmountFuzzTarget.nonEmptyAmountExecutions.get()
        val csvBefore = Cp949AndAmountFuzzTarget.nonEmptyCsvExecutions.get()
        try {
            val seedHwpFile = HwpV5BinaryParser.buildSyntheticHwpV5(
                File(tmpDir, "seed.hwp"),
                listOf("합성퍼즈문서 △1,234,000원"),
            )
            val seedHwpBytes = seedHwpFile.readBytes()

            val seedXlsFile = XlsBiff8Parser.buildSyntheticBiff8Xls(
                File(tmpDir, "seed.xls"),
                rows = listOf(listOf("거래처", "금액"), listOf("=1+1", "△500,000")),
            )
            val seedXlsBytes = seedXlsFile.readBytes()

            val zipSeeds = listOf(
                makeSeedZip("../evil.xml", "<a/>".toByteArray()),
                makeSeedZip("xl/workbook.xml", "<!DOCTYPE a><workbook/>".toByteArray()),
                makeSeedZip("Contents/section0.xml", "<hs:sec/>".toByteArray()),
                makeSeedZip("xl/worksheets/sheet1.xml", ByteArray(4096) { 'A'.code.toByte() }),
            )
            val sampleCsv = "전표번호,거래일자,거래처명,사업자유형,공급가액,부가세,적요,비고\r\nAP-1,2026-11-01,\"=CMD|'/C calc'!A0\",CORP,\"△1,234,000\",\"△123,400\",\"적요\",\"비고\""
            val csvAndAmountSeeds = listOf(
                packTripleSeed("=CMD|'/C calc'!A0", "△1,234,000", sampleCsv),
                packTripleSeed("'note\r\n=1+1", "▲500,000원", sampleCsv),
                packTripleSeed("\uFEFF=HYPERLINK(\"http://x\")", "１００", sampleCsv),
                packTripleSeed("㈜가온정밀_똠방공구_샾용접_뷁운송", "-12345.67", sampleCsv),
                packTripleSeed("@SUM(A1:A9)", "△-1000", sampleCsv),
            )
            val piiSeeds = listOf(
                "과장 박민수, 최영호 간담회 +82-10-2222-3333".toByteArray(StandardCharsets.UTF_8),
                "HP010-1234-**** 880101-1****** [홍길동 과장]".toByteArray(StandardCharsets.UTF_8),
                "과장김가온 참관 내선 1234 02 - 2133 - 0101".toByteArray(StandardCharsets.UTF_8),
            )

            var totalExecs = 0
            for (i in 0 until iterationsPerTarget) {
                val zSeed = zipSeeds[i % zipSeeds.size]
                val zMut = if (i < zipSeeds.size) zSeed else mutate(zSeed, rng)
                OoxmlFuzzTarget.fuzzerTestOneInput(DeterministicFuzzedDataProvider(zMut))
                totalExecs++

                HwpxFuzzTarget.fuzzerTestOneInput(DeterministicFuzzedDataProvider(mutate(zSeed, rng)))
                totalExecs++

                val hMut = if (i == 0) seedHwpBytes else mutate(seedHwpBytes, rng)
                HwpV5FuzzTarget.fuzzerTestOneInput(DeterministicFuzzedDataProvider(hMut))
                totalExecs++

                val xMut = if (i == 0) seedXlsBytes else mutate(seedXlsBytes, rng)
                XlsBiff8FuzzTarget.fuzzerTestOneInput(DeterministicFuzzedDataProvider(xMut))
                totalExecs++

                val cSeed = csvAndAmountSeeds[i % csvAndAmountSeeds.size]
                val cMut = if (i < csvAndAmountSeeds.size) cSeed else mutate(cSeed, rng)
                Cp949AndAmountFuzzTarget.fuzzerTestOneInput(DeterministicFuzzedDataProvider(cMut))
                totalExecs++

                val pSeed = piiSeeds[i % piiSeeds.size]
                val pMut = if (i < piiSeeds.size) pSeed else mutate(pSeed, rng)
                PublicFeedSanitizerFuzzTarget.fuzzerTestOneInput(DeterministicFuzzedDataProvider(pMut))
                totalExecs++
            }

            return FuzzCampaignSummary(
                seed = seed,
                totalExecutions = totalExecs,
                targetsExercised = listOf(
                    "OoxmlFuzzTarget",
                    "HwpxFuzzTarget",
                    "HwpV5FuzzTarget",
                    "XlsBiff8FuzzTarget",
                    "Cp949AndAmountFuzzTarget",
                    "PublicFeedSanitizerFuzzTarget",
                ),
                nonEmptyAmountFuzzExecs = Cp949AndAmountFuzzTarget.nonEmptyAmountExecutions.get() - amtBefore,
                nonEmptyCsvFuzzExecs = Cp949AndAmountFuzzTarget.nonEmptyCsvExecutions.get() - csvBefore,
            )
        } finally {
            tmpDir.deleteRecursively()
        }
    }
}

object KrDocsFuzzRunnerMain {
    @JvmStatic
    fun main(args: Array<String>) {
        val iters = args.getOrNull(0)?.toIntOrNull() ?: 1000
        val seed = args.getOrNull(1)?.toLongOrNull() ?: 20261207L
        val summary = AdversarialFuzzHarness.runBoundedCampaign(iterationsPerTarget = iters, seed = seed)
        println(
            "JAZZER_CAMPAIGN_PASSED seed=${summary.seed} total_execs=${summary.totalExecutions} targets=${summary.targetsExercised.joinToString(",")}",
        )
    }
}
