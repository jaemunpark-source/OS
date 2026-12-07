package kr.ai.os.ingest

/**
 * Deterministic resource and security caps enforced across all untrusted Korean document parsers
 * inside `:adapter-kr-docs` (Zip-Slip, XXE, decompression bombs, OLE2/CFB stream bombs, CSV DoS).
 */
data class ArchiveSecurityLimits(
    val maxEntries: Int = 2_000,
    val maxEntryUncompressedBytes: Long = 16L * 1024L * 1024L,
    val maxTotalUncompressedBytes: Long = 64L * 1024L * 1024L,
    val maxCompressionRatio: Long = 100L,
    val minBytesForRatioCheck: Long = 64L * 1024L,
    val maxXmlDepth: Int = 128,
    val maxCsvBytes: Long = 32L * 1024L * 1024L,
    val maxCsvRows: Int = 250_000,
    val maxCsvColumns: Int = 512,
    val maxCellChars: Int = 65_536,
    val maxOle2Entries: Int = 512,
    val maxOle2StreamBytes: Long = 16L * 1024L * 1024L,
    val maxOle2TotalBytes: Long = 64L * 1024L * 1024L,
) {
    init {
        require(maxEntries > 0) { "maxEntries must be positive" }
        require(maxEntryUncompressedBytes > 0L) { "maxEntryUncompressedBytes must be positive" }
        require(maxTotalUncompressedBytes >= maxEntryUncompressedBytes) {
            "maxTotalUncompressedBytes must be >= maxEntryUncompressedBytes"
        }
        require(maxCompressionRatio > 0L) { "maxCompressionRatio must be positive" }
        require(minBytesForRatioCheck > 0L) { "minBytesForRatioCheck must be positive" }
        require(maxXmlDepth > 0) { "maxXmlDepth must be positive" }
        require(maxCsvBytes > 0L) { "maxCsvBytes must be positive" }
        require(maxCsvRows > 0) { "maxCsvRows must be positive" }
        require(maxCsvColumns > 0) { "maxCsvColumns must be positive" }
        require(maxCellChars > 0) { "maxCellChars must be positive" }
        require(maxOle2Entries > 0) { "maxOle2Entries must be positive" }
        require(maxOle2StreamBytes > 0L) { "maxOle2StreamBytes must be positive" }
        require(maxOle2TotalBytes >= maxOle2StreamBytes) {
            "maxOle2TotalBytes must be >= maxOle2StreamBytes"
        }
    }

    companion object {
        val DEFAULT = ArchiveSecurityLimits()
    }
}
