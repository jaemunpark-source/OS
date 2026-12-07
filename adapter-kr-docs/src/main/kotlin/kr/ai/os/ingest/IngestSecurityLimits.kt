package kr.ai.os.ingest

/**
 * Deterministic security caps enforced across all untrusted Korean document parsers
 * inside `:adapter-kr-docs` (Zip-Slip, decompression bombs, unbounded heap allocation, XXE).
 */
data class ArchiveSecurityLimits(
    val maxEntries: Int = 2_000,
    val maxEntryUncompressedBytes: Long = 16L * 1024L * 1024L,
    val maxTotalUncompressedBytes: Long = 64L * 1024L * 1024L,
    val maxCompressionRatio: Long = 100L,
    val minBytesForRatioCheck: Long = 64L * 1024L,
    val maxXmlDepth: Int = 128,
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
    }

    companion object {
        val DEFAULT = ArchiveSecurityLimits()
    }
}
