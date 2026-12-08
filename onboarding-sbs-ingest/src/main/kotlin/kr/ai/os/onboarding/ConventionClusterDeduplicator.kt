package kr.ai.os.onboarding

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import java.sql.Timestamp
import java.time.Instant
import java.util.UUID

enum class ConventionCategory {
    CONV_MISSING_COST_CENTER,
    CONV_VENDOR_ALIAS_VARIANT,
    CONV_MEMO_FORMAT_CONVENTION,
    CONV_PAYMENT_TERMS_CONVENTION,
    CONV_ACCOUNT_MAPPING_CONVENTION,
}

enum class ClusterResolutionDisposition {
    ACCEPT_FIRM_CONVENTION,
    PROMOTE_TO_RULE_REPLY,
}

data class ConventionClusterCandidate(
    val clusterKey: String,
    val category: ConventionCategory,
    val memberFindings: List<Sw00DiagnosticFinding>,
    val collapsedRowCount: Int,
    val sampleDocIds: List<String>,
)

data class RatifiedClusterResolution(
    val clusterRuleId: UUID = UUID.randomUUID(),
    val entityId: EntityId,
    val clusterKey: String,
    val category: ConventionCategory,
    val disposition: ClusterResolutionDisposition,
    val resolvedBySeatId: String,
    val collapsedRowCount: Int,
    val sampleDocIds: List<String>,
    val resolvedAtUtc: Instant = Instant.now(),
)

data class ClusterDeduplicationReport(
    val rawFindingCount: Int,
    val rawRoutineConventionRowCount: Int,
    val statutoryOrMisconductCount: Int,
    val activeDefectFlagsAfterDedupe: List<Sw00DiagnosticFinding>,
    val clustersDetected: List<ConventionClusterCandidate>,
    val resolvedClusterKeys: Set<String>,
    val rawFalsePositiveRateBps: Int,
    val dedupedFalsePositiveRateBps: Int,
)

/**
 * Seam 2 closure: recurring firm-wide accounting convention cluster deduplication.
 * Groups recurring non-misconduct / non-statutory conventions into 1 cluster rule per pattern so
 * `회계팀장` resolves once at the cluster level instead of firing per-row defect flags (cutting FP from
 * ~56-58% down to <=10%), while enforcing a hard statutory/misconduct floor (0% suppression on real defects).
 */
object ConventionClusterDeduplicator {
    private const val DEFAULT_RECURRING_FLOOR = 3
    private val AI_SEAT_PREFIX_REGEX = Regex("""^(AI_|AGENT_)""", RegexOption.IGNORE_CASE)

    fun classifyConventionCategory(finding: Sw00DiagnosticFinding): ConventionCategory? {
        if (finding.isMisconductOrStatutory) return null
        val code = finding.workflowCode.uppercase()
        return when {
            code.contains("COST_CENTER") -> ConventionCategory.CONV_MISSING_COST_CENTER
            code.contains("VENDOR_ALIAS") || code.contains("PARTNER_ALIAS") -> ConventionCategory.CONV_VENDOR_ALIAS_VARIANT
            code.contains("MEMO_FORMAT") || code.contains("MEMO_CONVENTION") -> ConventionCategory.CONV_MEMO_FORMAT_CONVENTION
            code.contains("PAYMENT_TERMS") || code.contains("SETTLEMENT_CADENCE") -> ConventionCategory.CONV_PAYMENT_TERMS_CONVENTION
            code.contains("ACCOUNT_MAPPING") || code.contains("CONVENTION") -> ConventionCategory.CONV_ACCOUNT_MAPPING_CONVENTION
            else -> null
        }
    }

    fun buildClusterKey(category: ConventionCategory, finding: Sw00DiagnosticFinding): String {
        val explicit = finding.brakeBClusterKey?.takeIf { it.isNotBlank() }
        if (explicit != null) return explicit
        val acct = finding.detail["account_code"]?.toString().orEmpty()
        val pattern = finding.detail["pattern_key"]?.toString()
            ?: finding.detail["counterparty_code"]?.toString().orEmpty()
        val raw = "${category.name}|$acct|$pattern"
        return "${category.name}:${CanonicalJson.sha256Tagged(raw).removePrefix("sha256:").take(12)}"
    }

    /**
     * Deduplicates recurring firm-wide non-statutory convention findings at the cluster level.
     * - Statutory / misconduct findings (`isMisconductOrStatutory == true`) are ALWAYS preserved 1:1.
     * - Unresolved recurring clusters (`size >= recurringClusterFloor`) emit exactly 1 cluster card
     *   (replacing N per-row flags with 1 rule-cluster review item).
     * - Already-resolved clusters (`clusterKey in resolvedClusterKeys`) emit 0 recurring defect flags.
     */
    fun deduplicateFindings(
        rawFindings: List<Sw00DiagnosticFinding>,
        resolvedClusterKeys: Set<String> = emptySet(),
        recurringClusterFloor: Int = DEFAULT_RECURRING_FLOOR,
    ): ClusterDeduplicationReport {
        if (recurringClusterFloor < 2) {
            throw OnboardingError("ERR_CLUSTER_FLOOR_INVALID", "recurringClusterFloor must be >= 2")
        }

        val statutoryFindings = mutableListOf<Sw00DiagnosticFinding>()
        val uncategorizedNonStatutory = mutableListOf<Sw00DiagnosticFinding>()
        val groupedByCluster = linkedMapOf<Pair<String, ConventionCategory>, MutableList<Sw00DiagnosticFinding>>()

        var rawRoutineCount = 0
        for (f in rawFindings) {
            if (f.isMisconductOrStatutory) {
                statutoryFindings.add(f)
                continue
            }
            val cat = classifyConventionCategory(f)
            if (cat == null) {
                uncategorizedNonStatutory.add(f)
                continue
            }
            rawRoutineCount++
            val key = buildClusterKey(cat, f)
            groupedByCluster.getOrPut(key to cat) { mutableListOf() }.add(f)
        }

        val clusters = mutableListOf<ConventionClusterCandidate>()
        val activeNonStatutory = mutableListOf<Sw00DiagnosticFinding>()
        activeNonStatutory.addAll(uncategorizedNonStatutory)
        val matchedResolvedKeys = linkedSetOf<String>()

        for ((keyAndCat, members) in groupedByCluster) {
            val (clusterKey, cat) = keyAndCat
            if (members.size >= recurringClusterFloor) {
                val sampleDocs = members.take(5).map { it.sourceDocId }
                clusters.add(
                    ConventionClusterCandidate(
                        clusterKey = clusterKey,
                        category = cat,
                        memberFindings = members.toList(),
                        collapsedRowCount = members.size,
                        sampleDocIds = sampleDocs,
                    ),
                )
                if (clusterKey in resolvedClusterKeys) {
                    matchedResolvedKeys.add(clusterKey)
                } else {
                    val representative = members.first()
                    activeNonStatutory.add(
                        representative.copy(
                            sourceDocId = "CLUSTER:$clusterKey",
                            collapsedByBrakeB = true,
                            brakeBClusterKey = clusterKey,
                            detail = representative.detail + mapOf(
                                "cluster_key" to clusterKey,
                                "convention_category" to cat.name,
                                "collapsed_row_count" to members.size,
                                "sample_doc_ids" to sampleDocs,
                            ),
                        ),
                    )
                }
            } else {
                if (clusterKey in resolvedClusterKeys) {
                    matchedResolvedKeys.add(clusterKey)
                } else {
                    activeNonStatutory.addAll(members)
                }
            }
        }

        val activeFlags = statutoryFindings + activeNonStatutory
        val rawTotal = rawFindings.size
        val rawFpCount = rawRoutineCount + uncategorizedNonStatutory.size
        val rawFpBps = if (rawTotal == 0) 0 else ((rawFpCount.toLong() * 10_000L) / rawTotal).toInt()
        val dedupedTotal = activeFlags.size
        val dedupedFpCount = activeNonStatutory.size
        val dedupedFpBps = if (dedupedTotal == 0) 0 else ((dedupedFpCount.toLong() * 10_000L) / dedupedTotal).toInt()

        return ClusterDeduplicationReport(
            rawFindingCount = rawTotal,
            rawRoutineConventionRowCount = rawRoutineCount,
            statutoryOrMisconductCount = statutoryFindings.size,
            activeDefectFlagsAfterDedupe = activeFlags,
            clustersDetected = clusters,
            resolvedClusterKeys = matchedResolvedKeys,
            rawFalsePositiveRateBps = rawFpBps,
            dedupedFalsePositiveRateBps = dedupedFpBps,
        )
    }

    fun validateResolution(resolution: RatifiedClusterResolution) {
        val seat = CanonicalJson.normalizeNfc(resolution.resolvedBySeatId).trim()
        if (seat.isEmpty()) {
            throw OnboardingError("ERR_CONV_CLUSTER_UNRATIFIED", "Cluster resolution missing resolvedBySeatId")
        }
        if (AI_SEAT_PREFIX_REGEX.containsMatchIn(seat)) {
            throw OnboardingError("ERR_AGENT_NO_JEONGYEOL", "AI/AGENT seat '$seat' cannot ratify convention cluster rules")
        }
        if (resolution.clusterKey.isBlank()) {
            throw OnboardingError("ERR_CONV_CLUSTER_INVALID_KEY", "clusterKey must not be blank")
        }
        if (resolution.collapsedRowCount < 1) {
            throw OnboardingError("ERR_CONV_CLUSTER_EMPTY", "collapsedRowCount must be >= 1")
        }
    }
}

class ConventionClusterService(private val writerPool: HikariDataSource) {
    fun persistClusterResolution(resolution: RatifiedClusterResolution): String {
        ConventionClusterDeduplicator.validateResolution(resolution)
        val ruleSha = CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                linkedMapOf(
                    "entity_id" to resolution.entityId.value,
                    "cluster_key" to resolution.clusterKey,
                    "convention_category" to resolution.category.name,
                    "resolution_disposition" to resolution.disposition.name,
                    "resolved_by_seat_id" to resolution.resolvedBySeatId,
                    "collapsed_row_count" to resolution.collapsedRowCount,
                ),
            ),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                OnboardingDatabaseBootstrap.setLocalEntityContext(conn, resolution.entityId.value)
                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.convention_cluster_rule (
                        cluster_rule_id, entity_id, cluster_key, convention_category,
                        resolution_disposition, resolved_by_seat_id, collapsed_row_count,
                        sample_doc_ids, rule_sha256, resolved_at_utc
                    ) VALUES (?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT (entity_id, cluster_key) DO NOTHING
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, resolution.clusterRuleId)
                    ps.setString(2, resolution.entityId.value)
                    ps.setString(3, resolution.clusterKey)
                    ps.setString(4, resolution.category.name)
                    ps.setString(5, resolution.disposition.name)
                    ps.setString(6, resolution.resolvedBySeatId)
                    ps.setInt(7, resolution.collapsedRowCount)
                    ps.setArray(8, conn.createArrayOf("text", resolution.sampleDocIds.toTypedArray()))
                    ps.setString(9, ruleSha)
                    ps.setTimestamp(10, Timestamp.from(resolution.resolvedAtUtc))
                    ps.executeUpdate()
                }
                conn.commit()
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
        return ruleSha
    }

    fun loadResolvedClusterKeys(entityId: EntityId): Set<String> {
        val out = linkedSetOf<String>()
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityId.value)
                conn.prepareStatement(
                    """
                    SELECT cluster_key
                    FROM onboarding.convention_cluster_rule
                    WHERE entity_id = ?
                    ORDER BY cluster_key ASC
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.executeQuery().use { rs ->
                        while (rs.next()) {
                            out.add(rs.getString("cluster_key"))
                        }
                    }
                }
                conn.commit()
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
        return out
    }
}
