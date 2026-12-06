package kr.ai.os.core

import java.sql.Connection

/**
 * Fail-closed RBAC + entitlement activation guard.
 * Defaults to DENY whenever an entitlement row is absent, OFF, SHADOW, FROZEN_KILL_SWITCH,
 * or a required feature flag is disabled.
 */
object FeatureFlagGuard {
    data class AccessRequest(
        val entityId: EntityId,
        val moduleId: String,
        val seatId: String,
        val targetCompartmentId: String,
        val featureFlags: Map<String, Boolean>,
        val requiredFeatureFlag: String? = null,
    )

    fun assertAuthorized(conn: Connection, req: AccessRequest) {
        if (req.requiredFeatureFlag != null) {
            val enabled = req.featureFlags[req.requiredFeatureFlag] ?: false
            if (!enabled) {
                throw Layer0Error(
                    "ERR_RBAC_FLAG_OFF_DENIED",
                    "Feature flag '${req.requiredFeatureFlag}' is OFF; access denied fail-closed",
                )
            }
        }

        val seatActiveSql = """
            SELECT status, compartment_ids
            FROM t1_org_seat
            WHERE entity_id = ? AND seat_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
        """.trimIndent()
        conn.prepareStatement(seatActiveSql).use { ps ->
            ps.setString(1, req.entityId.value)
            ps.setString(2, req.seatId)
            ps.executeQuery().use { rs ->
                if (!rs.next()) {
                    throw Layer0Error("ERR_SEAT_ABOLISHED_OR_INACTIVE", "Seat '${req.seatId}' does not exist")
                }
                if (rs.getString("status") != "ACTIVE") {
                    throw Layer0Error("ERR_SEAT_ABOLISHED_OR_INACTIVE", "Seat '${req.seatId}' is ${rs.getString("status")}")
                }
                @Suppress("UNCHECKED_CAST")
                val compartments = (rs.getArray("compartment_ids")?.array as? Array<String>)?.toSet() ?: emptySet()
                if (req.targetCompartmentId !in compartments) {
                    throw Layer0Error(
                        "ERR_COMPARTMENT_ACCESS_DENIED",
                        "Seat '${req.seatId}' lacks compartment '${req.targetCompartmentId}'",
                    )
                }
            }
        }

        val entSql = """
            SELECT activation_state, eval_passed, eval_rung
            FROM entitlement_module
            WHERE entity_id = ? AND module_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
        """.trimIndent()
        conn.prepareStatement(entSql).use { ps ->
            ps.setString(1, req.entityId.value)
            ps.setString(2, req.moduleId)
            ps.executeQuery().use { rs ->
                if (!rs.next()) {
                    throw Layer0Error("ERR_MODULE_NOT_LIVE", "No entitlement row for module '${req.moduleId}'")
                }
                val state = rs.getString("activation_state")
                val evalPassed = rs.getBoolean("eval_passed")
                if (state != "LIVE" || !evalPassed) {
                    throw Layer0Error(
                        "ERR_MODULE_NOT_LIVE",
                        "Module '${req.moduleId}' state=$state eval_passed=$evalPassed (fail-closed)",
                    )
                }
            }
        }
    }
}
