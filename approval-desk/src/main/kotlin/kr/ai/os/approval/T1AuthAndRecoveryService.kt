package kr.ai.os.approval

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.ModuleTxExecutor
import kr.ai.os.core.PeriodId
import kr.ai.os.core.WriteGate
import org.xml.sax.InputSource
import java.io.StringReader
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.X509EncodedKeySpec
import java.sql.Connection
import java.sql.Timestamp
import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.UUID
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory

/**
 * FB-1.5 T1 Identity & Auth Verifier:
 * - WebAuthn P-256 Passkey + canonical WYSIWYS digest verification (with 4-8 KB JWT/header headroom for ML-DSA).
 * - TLSv1.3 only transport enforcement.
 * - OIDC SSO default + opt-in isolated SAML 2.0 bridge validator (XXE-hardened + replay-guarded + DB clock).
 * - 2-of-3 Executive Recovery Quorum state machine on `t1_recovery_quorum` with >=24h timelock, pinned roster,
 *   freeze-generation binding, and concrete in-TX mutations.
 */
class T1AuthAndRecoveryService(
    private val writerPool: HikariDataSource,
    private val writeGate: WriteGate = WriteGate(writerPool),
    private val authorityClock: Clock? = null,
    private val allowedWebAuthnOriginsByRpId: Map<String, Set<String>> = emptyMap(),
) {
    companion object {
        const val MIN_ML_DSA_HEADROOM_BYTES = 4096
        const val MAX_AUTH_HEADER_BYTES = 8192
        private const val AUTH_DATA_MIN_BYTES = 37
        private const val FLAG_USER_PRESENT = 0x01
        private const val FLAG_USER_VERIFIED = 0x04
        private val KST = ZoneId.of("Asia/Seoul")
        private val RP_ID_HOST_REGEX = Regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$")
        private const val SAML_BEARER_CONFIRMATION_METHOD = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
        private val ADMIN_SEAT_CODES = setOf("CFO", "CEO", "CISO")
        private val ADMIN_SEAT_IDS = setOf("SEAT_CFO", "SEAT_CEO", "SEAT_CISO")
        private val SECURE_RANDOM = SecureRandom()
        private val P256_P = BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16)
        private val P256_A = BigInteger("ffffffff00000001000000000000000000000000fffffffffffffffffffffffc", 16)
        private val P256_B = BigInteger("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)
        private val P256_N = BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
        private val P256_GX = BigInteger("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16)
        private val P256_GY = BigInteger("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16)
        private val ALLOWED_RECOVERY_ACTIONS = setOf(
            "CREDENTIAL_RESET",
            "EMERGENCY_SEAT_HANDOVER",
            "APPLICATION_FREEZE_LIFT",
        )

        fun assertTls13AndHeaderHeadroom(tlsVersion: String, authHeaderBytes: Int, configuredCapBytes: Int = MAX_AUTH_HEADER_BYTES) {
            if (tlsVersion != "TLSv1.3") {
                throw Layer0Error("ERR_TLS13_REQUIRED", "FB-1.5 requires TLSv1.3 only, got '$tlsVersion'")
            }
            if (configuredCapBytes !in MIN_ML_DSA_HEADROOM_BYTES..MAX_AUTH_HEADER_BYTES) {
                throw Layer0Error(
                    "ERR_AUTH_HEADER_HEADROOM_MISCONFIGURED",
                    "FB-1.5 requires 4-8 KB JWT/header headroom ($MIN_ML_DSA_HEADROOM_BYTES..$MAX_AUTH_HEADER_BYTES), got $configuredCapBytes",
                )
            }
            if (authHeaderBytes <= 0 || authHeaderBytes > configuredCapBytes) {
                throw Layer0Error(
                    "ERR_AUTH_HEADER_EXCEEDS_8KB_CAP",
                    "Auth header size $authHeaderBytes exceeds configured ML-DSA headroom cap $configuredCapBytes bytes",
                )
            }
        }

        fun decodeEcPublicKey(spkiB64: String): PublicKey {
            val pub = runCatching {
                val raw = Base64.getDecoder().decode(spkiB64.trim())
                KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(raw))
            }.getOrElse {
                throw Layer0Error("ERR_INVALID_PUBLIC_KEY", "Invalid EC SPKI public key: ${it.message}")
            }
            val ecPub = pub as? ECPublicKey
                ?: throw Layer0Error("ERR_INVALID_PUBLIC_KEY", "Public key must be an EC NIST P-256 key")
            val params = ecPub.params
            val field = params.curve.field as? ECFieldFp
                ?: throw Layer0Error("ERR_INVALID_PUBLIC_KEY", "EC public key must use prime-field NIST P-256 curve")
            val isP256 = field.p == P256_P &&
                params.curve.a == P256_A &&
                params.curve.b == P256_B &&
                params.order == P256_N &&
                params.cofactor == 1 &&
                params.generator.affineX == P256_GX &&
                params.generator.affineY == P256_GY
            if (!isP256) {
                throw Layer0Error("ERR_INVALID_PUBLIC_KEY", "Only NIST P-256 (secp256r1) EC public keys are permitted")
            }
            return ecPub
        }

        fun buildRecoveryVoteWysiwysDoc(entityId: EntityId, reqRow: RecoveryQuorumRequestView): String {
            val voteDocMap = linkedMapOf<String, Any?>(
                "schema" to "SignerSawCanonicalDoc_V1",
                "kind" to "RECOVERY_QUORUM_VOTE",
                "entity_id" to entityId.value,
                "request_id" to reqRow.requestId.toString(),
                "quorum_id" to reqRow.quorumId,
                "quorum_valid_from_seq" to reqRow.quorumValidFromSeq,
                "quorum_roster_sha256" to reqRow.quorumRosterSha256,
                "target_seat_id" to reqRow.targetSeatId,
                "recovery_action" to reqRow.recoveryAction,
            )
            if (reqRow.recoveryAction == "CREDENTIAL_RESET") {
                voteDocMap["target_person_token_id"] = reqRow.targetPersonTokenId
                voteDocMap["target_principal_key_id"] = reqRow.targetPrincipalKeyId
            }
            if (reqRow.recoveryAction == "EMERGENCY_SEAT_HANDOVER") {
                voteDocMap["new_holder_person_token_id"] = reqRow.newHolderPersonTokenId
                voteDocMap["new_holder_principal_key_id"] = reqRow.newHolderPrincipalKeyId
                voteDocMap["handover_effective_from_utc"] = reqRow.handoverEffectiveFromUtc?.truncatedTo(ChronoUnit.MICROS)?.toString() ?: "EXECUTION_EFF_NOW"
            }
            if (reqRow.recoveryAction == "APPLICATION_FREEZE_LIFT") {
                voteDocMap["target_freeze_generation"] = reqRow.targetFreezeGeneration
            }
            if (reqRow.targetPasskeySpkiSha256 != null) {
                voteDocMap["target_passkey_spki_sha256"] = reqRow.targetPasskeySpkiSha256
            }
            return CanonicalJson.serialize(voteDocMap)
        }

        fun buildRecoveryExecuteWysiwysDoc(entityId: EntityId, reqRow: RecoveryQuorumRequestView): String {
            val execDocMap = linkedMapOf<String, Any?>(
                "schema" to "SignerSawCanonicalDoc_V1",
                "kind" to "RECOVERY_QUORUM_EXECUTE",
                "entity_id" to entityId.value,
                "request_id" to reqRow.requestId.toString(),
                "quorum_id" to reqRow.quorumId,
                "quorum_valid_from_seq" to reqRow.quorumValidFromSeq,
                "quorum_roster_sha256" to reqRow.quorumRosterSha256,
                "target_seat_id" to reqRow.targetSeatId,
                "recovery_action" to reqRow.recoveryAction,
            )
            if (reqRow.recoveryAction == "CREDENTIAL_RESET") {
                execDocMap["target_person_token_id"] = reqRow.targetPersonTokenId
                execDocMap["target_principal_key_id"] = reqRow.targetPrincipalKeyId
            }
            if (reqRow.recoveryAction == "EMERGENCY_SEAT_HANDOVER") {
                execDocMap["new_holder_person_token_id"] = reqRow.newHolderPersonTokenId
                execDocMap["new_holder_principal_key_id"] = reqRow.newHolderPrincipalKeyId
                execDocMap["handover_effective_from_utc"] = reqRow.handoverEffectiveFromUtc?.truncatedTo(ChronoUnit.MICROS)?.toString() ?: "EXECUTION_EFF_NOW"
            }
            if (reqRow.recoveryAction == "APPLICATION_FREEZE_LIFT") {
                execDocMap["target_freeze_generation"] = reqRow.targetFreezeGeneration
            }
            if (reqRow.targetPasskeySpkiSha256 != null) {
                execDocMap["target_passkey_spki_sha256"] = reqRow.targetPasskeySpkiSha256
            }
            return CanonicalJson.serialize(execDocMap)
        }

        /** Structural ASN.1 DER SEQUENCE { INTEGER r, INTEGER s } check (G2-m02: no blind length guessing). */
        fun isValidAsn1DerEcdsaSignature(sigBytes: ByteArray): Boolean {
            if (sigBytes.size < 8 || sigBytes[0] != 0x30.toByte()) return false
            val seqLen = sigBytes[1].toInt() and 0xff
            if ((seqLen and 0x80) != 0 || 2 + seqLen != sigBytes.size) return false
            var idx = 2
            if (idx + 2 > sigBytes.size || sigBytes[idx] != 0x02.toByte()) return false
            val rLen = sigBytes[idx + 1].toInt() and 0xff
            if (rLen <= 0 || idx + 2 + rLen > sigBytes.size) return false
            idx += 2 + rLen
            if (idx + 2 > sigBytes.size || sigBytes[idx] != 0x02.toByte()) return false
            val sLen = sigBytes[idx + 1].toInt() and 0xff
            if (sLen <= 0 || idx + 2 + sLen != sigBytes.size) return false
            return true
        }

        fun verifyP256DerSignature(publicKey: PublicKey, payload: ByteArray, signatureDer: ByteArray): Boolean {
            if (!isValidAsn1DerEcdsaSignature(signatureDer)) return false
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(publicKey)
            verifier.update(payload)
            return runCatching { verifier.verify(signatureDer) }.getOrDefault(false)
        }

        /**
         * Converts 64-byte raw IEEE P1363 (r || s) ES256 JWS signature to ASN.1 DER (RFC 7515).
         */
        fun p1363ToDerEs256Signature(sigBytes: ByteArray): ByteArray {
            if (sigBytes.size != 64) {
                throw Layer0Error("ERR_OIDC_SIGNATURE_INVALID", "IEEE P1363 ES256 signature must be exactly 64 bytes, got ${sigBytes.size}")
            }
            fun trimAndPadPositive(part: ByteArray): ByteArray {
                var offset = 0
                while (offset < part.size - 1 && part[offset] == 0.toByte()) offset++
                val sliced = part.copyOfRange(offset, part.size)
                return if ((sliced[0].toInt() and 0x80) != 0) byteArrayOf(0) + sliced else sliced
            }
            val r = trimAndPadPositive(sigBytes.copyOfRange(0, 32))
            val s = trimAndPadPositive(sigBytes.copyOfRange(32, 64))
            val totalLen = 2 + r.size + 2 + s.size
            val out = ByteArray(2 + totalLen)
            var idx = 0
            out[idx++] = 0x30
            out[idx++] = totalLen.toByte()
            out[idx++] = 0x02
            out[idx++] = r.size.toByte()
            System.arraycopy(r, 0, out, idx, r.size)
            idx += r.size
            out[idx++] = 0x02
            out[idx++] = s.size.toByte()
            System.arraycopy(s, 0, out, idx, s.size)
            return out
        }

        /**
         * Explicit OIDC ES256 verifier (G3-m02): RFC 7515 ES256 uses 64-byte raw IEEE P1363 (r || s) wire format;
         * verify 64-byte P1363 FIRST so an accidental leading 0x30/0x3e/0x02 byte collision never causes false rejection,
         * and only fall back to ASN.1 DER if P1363 does not match (or signature length != 64).
         */
        fun verifyOidcEs256Signature(publicKey: PublicKey, signingInput: ByteArray, sigBytes: ByteArray): Boolean {
            if (sigBytes.size == 64) {
                if (verifyP256DerSignature(publicKey, signingInput, p1363ToDerEs256Signature(sigBytes))) return true
            }
            return isValidAsn1DerEcdsaSignature(sigBytes) && verifyP256DerSignature(publicKey, signingInput, sigBytes)
        }

        /**
         * Backward-compatible helper delegating strictly to structural DER check vs 64-byte P1363 conversion.
         */
        fun normalizeEs256SignatureToDer(sigBytes: ByteArray): ByteArray =
            if (isValidAsn1DerEcdsaSignature(sigBytes)) sigBytes else if (sigBytes.size == 64) p1363ToDerEs256Signature(sigBytes) else sigBytes

        fun buildWebAuthnChallengeB64Url(wysiwysSha256: String): String =
            Base64.getUrlEncoder().withoutPadding()
                .encodeToString(CanonicalJson.normalizeNfc(wysiwysSha256).toByteArray(StandardCharsets.UTF_8))

        fun buildAuthenticatorData(rpId: String, flags: Int, signCount: Long): ByteArray {
            val rpHash = CanonicalJson.sha256Bytes(rpId.toByteArray(StandardCharsets.UTF_8))
            return ByteBuffer.allocate(AUTH_DATA_MIN_BYTES)
                .put(rpHash)
                .put(flags.toByte())
                .putInt(signCount.toInt())
                .array()
        }
    }

    private data class TargetSeatMatch(
        val seatId: String,
        val seatCode: String,
        val roleTags: Set<String>,
    )

    private fun resolveAllowedWebAuthnOrigins(rpId: String): Set<String> {
        val normRpId = CanonicalJson.normalizeNfc(rpId).trim()
        if (normRpId.isEmpty() || !RP_ID_HOST_REGEX.matches(normRpId)) {
            throw Layer0Error("ERR_WEBAUTHN_RP_MISMATCH", "Invalid WebAuthn rpId '$rpId'")
        }
        return allowedWebAuthnOriginsByRpId[normRpId]?.takeIf { it.isNotEmpty() } ?: setOf("https://$normRpId")
    }

    private fun verifyTargetPrincipalSeatedAndActive(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        personTokenId: String,
        principalKeyId: String,
        effNow: Instant,
        requiredSeatId: String? = null,
    ): TargetSeatMatch {
        val seatSql = buildString {
            append(
                """
                SELECT h.seat_id, s.seat_code, s.role_tags
                FROM public.t1_seat_holding h
                JOIN public.t1_org_seat s
                  ON s.entity_id = h.entity_id AND s.seat_id = h.seat_id
                 AND s.valid_to_seq IS NULL AND s.status = 'ACTIVE'
                WHERE h.entity_id = ?
                  AND h.person_token_id = ?
                  AND h.principal_key_id = ?
                  AND h.valid_to_seq IS NULL
                  AND h.effective_from_utc <= ?
                  AND (h.valid_to_utc IS NULL OR h.valid_to_utc > ?)
                """.trimIndent(),
            )
            if (requiredSeatId != null) {
                append("\n  AND h.seat_id = ?")
            }
            append("\nORDER BY h.valid_from_seq DESC\nLIMIT 1")
        }
        val seatMatch = exec.queryReadOnly(
            seatSql,
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, personTokenId)
                ps.setString(3, principalKeyId)
                ps.setTimestamp(4, Timestamp.from(effNow))
                ps.setTimestamp(5, Timestamp.from(effNow))
                if (requiredSeatId != null) {
                    ps.setString(6, requiredSeatId)
                }
            },
        ) { rs ->
            if (!rs.next()) {
                null
            } else {
                @Suppress("UNCHECKED_CAST")
                val roles = (rs.getArray("role_tags")?.array as? Array<String>)?.toSet() ?: emptySet()
                TargetSeatMatch(rs.getString("seat_id"), rs.getString("seat_code"), roles)
            }
        } ?: throw Layer0Error(
            "ERR_WEBAUTHN_TARGET_NOT_SEATED",
            "Target principal ($personTokenId/$principalKeyId) does not hold an active seat${requiredSeatId?.let { " '$it'" } ?: ""} in '${entityId.value}'",
        )

        val credActive = exec.queryReadOnly(
            """
            SELECT status
            FROM public.t1_person_credential
            WHERE entity_id = ? AND person_token_id = ? AND principal_key_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC
            LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, personTokenId)
                ps.setString(3, principalKeyId)
            },
        ) { rs -> rs.next() && rs.getString("status") == "ACTIVE" }
        if (!credActive) {
            throw Layer0Error(
                "ERR_WEBAUTHN_TARGET_NOT_SEATED",
                "Target principal ($personTokenId/$principalKeyId) lacks an ACTIVE core credential",
            )
        }
        return seatMatch
    }

    /**
     * Issues a single-use, target-bound WebAuthn enrollment challenge anchored to PostgreSQL `clock_timestamp()`
     * for self-enrollment proof-of-possession (CG4-AD-B02).
     */
    fun issueWebAuthnEnrollmentChallenge(
        entityId: EntityId,
        rpId: String,
        caller: ActorRef,
        ttlSeconds: Long = 300L,
        nowUtc: Instant = Instant.now(),
    ): WebAuthnEnrollmentChallenge {
        if (ttlSeconds !in 30L..900L) {
            throw Layer0Error("ERR_WEBAUTHN_ENROLL_TTL_INVALID", "Enrollment challenge TTL must be 30..900 seconds")
        }
        val normRpId = CanonicalJson.normalizeNfc(rpId).trim()
        resolveAllowedWebAuthnOrigins(normRpId)
        return writeGate.withEntityChainTx(entityId, requestedNowUtc = nowUtc) { tx ->
            val exec = tx.moduleExecutor()
            EntityFreezeGuard.assertNotFrozen(exec, entityId)
            val callerInfo = tx.verifyActiveHumanSeatInfo(caller)
            val personTok = caller.personTokenId!!
            val principalKey = callerInfo.principalKeyId
            val dbNow = exec.queryReadOnly("SELECT clock_timestamp()") { rs -> rs.next(); rs.getTimestamp(1).toInstant() }
            val expiresAt = dbNow.plusSeconds(ttlSeconds)
            val rawBytes = ByteArray(32)
            SECURE_RANDOM.nextBytes(rawBytes)
            val challengeB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(rawBytes)
            val challengeId = UUID.randomUUID()
            exec.executeModuleOwnedWrite(
                "approval_desk",
                """
                INSERT INTO approval_desk.webauthn_enrollment_challenge
                    (challenge_id, entity_id, person_token_id, principal_key_id, rp_id,
                     challenge_b64, expires_at_utc, created_at_utc)
                VALUES (?,?,?,?,?,?,?,?)
                """.trimIndent(),
            ) { ps ->
                ps.setObject(1, challengeId)
                ps.setString(2, entityId.value)
                ps.setString(3, personTok)
                ps.setString(4, principalKey)
                ps.setString(5, normRpId)
                ps.setString(6, challengeB64)
                ps.setTimestamp(7, Timestamp.from(expiresAt))
                ps.setTimestamp(8, Timestamp.from(dbNow))
            }
            WebAuthnEnrollmentChallenge(
                challengeId = challengeId,
                entityId = entityId,
                personTokenId = personTok,
                principalKeyId = principalKey,
                rpId = normRpId,
                challengeB64 = challengeB64,
                expiresAtUtc = expiresAt,
            )
        }
    }

    /**
     * Authenticated WebAuthn P-256 Passkey registration (CG4-AD-B02, Major #1):
     * - Runs strictly inside `WriteGate.withEntityChainTx`.
     * - Enforces `keyAlg == "ES256_P256"` and strict NIST P-256 (secp256r1) curve validation.
     * - Self-enrollment requires fresh single-use target-bound challenge + ECDSA proof-of-possession by the new key.
     * - Third-party enrollment by an admin is strictly gated behind an EXECUTED 2-of-3 recovery quorum request
     *   whose `target_passkey_spki_sha256` cryptographically matches the enrolled key fingerprint.
     * - Seals an immutable `SYS:WEBAUTHN_REGISTER` act into `t3.sealed_act`.
     */
    fun registerWebAuthnPasskey(
        entityId: EntityId,
        credentialId: String,
        personTokenId: String,
        principalKeyId: String,
        rpId: String,
        publicKeySpkiB64: String,
        caller: ActorRef,
        keyAlg: String = "ES256_P256",
        initialSignCount: Long = 0L,
        nowUtc: Instant = Instant.now(),
        enrollmentProof: WebAuthnEnrollmentProof? = null,
        recoveryRequestId: UUID? = null,
    ): UUID {
        if (keyAlg != "ES256_P256") {
            throw Layer0Error("ERR_WEBAUTHN_UNSUPPORTED_ALG", "Only ES256_P256 WebAuthn passkeys are supported, got '$keyAlg'")
        }
        val pubKey = decodeEcPublicKey(publicKeySpkiB64)
        // G2-B03: Always canonicalize decoded SPKI bytes to standard padded Base64 so unpadded vs padded encodings
        // cannot bypass uq_webauthn_active_pubkey and split sign_count across duplicate active credentials.
        val canonicalSpki = Base64.getEncoder().encodeToString(pubKey.encoded)
        val spkiSha256 = CanonicalJson.sha256Tagged(canonicalSpki)
        val normRpId = CanonicalJson.normalizeNfc(rpId).trim()
        val allowedOrigins = resolveAllowedWebAuthnOrigins(normRpId)
        return writeGate.withEntityChainTx(entityId, requestedNowUtc = nowUtc) { tx ->
            val exec = tx.moduleExecutor()
            val callerInfo = tx.verifyActiveHumanSeatInfo(caller)
            val isSelf = caller.personTokenId == personTokenId && callerInfo.principalKeyId == principalKeyId
            val isAdmin = caller.seatId in ADMIN_SEAT_IDS ||
                callerInfo.seatCode.uppercase() in ADMIN_SEAT_CODES ||
                callerInfo.roleTags.any { it.uppercase() in ADMIN_SEAT_CODES }

            val authorityBasis: String
            if (isSelf) {
                EntityFreezeGuard.assertNotFrozen(exec, entityId)
                verifyTargetPrincipalSeatedAndActive(exec, entityId, personTokenId, principalKeyId, tx.effNow, requiredSeatId = caller.seatId)
                val proof = enrollmentProof
                    ?: throw Layer0Error(
                        "ERR_WEBAUTHN_POP_REQUIRED",
                        "Self-enrollment requires fresh target-bound WebAuthn enrollment challenge + proof-of-possession (CG4-AD-B02)",
                    )
                val proofBytes = proof.clientDataJson.toByteArray(StandardCharsets.UTF_8).size +
                    proof.authenticatorData.size +
                    proof.signatureDer.size
                assertTls13AndHeaderHeadroom(proof.tlsVersion, proofBytes)
                val dbNow = exec.queryReadOnly("SELECT clock_timestamp()") { rs -> rs.next(); rs.getTimestamp(1).toInstant() }
                val chalRow = exec.queryModuleOwnedForUpdate(
                    "approval_desk",
                    """
                    SELECT person_token_id, principal_key_id, rp_id, challenge_b64, expires_at_utc, consumed_at_utc
                    FROM approval_desk.webauthn_enrollment_challenge
                    WHERE entity_id = ? AND challenge_id = ?
                    FOR UPDATE
                    """.trimIndent(),
                    binder = { ps ->
                        ps.setString(1, entityId.value)
                        ps.setObject(2, proof.challengeId)
                    },
                ) { rs ->
                    if (!rs.next()) {
                        throw Layer0Error("ERR_WEBAUTHN_POP_CHALLENGE_INVALID", "Unknown enrollment challenge '${proof.challengeId}'")
                    }
                    listOf(
                        rs.getString("person_token_id"),
                        rs.getString("principal_key_id"),
                        rs.getString("rp_id"),
                        rs.getString("challenge_b64"),
                        rs.getTimestamp("expires_at_utc").toInstant().toString(),
                        rs.getTimestamp("consumed_at_utc")?.toInstant()?.toString() ?: "",
                    )
                }
                if (chalRow[5].isNotEmpty()) {
                    throw Layer0Error("ERR_WEBAUTHN_POP_CHALLENGE_REPLAY", "Enrollment challenge '${proof.challengeId}' already consumed")
                }
                if (chalRow[0] != personTokenId || chalRow[1] != principalKeyId || chalRow[2] != normRpId) {
                    throw Layer0Error("ERR_WEBAUTHN_POP_TARGET_MISMATCH", "Enrollment challenge is not bound to target principal/RP")
                }
                val expiresAt = Instant.parse(chalRow[4])
                if (dbNow.isAfter(expiresAt)) {
                    throw Layer0Error("ERR_WEBAUTHN_POP_CHALLENGE_EXPIRED", "Enrollment challenge expired at $expiresAt (dbNow=$dbNow)")
                }
                val clientDataNode = runCatching { CanonicalJson.mapper.readTree(proof.clientDataJson) }
                    .getOrElse { throw Layer0Error("ERR_WEBAUTHN_CLIENT_DATA_INVALID", "Malformed enrollment clientDataJSON") }
                if (clientDataNode.get("type")?.asText() != "webauthn.create") {
                    throw Layer0Error("ERR_WEBAUTHN_TYPE_INVALID", "Expected enrollment clientDataJSON type='webauthn.create'")
                }
                // G3-M02: Resolve allowed enrollment origin strictly from server RP config (never blindly trust caller expectedOrigin!).
                val actualOrigin = clientDataNode.get("origin")?.asText().orEmpty()
                if (proof.expectedOrigin !in allowedOrigins || actualOrigin !in allowedOrigins || actualOrigin != proof.expectedOrigin) {
                    throw Layer0Error(
                        "ERR_WEBAUTHN_ORIGIN_MISMATCH",
                        "Enrollment origin '$actualOrigin' (expected '${proof.expectedOrigin}') outside server-configured RP origins $allowedOrigins for '$normRpId'",
                    )
                }
                if (clientDataNode.get("challenge")?.asText() != chalRow[3]) {
                    throw Layer0Error("ERR_WEBAUTHN_POP_CHALLENGE_INVALID", "Enrollment challenge mismatch in clientDataJSON")
                }
                if (proof.authenticatorData.size < AUTH_DATA_MIN_BYTES) {
                    throw Layer0Error("ERR_WEBAUTHN_AUTH_DATA_INVALID", "Enrollment authenticatorData shorter than 37 bytes")
                }
                val expectedRpHash = CanonicalJson.sha256Bytes(normRpId.toByteArray(StandardCharsets.UTF_8))
                if (!proof.authenticatorData.copyOfRange(0, 32).contentEquals(expectedRpHash)) {
                    throw Layer0Error("ERR_WEBAUTHN_RP_MISMATCH", "Enrollment authenticatorData rpIdHash mismatch")
                }
                val flags = proof.authenticatorData[32].toInt() and 0xff
                if ((flags and FLAG_USER_PRESENT) == 0 || (flags and FLAG_USER_VERIFIED) == 0) {
                    throw Layer0Error("ERR_WEBAUTHN_UV_REQUIRED", "Enrollment requires UP+UV flags")
                }
                val signedBytes = proof.authenticatorData + CanonicalJson.sha256Bytes(proof.clientDataJson.toByteArray(StandardCharsets.UTF_8))
                if (!verifyP256DerSignature(pubKey, signedBytes, proof.signatureDer)) {
                    throw Layer0Error("ERR_WEBAUTHN_POP_SIGNATURE_INVALID", "Enrollment proof-of-possession signature verification failed")
                }
                exec.executeModuleOwnedWrite(
                    "approval_desk",
                    "UPDATE approval_desk.webauthn_enrollment_challenge SET consumed_at_utc = ? WHERE entity_id = ? AND challenge_id = ? AND consumed_at_utc IS NULL",
                ) { ps ->
                    ps.setTimestamp(1, Timestamp.from(dbNow))
                    ps.setString(2, entityId.value)
                    ps.setObject(3, proof.challengeId)
                }
                authorityBasis = "T1_PASSKEY_SELF_REGISTER"
            } else {
                // CG4-AD-B02 + PR30-B11: Third-party passkey enrollment is NEVER permitted while frozen or without
                // an unconsumed EXECUTED 2-of-3 recovery quorum act cryptographically bound to the target principal & SPKI fingerprint.
                EntityFreezeGuard.assertNotFrozen(exec, entityId)
                if (!isAdmin) {
                    throw Layer0Error(
                        "ERR_WEBAUTHN_REGISTER_UNAUTHORIZED",
                        "Seat '${caller.seatId}' cannot register a Passkey for another principal ($personTokenId/$principalKeyId)",
                    )
                }
                verifyTargetPrincipalSeatedAndActive(exec, entityId, personTokenId, principalKeyId, tx.effNow)
                val reqId = recoveryRequestId
                    ?: throw Layer0Error(
                        "ERR_WEBAUTHN_RECOVERY_QUORUM_REQUIRED",
                        "Third-party passkey enrollment for '$personTokenId' requires an EXECUTED 2-of-3 recovery quorum request bound to key fingerprint $spkiSha256",
                    )
                val (recBound, recTargetSeatId) = exec.queryModuleOwnedForUpdate(
                    "approval_desk",
                    """
                    SELECT state, recovery_action, target_seat_id, new_holder_person_token_id,
                           new_holder_principal_key_id, target_passkey_spki_sha256,
                           target_person_token_id, target_principal_key_id,
                           passkey_enrolled_at_utc, executed_act_id
                    FROM approval_desk.recovery_quorum_request
                    WHERE entity_id = ? AND request_id = ?
                    FOR UPDATE
                    """.trimIndent(),
                    binder = { ps ->
                        ps.setString(1, entityId.value)
                        ps.setObject(2, reqId)
                    },
                ) { rs ->
                    if (!rs.next()) {
                        throw Layer0Error("ERR_WEBAUTHN_RECOVERY_QUORUM_REQUIRED", "Recovery request '$reqId' not found for '${entityId.value}'")
                    }
                    val state = rs.getString("state")
                    val action = rs.getString("recovery_action")
                    val targetSeatId = rs.getString("target_seat_id")
                    val newPerson = rs.getString("new_holder_person_token_id")
                    val newPrincipal = rs.getString("new_holder_principal_key_id")
                    val boundSpkiSha = rs.getString("target_passkey_spki_sha256")
                    val resetPerson = rs.getString("target_person_token_id")
                    val resetPrincipal = rs.getString("target_principal_key_id")
                    val alreadyConsumedAt = rs.getTimestamp("passkey_enrolled_at_utc")
                    val execActId = rs.getObject("executed_act_id") as? UUID
                    if (state != "EXECUTED" || execActId == null) {
                        throw Layer0Error("ERR_WEBAUTHN_RECOVERY_QUORUM_REQUIRED", "Recovery request '$reqId' must be EXECUTED (state=$state)")
                    }
                    if (alreadyConsumedAt != null) {
                        throw Layer0Error(
                            "ERR_WEBAUTHN_RECOVERY_ALREADY_CONSUMED",
                            "Recovery request '$reqId' was already consumed for passkey enrollment at ${alreadyConsumedAt.toInstant()}",
                        )
                    }
                    if (action !in setOf("CREDENTIAL_RESET", "EMERGENCY_SEAT_HANDOVER")) {
                        throw Layer0Error("ERR_WEBAUTHN_RECOVERY_QUORUM_REQUIRED", "Recovery action '$action' cannot authorize passkey enrollment")
                    }
                    if (action == "EMERGENCY_SEAT_HANDOVER" && (newPerson != personTokenId || newPrincipal != principalKeyId)) {
                        throw Layer0Error("ERR_WEBAUTHN_RECOVERY_QUORUM_REQUIRED", "Recovery handover target mismatch for passkey enrollment")
                    }
                    if (action == "CREDENTIAL_RESET" && resetPerson != null &&
                        (resetPerson != personTokenId || (resetPrincipal != null && resetPrincipal != principalKeyId))
                    ) {
                        throw Layer0Error(
                            "ERR_WEBAUTHN_RECOVERY_QUORUM_REQUIRED",
                            "CREDENTIAL_RESET recovery '$reqId' is bound strictly to original reset principal ($resetPerson/$resetPrincipal), got ($personTokenId/$principalKeyId)",
                        )
                    }
                    if (boundSpkiSha.isNullOrBlank() || boundSpkiSha != spkiSha256) {
                        throw Layer0Error(
                            "ERR_WEBAUTHN_RECOVERY_KEY_FINGERPRINT_MISMATCH",
                            "Recovery request '$reqId' target_passkey_spki_sha256 ($boundSpkiSha) does not match enrolled key ($spkiSha256)",
                        )
                    }
                    execActId to targetSeatId
                }
                // G3-M03: Validate live holding on the EXACT recovery target_seat_id (outside queryModuleOwnedForUpdate sandbox!).
                verifyTargetPrincipalSeatedAndActive(exec, entityId, personTokenId, principalKeyId, tx.effNow, requiredSeatId = recTargetSeatId)
                if (recBound == UUID(0L, 0L)) {
                    throw Layer0Error("ERR_WEBAUTHN_RECOVERY_QUORUM_REQUIRED", "Invalid executed recovery act")
                }
                val consumedRows = exec.executeModuleOwnedWrite(
                    "approval_desk",
                    """
                    UPDATE approval_desk.recovery_quorum_request
                    SET passkey_enrolled_at_utc = ?, updated_at_utc = ?
                    WHERE entity_id = ? AND request_id = ? AND passkey_enrolled_at_utc IS NULL
                    """.trimIndent(),
                ) { ps ->
                    ps.setTimestamp(1, Timestamp.from(tx.effNow))
                    ps.setTimestamp(2, Timestamp.from(tx.effNow))
                    ps.setString(3, entityId.value)
                    ps.setObject(4, reqId)
                }
                if (consumedRows != 1) {
                    throw Layer0Error("ERR_WEBAUTHN_RECOVERY_ALREADY_CONSUMED", "Recovery request '$reqId' already consumed concurrently")
                }
                authorityBasis = "T1_PASSKEY_RECOVERY_REGISTER"
            }

            // PR30-B11 + G3-B02: Reject tenant-wide duplicate active public key material (same OR different principal)
            // so one physical P-256 key can NEVER split sign_count OR satisfy 2-of-3 recovery / Art. 398 / dual Owner+CFO quorums.
            val dupActiveKey = exec.queryReadOnly(
                """
                SELECT credential_id, person_token_id
                FROM approval_desk.t1_webauthn_passkey
                WHERE entity_id = ? AND public_key_spki_b64 = ? AND status = 'ACTIVE'
                LIMIT 1
                """.trimIndent(),
                binder = { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, canonicalSpki)
                },
            ) { rs -> if (rs.next()) rs.getString(1) to rs.getString(2) else null }
            if (dupActiveKey != null) {
                throw Layer0Error(
                    "ERR_WEBAUTHN_DUPLICATE_ACTIVE_KEY",
                    "Public key SPKI is already actively registered in '${entityId.value}' for '${dupActiveKey.second}' under credential '${dupActiveKey.first}'; each active passkey keypair must be tenant-unique",
                )
            }

            val inserted = exec.executeModuleOwnedWrite(
                "approval_desk",
                """
                INSERT INTO approval_desk.t1_webauthn_passkey
                    (entity_id, credential_id, person_token_id, principal_key_id, rp_id,
                     public_key_spki_b64, key_alg, sign_count, status)
                VALUES (?,?,?,?,?,?,?,?,'ACTIVE')
                ON CONFLICT (entity_id, credential_id) DO NOTHING
                """.trimIndent(),
            ) { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, credentialId)
                ps.setString(3, personTokenId)
                ps.setString(4, principalKeyId)
                ps.setString(5, normRpId)
                ps.setString(6, canonicalSpki)
                ps.setString(7, keyAlg)
                ps.setLong(8, initialSignCount)
            }
            if (inserted != 1) {
                throw Layer0Error(
                    "ERR_WEBAUTHN_CREDENTIAL_EXISTS",
                    "Passkey credential '$credentialId' already exists for entity '${entityId.value}'; revoke and register a new credential ID instead of overwriting",
                )
            }
            val payloadSha = CanonicalJson.sha256Tagged(
                CanonicalJson.serialize(
                    linkedMapOf<String, Any?>(
                        "action" to "WEBAUTHN_REGISTER",
                        "credential_id" to credentialId,
                        "target_person_token_id" to personTokenId,
                        "target_principal_key_id" to principalKeyId,
                        "rp_id" to normRpId,
                        "spki_sha256" to spkiSha256,
                        "recovery_request_id" to recoveryRequestId?.toString(),
                    ),
                ),
            )
            tx.sealAct(
                bundleSha256 = payloadSha,
                actKind = "SYS:WEBAUTHN_REGISTER",
                outcome = "SEALED",
                uiLaneLabel = "5D",
                committedIds = listOf(credentialId),
                authorityBasis = authorityBasis,
                actor = caller.copy(principalKeyId = callerInfo.principalKeyId),
                actPayloadSha256 = payloadSha,
                bumpRecordedSeq = false,
            ).actId
        }
    }

    /**
     * Permanently retired unauthenticated genesis overload: Passkey registration ALWAYS requires
     * an authenticated caller ActorRef verified inside `WriteGate.withEntityChainTx`.
     */
    @Deprecated("Unauthenticated Passkey registration is permanently blocked; pass explicit authenticated caller ActorRef")
    fun registerWebAuthnPasskey(
        entityId: EntityId,
        credentialId: String,
        personTokenId: String,
        principalKeyId: String,
        rpId: String,
        publicKeySpkiB64: String,
        keyAlg: String = "ES256_P256",
        initialSignCount: Long = 0L,
    ) {
        throw Layer0Error(
            "ERR_WEBAUTHN_CALLER_REQUIRED",
            "Unauthenticated registerWebAuthnPasskey overload is retired; authenticated caller ActorRef is mandatory for entity '${entityId.value}' (credential '$credentialId')",
        )
    }

    fun revokeWebAuthnPasskey(
        entityId: EntityId,
        credentialId: String,
        actor: ActorRef,
        nowUtc: Instant = Instant.now(),
    ): UUID = writeGate.withEntityChainTx(entityId, requestedNowUtc = nowUtc) { tx ->
        val exec = tx.moduleExecutor()
        val effNow = tx.effNow
        val seatInfo = tx.verifyActiveHumanSeatInfo(actor)
        val verifiedPrincipal = seatInfo.principalKeyId

        val existing = exec.queryModuleOwnedForUpdate(
            "approval_desk",
            """
            SELECT person_token_id, principal_key_id, status
            FROM approval_desk.t1_webauthn_passkey
            WHERE entity_id = ? AND credential_id = ?
            FOR UPDATE
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, credentialId)
            },
        ) { rs ->
            if (!rs.next()) null else Triple(rs.getString(1), rs.getString(2), rs.getString(3))
        } ?: throw Layer0Error("ERR_WEBAUTHN_CREDENTIAL_NOT_FOUND", "Passkey '$credentialId' not found for entity '${entityId.value}'")

        val (ownerPersonTok, ownerPrincipal, status) = existing
        val isOwner = actor.personTokenId == ownerPersonTok && verifiedPrincipal == ownerPrincipal
        val isAdminSeat = actor.seatId in ADMIN_SEAT_IDS ||
            seatInfo.seatCode.uppercase() in ADMIN_SEAT_CODES ||
            seatInfo.roleTags.any { it.uppercase() in ADMIN_SEAT_CODES }
        if (!isOwner && !isAdminSeat) {
            throw Layer0Error(
                "ERR_WEBAUTHN_REVOKE_UNAUTHORIZED",
                "Seat '${actor.seatId}' cannot revoke another principal's Passkey '$credentialId'",
            )
        }
        if (status != "ACTIVE") {
            throw Layer0Error("ERR_WEBAUTHN_CREDENTIAL_REVOKED", "Passkey '$credentialId' is already status=$status")
        }

        exec.executeModuleOwnedWrite(
            "approval_desk",
            """
            UPDATE approval_desk.t1_webauthn_passkey
            SET status = 'REVOKED', updated_at_utc = ?
            WHERE entity_id = ? AND credential_id = ? AND status = 'ACTIVE'
            """.trimIndent(),
        ) { ps ->
            ps.setTimestamp(1, Timestamp.from(effNow))
            ps.setString(2, entityId.value)
            ps.setString(3, credentialId)
        }
        val payloadSha = CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(mapOf("action" to "WEBAUTHN_REVOKE", "credential_id" to credentialId)),
        )
        tx.sealAct(
            bundleSha256 = payloadSha,
            actKind = "SYS:WEBAUTHN_REVOKE",
            outcome = "SEALED",
            uiLaneLabel = "5D",
            committedIds = listOf(credentialId),
            authorityBasis = "T1_CREDENTIAL_REVOKE",
            actor = actor.copy(principalKeyId = verifiedPrincipal),
            actPayloadSha256 = payloadSha,
            bumpRecordedSeq = false,
        ).actId
    }

    private fun verifyWebAuthnAssertionCrypto(
        storedRpId: String,
        pubKeyB64: String,
        storedSignCount: Long,
        expectedWysiwysSha256: String,
        assertion: WebAuthnAssertion,
        expectedRpId: String,
        expectedOrigin: String,
    ): Long {
        if (storedRpId != expectedRpId) {
            throw Layer0Error("ERR_WEBAUTHN_RP_MISMATCH", "RP ID mismatch: expected '$expectedRpId', stored '$storedRpId'")
        }

        val clientDataNode = runCatching { CanonicalJson.mapper.readTree(assertion.clientDataJson) }
            .getOrElse { throw Layer0Error("ERR_WEBAUTHN_CLIENT_DATA_INVALID", "Malformed clientDataJSON") }
        if (clientDataNode.get("type")?.asText() != "webauthn.get") {
            throw Layer0Error("ERR_WEBAUTHN_TYPE_INVALID", "Expected clientDataJSON type='webauthn.get'")
        }
        val allowedOrigins = resolveAllowedWebAuthnOrigins(expectedRpId)
        val actualOrigin = clientDataNode.get("origin")?.asText().orEmpty()
        if (expectedOrigin !in allowedOrigins || actualOrigin !in allowedOrigins || actualOrigin != expectedOrigin) {
            throw Layer0Error("ERR_WEBAUTHN_ORIGIN_MISMATCH", "Origin mismatch in clientDataJSON")
        }
        val expectedChallenge = buildWebAuthnChallengeB64Url(expectedWysiwysSha256)
        if (clientDataNode.get("challenge")?.asText() != expectedChallenge) {
            throw Layer0Error(
                "ERR_WYSIWYS_MISMATCH",
                "Passkey challenge does not match canonical SignerSaw WYSIWYS digest",
            )
        }

        val authData = assertion.authenticatorData
        if (authData.size < AUTH_DATA_MIN_BYTES) {
            throw Layer0Error("ERR_WEBAUTHN_AUTH_DATA_INVALID", "authenticatorData shorter than 37 bytes")
        }
        val expectedRpHash = CanonicalJson.sha256Bytes(expectedRpId.toByteArray(StandardCharsets.UTF_8))
        val actualRpHash = authData.copyOfRange(0, 32)
        if (!actualRpHash.contentEquals(expectedRpHash)) {
            throw Layer0Error("ERR_WEBAUTHN_RP_MISMATCH", "authenticatorData rpIdHash mismatch")
        }
        val flags = authData[32].toInt() and 0xff
        if ((flags and FLAG_USER_PRESENT) == 0 || (flags and FLAG_USER_VERIFIED) == 0) {
            throw Layer0Error("ERR_WEBAUTHN_UV_REQUIRED", "WebAuthn UP+UV flags required for binding approval (flags=0x${flags.toString(16)})")
        }
        val signCount = ByteBuffer.wrap(authData, 33, 4).int.toLong() and 0xffffffffL
        if (signCount <= storedSignCount) {
            throw Layer0Error(
                "ERR_WEBAUTHN_SIGN_COUNT_REPLAY",
                "Non-monotonic Passkey signCount ($signCount <= $storedSignCount); possible cloned authenticator",
            )
        }

        val clientDataHash = CanonicalJson.sha256Bytes(assertion.clientDataJson.toByteArray(StandardCharsets.UTF_8))
        val signedBytes = authData + clientDataHash
        val pubKey = decodeEcPublicKey(pubKeyB64)
        if (!verifyP256DerSignature(pubKey, signedBytes, assertion.signatureDer)) {
            throw Layer0Error("ERR_WEBAUTHN_SIGNATURE_INVALID", "P-256 Passkey ECDSA signature verification failed")
        }
        return signCount
    }

    /**
     * Verifies WebAuthn P-256 Passkey assertion bound cryptographically to canonical WYSIWYS digest
     * inside an existing `WriteGateTx` transaction via `ModuleTxExecutor` (zero raw JDBC `Connection` exposure).
     */
    fun verifyWebAuthnWysiwysInTx(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        actor: ActorRef,
        verifiedPrincipalKeyId: String,
        expectedWysiwysSha256: String,
        assertion: WebAuthnAssertion,
        expectedRpId: String,
        expectedOrigin: String,
        tlsVersion: String,
    ): Long {
        val actualAssertionBytes = assertion.clientDataJson.toByteArray(StandardCharsets.UTF_8).size +
            assertion.authenticatorData.size +
            assertion.signatureDer.size
        val effectiveHeaderBytes = maxOf(actualAssertionBytes, assertion.authHeaderBytes)
        assertTls13AndHeaderHeadroom(tlsVersion, effectiveHeaderBytes)
        val personTok = actor.personTokenId ?: throw Layer0Error("ERR_WEBAUTHN_INVALID_ACTOR", "Missing person_token_id")
        if (verifiedPrincipalKeyId.isBlank()) {
            throw Layer0Error("ERR_WEBAUTHN_INVALID_ACTOR", "Missing verifiedPrincipalKeyId")
        }

        val row = exec.queryModuleOwnedForUpdate(
            "approval_desk",
            """
            SELECT person_token_id, principal_key_id, rp_id, public_key_spki_b64, key_alg, sign_count, status
            FROM approval_desk.t1_webauthn_passkey
            WHERE entity_id = ? AND credential_id = ?
            FOR UPDATE
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, assertion.credentialId)
            },
        ) { rs ->
            if (!rs.next()) {
                throw Layer0Error("ERR_WEBAUTHN_CREDENTIAL_NOT_FOUND", "Unknown Passkey '${assertion.credentialId}'")
            }
            val st = rs.getString("status")
            if (st != "ACTIVE") {
                throw Layer0Error("ERR_WEBAUTHN_CREDENTIAL_REVOKED", "Passkey '${assertion.credentialId}' status=$st")
            }
            val alg = rs.getString("key_alg")
            if (alg != "ES256_P256") {
                throw Layer0Error("ERR_WEBAUTHN_UNSUPPORTED_ALG", "Passkey '${assertion.credentialId}' has unsupported key_alg='$alg'")
            }
            val dbPerson = rs.getString("person_token_id")
            val dbPrincipal = rs.getString("principal_key_id")
            if (dbPerson != personTok || dbPrincipal != verifiedPrincipalKeyId) {
                throw Layer0Error("ERR_WEBAUTHN_CREDENTIAL_MISMATCH", "Passkey does not belong to acting human principal")
            }
            Triple(rs.getString("rp_id"), rs.getString("public_key_spki_b64"), rs.getLong("sign_count"))
        }
        val (storedRpId, pubKeyB64, storedSignCount) = row
        val signCount = verifyWebAuthnAssertionCrypto(
            storedRpId, pubKeyB64, storedSignCount, expectedWysiwysSha256, assertion, expectedRpId, expectedOrigin,
        )

        exec.executeModuleOwnedWrite(
            "approval_desk",
            "UPDATE approval_desk.t1_webauthn_passkey SET sign_count = ?, updated_at_utc = ? WHERE entity_id = ? AND credential_id = ?",
        ) { ps ->
            ps.setLong(1, signCount)
            ps.setTimestamp(2, Timestamp.from(exec.effNow))
            ps.setString(3, entityId.value)
            ps.setString(4, assertion.credentialId)
        }
        return signCount
    }

    /**
     * Verifies WebAuthn P-256 Passkey assertion inside a standalone non-autocommit JDBC transaction.
     */
    fun verifyWebAuthnWysiwysInTx(
        conn: Connection,
        entityId: EntityId,
        actor: ActorRef,
        verifiedPrincipalKeyId: String,
        expectedWysiwysSha256: String,
        assertion: WebAuthnAssertion,
        expectedRpId: String,
        expectedOrigin: String,
        tlsVersion: String,
    ): Long {
        if (conn.autoCommit) {
            throw Layer0Error(
                "ERR_WEBAUTHN_TX_REQUIRED",
                "verifyWebAuthnWysiwysInTx requires an active non-autocommit transaction so FOR UPDATE lock holds through sign_count update",
            )
        }
        val actualAssertionBytes = assertion.clientDataJson.toByteArray(StandardCharsets.UTF_8).size +
            assertion.authenticatorData.size +
            assertion.signatureDer.size
        val effectiveHeaderBytes = maxOf(actualAssertionBytes, assertion.authHeaderBytes)
        assertTls13AndHeaderHeadroom(tlsVersion, effectiveHeaderBytes)
        val personTok = actor.personTokenId ?: throw Layer0Error("ERR_WEBAUTHN_INVALID_ACTOR", "Missing person_token_id")
        if (verifiedPrincipalKeyId.isBlank()) {
            throw Layer0Error("ERR_WEBAUTHN_INVALID_ACTOR", "Missing verifiedPrincipalKeyId")
        }

        val row = conn.prepareStatement(
            """
            SELECT person_token_id, principal_key_id, rp_id, public_key_spki_b64, key_alg, sign_count, status
            FROM approval_desk.t1_webauthn_passkey
            WHERE entity_id = ? AND credential_id = ?
            FOR UPDATE
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, assertion.credentialId)
            ps.executeQuery().use { rs ->
                if (!rs.next()) {
                    throw Layer0Error("ERR_WEBAUTHN_CREDENTIAL_NOT_FOUND", "Unknown Passkey '${assertion.credentialId}'")
                }
                val st = rs.getString("status")
                if (st != "ACTIVE") {
                    throw Layer0Error("ERR_WEBAUTHN_CREDENTIAL_REVOKED", "Passkey '${assertion.credentialId}' status=$st")
                }
                val alg = rs.getString("key_alg")
                if (alg != "ES256_P256") {
                    throw Layer0Error("ERR_WEBAUTHN_UNSUPPORTED_ALG", "Passkey '${assertion.credentialId}' has unsupported key_alg='$alg'")
                }
                val dbPerson = rs.getString("person_token_id")
                val dbPrincipal = rs.getString("principal_key_id")
                if (dbPerson != personTok || dbPrincipal != verifiedPrincipalKeyId) {
                    throw Layer0Error("ERR_WEBAUTHN_CREDENTIAL_MISMATCH", "Passkey does not belong to acting human principal")
                }
                Triple(rs.getString("rp_id"), rs.getString("public_key_spki_b64"), rs.getLong("sign_count"))
            }
        }
        val (storedRpId, pubKeyB64, storedSignCount) = row
        val signCount = verifyWebAuthnAssertionCrypto(
            storedRpId, pubKeyB64, storedSignCount, expectedWysiwysSha256, assertion, expectedRpId, expectedOrigin,
        )

        conn.prepareStatement(
            "UPDATE approval_desk.t1_webauthn_passkey SET sign_count = ?, updated_at_utc = now() WHERE entity_id = ? AND credential_id = ?",
        ).use { ps ->
            ps.setLong(1, signCount)
            ps.setString(2, entityId.value)
            ps.setString(3, assertion.credentialId)
            ps.executeUpdate()
        }
        return signCount
    }

    fun verifyWebAuthnWysiwys(
        entityId: EntityId,
        actor: ActorRef,
        expectedWysiwysSha256: String,
        assertion: WebAuthnAssertion,
        expectedRpId: String,
        expectedOrigin: String,
        tlsVersion: String,
        nowUtc: Instant = Instant.now(),
    ): Long {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, entityId)
                val dbNow = conn.prepareStatement("SELECT clock_timestamp()").use { ps ->
                    ps.executeQuery().use { rs -> rs.next(); rs.getTimestamp(1).toInstant() }
                }
                val seatNow = if (nowUtc.isAfter(dbNow)) nowUtc else dbNow
                val (verifiedPrincipal, _) = WriteGate.verifyActiveHumanSeat(conn, entityId, actor, seatNow)
                val count = verifyWebAuthnWysiwysInTx(
                    conn, entityId, actor, verifiedPrincipal, expectedWysiwysSha256, assertion, expectedRpId, expectedOrigin, tlsVersion,
                )
                conn.commit()
                return count
            } catch (e: Throwable) {
                runCatching { conn.rollback() }.onFailure { e.addSuppressed(it) }
                throw e
            }
        }
    }

    /**
     * Authenticated SSO Trust-Root Configuration (CG4-AD-B01):
     * Requires an active human CFO/CEO/CISO caller verified inside `WriteGate.withEntityChainTx`,
     * enforces entity freeze guard, bumps `policy_epoch` with SW01 transition metadata, and seals `SYS:SSO_CONFIG_UPDATE`.
     */
    fun configureEntitySso(
        entityId: EntityId,
        oidcIssuer: String,
        oidcAudience: String,
        oidcJwksPubkeySpkiB64: String,
        caller: ActorRef,
        maxAuthHeaderBytes: Int = MAX_AUTH_HEADER_BYTES,
        samlBridgeOptIn: Boolean = false,
        samlIdpEntityId: String? = null,
        samlSpAudience: String? = null,
        samlIdpPubkeySpkiB64: String? = null,
        nowUtc: Instant = Instant.now(),
    ): UUID {
        if (maxAuthHeaderBytes !in MIN_ML_DSA_HEADROOM_BYTES..MAX_AUTH_HEADER_BYTES) {
            throw Layer0Error("ERR_AUTH_HEADER_HEADROOM_MISCONFIGURED", "maxAuthHeaderBytes must be 4096..8192")
        }
        decodeEcPublicKey(oidcJwksPubkeySpkiB64)
        if (samlBridgeOptIn) {
            if (samlIdpEntityId.isNullOrBlank() || samlSpAudience.isNullOrBlank() || samlIdpPubkeySpkiB64.isNullOrBlank()) {
                throw Layer0Error("ERR_SAML_CONFIG_INCOMPLETE", "Opt-in SAML bridge requires IdP entity ID, SP audience, and public key")
            }
            decodeEcPublicKey(samlIdpPubkeySpkiB64)
        }
        return writeGate.withEntityChainTx(entityId, requestedNowUtc = nowUtc) { tx ->
            val exec = tx.moduleExecutor()
            EntityFreezeGuard.assertNotFrozen(exec, entityId)
            val callerInfo = tx.verifyActiveHumanSeatInfo(caller)
            val isAdmin = caller.seatId in ADMIN_SEAT_IDS ||
                callerInfo.seatCode.uppercase() in ADMIN_SEAT_CODES ||
                callerInfo.roleTags.any { it.uppercase() in ADMIN_SEAT_CODES }
            if (!isAdmin) {
                throw Layer0Error(
                    "ERR_SSO_CONFIG_UNAUTHORIZED",
                    "Seat '${caller.seatId}' is not authorized (CFO/CEO/CISO required) to configure SSO trust roots for '${entityId.value}'",
                )
            }
            exec.executeModuleOwnedWrite(
                "approval_desk",
                """
                INSERT INTO approval_desk.entity_sso_config
                    (entity_id, oidc_issuer, oidc_audience, oidc_jwks_pubkey_spki_b64,
                     require_tls13, max_auth_header_bytes, saml_bridge_opt_in,
                     saml_idp_entity_id, saml_sp_audience, saml_idp_pubkey_spki_b64, updated_at_utc)
                VALUES (?,?,?,?,TRUE,?,?,?,?,?,?)
                ON CONFLICT (entity_id) DO UPDATE SET
                    oidc_issuer = EXCLUDED.oidc_issuer,
                    oidc_audience = EXCLUDED.oidc_audience,
                    oidc_jwks_pubkey_spki_b64 = EXCLUDED.oidc_jwks_pubkey_spki_b64,
                    max_auth_header_bytes = EXCLUDED.max_auth_header_bytes,
                    saml_bridge_opt_in = EXCLUDED.saml_bridge_opt_in,
                    saml_idp_entity_id = EXCLUDED.saml_idp_entity_id,
                    saml_sp_audience = EXCLUDED.saml_sp_audience,
                    saml_idp_pubkey_spki_b64 = EXCLUDED.saml_idp_pubkey_spki_b64,
                    updated_at_utc = EXCLUDED.updated_at_utc
                """.trimIndent(),
            ) { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, oidcIssuer)
                ps.setString(3, oidcAudience)
                ps.setString(4, oidcJwksPubkeySpkiB64)
                ps.setInt(5, maxAuthHeaderBytes)
                ps.setBoolean(6, samlBridgeOptIn)
                ps.setString(7, samlIdpEntityId)
                ps.setString(8, samlSpAudience)
                ps.setString(9, samlIdpPubkeySpkiB64)
                ps.setTimestamp(10, Timestamp.from(tx.effNow))
            }
            val payloadSha = CanonicalJson.sha256Tagged(
                CanonicalJson.serialize(
                    linkedMapOf<String, Any?>(
                        "action" to "SSO_CONFIG_UPDATE",
                        "entity_id" to entityId.value,
                        "oidc_issuer" to oidcIssuer,
                        "oidc_audience" to oidcAudience,
                        "oidc_jwks_spki_sha256" to CanonicalJson.sha256Tagged(oidcJwksPubkeySpkiB64.trim()),
                        "max_auth_header_bytes" to maxAuthHeaderBytes,
                        "saml_bridge_opt_in" to samlBridgeOptIn,
                        "saml_idp_entity_id" to samlIdpEntityId,
                        "saml_sp_audience" to samlSpAudience,
                        "saml_idp_pubkey_spki_sha256" to samlIdpPubkeySpkiB64?.trim()?.takeIf { it.isNotEmpty() }?.let { CanonicalJson.sha256Tagged(it) },
                    ),
                ),
            )
            val policyMeta = PolicyEpochHelper.bumpPolicyEpochWithMetadata(
                tx,
                entityId,
                mapOf("action" to "SSO_CONFIG_UPDATE", "oidc_issuer" to oidcIssuer, "saml_bridge_opt_in" to samlBridgeOptIn),
            )
            tx.sealAct(
                bundleSha256 = payloadSha,
                actKind = "SYS:SSO_CONFIG_UPDATE",
                outcome = "SEALED",
                uiLaneLabel = "5D",
                committedIds = listOf(entityId.value),
                authorityBasis = "T1_SSO_CONFIG",
                actMetadataJson = CanonicalJson.serialize(policyMeta),
                actor = caller.copy(principalKeyId = callerInfo.principalKeyId),
                actPayloadSha256 = payloadSha,
                bumpRecordedSeq = false,
            ).actId
        }
    }

    @Deprecated("Unauthenticated SSO trust-root replacement is permanently blocked (CG4-AD-B01); pass authenticated CFO/CEO/CISO caller ActorRef")
    fun configureEntitySso(
        entityId: EntityId,
        oidcIssuer: String,
        oidcAudience: String,
        oidcJwksPubkeySpkiB64: String,
        maxAuthHeaderBytes: Int = MAX_AUTH_HEADER_BYTES,
        samlBridgeOptIn: Boolean = false,
        samlIdpEntityId: String? = null,
        samlSpAudience: String? = null,
        samlIdpPubkeySpkiB64: String? = null,
    ) {
        throw Layer0Error(
            "ERR_SSO_CALLER_REQUIRED",
            "Unauthenticated configureEntitySso overload is permanently retired (CG4-AD-B01); authenticated CFO/CEO/CISO caller required for '${entityId.value}'",
        )
    }

    /**
     * Validates OIDC SSO ID token (default SSO per FB-1.5) with ES256 P-256 signature verification,
     * 4-8 KB ML-DSA header headroom, TLS 1.3 enforcement, nonce replay guard, and active human seat check.
     */
    fun validateOidcIdToken(req: OidcTokenValidationRequest): VerifiedSsoPrincipal {
        val tokenBytes = req.compactJwt.toByteArray(StandardCharsets.UTF_8).size
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, req.entityId)
                val cfgRow = conn.prepareStatement(
                    """
                    SELECT oidc_issuer, oidc_audience, oidc_jwks_pubkey_spki_b64, max_auth_header_bytes
                    FROM approval_desk.entity_sso_config
                    WHERE entity_id = ?
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, req.entityId.value)
                    ps.executeQuery().use { rs ->
                        if (!rs.next()) throw Layer0Error("ERR_OIDC_NOT_CONFIGURED", "Entity '${req.entityId.value}' missing OIDC config")
                        listOf(
                            rs.getString(1),
                            rs.getString(2),
                            rs.getString(3),
                            rs.getInt(4).toString(),
                        )
                    }
                }
                val expectedIss = cfgRow[0]
                val expectedAud = cfgRow[1]
                val pubKey = decodeEcPublicKey(cfgRow[2])
                val maxHeaderBytes = cfgRow[3].toInt()
                assertTls13AndHeaderHeadroom(req.tlsVersion, tokenBytes, maxHeaderBytes)

                val parts = req.compactJwt.split('.')
                if (parts.size != 3) throw Layer0Error("ERR_OIDC_TOKEN_MALFORMED", "Compact JWS must have 3 segments")
                val urlDec = Base64.getUrlDecoder()
                val headerNode = runCatching {
                    CanonicalJson.mapper.readTree(String(urlDec.decode(parts[0]), StandardCharsets.UTF_8))
                }.getOrElse { throw Layer0Error("ERR_OIDC_TOKEN_MALFORMED", "Invalid JWS header") }
                // G2-M04 + G3-m02: Reject RFC 7515 JWS 'crit' header unconditionally, including explicit "crit": null!
                if (headerNode.has("crit")) {
                    throw Layer0Error("ERR_OIDC_UNSUPPORTED_CRIT_HEADER", "RFC 7515 JWS 'crit' header extensions are not supported")
                }
                val alg = headerNode.get("alg")?.asText().orEmpty()
                if (alg != "ES256") {
                    throw Layer0Error("ERR_OIDC_ALG_FORBIDDEN", "Only ES256 allowed on OIDC default (got '$alg'; alg=none/HS256 banned)")
                }
                val sigBytes = runCatching { urlDec.decode(parts[2]) }
                    .getOrElse { throw Layer0Error("ERR_OIDC_SIGNATURE_INVALID", "Invalid base64url signature") }
                val signingInput = "${parts[0]}.${parts[1]}".toByteArray(StandardCharsets.US_ASCII)
                if (!verifyOidcEs256Signature(pubKey, signingInput, sigBytes)) {
                    throw Layer0Error("ERR_OIDC_SIGNATURE_INVALID", "OIDC ES256 signature verification failed")
                }

                val claims = runCatching {
                    CanonicalJson.mapper.readTree(String(urlDec.decode(parts[1]), StandardCharsets.UTF_8))
                }.getOrElse { throw Layer0Error("ERR_OIDC_TOKEN_MALFORMED", "Invalid JWS payload") }

                if (claims.get("iss")?.asText() != expectedIss) {
                    throw Layer0Error("ERR_OIDC_ISSUER_MISMATCH", "OIDC issuer mismatch")
                }
                // PR30-M07: Support both OIDC string aud and singleton-array aud (reject multi-audience or mismatch).
                val audNode = claims.get("aud")
                val audOk = when {
                    audNode == null || audNode.isNull -> false
                    audNode.isTextual -> audNode.asText() == expectedAud
                    audNode.isArray -> audNode.size() == 1 && audNode[0].isTextual && audNode[0].asText() == expectedAud
                    else -> false
                }
                if (!audOk) {
                    throw Layer0Error("ERR_OIDC_AUDIENCE_MISMATCH", "OIDC audience mismatch")
                }
                val dbNow = conn.prepareStatement("SELECT clock_timestamp()").use { ps ->
                    ps.executeQuery().use { rs -> rs.next(); rs.getTimestamp(1).toInstant() }
                }
                val chainLastAt = conn.prepareStatement(
                    "SELECT MAX(last_recorded_at) FROM t3.entity_chain_head WHERE entity_id = ?",
                ).use { ps ->
                    ps.setString(1, req.entityId.value)
                    ps.executeQuery().use { rs -> if (rs.next()) rs.getTimestamp(1)?.toInstant() else null }
                }
                // G2-M04 + G3-M02: Strictly require integral numeric exp/nbf fitting Long with overflow-safe skew comparison!
                val expNode = claims.get("exp")
                if (expNode == null || !expNode.isIntegralNumber || !expNode.canConvertToLong()) {
                    throw Layer0Error("ERR_OIDC_EXPIRED", "Missing, non-integral, or out-of-range exp claim")
                }
                val exp = expNode.longValue()
                val expInstant = runCatching { Instant.ofEpochSecond(exp) }
                    .getOrElse { throw Layer0Error("ERR_OIDC_EXPIRED", "Out-of-range exp epochSecond=$exp") }
                val nbfNode = claims.get("nbf")
                val nbf = when {
                    nbfNode == null || nbfNode.isNull -> 0L
                    nbfNode.isIntegralNumber && nbfNode.canConvertToLong() -> nbfNode.longValue()
                    else -> throw Layer0Error("ERR_OIDC_EXPIRED", "Non-integral or out-of-range nbf claim")
                }
                val nowSec = dbNow.epochSecond
                val nowBig = BigInteger.valueOf(nowSec)
                val nbfSkewFloor = BigInteger.valueOf(nbf).subtract(BigInteger.valueOf(30L))
                if (nowSec >= exp || nowBig < nbfSkewFloor) {
                    throw Layer0Error("ERR_OIDC_EXPIRED", "OIDC token outside authoritative server clock window (dbNow=$nowSec, nbf=$nbf, exp=$exp)")
                }
                val nonce = claims.get("nonce")?.asText().orEmpty()
                if (nonce.isEmpty() || nonce != req.expectedNonce) {
                    throw Layer0Error("ERR_OIDC_NONCE_MISMATCH", "OIDC nonce mismatch")
                }
                consumeReplayTokenInTx(conn, req.entityId, "OIDC_NONCE", nonce, expInstant)

                val sub = claims.get("sub")?.asText()?.takeIf { it.isNotBlank() }
                    ?: throw Layer0Error("ERR_OIDC_SUB_MISSING", "Missing sub claim")
                val personTok = claims.get("person_token_id")?.asText()?.takeIf { it.isNotBlank() }
                    ?: throw Layer0Error("ERR_OIDC_SEAT_CLAIM_MISSING", "Missing person_token_id claim")
                val seatId = claims.get("seat_id")?.asText()?.takeIf { it.isNotBlank() }
                    ?: throw Layer0Error("ERR_OIDC_SEAT_CLAIM_MISSING", "Missing seat_id claim")

                // G2-M03: Strictly check effective_from_utc <= clock_timestamp() (never advance effective_from_utc with future chain timestamp),
                // and also enforce valid_to_utc >= chainLastAt when chainLastAt > dbNow.
                val oidcActor = ActorRef(kr.ai.os.core.ActorKind.HUMAN, "oidc:$sub", seatId, personTok, claims.get("principal_key_id")?.asText())
                val (principalKey, _) = WriteGate.verifyActiveHumanSeat(conn, req.entityId, oidcActor, dbNow)
                if (chainLastAt != null && chainLastAt.isAfter(dbNow)) {
                    WriteGate.verifyActiveHumanSeat(conn, req.entityId, oidcActor, chainLastAt)
                }
                conn.commit()
                return VerifiedSsoPrincipal(
                    entityId = req.entityId,
                    protocol = "OIDC",
                    subjectId = sub,
                    personTokenId = personTok,
                    principalKeyId = principalKey,
                    seatId = seatId,
                    tokenSizeBytes = tokenBytes,
                )
            } catch (e: Throwable) {
                runCatching { conn.rollback() }.onFailure { e.addSuppressed(it) }
                throw e
            }
        }
    }

    /**
     * Validates opt-in isolated SAML 2.0 bridge assertion (FB-1.5):
     * - Default OFF (`ERR_SAML_BRIDGE_NOT_ENABLED`).
     * - Hardened against XXE/DOCTYPE injection (`ERR_SAML_XXE_FORBIDDEN`).
     * - Verifies Issuer, Audience, NotBefore/NotOnOrAfter, Assertion ID replay guard, and P-256 signature.
     */
    fun validateIsolatedSamlAssertion(req: SamlBridgeValidationRequest): VerifiedSsoPrincipal {
        val saml2Ns = "urn:oasis:names:tc:SAML:2.0:assertion"
        if (req.samlXml.contains("<!DOCTYPE", ignoreCase = true) || req.samlXml.contains("<!ENTITY", ignoreCase = true)) {
            throw Layer0Error("ERR_SAML_XXE_FORBIDDEN", "DOCTYPE / ENTITY declarations are permanently forbidden in SAML XML")
        }
        val actualSamlBytes = req.samlXml.toByteArray(StandardCharsets.UTF_8).size +
            req.signatureDerB64.toByteArray(StandardCharsets.UTF_8).size
        val effectiveHeaderBytes = maxOf(actualSamlBytes, req.authHeaderBytes)
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, req.entityId)
                val cfgRow = conn.prepareStatement(
                    """
                    SELECT saml_bridge_opt_in, saml_idp_entity_id, saml_sp_audience, saml_idp_pubkey_spki_b64, max_auth_header_bytes
                    FROM approval_desk.entity_sso_config
                    WHERE entity_id = ?
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, req.entityId.value)
                    ps.executeQuery().use { rs ->
                        if (!rs.next() || !rs.getBoolean("saml_bridge_opt_in")) {
                            throw Layer0Error(
                                "ERR_SAML_BRIDGE_NOT_ENABLED",
                                "Isolated SAML bridge is opt-in OFF by default for entity '${req.entityId.value}' (use OIDC default)",
                            )
                        }
                        listOf(
                            rs.getString("saml_idp_entity_id"),
                            rs.getString("saml_sp_audience"),
                            rs.getString("saml_idp_pubkey_spki_b64"),
                            rs.getInt("max_auth_header_bytes").toString(),
                        )
                    }
                }
                val expectedIdp = cfgRow[0]
                val expectedAudience = cfgRow[1]
                val pubKey = decodeEcPublicKey(cfgRow[2])
                val maxHeaderBytes = cfgRow[3].toInt()
                assertTls13AndHeaderHeadroom(req.tlsVersion, effectiveHeaderBytes, maxHeaderBytes)

                val dbf = DocumentBuilderFactory.newInstance().apply {
                    isNamespaceAware = true
                    setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
                    setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
                    setFeature("http://xml.org/sax/features/external-general-entities", false)
                    setFeature("http://xml.org/sax/features/external-parameter-entities", false)
                    isXIncludeAware = false
                    isExpandEntityReferences = false
                }
                val doc = runCatching { dbf.newDocumentBuilder().parse(InputSource(StringReader(req.samlXml))) }
                    .getOrElse { throw Layer0Error("ERR_SAML_XML_INVALID", "Invalid or unsafe SAML XML: ${it.message}") }

                val assertionEl = doc.documentElement
                if (assertionEl.namespaceURI != saml2Ns || assertionEl.localName != "Assertion") {
                    throw Layer0Error("ERR_SAML_XML_INVALID", "Root element must be SAML 2.0 Assertion in namespace '$saml2Ns'")
                }
                val assertionId = assertionEl.getAttribute("ID").trim()
                if (assertionId.isEmpty()) throw Layer0Error("ERR_SAML_XML_INVALID", "SAML Assertion missing ID")

                fun requireSingleElement(localName: String, missingCode: String): org.w3c.dom.Element {
                    val nodes = doc.getElementsByTagNameNS(saml2Ns, localName)
                    if (nodes.length == 0) throw Layer0Error(missingCode, "SAML Assertion missing $localName")
                    if (nodes.length > 1) throw Layer0Error("ERR_SAML_XML_INVALID", "Ambiguous multiple SAML $localName elements (${nodes.length})")
                    return nodes.item(0) as org.w3c.dom.Element
                }

                val issuer = requireSingleElement("Issuer", "ERR_SAML_ISSUER_MISMATCH").textContent.trim()
                if (issuer != expectedIdp) throw Layer0Error("ERR_SAML_ISSUER_MISMATCH", "SAML Issuer '$issuer' != '$expectedIdp'")

                val audience = requireSingleElement("Audience", "ERR_SAML_AUDIENCE_MISMATCH").textContent.trim()
                if (audience != expectedAudience) {
                    throw Layer0Error("ERR_SAML_AUDIENCE_MISMATCH", "SAML Audience '$audience' != '$expectedAudience'")
                }

                val dbNow = conn.prepareStatement("SELECT clock_timestamp()").use { ps ->
                    ps.executeQuery().use { rs -> rs.next(); rs.getTimestamp(1).toInstant() }
                }
                val chainLastAt = conn.prepareStatement(
                    "SELECT MAX(last_recorded_at) FROM t3.entity_chain_head WHERE entity_id = ?",
                ).use { ps ->
                    ps.setString(1, req.entityId.value)
                    ps.executeQuery().use { rs -> if (rs.next()) rs.getTimestamp(1)?.toInstant() else null }
                }

                val condEl = requireSingleElement("Conditions", "ERR_SAML_CONDITIONS_MISSING")
                val notBefore = runCatching { Instant.parse(condEl.getAttribute("NotBefore").trim()) }
                    .getOrElse { throw Layer0Error("ERR_SAML_XML_INVALID", "Malformed SAML NotBefore timestamp") }
                val notOnOrAfter = runCatching { Instant.parse(condEl.getAttribute("NotOnOrAfter").trim()) }
                    .getOrElse { throw Layer0Error("ERR_SAML_XML_INVALID", "Malformed SAML NotOnOrAfter timestamp") }
                if (dbNow.isBefore(notBefore) || !dbNow.isBefore(notOnOrAfter)) {
                    throw Layer0Error("ERR_SAML_EXPIRED", "SAML Assertion outside authoritative server clock NotBefore..NotOnOrAfter window (dbNow=$dbNow)")
                }
                // PR30-M07 + G2-M04 + G3-M02: Scope SubjectConfirmationData strictly under <Subject>/<SubjectConfirmation>,
                // enforce SubjectConfirmation@Method == bearer allowlist, validate NotBefore & NotOnOrAfter,
                // and fail closed if expectedRecipient is specified but SubjectConfirmationData is absent!
                val subjectEl = requireSingleElement("Subject", "ERR_SAML_SUBJECT_MISSING")
                val allScDataNodes = doc.getElementsByTagNameNS(saml2Ns, "SubjectConfirmationData")
                val scopedScDataEls = mutableListOf<org.w3c.dom.Element>()
                val subjectConfs = subjectEl.getElementsByTagNameNS(saml2Ns, "SubjectConfirmation")
                for (i in 0 until subjectConfs.length) {
                    val confEl = subjectConfs.item(i) as org.w3c.dom.Element
                    val confMethod = confEl.getAttribute("Method").trim()
                    if (confMethod != SAML_BEARER_CONFIRMATION_METHOD) {
                        throw Layer0Error(
                            "ERR_SAML_CONFIRMATION_METHOD_INVALID",
                            "SAML SubjectConfirmation Method must be '$SAML_BEARER_CONFIRMATION_METHOD', got '$confMethod'",
                        )
                    }
                    val childData = confEl.getElementsByTagNameNS(saml2Ns, "SubjectConfirmationData")
                    for (j in 0 until childData.length) {
                        scopedScDataEls.add(childData.item(j) as org.w3c.dom.Element)
                    }
                }
                if (allScDataNodes.length != scopedScDataEls.size || scopedScDataEls.size > 1) {
                    throw Layer0Error(
                        "ERR_SAML_XML_INVALID",
                        "Invalid or ambiguous SAML SubjectConfirmationData placement (total=${allScDataNodes.length}, underSubject=${scopedScDataEls.size})",
                    )
                }
                if (scopedScDataEls.isEmpty() && !req.expectedRecipient.isNullOrBlank()) {
                    throw Layer0Error(
                        "ERR_SAML_RECIPIENT_MISMATCH",
                        "SAML Assertion missing <Subject>/<SubjectConfirmation>/<SubjectConfirmationData> for required recipient '${req.expectedRecipient}'",
                    )
                }
                if (scopedScDataEls.size == 1) {
                    val scEl = scopedScDataEls[0]
                    val scNotBeforeStr = scEl.getAttribute("NotBefore").trim()
                    if (scNotBeforeStr.isNotEmpty()) {
                        val scNotBefore = runCatching { Instant.parse(scNotBeforeStr) }
                            .getOrElse { throw Layer0Error("ERR_SAML_XML_INVALID", "Malformed SubjectConfirmationData NotBefore") }
                        if (dbNow.isBefore(scNotBefore)) {
                            throw Layer0Error("ERR_SAML_EXPIRED", "SAML SubjectConfirmationData not valid before $scNotBefore (dbNow=$dbNow)")
                        }
                    }
                    val scNotOnOrAfterStr = scEl.getAttribute("NotOnOrAfter").trim()
                    if (scNotOnOrAfterStr.isNotEmpty()) {
                        val scNotOnOrAfter = runCatching { Instant.parse(scNotOnOrAfterStr) }
                            .getOrElse { throw Layer0Error("ERR_SAML_XML_INVALID", "Malformed SubjectConfirmationData NotOnOrAfter") }
                        if (!dbNow.isBefore(scNotOnOrAfter)) {
                            throw Layer0Error("ERR_SAML_EXPIRED", "SAML SubjectConfirmationData expired at $scNotOnOrAfter (dbNow=$dbNow)")
                        }
                    }
                    val scRecipient = scEl.getAttribute("Recipient").trim()
                    if (scRecipient.isNotEmpty() || !req.expectedRecipient.isNullOrBlank()) {
                        val expectedRecip = req.expectedRecipient?.trim()?.takeIf { it.isNotEmpty() } ?: expectedAudience
                        if (scRecipient != expectedRecip) {
                            throw Layer0Error("ERR_SAML_RECIPIENT_MISMATCH", "SAML SubjectConfirmationData Recipient '$scRecipient' != '$expectedRecip'")
                        }
                    }
                }

                val nameId = requireSingleElement("NameID", "ERR_SAML_SUBJECT_MISSING").textContent.trim()
                if (nameId.isEmpty()) throw Layer0Error("ERR_SAML_SUBJECT_MISSING", "SAML NameID missing")

                val attrs = linkedMapOf<String, String>()
                val attrNodes = doc.getElementsByTagNameNS(saml2Ns, "Attribute")
                for (i in 0 until attrNodes.length) {
                    val el = attrNodes.item(i) as org.w3c.dom.Element
                    val name = el.getAttribute("Name").trim()
                    if (name.isEmpty()) throw Layer0Error("ERR_SAML_XML_INVALID", "Empty SAML Attribute Name")
                    if (name in attrs) throw Layer0Error("ERR_SAML_XML_INVALID", "Duplicate SAML Attribute '$name' forbidden")
                    val valNodes = el.getElementsByTagNameNS(saml2Ns, "AttributeValue")
                    if (valNodes.length != 1) {
                        throw Layer0Error("ERR_SAML_XML_INVALID", "SAML Attribute '$name' must have exactly 1 AttributeValue")
                    }
                    attrs[name] = valNodes.item(0).textContent.trim()
                }
                val personTok = attrs["person_token_id"]?.takeIf { it.isNotEmpty() }
                    ?: throw Layer0Error("ERR_SAML_SEAT_ATTR_MISSING", "Missing person_token_id")
                val seatId = attrs["seat_id"]?.takeIf { it.isNotEmpty() }
                    ?: throw Layer0Error("ERR_SAML_SEAT_ATTR_MISSING", "Missing seat_id")

                val canonicalDigestInput = CanonicalJson.serialize(
                    mapOf(
                        "entity_id" to req.entityId.value,
                        "assertion_id" to assertionId,
                        "issuer" to issuer,
                        "audience" to audience,
                        "not_before" to notBefore.toString(),
                        "not_on_or_after" to notOnOrAfter.toString(),
                        "name_id" to nameId,
                        "person_token_id" to personTok,
                        "principal_key_id" to attrs["principal_key_id"],
                        "seat_id" to seatId,
                        "raw_xml_sha256" to CanonicalJson.sha256Tagged(req.samlXml),
                    ),
                ).toByteArray(StandardCharsets.UTF_8)
                val sigBytes = runCatching { Base64.getDecoder().decode(req.signatureDerB64.trim()) }
                    .getOrElse { throw Layer0Error("ERR_SAML_SIGNATURE_INVALID", "Malformed base64 SAML signature") }
                // G2-m02: SAML bridge strictly requires ASN.1 DER P-256 signature (no ambiguous 64-byte P1363 fallback).
                if (!verifyP256DerSignature(pubKey, canonicalDigestInput, sigBytes)) {
                    throw Layer0Error("ERR_SAML_SIGNATURE_INVALID", "Isolated SAML bridge signature verification failed")
                }

                consumeReplayTokenInTx(conn, req.entityId, "SAML_ASSERTION_ID", assertionId, notOnOrAfter)

                // G2-M03: Strictly check effective_from_utc <= clock_timestamp() and unexpired at chainLastAt.
                val samlActor = ActorRef(ActorKind.HUMAN, "saml:$nameId", seatId, personTok, attrs["principal_key_id"])
                val (principalKey, _) = WriteGate.verifyActiveHumanSeat(conn, req.entityId, samlActor, dbNow)
                if (chainLastAt != null && chainLastAt.isAfter(dbNow)) {
                    WriteGate.verifyActiveHumanSeat(conn, req.entityId, samlActor, chainLastAt)
                }
                conn.commit()
                return VerifiedSsoPrincipal(
                    entityId = req.entityId,
                    protocol = "SAML_ISOLATED_BRIDGE",
                    subjectId = nameId,
                    personTokenId = personTok,
                    principalKeyId = principalKey,
                    seatId = seatId,
                    tokenSizeBytes = effectiveHeaderBytes,
                )
            } catch (e: Throwable) {
                runCatching { conn.rollback() }.onFailure { e.addSuppressed(it) }
                throw e
            }
        }
    }

    private fun consumeReplayTokenInTx(
        conn: Connection,
        entityId: EntityId,
        protocol: String,
        tokenId: String,
        expiresAt: Instant,
    ) {
        val inserted = conn.prepareStatement(
            """
            INSERT INTO approval_desk.sso_assertion_replay_guard (entity_id, protocol, assertion_id, expires_at_utc)
            VALUES (?,?,?,?)
            ON CONFLICT (entity_id, protocol, assertion_id) DO NOTHING
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, protocol)
            ps.setString(3, tokenId)
            ps.setTimestamp(4, Timestamp.from(expiresAt))
            ps.executeUpdate()
        }
        if (inserted != 1) {
            val code = if (protocol == "SAML_ASSERTION_ID") "ERR_SAML_ASSERTION_REPLAY" else "ERR_OIDC_NONCE_REPLAY"
            throw Layer0Error(code, "Replayed $protocol '$tokenId' rejected")
        }
    }

    // =========================================================================
    // Entity Application Freeze Controls (B-06)
    // =========================================================================

    fun freezeEntityApplication(
        entityId: EntityId,
        reasonCode: String,
        caller: ActorRef,
        nowUtc: Instant = Instant.now(),
    ): UUID = writeGate.withEntityChainTx(entityId, requestedNowUtc = nowUtc) { tx ->
        val exec = tx.moduleExecutor()
        val callerInfo = tx.verifyActiveHumanSeatInfo(caller)
        val isAdmin = caller.seatId in ADMIN_SEAT_IDS ||
            callerInfo.seatCode.uppercase() in ADMIN_SEAT_CODES ||
            callerInfo.roleTags.any { it.uppercase() in ADMIN_SEAT_CODES }
        if (!isAdmin) {
            throw Layer0Error("ERR_APPLICATION_FREEZE_UNAUTHORIZED", "Only CFO/CEO/CISO may freeze entity '${entityId.value}'")
        }
        val newFreezeGen = exec.queryModuleOwnedWriteReturning(
            "approval_desk",
            """
            INSERT INTO approval_desk.entity_shadow_policy
                (entity_id, application_frozen, freeze_reason_code, freeze_generation, updated_at_utc)
            VALUES (?, TRUE, ?, 1, ?)
            ON CONFLICT (entity_id) DO UPDATE SET
                application_frozen = TRUE,
                freeze_reason_code = EXCLUDED.freeze_reason_code,
                freeze_generation = approval_desk.entity_shadow_policy.freeze_generation + 1,
                updated_at_utc = EXCLUDED.updated_at_utc
            RETURNING freeze_generation
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, reasonCode)
                ps.setTimestamp(3, Timestamp.from(tx.effNow))
            },
            mapper = { rs -> rs.next(); rs.getLong(1) },
        )
        val payloadSha = CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                mapOf(
                    "action" to "APPLICATION_FREEZE",
                    "entity_id" to entityId.value,
                    "reason_code" to reasonCode,
                    "freeze_generation" to newFreezeGen,
                ),
            ),
        )
        val policyMeta = PolicyEpochHelper.bumpPolicyEpochWithMetadata(
            tx,
            entityId,
            mapOf("action" to "APPLICATION_FREEZE", "freeze_generation" to newFreezeGen, "reason_code" to reasonCode),
        )
        tx.sealAct(
            bundleSha256 = payloadSha,
            actKind = "SYS:APPLICATION_FREEZE",
            outcome = "SEALED",
            uiLaneLabel = "5D",
            committedIds = listOf(entityId.value),
            authorityBasis = "T1_EMERGENCY_FREEZE",
            actMetadataJson = CanonicalJson.serialize(policyMeta),
            actor = caller.copy(principalKeyId = callerInfo.principalKeyId),
            actPayloadSha256 = payloadSha,
            bumpRecordedSeq = false,
        ).actId
    }

    fun isEntityApplicationFrozen(entityId: EntityId): Boolean {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, entityId)
                val frozen = conn.prepareStatement(
                    "SELECT application_frozen FROM approval_desk.entity_shadow_policy WHERE entity_id = ?",
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.executeQuery().use { rs -> if (rs.next()) rs.getBoolean(1) else false }
                }
                conn.commit()
                return frozen
            } catch (e: Throwable) {
                runCatching { conn.rollback() }.onFailure { e.addSuppressed(it) }
                throw e
            }
        }
    }

    // =========================================================================
    // 2-of-3 Executive Recovery Quorum State Machine (t1_recovery_quorum)
    // =========================================================================

    fun initiateRecoveryRequest(
        entityId: EntityId,
        quorumId: String,
        targetSeatId: String,
        recoveryAction: String,
        reasonCode: String,
        initiator: ActorRef,
        nowUtc: Instant = Instant.now(),
        newHolderPersonTokenId: String? = null,
        newHolderPrincipalKeyId: String? = null,
        handoverEffectiveFromUtc: Instant? = null,
        targetPasskeySpkiSha256: String? = null,
    ): RecoveryQuorumRequestView {
        if (recoveryAction !in ALLOWED_RECOVERY_ACTIONS) {
            throw Layer0Error("ERR_RECOVERY_ACTION_INVALID", "Unsupported recovery_action '$recoveryAction'")
        }
        val normNewPerson = newHolderPersonTokenId?.let { CanonicalJson.normalizeNfc(it).trim() }?.takeIf { it.isNotEmpty() }
        val normNewPrincipal = newHolderPrincipalKeyId?.let { CanonicalJson.normalizeNfc(it).trim() }?.takeIf { it.isNotEmpty() }
        val normPasskeySha = targetPasskeySpkiSha256?.let { CanonicalJson.normalizeNfc(it).trim() }?.takeIf { it.isNotEmpty() }
        if (normPasskeySha != null && !normPasskeySha.startsWith("sha256:")) {
            throw Layer0Error("ERR_WEBAUTHN_RECOVERY_KEY_FINGERPRINT_MISMATCH", "targetPasskeySpkiSha256 must be sha256-tagged")
        }
        if (recoveryAction == "EMERGENCY_SEAT_HANDOVER") {
            if (normNewPerson == null || normNewPrincipal == null) {
                throw Layer0Error(
                    "ERR_RECOVERY_HANDOVER_TARGET_REQUIRED",
                    "EMERGENCY_SEAT_HANDOVER requires immutable non-blank newHolderPersonTokenId and newHolderPrincipalKeyId at request open",
                )
            }
            if (normNewPerson.startsWith("AI_", ignoreCase = true) || normNewPerson.startsWith("AGENT_", ignoreCase = true) ||
                normNewPrincipal.startsWith("AI_", ignoreCase = true) || normNewPrincipal.startsWith("AGENT_", ignoreCase = true)
            ) {
                throw Layer0Error(
                    "ERR_HANDOVER_CREDENTIAL_INACTIVE",
                    "EMERGENCY_SEAT_HANDOVER target must be a concrete human principal",
                )
            }
        } else {
            if (normNewPerson != null || normNewPrincipal != null) {
                throw Layer0Error(
                    "ERR_RECOVERY_HANDOVER_TARGET_FORBIDDEN",
                    "newHolderPersonTokenId/newHolderPrincipalKeyId may only be supplied for EMERGENCY_SEAT_HANDOVER",
                )
            }
            if (handoverEffectiveFromUtc != null) {
                throw Layer0Error(
                    "ERR_RECOVERY_HANDOVER_TARGET_FORBIDDEN",
                    "handoverEffectiveFromUtc may only be supplied for EMERGENCY_SEAT_HANDOVER",
                )
            }
        }
        if (normPasskeySha != null && recoveryAction !in setOf("CREDENTIAL_RESET", "EMERGENCY_SEAT_HANDOVER")) {
            throw Layer0Error(
                "ERR_RECOVERY_ACTION_INVALID",
                "targetPasskeySpkiSha256 may only be bound on CREDENTIAL_RESET or EMERGENCY_SEAT_HANDOVER",
            )
        }
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, entityId)
                val dbNow = conn.prepareStatement("SELECT clock_timestamp()").use { ps ->
                    ps.executeQuery().use { rs -> rs.next(); rs.getTimestamp(1).toInstant() }
                }
                val chainLastAt = conn.prepareStatement(
                    "SELECT MAX(last_recorded_at) FROM t3.entity_chain_head WHERE entity_id = ?",
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.executeQuery().use { rs -> if (rs.next()) rs.getTimestamp(1)?.toInstant() else null }
                }
                var clampedSeatNow = if (nowUtc.isAfter(dbNow)) nowUtc else dbNow
                if (chainLastAt != null && chainLastAt.isAfter(clampedSeatNow)) {
                    clampedSeatNow = chainLastAt
                }
                WriteGate.verifyActiveHumanSeat(conn, entityId, initiator, clampedSeatNow)
                val quorum = loadActiveRecoveryQuorum(conn, entityId, quorumId)
                if (initiator.seatId !in quorum.recoverySeatIds) {
                    throw Layer0Error(
                        "ERR_RECOVERY_SEAT_NOT_IN_QUORUM",
                        "Initiator seat '${initiator.seatId}' is not a member of recovery quorum '$quorumId'",
                    )
                }
                if (recoveryAction == "EMERGENCY_SEAT_HANDOVER") {
                    val credActive = conn.prepareStatement(
                        """
                        SELECT status
                        FROM public.t1_person_credential
                        WHERE entity_id = ? AND person_token_id = ? AND principal_key_id = ? AND valid_to_seq IS NULL
                        ORDER BY valid_from_seq DESC LIMIT 1
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setString(1, entityId.value)
                        ps.setString(2, normNewPerson!!)
                        ps.setString(3, normNewPrincipal!!)
                        ps.executeQuery().use { rs -> rs.next() && rs.getString("status") == "ACTIVE" }
                    }
                    if (!credActive) {
                        throw Layer0Error(
                            "ERR_HANDOVER_CREDENTIAL_INACTIVE",
                            "Handover target ($normNewPerson/$normNewPrincipal) lacks an ACTIVE public.t1_person_credential for '${entityId.value}'",
                        )
                    }
                }
                var targetFreezeGen: Long? = null
                if (recoveryAction == "APPLICATION_FREEZE_LIFT") {
                    val freezeState = conn.prepareStatement(
                        "SELECT application_frozen, freeze_generation FROM approval_desk.entity_shadow_policy WHERE entity_id = ?",
                    ).use { ps ->
                        ps.setString(1, entityId.value)
                        ps.executeQuery().use { rs ->
                            if (rs.next() && rs.getBoolean("application_frozen")) rs.getLong("freeze_generation") else null
                        }
                    }
                    if (freezeState == null || freezeState < 1L) {
                        throw Layer0Error(
                            "ERR_RECOVERY_NOT_FROZEN",
                            "APPLICATION_FREEZE_LIFT requires an active emergency freeze with freeze_generation >= 1 for '${entityId.value}'",
                        )
                    }
                    targetFreezeGen = freezeState
                }
                // PR30-B11 + G2-M05 + G3-M03: Pin the live active reset target principal on CREDENTIAL_RESET
                // filtering strictly by effective time window (ignoring expired deputy rows!).
                val authNow = (authorityClock?.instant() ?: dbNow).truncatedTo(ChronoUnit.MICROS)
                var resetTargetPerson: String? = null
                var resetTargetPrincipal: String? = null
                if (recoveryAction == "CREDENTIAL_RESET") {
                    conn.prepareStatement(
                        """
                        SELECT person_token_id, principal_key_id
                        FROM public.t1_seat_holding
                        WHERE entity_id = ?
                          AND seat_id = ?
                          AND valid_to_seq IS NULL
                          AND effective_from_utc <= ?
                          AND (valid_to_utc IS NULL OR valid_to_utc > ?)
                        ORDER BY valid_from_seq DESC LIMIT 1
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setString(1, entityId.value)
                        ps.setString(2, targetSeatId)
                        ps.setTimestamp(3, Timestamp.from(authNow))
                        ps.setTimestamp(4, Timestamp.from(authNow))
                        ps.executeQuery().use { rs ->
                            if (rs.next()) {
                                resetTargetPerson = rs.getString("person_token_id")
                                resetTargetPrincipal = rs.getString("principal_key_id")
                            }
                        }
                    }
                    if (resetTargetPerson.isNullOrBlank() || resetTargetPrincipal.isNullOrBlank()) {
                        throw Layer0Error(
                            "ERR_RECOVERY_TARGET_NOT_SEATED",
                            "CREDENTIAL_RESET requires an active holder on target seat '$targetSeatId'",
                        )
                    }
                }
                // G2-m02 + G3-M03: Truncate handoverEffectiveFromUtc to microsecond precision and reject backdated / pre-timelock effective timestamps!
                val normHandoverEffFrom = handoverEffectiveFromUtc?.truncatedTo(ChronoUnit.MICROS)
                if (recoveryAction == "EMERGENCY_SEAT_HANDOVER" && normHandoverEffFrom != null) {
                    val earliestPossibleExec = authNow.plusSeconds(quorum.timelockHours.toLong() * 3600L)
                    if (normHandoverEffFrom.isBefore(earliestPossibleExec.minusSeconds(60L))) {
                        throw Layer0Error(
                            "ERR_HANDOVER_EFFECTIVE_TIME_TOO_EARLY",
                            "handoverEffectiveFromUtc ($normHandoverEffFrom) cannot precede earliest timelock maturity ($earliestPossibleExec - 60s)",
                        )
                    }
                }
                val reqId = UUID.randomUUID()
                conn.prepareStatement(
                    """
                    INSERT INTO approval_desk.recovery_quorum_request
                        (request_id, entity_id, quorum_id, target_seat_id, recovery_action, reason_code,
                         min_approvals, timelock_hours, state, initiated_by_seat_id,
                         new_holder_person_token_id, new_holder_principal_key_id,
                         quorum_valid_from_seq, quorum_roster_sha256, target_freeze_generation,
                         handover_effective_from_utc, target_passkey_spki_sha256,
                         target_person_token_id, target_principal_key_id,
                         created_at_utc, updated_at_utc)
                    VALUES (?,?,?,?,?,?,?,?,'PENDING_VOTES',?,?,?,?,?,?,?,?,?,?,?,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, reqId)
                    ps.setString(2, entityId.value)
                    ps.setString(3, quorumId)
                    ps.setString(4, targetSeatId)
                    ps.setString(5, recoveryAction)
                    ps.setString(6, reasonCode)
                    ps.setShort(7, quorum.minApprovals.toShort())
                    ps.setInt(8, quorum.timelockHours)
                    ps.setString(9, initiator.seatId!!)
                    if (normNewPerson != null) ps.setString(10, normNewPerson) else ps.setNull(10, java.sql.Types.VARCHAR)
                    if (normNewPrincipal != null) ps.setString(11, normNewPrincipal) else ps.setNull(11, java.sql.Types.VARCHAR)
                    ps.setLong(12, quorum.validFromSeq)
                    ps.setString(13, quorum.rosterSha256)
                    if (targetFreezeGen != null) ps.setLong(14, targetFreezeGen) else ps.setNull(14, java.sql.Types.BIGINT)
                    if (normHandoverEffFrom != null) {
                        ps.setTimestamp(15, Timestamp.from(normHandoverEffFrom))
                    } else {
                        ps.setNull(15, java.sql.Types.TIMESTAMP_WITH_TIMEZONE)
                    }
                    if (normPasskeySha != null) ps.setString(16, normPasskeySha) else ps.setNull(16, java.sql.Types.VARCHAR)
                    if (resetTargetPerson != null) ps.setString(17, resetTargetPerson) else ps.setNull(17, java.sql.Types.VARCHAR)
                    if (resetTargetPrincipal != null) ps.setString(18, resetTargetPrincipal) else ps.setNull(18, java.sql.Types.VARCHAR)
                    ps.setTimestamp(19, Timestamp.from(clampedSeatNow))
                    ps.setTimestamp(20, Timestamp.from(clampedSeatNow))
                    ps.executeUpdate()
                }
                conn.commit()
                return RecoveryQuorumRequestView(
                    requestId = reqId,
                    entityId = entityId.value,
                    quorumId = quorumId,
                    targetSeatId = targetSeatId,
                    recoveryAction = recoveryAction,
                    minApprovals = quorum.minApprovals,
                    timelockHours = quorum.timelockHours,
                    state = RecoveryQuorumState.PENDING_VOTES,
                    votesCast = 0,
                    quorumReachedAtUtc = null,
                    executableAfterUtc = null,
                    executedActId = null,
                    newHolderPersonTokenId = normNewPerson,
                    newHolderPrincipalKeyId = normNewPrincipal,
                    quorumValidFromSeq = quorum.validFromSeq,
                    quorumRosterSha256 = quorum.rosterSha256,
                    targetFreezeGeneration = targetFreezeGen,
                    handoverEffectiveFromUtc = normHandoverEffFrom,
                    targetPasskeySpkiSha256 = normPasskeySha,
                    targetPersonTokenId = resetTargetPerson,
                    targetPrincipalKeyId = resetTargetPrincipal,
                )
            } catch (e: Throwable) {
                runCatching { conn.rollback() }.onFailure { e.addSuppressed(it) }
                throw e
            }
        }
    }

    fun castRecoveryVote(
        entityId: EntityId,
        requestId: UUID,
        voter: ActorRef,
        passkeyAssertion: WebAuthnAssertion,
        expectedRpId: String,
        expectedOrigin: String,
        tlsVersion: String,
        nowUtc: Instant = Instant.now(),
    ): RecoveryQuorumRequestView = writeGate.withEntityChainTx(entityId, requestedNowUtc = nowUtc) { tx ->
        val exec = tx.moduleExecutor()
        val effNow = tx.effNow
        val (verifiedPrincipal, _) = tx.verifyActiveHumanSeat(voter)

        val reqRow = loadRecoveryRequestForUpdate(exec, entityId, requestId)
        if (reqRow.state != RecoveryQuorumState.PENDING_VOTES) {
            throw Layer0Error("ERR_RECOVERY_INVALID_STATE", "Cannot vote on recovery request in state ${reqRow.state}")
        }
        val quorum = loadActiveRecoveryQuorum(exec, entityId, reqRow.quorumId)
        if (quorum.validFromSeq != reqRow.quorumValidFromSeq || quorum.rosterSha256 != reqRow.quorumRosterSha256) {
            throw Layer0Error(
                "ERR_RECOVERY_QUORUM_ROSTER_DRIFT",
                "Recovery quorum '${reqRow.quorumId}' roster/version changed since request opened (pinned seq=${reqRow.quorumValidFromSeq}, live seq=${quorum.validFromSeq}); open a new request",
            )
        }
        if (voter.seatId !in quorum.recoverySeatIds) {
            throw Layer0Error("ERR_RECOVERY_SEAT_NOT_IN_QUORUM", "Seat '${voter.seatId}' is not in recovery quorum '${reqRow.quorumId}'")
        }
        if (reqRow.recoveryAction == "APPLICATION_FREEZE_LIFT") {
            val liveFreeze = exec.queryReadOnly(
                "SELECT application_frozen, freeze_generation FROM approval_desk.entity_shadow_policy WHERE entity_id = ?",
                binder = { ps -> ps.setString(1, entityId.value) },
            ) { rs ->
                if (rs.next()) rs.getBoolean("application_frozen") to rs.getLong("freeze_generation") else (false to 0L)
            }
            if (!liveFreeze.first || reqRow.targetFreezeGeneration == null || liveFreeze.second != reqRow.targetFreezeGeneration) {
                throw Layer0Error(
                    "ERR_RECOVERY_FREEZE_GENERATION_STALE",
                    "Emergency freeze generation changed (pinned=${reqRow.targetFreezeGeneration}, live=${liveFreeze.second}, frozen=${liveFreeze.first})",
                )
            }
        }

        val dupCount = exec.queryReadOnly(
            """
            SELECT COUNT(*) FROM approval_desk.recovery_quorum_vote
            WHERE entity_id = ? AND request_id = ?
              AND (voter_seat_id = ? OR voter_person_token_id = ? OR voter_principal_key_id = ?)
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setObject(2, requestId)
                ps.setString(3, voter.seatId!!)
                ps.setString(4, voter.personTokenId!!)
                ps.setString(5, verifiedPrincipal)
            },
        ) { rs -> rs.next(); rs.getInt(1) }
        if (dupCount > 0) {
            throw Layer0Error("ERR_RECOVERY_DUPLICATE_SIGNER", "Duplicate recovery signer rejected (seat/person/principal must be distinct)")
        }

        val wysiwysDoc = buildRecoveryVoteWysiwysDoc(entityId, reqRow)
        val wysiwysSha = CanonicalJson.sha256Tagged(wysiwysDoc)
        verifyWebAuthnWysiwysInTx(
            exec, entityId, voter, verifiedPrincipal, wysiwysSha, passkeyAssertion, expectedRpId, expectedOrigin, tlsVersion,
        )

        val voteActId = tx.sealAct(
            bundleSha256 = wysiwysSha,
            actKind = "SIGN:RECOVERY_VOTE",
            outcome = "SEALED",
            uiLaneLabel = "5D",
            committedIds = listOf(requestId.toString()),
            signatureScope = "SINGLE_ITEM",
            authorityBasis = "T1_RECOVERY_QUORUM",
            signerSawText = wysiwysDoc,
            signerSawSha256 = wysiwysSha,
            actor = voter.copy(principalKeyId = verifiedPrincipal, hw2faVerified = true),
            actPayloadSha256 = wysiwysSha,
            bumpRecordedSeq = false,
        ).actId

        exec.executeModuleOwnedWrite(
            "approval_desk",
            """
            INSERT INTO approval_desk.recovery_quorum_vote
                (vote_id, request_id, entity_id, voter_seat_id, voter_person_token_id,
                 voter_principal_key_id, credential_id, wysiwys_sha256, vote_act_id, voted_at_utc)
            VALUES (?,?,?,?,?,?,?,?,?,?)
            """.trimIndent(),
        ) { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setObject(2, requestId)
            ps.setString(3, entityId.value)
            ps.setString(4, voter.seatId!!)
            ps.setString(5, voter.personTokenId!!)
            ps.setString(6, verifiedPrincipal)
            ps.setString(7, passkeyAssertion.credentialId)
            ps.setString(8, wysiwysSha)
            ps.setObject(9, voteActId)
            ps.setTimestamp(10, Timestamp.from(effNow))
        }

        val newVoteCount = reqRow.votesCast + 1
        var nextState = RecoveryQuorumState.PENDING_VOTES
        var reachedAt: Instant? = null
        var execAfter: Instant? = null
        if (newVoteCount >= reqRow.minApprovals) {
            // G2-M05: Anchor recovery timelock start strictly to authoritative clock_timestamp() (or injected authorityClock),
            // never to caller-supplied request nowUtc.
            val timelockAnchor = (authorityClock?.instant()
                ?: exec.queryReadOnly("SELECT clock_timestamp()") { rs -> rs.next(); rs.getTimestamp(1).toInstant() })
                .truncatedTo(ChronoUnit.MICROS)
            nextState = RecoveryQuorumState.TIMELOCK_ACTIVE
            reachedAt = timelockAnchor
            execAfter = timelockAnchor.plusSeconds(reqRow.timelockHours.toLong() * 3600L)
            // G3-M03: Validate pinned handoverEffectiveFromUtc >= executableAfterUtc - 60s BEFORE locking the timelock!
            if (reqRow.recoveryAction == "EMERGENCY_SEAT_HANDOVER" && reqRow.handoverEffectiveFromUtc != null) {
                val pinnedEff = reqRow.handoverEffectiveFromUtc.truncatedTo(ChronoUnit.MICROS)
                if (pinnedEff.isBefore(execAfter.minusSeconds(60L))) {
                    throw Layer0Error(
                        "ERR_HANDOVER_EFFECTIVE_TIME_TOO_EARLY",
                        "Pinned handoverEffectiveFromUtc ($pinnedEff) precedes timelock maturity ($execAfter - 60s); open a new recovery request",
                    )
                }
            }
            exec.executeModuleOwnedWrite(
                "approval_desk",
                """
                UPDATE approval_desk.recovery_quorum_request
                SET state = 'TIMELOCK_ACTIVE', quorum_reached_at_utc = ?, executable_after_utc = ?, updated_at_utc = ?
                WHERE entity_id = ? AND request_id = ?
                """.trimIndent(),
            ) { ps ->
                ps.setTimestamp(1, Timestamp.from(reachedAt))
                ps.setTimestamp(2, Timestamp.from(execAfter))
                ps.setTimestamp(3, Timestamp.from(effNow))
                ps.setString(4, entityId.value)
                ps.setObject(5, requestId)
            }
        }
        reqRow.copy(
            state = nextState,
            votesCast = newVoteCount,
            quorumReachedAtUtc = reachedAt,
            executableAfterUtc = execAfter,
        )
    }

    /**
     * Executes a timelock-matured executive recovery quorum request with concrete atomic in-TX mutations (B-06, CG4-AD-B11, DEF-04):
     * - Re-verifies pinned quorum roster/version and all stored vote seats against the live quorum.
     * - `CREDENTIAL_RESET`: revokes active core `t1_person_credential` rows AND `approval_desk.t1_webauthn_passkey` rows for `target_seat_id`.
     * - `EMERGENCY_SEAT_HANDOVER`: hands over `target_seat_id` via `tx.handoverSeatInTx` using quorum-bound recipient & effective time.
     * - `APPLICATION_FREEZE_LIFT`: verifies live `freeze_generation == target_freeze_generation` before clearing freeze.
     */
    fun executeRecoveryAfterTimelock(
        entityId: EntityId,
        requestId: UUID,
        executor: ActorRef,
        attributedPeriod: PeriodId,
        passkeyAssertion: WebAuthnAssertion,
        expectedRpId: String = "approval.os.kr",
        expectedOrigin: String = "https://approval.os.kr",
        tlsVersion: String,
        nowUtc: Instant = Instant.now(),
        newHolderPersonTokenId: String? = null,
        newHolderPrincipalKeyId: String? = null,
        handoverEffectiveFromUtc: Instant? = null,
    ): RecoveryQuorumRequestView = writeGate.withEntityChainTx(entityId, requestedNowUtc = nowUtc) { tx ->
        val exec = tx.moduleExecutor()
        val effNow = tx.effNow
        val (verifiedPrincipal, _) = tx.verifyActiveHumanSeat(executor)
        tx.assertPeriodProvisioned(attributedPeriod)

        val reqRow = loadRecoveryRequestForUpdate(exec, entityId, requestId)
        if (reqRow.state != RecoveryQuorumState.TIMELOCK_ACTIVE) {
            throw Layer0Error("ERR_RECOVERY_INVALID_STATE", "Recovery request must be TIMELOCK_ACTIVE to execute, got ${reqRow.state}")
        }
        val quorum = loadActiveRecoveryQuorum(exec, entityId, reqRow.quorumId)
        if (quorum.validFromSeq != reqRow.quorumValidFromSeq || quorum.rosterSha256 != reqRow.quorumRosterSha256) {
            throw Layer0Error(
                "ERR_RECOVERY_QUORUM_ROSTER_DRIFT",
                "Recovery quorum '${reqRow.quorumId}' roster/version changed since request opened (pinned seq=${reqRow.quorumValidFromSeq}, live seq=${quorum.validFromSeq})",
            )
        }
        if (executor.seatId !in quorum.recoverySeatIds) {
            throw Layer0Error(
                "ERR_RECOVERY_SEAT_NOT_IN_QUORUM",
                "Executor seat '${executor.seatId}' is not an active member of recovery quorum '${reqRow.quorumId}'",
            )
        }
        val validVotedSeats = exec.queryReadOnly(
            """
            SELECT voter_seat_id, voter_person_token_id, voter_principal_key_id
            FROM approval_desk.recovery_quorum_vote
            WHERE entity_id = ? AND request_id = ?
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setObject(2, requestId)
            },
        ) { rs ->
            val rows = mutableListOf<Triple<String, String, String>>()
            while (rs.next()) {
                rows.add(Triple(rs.getString(1), rs.getString(2), rs.getString(3)))
            }
            rows
        }
        val eligibleVotes = validVotedSeats.filter { it.first in quorum.recoverySeatIds }
        val distinctSeats = eligibleVotes.map { it.first }.toSet().size
        val distinctPersons = eligibleVotes.map { it.second }.toSet().size
        val distinctPrincipals = eligibleVotes.map { it.third }.toSet().size
        val requiredVotes = maxOf(reqRow.minApprovals, quorum.minApprovals)
        if (eligibleVotes.size < requiredVotes || distinctSeats < requiredVotes || distinctPersons < requiredVotes || distinctPrincipals < requiredVotes) {
            throw Layer0Error(
                "ERR_RECOVERY_QUORUM_UNMET",
                "Recovery quorum requires >= $requiredVotes distinct active-roster votes, got ${eligibleVotes.size}",
            )
        }
        val execAfter = reqRow.executableAfterUtc
            ?: throw Layer0Error("ERR_RECOVERY_INVALID_STATE", "Missing executable_after_utc")
        // G2-M05: Enforce timelock maturity strictly against authoritative clock_timestamp() (or injected authorityClock),
        // NEVER trusting caller-supplied request nowUtc to skip the 24h timelock!
        val timelockNow = (authorityClock?.instant()
            ?: exec.queryReadOnly("SELECT clock_timestamp()") { rs -> rs.next(); rs.getTimestamp(1).toInstant() })
            .truncatedTo(ChronoUnit.MICROS)
        if (timelockNow.isBefore(execAfter)) {
            throw Layer0Error(
                "ERR_RECOVERY_TIMELOCK_ACTIVE",
                "24h recovery timelock still active until $execAfter (authoritativeNow=$timelockNow)",
            )
        }
        // G2-M05 + G3-M03: For CREDENTIAL_RESET, verify the active effective-window holder on target_seat_id
        // has NOT drifted since initiation (filtering expired deputy rows out of liveHolders!).
        if (reqRow.recoveryAction == "CREDENTIAL_RESET") {
            val pinnedPerson = reqRow.targetPersonTokenId?.trim()?.takeIf { it.isNotEmpty() }
            val pinnedPrincipal = reqRow.targetPrincipalKeyId?.trim()?.takeIf { it.isNotEmpty() }
            if (pinnedPerson != null && pinnedPrincipal != null) {
                val liveHolders = exec.queryReadOnly(
                    """
                    SELECT person_token_id, principal_key_id
                    FROM public.t1_seat_holding
                    WHERE entity_id = ?
                      AND seat_id = ?
                      AND valid_to_seq IS NULL
                      AND effective_from_utc <= ?
                      AND (valid_to_utc IS NULL OR valid_to_utc > ?)
                    """.trimIndent(),
                    binder = { ps ->
                        ps.setString(1, entityId.value)
                        ps.setString(2, reqRow.targetSeatId)
                        ps.setTimestamp(3, Timestamp.from(timelockNow))
                        ps.setTimestamp(4, Timestamp.from(timelockNow))
                    },
                ) { rs ->
                    val rows = mutableListOf<Pair<String, String>>()
                    while (rs.next()) rows.add(rs.getString(1) to rs.getString(2))
                    rows
                }
                if (liveHolders.isEmpty() || liveHolders.any { it.first != pinnedPerson || it.second != pinnedPrincipal }) {
                    throw Layer0Error(
                        "ERR_RECOVERY_TARGET_HOLDER_DRIFTED",
                        "CREDENTIAL_RESET target seat '${reqRow.targetSeatId}' holder drifted from quorum-bound ($pinnedPerson/$pinnedPrincipal) to $liveHolders; open a new recovery request",
                    )
                }
            }
        }
        var resolvedHandoverPerson: String? = null
        var resolvedHandoverPrincipal: String? = null
        var resolvedHandoverEffFrom: Instant? = null
        val normReqHandoverEff = handoverEffectiveFromUtc?.truncatedTo(ChronoUnit.MICROS)
        if (reqRow.recoveryAction == "EMERGENCY_SEAT_HANDOVER") {
            val boundPerson = reqRow.newHolderPersonTokenId?.trim()?.takeIf { it.isNotEmpty() }
                ?: throw Layer0Error(
                    "ERR_RECOVERY_HANDOVER_TARGET_REQUIRED",
                    "EMERGENCY_SEAT_HANDOVER request lacks quorum-bound new_holder_person_token_id",
                )
            val boundPrincipal = reqRow.newHolderPrincipalKeyId?.trim()?.takeIf { it.isNotEmpty() }
                ?: throw Layer0Error(
                    "ERR_RECOVERY_HANDOVER_TARGET_REQUIRED",
                    "EMERGENCY_SEAT_HANDOVER request lacks quorum-bound new_holder_principal_key_id",
                )
            if (newHolderPersonTokenId != null && CanonicalJson.normalizeNfc(newHolderPersonTokenId).trim() != boundPerson) {
                throw Layer0Error(
                    "ERR_HANDOVER_TARGET_MISMATCH",
                    "Execution handover person '$newHolderPersonTokenId' mismatches quorum-voted recipient '$boundPerson'",
                )
            }
            if (newHolderPrincipalKeyId != null && CanonicalJson.normalizeNfc(newHolderPrincipalKeyId).trim() != boundPrincipal) {
                throw Layer0Error(
                    "ERR_HANDOVER_TARGET_MISMATCH",
                    "Execution handover principal '$newHolderPrincipalKeyId' mismatches quorum-voted recipient '$boundPrincipal'",
                )
            }
            // CG4-AD-B11 + G2-m02 + G3-M03: Bind handoverEffectiveFromUtc strictly to quorum votes (microsecond-truncated) or authoritative effNow.
            val pinnedHandoverEff = reqRow.handoverEffectiveFromUtc?.truncatedTo(ChronoUnit.MICROS)
            resolvedHandoverEffFrom = if (pinnedHandoverEff != null) {
                if (pinnedHandoverEff.isBefore(execAfter.minusSeconds(60L))) {
                    throw Layer0Error(
                        "ERR_HANDOVER_EFFECTIVE_TIME_TOO_EARLY",
                        "Pinned handoverEffectiveFromUtc ($pinnedHandoverEff) precedes timelock maturity ($execAfter - 60s)",
                    )
                }
                if (normReqHandoverEff != null && normReqHandoverEff != pinnedHandoverEff) {
                    throw Layer0Error(
                        "ERR_HANDOVER_EFFECTIVE_TIME_MISMATCH",
                        "Execution handoverEffectiveFromUtc ($normReqHandoverEff) mismatches quorum-voted time ($pinnedHandoverEff)",
                    )
                }
                pinnedHandoverEff
            } else {
                if (normReqHandoverEff != null) {
                    throw Layer0Error(
                        "ERR_HANDOVER_EFFECTIVE_TIME_MISMATCH",
                        "Unvoted execution-time handoverEffectiveFromUtc override rejected; pin handoverEffectiveFromUtc at initiateRecoveryRequest or omit to use authoritative effNow",
                    )
                }
                effNow
            }
            resolvedHandoverPerson = boundPerson
            resolvedHandoverPrincipal = boundPrincipal
        }
        if (reqRow.recoveryAction == "APPLICATION_FREEZE_LIFT") {
            val liveFreeze = exec.queryModuleOwnedForUpdate(
                "approval_desk",
                "SELECT application_frozen, freeze_generation FROM approval_desk.entity_shadow_policy WHERE entity_id = ? FOR UPDATE",
                binder = { ps -> ps.setString(1, entityId.value) },
            ) { rs ->
                if (rs.next()) rs.getBoolean("application_frozen") to rs.getLong("freeze_generation") else (false to 0L)
            }
            if (!liveFreeze.first || reqRow.targetFreezeGeneration == null || liveFreeze.second != reqRow.targetFreezeGeneration) {
                throw Layer0Error(
                    "ERR_RECOVERY_FREEZE_GENERATION_STALE",
                    "Cannot lift freeze: live freeze_generation=${liveFreeze.second} (frozen=${liveFreeze.first}) != quorum-bound target_freeze_generation=${reqRow.targetFreezeGeneration}",
                )
            }
        }

        val wysiwysDoc = buildRecoveryExecuteWysiwysDoc(entityId, reqRow)
        val wysiwysSha = CanonicalJson.sha256Tagged(wysiwysDoc)
        verifyWebAuthnWysiwysInTx(
            exec, entityId, executor, verifiedPrincipal, wysiwysSha, passkeyAssertion, expectedRpId, expectedOrigin, tlsVersion,
        )

        // Store raw 64-char hex digests in event.payload_json (SW01 CHK-04 <=64-char structured payload cap)
        // and full sha256-tagged digests in t3.sealed_act.act_metadata_json.
        val payload = linkedMapOf<String, Any?>(
            "request_id" to requestId.toString(),
            "quorum_id" to reqRow.quorumId,
            "quorum_valid_from_seq" to reqRow.quorumValidFromSeq,
            "quorum_roster_hex" to reqRow.quorumRosterSha256.removePrefix("sha256:"),
            "target_seat_id" to reqRow.targetSeatId,
            "recovery_action" to reqRow.recoveryAction,
            "votes_cast" to eligibleVotes.size,
        )
        if (reqRow.recoveryAction == "EMERGENCY_SEAT_HANDOVER") {
            payload["new_holder_person_token_id"] = resolvedHandoverPerson
            payload["new_holder_principal_key_id"] = resolvedHandoverPrincipal
            payload["handover_effective_from_utc"] = resolvedHandoverEffFrom.toString()
        }
        if (reqRow.recoveryAction == "APPLICATION_FREEZE_LIFT") {
            payload["target_freeze_generation"] = reqRow.targetFreezeGeneration
        }
        if (reqRow.targetPasskeySpkiSha256 != null) {
            payload["target_passkey_spki_hex"] = reqRow.targetPasskeySpkiSha256.removePrefix("sha256:")
        }
        val payloadJson = CanonicalJson.serialize(payload)
        val signedExecutor = executor.copy(principalKeyId = verifiedPrincipal, hw2faVerified = true)

        // DEF-04 policy_epoch synchronization across all 3 concrete recovery actions:
        // - CREDENTIAL_RESET: tx.revokeSeatCredentialsInTx performs the single +1 head.policyEpoch increment -> seal transition in act_metadata_json.
        // - EMERGENCY_SEAT_HANDOVER: tx.handoverSeatInTx emits sys.org_seat_handover (SYS_HANDOVER) and performs +1 head.policyEpoch -> no duplicate bump.
        // - APPLICATION_FREEZE_LIFT: bump via PolicyEpochHelper and seal transition in act_metadata_json.
        val baseActMeta = linkedMapOf<String, Any?>(
            "recovery_action" to reqRow.recoveryAction,
            "quorum_roster_sha256" to reqRow.quorumRosterSha256,
        )
        if (reqRow.targetPasskeySpkiSha256 != null) {
            baseActMeta["target_passkey_spki_sha256"] = reqRow.targetPasskeySpkiSha256
        }
        val actMetaJson: String = when (reqRow.recoveryAction) {
            "CREDENTIAL_RESET" -> {
                val epochBefore = tx.queryReadOnly(
                    sql = "SELECT policy_epoch FROM t3.entity_chain_head WHERE entity_id = ? AND chain_id = 'default'",
                    binder = { ps -> ps.setString(1, entityId.value) },
                    mapper = { rs -> if (rs.next()) rs.getLong(1) else 0L },
                )
                CanonicalJson.serialize(
                    baseActMeta + mapOf(
                        "policy_epoch_bumped" to true,
                        "policy_epoch_before" to epochBefore,
                        "policy_epoch" to epochBefore + 1L,
                    ),
                )
            }
            "APPLICATION_FREEZE_LIFT" -> {
                val policyMeta = PolicyEpochHelper.bumpPolicyEpochWithMetadata(
                    tx,
                    entityId,
                    baseActMeta + mapOf("lifted_freeze_generation" to reqRow.targetFreezeGeneration),
                )
                CanonicalJson.serialize(policyMeta)
            }
            else -> CanonicalJson.serialize(baseActMeta)
        }

        val committed = tx.commitEventWithAct(
            actKind = "SIGN:SOVEREIGN_RECOVERY",
            outcome = "COMMITTED",
            uiLaneLabel = "5D",
            signatureScope = "SINGLE_ITEM",
            authorityBasis = "T1_RECOVERY_QUORUM_24H",
            signerSawText = wysiwysDoc,
            signerSawSha256 = wysiwysSha,
            actMetadataJson = actMetaJson,
            actor = signedExecutor,
            occurredOn = effNow.atZone(KST).toLocalDate(),
            attributedPeriod = attributedPeriod,
            bookId = "STATUTORY",
            packId = "sys.core",
            recordType = "sys.sovereign_recovery",
            recordId = requestId,
            status = "EXECUTED",
            compartmentId = "GOV",
            payloadJson = payloadJson,
        )

        when (reqRow.recoveryAction) {
            "CREDENTIAL_RESET" -> {
                val revokedHolders = tx.revokeSeatCredentialsInTx(reqRow.targetSeatId, committed.recordedSeq)
                for ((personTok, principalKey) in revokedHolders) {
                    exec.executeModuleOwnedWrite(
                        "approval_desk",
                        """
                        UPDATE approval_desk.t1_webauthn_passkey
                        SET status = 'REVOKED', updated_at_utc = ?
                        WHERE entity_id = ? AND person_token_id = ? AND principal_key_id = ? AND status = 'ACTIVE'
                        """.trimIndent(),
                    ) { ps ->
                        ps.setTimestamp(1, Timestamp.from(effNow))
                        ps.setString(2, entityId.value)
                        ps.setString(3, personTok)
                        ps.setString(4, principalKey)
                    }
                }
            }
            "EMERGENCY_SEAT_HANDOVER" -> {
                tx.handoverSeatInTx(
                    seatId = reqRow.targetSeatId,
                    newPersonTokenId = resolvedHandoverPerson!!,
                    newPrincipalKeyId = resolvedHandoverPrincipal!!,
                    effectiveFromUtc = resolvedHandoverEffFrom!!,
                    actor = signedExecutor,
                    attributedPeriod = attributedPeriod,
                )
            }
            "APPLICATION_FREEZE_LIFT" -> {
                exec.executeModuleOwnedWrite(
                    "approval_desk",
                    """
                    UPDATE approval_desk.entity_shadow_policy
                    SET application_frozen = FALSE,
                        freeze_reason_code = NULL,
                        updated_at_utc = ?
                    WHERE entity_id = ? AND application_frozen = TRUE AND freeze_generation = ?
                    """.trimIndent(),
                ) { ps ->
                    ps.setTimestamp(1, Timestamp.from(effNow))
                    ps.setString(2, entityId.value)
                    ps.setLong(3, reqRow.targetFreezeGeneration!!)
                }
            }
            else -> throw Layer0Error("ERR_RECOVERY_ACTION_INVALID", "Unsupported recovery_action '${reqRow.recoveryAction}'")
        }

        exec.executeModuleOwnedWrite(
            "approval_desk",
            """
            UPDATE approval_desk.recovery_quorum_request
            SET state = 'EXECUTED', executed_act_id = ?, updated_at_utc = ?
            WHERE entity_id = ? AND request_id = ?
            """.trimIndent(),
        ) { ps ->
            ps.setObject(1, committed.actId)
            ps.setTimestamp(2, Timestamp.from(effNow))
            ps.setString(3, entityId.value)
            ps.setObject(4, requestId)
        }
        reqRow.copy(state = RecoveryQuorumState.EXECUTED, executedActId = committed.actId)
    }

    fun cancelRecoveryRequest(
        entityId: EntityId,
        requestId: UUID,
        canceller: ActorRef,
        passkeyAssertion: WebAuthnAssertion,
        expectedRpId: String = "approval.os.kr",
        expectedOrigin: String = "https://approval.os.kr",
        tlsVersion: String,
        nowUtc: Instant = Instant.now(),
    ): RecoveryQuorumRequestView = writeGate.withEntityChainTx(entityId, requestedNowUtc = nowUtc) { tx ->
        val exec = tx.moduleExecutor()
        val effNow = tx.effNow
        val (verifiedPrincipal, _) = tx.verifyActiveHumanSeat(canceller)
        val reqRow = loadRecoveryRequestForUpdate(exec, entityId, requestId)
        if (reqRow.state !in setOf(RecoveryQuorumState.PENDING_VOTES, RecoveryQuorumState.TIMELOCK_ACTIVE)) {
            throw Layer0Error("ERR_RECOVERY_INVALID_STATE", "Cannot cancel recovery request in state ${reqRow.state}")
        }
        val quorum = loadActiveRecoveryQuorum(exec, entityId, reqRow.quorumId)
        if (canceller.seatId !in quorum.recoverySeatIds) {
            throw Layer0Error("ERR_RECOVERY_SEAT_NOT_IN_QUORUM", "Only active quorum seats may veto recovery")
        }
        val wysiwysDoc = CanonicalJson.serialize(
            mapOf(
                "schema" to "SignerSawCanonicalDoc_V1",
                "kind" to "RECOVERY_QUORUM_CANCEL",
                "entity_id" to entityId.value,
                "request_id" to requestId.toString(),
                "quorum_id" to reqRow.quorumId,
            ),
        )
        val wysiwysSha = CanonicalJson.sha256Tagged(wysiwysDoc)
        verifyWebAuthnWysiwysInTx(
            exec, entityId, canceller, verifiedPrincipal, wysiwysSha, passkeyAssertion, expectedRpId, expectedOrigin, tlsVersion,
        )

        val cancelActId = tx.sealAct(
            bundleSha256 = wysiwysSha,
            actKind = "SIGN:SOVEREIGN_RECOVERY_CANCEL",
            outcome = "SEALED",
            uiLaneLabel = "5D",
            committedIds = listOf(requestId.toString()),
            signatureScope = "SINGLE_ITEM",
            authorityBasis = "T1_RECOVERY_QUORUM_VETO",
            signerSawText = wysiwysDoc,
            signerSawSha256 = wysiwysSha,
            actor = canceller.copy(principalKeyId = verifiedPrincipal, hw2faVerified = true),
            actPayloadSha256 = wysiwysSha,
            bumpRecordedSeq = false,
        ).actId
        exec.executeModuleOwnedWrite(
            "approval_desk",
            "UPDATE approval_desk.recovery_quorum_request SET state = 'CANCELLED', cancelled_act_id = ?, updated_at_utc = ? WHERE entity_id = ? AND request_id = ?",
        ) { ps ->
            ps.setObject(1, cancelActId)
            ps.setTimestamp(2, Timestamp.from(effNow))
            ps.setString(3, entityId.value)
            ps.setObject(4, requestId)
        }
        reqRow.copy(state = RecoveryQuorumState.CANCELLED)
    }

    private data class QuorumDef(
        val validFromSeq: Long,
        val recoverySeatIds: Set<String>,
        val minApprovals: Int,
        val timelockHours: Int,
        val rosterSha256: String,
    )

    private fun computeQuorumRosterSha(quorumId: String, validFromSeq: Long, seats: Set<String>, minApprovals: Int, timelockHours: Int): String =
        CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                mapOf(
                    "quorum_id" to quorumId,
                    "valid_from_seq" to validFromSeq,
                    "recovery_seat_ids" to seats.sorted(),
                    "min_approvals" to minApprovals,
                    "timelock_hours" to timelockHours,
                ),
            ),
        )

    private fun loadActiveRecoveryQuorum(conn: Connection, entityId: EntityId, quorumId: String): QuorumDef {
        conn.prepareStatement(
            """
            SELECT valid_from_seq, recovery_seat_ids, min_approvals, timelock_hours, status
            FROM public.t1_recovery_quorum
            WHERE entity_id = ? AND quorum_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, quorumId)
            ps.executeQuery().use { rs ->
                if (!rs.next() || rs.getString("status") != "ACTIVE") {
                    throw Layer0Error("ERR_RECOVERY_QUORUM_NOT_FOUND", "No active t1_recovery_quorum '$quorumId'")
                }
                val validFromSeq = rs.getLong("valid_from_seq")
                @Suppress("UNCHECKED_CAST")
                val seats = (rs.getArray("recovery_seat_ids").array as Array<String>).toSet()
                val minApp = rs.getInt("min_approvals")
                val tlHours = rs.getInt("timelock_hours")
                return QuorumDef(
                    validFromSeq = validFromSeq,
                    recoverySeatIds = seats,
                    minApprovals = minApp,
                    timelockHours = tlHours,
                    rosterSha256 = computeQuorumRosterSha(quorumId, validFromSeq, seats, minApp, tlHours),
                )
            }
        }
    }

    private fun loadActiveRecoveryQuorum(exec: ModuleTxExecutor, entityId: EntityId, quorumId: String): QuorumDef =
        exec.queryReadOnly(
            """
            SELECT valid_from_seq, recovery_seat_ids, min_approvals, timelock_hours, status
            FROM public.t1_recovery_quorum
            WHERE entity_id = ? AND quorum_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, quorumId)
            },
        ) { rs ->
            if (!rs.next() || rs.getString("status") != "ACTIVE") {
                throw Layer0Error("ERR_RECOVERY_QUORUM_NOT_FOUND", "No active t1_recovery_quorum '$quorumId'")
            }
            val validFromSeq = rs.getLong("valid_from_seq")
            @Suppress("UNCHECKED_CAST")
            val seats = (rs.getArray("recovery_seat_ids").array as Array<String>).toSet()
            val minApp = rs.getInt("min_approvals")
            val tlHours = rs.getInt("timelock_hours")
            QuorumDef(
                validFromSeq = validFromSeq,
                recoverySeatIds = seats,
                minApprovals = minApp,
                timelockHours = tlHours,
                rosterSha256 = computeQuorumRosterSha(quorumId, validFromSeq, seats, minApp, tlHours),
            )
        }

    private fun loadRecoveryRequestForUpdate(exec: ModuleTxExecutor, entityId: EntityId, requestId: UUID): RecoveryQuorumRequestView {
        val lockedRow = exec.queryModuleOwnedForUpdate(
            "approval_desk",
            "SELECT * FROM approval_desk.recovery_quorum_request WHERE entity_id = ? AND request_id = ? FOR UPDATE",
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setObject(2, requestId)
            },
        ) { rs ->
            if (!rs.next()) throw Layer0Error("ERR_RECOVERY_REQUEST_NOT_FOUND", "Unknown recovery request $requestId")
            RecoveryQuorumRequestView(
                requestId = requestId,
                entityId = rs.getString("entity_id"),
                quorumId = rs.getString("quorum_id"),
                targetSeatId = rs.getString("target_seat_id"),
                recoveryAction = rs.getString("recovery_action"),
                minApprovals = rs.getInt("min_approvals"),
                timelockHours = rs.getInt("timelock_hours"),
                state = RecoveryQuorumState.valueOf(rs.getString("state")),
                votesCast = 0,
                quorumReachedAtUtc = rs.getTimestamp("quorum_reached_at_utc")?.toInstant(),
                executableAfterUtc = rs.getTimestamp("executable_after_utc")?.toInstant(),
                executedActId = rs.getObject("executed_act_id") as? UUID,
                newHolderPersonTokenId = rs.getString("new_holder_person_token_id"),
                newHolderPrincipalKeyId = rs.getString("new_holder_principal_key_id"),
                quorumValidFromSeq = rs.getLong("quorum_valid_from_seq"),
                quorumRosterSha256 = rs.getString("quorum_roster_sha256"),
                targetFreezeGeneration = (rs.getObject("target_freeze_generation") as? Number)?.toLong(),
                handoverEffectiveFromUtc = rs.getTimestamp("handover_effective_from_utc")?.toInstant(),
                targetPasskeySpkiSha256 = rs.getString("target_passkey_spki_sha256"),
                targetPersonTokenId = rs.getString("target_person_token_id"),
                targetPrincipalKeyId = rs.getString("target_principal_key_id"),
            )
        }
        val votes = exec.queryReadOnly(
            "SELECT COUNT(*) FROM approval_desk.recovery_quorum_vote WHERE entity_id = ? AND request_id = ?",
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setObject(2, requestId)
            },
        ) { rs -> rs.next(); rs.getInt(1) }
        return lockedRow.copy(votesCast = votes)
    }
}
