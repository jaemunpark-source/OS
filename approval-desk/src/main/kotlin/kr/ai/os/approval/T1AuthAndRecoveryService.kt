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
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.PublicKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.sql.Connection
import java.sql.Timestamp
import java.time.Instant
import java.time.ZoneId
import java.util.Base64
import java.util.UUID
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory

/**
 * FB-1.5 T1 Identity & Auth Verifier:
 * - WebAuthn P-256 Passkey + canonical WYSIWYS digest verification (with 4-8 KB JWT/header headroom for ML-DSA).
 * - TLS 1.3 only (zero TLS 1.2).
 * - OIDC SSO default + opt-in isolated SAML 2.0 bridge validator (XXE-hardened + replay-guarded).
 * - 2-of-3 Executive Recovery Quorum state machine on `t1_recovery_quorum` with >=24h timelock and concrete in-TX mutations.
 */
class T1AuthAndRecoveryService(
    private val writerPool: HikariDataSource,
    private val writeGate: WriteGate = WriteGate(writerPool),
) {
    companion object {
        const val MIN_ML_DSA_HEADROOM_BYTES = 4096
        const val MAX_AUTH_HEADER_BYTES = 8192
        private const val AUTH_DATA_MIN_BYTES = 37
        private const val FLAG_USER_PRESENT = 0x01
        private const val FLAG_USER_VERIFIED = 0x04
        private val KST = ZoneId.of("Asia/Seoul")
        private val ADMIN_SEAT_CODES = setOf("CFO", "CEO", "CISO")
        private val ADMIN_SEAT_IDS = setOf("SEAT_CFO", "SEAT_CEO", "SEAT_CISO")
        private val ALLOWED_RECOVERY_ACTIONS = setOf(
            "CREDENTIAL_RESET",
            "EMERGENCY_SEAT_HANDOVER",
            "APPLICATION_FREEZE_LIFT",
        )

        fun assertTls13AndHeaderHeadroom(tlsVersion: String, authHeaderBytes: Int, configuredCapBytes: Int = MAX_AUTH_HEADER_BYTES) {
            if (tlsVersion != "TLSv1.3") {
                throw Layer0Error("ERR_TLS13_REQUIRED", "FB-1.5 requires TLSv1.3 only (0 TLS 1.2), got '$tlsVersion'")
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

        fun decodeEcPublicKey(spkiB64: String): PublicKey = runCatching {
            val raw = Base64.getDecoder().decode(spkiB64.trim())
            KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(raw))
        }.getOrElse {
            throw Layer0Error("ERR_INVALID_PUBLIC_KEY", "Invalid EC SPKI public key: ${it.message}")
        }

        fun verifyP256DerSignature(publicKey: PublicKey, payload: ByteArray, signatureDer: ByteArray): Boolean {
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(publicKey)
            verifier.update(payload)
            return runCatching { verifier.verify(signatureDer) }.getOrDefault(false)
        }

        /**
         * Converts 64-byte raw IEEE P1363 (r || s) ES256 JWS signature to ASN.1 DER if needed.
         */
        fun normalizeEs256SignatureToDer(sigBytes: ByteArray): ByteArray {
            if (sigBytes.size != 64) return sigBytes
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

    private fun verifyTargetPrincipalSeatedAndActive(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        personTokenId: String,
        principalKeyId: String,
        effNow: Instant,
    ): TargetSeatMatch {
        val seatMatch = exec.queryReadOnly(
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
              AND (h.valid_to_utc IS NULL OR h.valid_to_utc >= ?)
            ORDER BY h.valid_from_seq DESC
            LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, personTokenId)
                ps.setString(3, principalKeyId)
                ps.setTimestamp(4, Timestamp.from(effNow))
                ps.setTimestamp(5, Timestamp.from(effNow))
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
            "Target principal ($personTokenId/$principalKeyId) does not hold an active seat in '${entityId.value}'",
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
     * Authenticated WebAuthn P-256 Passkey registration (B-03):
     * - Runs strictly inside `WriteGate.withEntityChainTx`.
     * - Verifies active human `caller` (either self-registration OR active CFO/CEO/CISO admin).
     * - Verifies target `(personTokenId, principalKeyId)` holds an active `t1_seat_holding` + `t1_org_seat` + `t1_person_credential`.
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
    ): UUID {
        decodeEcPublicKey(publicKeySpkiB64)
        return writeGate.withEntityChainTx(entityId, requestedNowUtc = nowUtc) { tx ->
            val exec = tx.moduleExecutor()
            val callerInfo = tx.verifyActiveHumanSeatInfo(caller)
            val isSelf = caller.personTokenId == personTokenId && callerInfo.principalKeyId == principalKeyId
            val isAdmin = caller.seatId in ADMIN_SEAT_IDS ||
                callerInfo.seatCode.uppercase() in ADMIN_SEAT_CODES ||
                callerInfo.roleTags.any { it.uppercase() in ADMIN_SEAT_CODES }
            if (!isSelf && !isAdmin) {
                throw Layer0Error(
                    "ERR_WEBAUTHN_REGISTER_UNAUTHORIZED",
                    "Seat '${caller.seatId}' cannot register a Passkey for another principal ($personTokenId/$principalKeyId)",
                )
            }

            verifyTargetPrincipalSeatedAndActive(exec, entityId, personTokenId, principalKeyId, tx.effNow)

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
                ps.setString(5, rpId)
                ps.setString(6, publicKeySpkiB64)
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
                    mapOf(
                        "action" to "WEBAUTHN_REGISTER",
                        "credential_id" to credentialId,
                        "target_person_token_id" to personTokenId,
                        "target_principal_key_id" to principalKeyId,
                        "rp_id" to rpId,
                    ),
                ),
            )
            tx.sealAct(
                bundleSha256 = payloadSha,
                actKind = "SYS:WEBAUTHN_REGISTER",
                outcome = "SEALED",
                uiLaneLabel = "5D",
                committedIds = listOf(credentialId),
                authorityBasis = if (isSelf) "T1_PASSKEY_SELF_REGISTER" else "T1_PASSKEY_ADMIN_REGISTER",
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
        if (clientDataNode.get("origin")?.asText() != expectedOrigin) {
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
        tlsVersion: String = "TLSv1.3",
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
            SELECT person_token_id, principal_key_id, rp_id, public_key_spki_b64, sign_count, status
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
     * Verifies WebAuthn P-256 Passkey assertion inside a standalone JDBC transaction.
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
        tlsVersion: String = "TLSv1.3",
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

        val row = conn.prepareStatement(
            """
            SELECT person_token_id, principal_key_id, rp_id, public_key_spki_b64, sign_count, status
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
        tlsVersion: String = "TLSv1.3",
        nowUtc: Instant = Instant.now(),
    ): Long {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, entityId)
                val (verifiedPrincipal, _) = WriteGate.verifyActiveHumanSeat(conn, entityId, actor, nowUtc)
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
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, entityId)
                conn.prepareStatement(
                    """
                    INSERT INTO approval_desk.entity_sso_config
                        (entity_id, oidc_issuer, oidc_audience, oidc_jwks_pubkey_spki_b64,
                         require_tls13, max_auth_header_bytes, saml_bridge_opt_in,
                         saml_idp_entity_id, saml_sp_audience, saml_idp_pubkey_spki_b64)
                    VALUES (?,?,?,?,TRUE,?,?,?,?,?)
                    ON CONFLICT (entity_id) DO UPDATE SET
                        oidc_issuer = EXCLUDED.oidc_issuer,
                        oidc_audience = EXCLUDED.oidc_audience,
                        oidc_jwks_pubkey_spki_b64 = EXCLUDED.oidc_jwks_pubkey_spki_b64,
                        max_auth_header_bytes = EXCLUDED.max_auth_header_bytes,
                        saml_bridge_opt_in = EXCLUDED.saml_bridge_opt_in,
                        saml_idp_entity_id = EXCLUDED.saml_idp_entity_id,
                        saml_sp_audience = EXCLUDED.saml_sp_audience,
                        saml_idp_pubkey_spki_b64 = EXCLUDED.saml_idp_pubkey_spki_b64,
                        updated_at_utc = now()
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, oidcIssuer)
                    ps.setString(3, oidcAudience)
                    ps.setString(4, oidcJwksPubkeySpkiB64)
                    ps.setInt(5, maxAuthHeaderBytes)
                    ps.setBoolean(6, samlBridgeOptIn)
                    ps.setString(7, samlIdpEntityId)
                    ps.setString(8, samlSpAudience)
                    ps.setString(9, samlIdpPubkeySpkiB64)
                    ps.executeUpdate()
                }
                conn.commit()
            } catch (e: Throwable) {
                runCatching { conn.rollback() }.onFailure { e.addSuppressed(it) }
                throw e
            }
        }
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
                val alg = headerNode.get("alg")?.asText().orEmpty()
                if (alg != "ES256") {
                    throw Layer0Error("ERR_OIDC_ALG_FORBIDDEN", "Only ES256 allowed on OIDC default (got '$alg'; alg=none/HS256 banned)")
                }
                val sigBytes = runCatching { urlDec.decode(parts[2]) }
                    .getOrElse { throw Layer0Error("ERR_OIDC_SIGNATURE_INVALID", "Invalid base64url signature") }
                val signingInput = "${parts[0]}.${parts[1]}".toByteArray(StandardCharsets.US_ASCII)
                if (!verifyP256DerSignature(pubKey, signingInput, normalizeEs256SignatureToDer(sigBytes))) {
                    throw Layer0Error("ERR_OIDC_SIGNATURE_INVALID", "OIDC ES256 signature verification failed")
                }

                val claims = runCatching {
                    CanonicalJson.mapper.readTree(String(urlDec.decode(parts[1]), StandardCharsets.UTF_8))
                }.getOrElse { throw Layer0Error("ERR_OIDC_TOKEN_MALFORMED", "Invalid JWS payload") }

                if (claims.get("iss")?.asText() != expectedIss) {
                    throw Layer0Error("ERR_OIDC_ISSUER_MISMATCH", "OIDC issuer mismatch")
                }
                if (claims.get("aud")?.asText() != expectedAud) {
                    throw Layer0Error("ERR_OIDC_AUDIENCE_MISMATCH", "OIDC audience mismatch")
                }
                val exp = claims.get("exp")?.asLong() ?: throw Layer0Error("ERR_OIDC_EXPIRED", "Missing exp claim")
                val nbf = claims.get("nbf")?.asLong() ?: 0L
                val nowSec = req.nowUtc.epochSecond
                if (nowSec >= exp || nowSec < nbf - 30L) {
                    throw Layer0Error("ERR_OIDC_EXPIRED", "OIDC token outside validity window (now=$nowSec, nbf=$nbf, exp=$exp)")
                }
                val nonce = claims.get("nonce")?.asText().orEmpty()
                if (nonce.isEmpty() || nonce != req.expectedNonce) {
                    throw Layer0Error("ERR_OIDC_NONCE_MISMATCH", "OIDC nonce mismatch")
                }
                consumeReplayTokenInTx(conn, req.entityId, "OIDC_NONCE", nonce, Instant.ofEpochSecond(exp))

                val sub = claims.get("sub")?.asText()?.takeIf { it.isNotBlank() }
                    ?: throw Layer0Error("ERR_OIDC_SUB_MISSING", "Missing sub claim")
                val personTok = claims.get("person_token_id")?.asText()?.takeIf { it.isNotBlank() }
                    ?: throw Layer0Error("ERR_OIDC_SEAT_CLAIM_MISSING", "Missing person_token_id claim")
                val seatId = claims.get("seat_id")?.asText()?.takeIf { it.isNotBlank() }
                    ?: throw Layer0Error("ERR_OIDC_SEAT_CLAIM_MISSING", "Missing seat_id claim")

                val (principalKey, _) = WriteGate.verifyActiveHumanSeat(
                    conn,
                    req.entityId,
                    ActorRef(kr.ai.os.core.ActorKind.HUMAN, "oidc:$sub", seatId, personTok, claims.get("principal_key_id")?.asText()),
                    req.nowUtc,
                )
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

                val condEl = requireSingleElement("Conditions", "ERR_SAML_CONDITIONS_MISSING")
                val notBefore = runCatching { Instant.parse(condEl.getAttribute("NotBefore").trim()) }
                    .getOrElse { throw Layer0Error("ERR_SAML_XML_INVALID", "Malformed SAML NotBefore timestamp") }
                val notOnOrAfter = runCatching { Instant.parse(condEl.getAttribute("NotOnOrAfter").trim()) }
                    .getOrElse { throw Layer0Error("ERR_SAML_XML_INVALID", "Malformed SAML NotOnOrAfter timestamp") }
                if (req.nowUtc.isBefore(notBefore) || !req.nowUtc.isBefore(notOnOrAfter)) {
                    throw Layer0Error("ERR_SAML_EXPIRED", "SAML Assertion outside NotBefore..NotOnOrAfter window")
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
                if (!verifyP256DerSignature(pubKey, canonicalDigestInput, normalizeEs256SignatureToDer(sigBytes))) {
                    throw Layer0Error("ERR_SAML_SIGNATURE_INVALID", "Isolated SAML bridge signature verification failed")
                }

                consumeReplayTokenInTx(conn, req.entityId, "SAML_ASSERTION_ID", assertionId, notOnOrAfter)

                val (principalKey, _) = WriteGate.verifyActiveHumanSeat(
                    conn,
                    req.entityId,
                    ActorRef(ActorKind.HUMAN, "saml:$nameId", seatId, personTok, attrs["principal_key_id"]),
                    req.nowUtc,
                )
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
        exec.executeModuleOwnedWrite(
            "approval_desk",
            """
            INSERT INTO approval_desk.entity_shadow_policy
                (entity_id, application_frozen, freeze_reason_code, updated_at_utc)
            VALUES (?, TRUE, ?, ?)
            ON CONFLICT (entity_id) DO UPDATE SET
                application_frozen = TRUE,
                freeze_reason_code = EXCLUDED.freeze_reason_code,
                updated_at_utc = EXCLUDED.updated_at_utc
            """.trimIndent(),
        ) { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, reasonCode)
            ps.setTimestamp(3, Timestamp.from(tx.effNow))
        }
        val payloadSha = CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(mapOf("action" to "APPLICATION_FREEZE", "entity_id" to entityId.value, "reason_code" to reasonCode)),
        )
        tx.bumpPolicyEpoch()
        tx.sealAct(
            bundleSha256 = payloadSha,
            actKind = "SYS:APPLICATION_FREEZE",
            outcome = "SEALED",
            uiLaneLabel = "5D",
            committedIds = listOf(entityId.value),
            authorityBasis = "T1_EMERGENCY_FREEZE",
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
    ): RecoveryQuorumRequestView {
        if (recoveryAction !in ALLOWED_RECOVERY_ACTIONS) {
            throw Layer0Error("ERR_RECOVERY_ACTION_INVALID", "Unsupported recovery_action '$recoveryAction'")
        }
        val normNewPerson = newHolderPersonTokenId?.let { CanonicalJson.normalizeNfc(it).trim() }?.takeIf { it.isNotEmpty() }
        val normNewPrincipal = newHolderPrincipalKeyId?.let { CanonicalJson.normalizeNfc(it).trim() }?.takeIf { it.isNotEmpty() }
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
        } else if (normNewPerson != null || normNewPrincipal != null) {
            throw Layer0Error(
                "ERR_RECOVERY_HANDOVER_TARGET_FORBIDDEN",
                "newHolderPersonTokenId/newHolderPrincipalKeyId may only be supplied for EMERGENCY_SEAT_HANDOVER",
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
                val reqId = UUID.randomUUID()
                conn.prepareStatement(
                    """
                    INSERT INTO approval_desk.recovery_quorum_request
                        (request_id, entity_id, quorum_id, target_seat_id, recovery_action, reason_code,
                         min_approvals, timelock_hours, state, initiated_by_seat_id,
                         new_holder_person_token_id, new_holder_principal_key_id,
                         created_at_utc, updated_at_utc)
                    VALUES (?,?,?,?,?,?,?,?,'PENDING_VOTES',?,?,?,?,?)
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
                    ps.setTimestamp(12, Timestamp.from(clampedSeatNow))
                    ps.setTimestamp(13, Timestamp.from(clampedSeatNow))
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
        tlsVersion: String = "TLSv1.3",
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
        if (voter.seatId !in quorum.recoverySeatIds) {
            throw Layer0Error("ERR_RECOVERY_SEAT_NOT_IN_QUORUM", "Seat '${voter.seatId}' is not in recovery quorum '${reqRow.quorumId}'")
        }

        val dupCount = exec.queryReadOnly(
            """
            SELECT COUNT(*) FROM approval_desk.recovery_quorum_vote
            WHERE request_id = ?
              AND (voter_seat_id = ? OR voter_person_token_id = ? OR voter_principal_key_id = ?)
            """.trimIndent(),
            binder = { ps ->
                ps.setObject(1, requestId)
                ps.setString(2, voter.seatId!!)
                ps.setString(3, voter.personTokenId!!)
                ps.setString(4, verifiedPrincipal)
            },
        ) { rs -> rs.next(); rs.getInt(1) }
        if (dupCount > 0) {
            throw Layer0Error("ERR_RECOVERY_DUPLICATE_SIGNER", "Duplicate recovery signer rejected (seat/person/principal must be distinct)")
        }

        val voteDocMap = linkedMapOf<String, Any?>(
            "schema" to "SignerSawCanonicalDoc_V1",
            "kind" to "RECOVERY_QUORUM_VOTE",
            "entity_id" to entityId.value,
            "request_id" to requestId.toString(),
            "quorum_id" to reqRow.quorumId,
            "target_seat_id" to reqRow.targetSeatId,
            "recovery_action" to reqRow.recoveryAction,
        )
        if (reqRow.recoveryAction == "EMERGENCY_SEAT_HANDOVER") {
            voteDocMap["new_holder_person_token_id"] = reqRow.newHolderPersonTokenId
            voteDocMap["new_holder_principal_key_id"] = reqRow.newHolderPrincipalKeyId
        }
        val wysiwysDoc = CanonicalJson.serialize(voteDocMap)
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
            nextState = RecoveryQuorumState.TIMELOCK_ACTIVE
            reachedAt = effNow
            execAfter = effNow.plusSeconds(reqRow.timelockHours.toLong() * 3600L)
            exec.executeModuleOwnedWrite(
                "approval_desk",
                """
                UPDATE approval_desk.recovery_quorum_request
                SET state = 'TIMELOCK_ACTIVE', quorum_reached_at_utc = ?, executable_after_utc = ?, updated_at_utc = ?
                WHERE request_id = ?
                """.trimIndent(),
            ) { ps ->
                ps.setTimestamp(1, Timestamp.from(reachedAt))
                ps.setTimestamp(2, Timestamp.from(execAfter))
                ps.setTimestamp(3, Timestamp.from(effNow))
                ps.setObject(4, requestId)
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
     * Executes a timelock-matured executive recovery quorum request with concrete atomic in-TX mutations (B-06):
     * - `CREDENTIAL_RESET`: revokes active core `t1_person_credential` rows AND `approval_desk.t1_webauthn_passkey` rows for `target_seat_id`.
     * - `EMERGENCY_SEAT_HANDOVER`: hands over `target_seat_id` via `tx.handoverSeatInTx` to `(newHolderPersonTokenId, newHolderPrincipalKeyId)`.
     * - `APPLICATION_FREEZE_LIFT`: clears `application_frozen = FALSE` and `freeze_reason_code = NULL` on `entity_shadow_policy`.
     */
    fun executeRecoveryAfterTimelock(
        entityId: EntityId,
        requestId: UUID,
        executor: ActorRef,
        attributedPeriod: PeriodId,
        passkeyAssertion: WebAuthnAssertion,
        expectedRpId: String = "approval.os.kr",
        expectedOrigin: String = "https://approval.os.kr",
        tlsVersion: String = "TLSv1.3",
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
        if (executor.seatId !in quorum.recoverySeatIds) {
            throw Layer0Error(
                "ERR_RECOVERY_SEAT_NOT_IN_QUORUM",
                "Executor seat '${executor.seatId}' is not an active member of recovery quorum '${reqRow.quorumId}'",
            )
        }
        if (reqRow.votesCast < reqRow.minApprovals || reqRow.votesCast < quorum.minApprovals) {
            throw Layer0Error(
                "ERR_RECOVERY_QUORUM_UNMET",
                "Recovery quorum requires >= ${maxOf(reqRow.minApprovals, quorum.minApprovals)} votes, got ${reqRow.votesCast}",
            )
        }
        val execAfter = reqRow.executableAfterUtc
            ?: throw Layer0Error("ERR_RECOVERY_INVALID_STATE", "Missing executable_after_utc")
        if (effNow.isBefore(execAfter)) {
            throw Layer0Error(
                "ERR_RECOVERY_TIMELOCK_ACTIVE",
                "24h recovery timelock still active until $execAfter (now=$effNow)",
            )
        }
        var resolvedHandoverPerson: String? = null
        var resolvedHandoverPrincipal: String? = null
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
            resolvedHandoverPerson = boundPerson
            resolvedHandoverPrincipal = boundPrincipal
        }

        val execDocMap = linkedMapOf<String, Any?>(
            "schema" to "SignerSawCanonicalDoc_V1",
            "kind" to "RECOVERY_QUORUM_EXECUTE",
            "entity_id" to entityId.value,
            "request_id" to requestId.toString(),
            "quorum_id" to reqRow.quorumId,
            "target_seat_id" to reqRow.targetSeatId,
            "recovery_action" to reqRow.recoveryAction,
        )
        if (reqRow.recoveryAction == "EMERGENCY_SEAT_HANDOVER") {
            execDocMap["new_holder_person_token_id"] = resolvedHandoverPerson
            execDocMap["new_holder_principal_key_id"] = resolvedHandoverPrincipal
        }
        val wysiwysDoc = CanonicalJson.serialize(execDocMap)
        val wysiwysSha = CanonicalJson.sha256Tagged(wysiwysDoc)
        verifyWebAuthnWysiwysInTx(
            exec, entityId, executor, verifiedPrincipal, wysiwysSha, passkeyAssertion, expectedRpId, expectedOrigin, tlsVersion,
        )

        val payload = linkedMapOf<String, Any?>(
            "request_id" to requestId.toString(),
            "quorum_id" to reqRow.quorumId,
            "target_seat_id" to reqRow.targetSeatId,
            "recovery_action" to reqRow.recoveryAction,
            "votes_cast" to reqRow.votesCast,
        )
        if (reqRow.recoveryAction == "EMERGENCY_SEAT_HANDOVER") {
            payload["new_holder_person_token_id"] = resolvedHandoverPerson
            payload["new_holder_principal_key_id"] = resolvedHandoverPrincipal
        }
        val payloadJson = CanonicalJson.serialize(payload)
        val signedExecutor = executor.copy(principalKeyId = verifiedPrincipal, hw2faVerified = true)
        val committed = tx.commitEventWithAct(
            actKind = "SIGN:SOVEREIGN_RECOVERY",
            outcome = "COMMITTED",
            uiLaneLabel = "5D",
            signatureScope = "SINGLE_ITEM",
            authorityBasis = "T1_RECOVERY_QUORUM_24H",
            signerSawText = wysiwysDoc,
            signerSawSha256 = wysiwysSha,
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
                    effectiveFromUtc = handoverEffectiveFromUtc ?: effNow,
                    actor = signedExecutor,
                    attributedPeriod = attributedPeriod,
                )
            }
            "APPLICATION_FREEZE_LIFT" -> {
                exec.executeModuleOwnedWrite(
                    "approval_desk",
                    """
                    INSERT INTO approval_desk.entity_shadow_policy
                        (entity_id, application_frozen, freeze_reason_code, updated_at_utc)
                    VALUES (?, FALSE, NULL, ?)
                    ON CONFLICT (entity_id) DO UPDATE SET
                        application_frozen = FALSE,
                        freeze_reason_code = NULL,
                        updated_at_utc = EXCLUDED.updated_at_utc
                    """.trimIndent(),
                ) { ps ->
                    ps.setString(1, entityId.value)
                    ps.setTimestamp(2, Timestamp.from(effNow))
                }
            }
            else -> throw Layer0Error("ERR_RECOVERY_ACTION_INVALID", "Unsupported recovery_action '${reqRow.recoveryAction}'")
        }

        exec.executeModuleOwnedWrite(
            "approval_desk",
            """
            UPDATE approval_desk.recovery_quorum_request
            SET state = 'EXECUTED', executed_act_id = ?, updated_at_utc = ?
            WHERE request_id = ?
            """.trimIndent(),
        ) { ps ->
            ps.setObject(1, committed.actId)
            ps.setTimestamp(2, Timestamp.from(effNow))
            ps.setObject(3, requestId)
        }
        tx.bumpPolicyEpoch()
        reqRow.copy(state = RecoveryQuorumState.EXECUTED, executedActId = committed.actId)
    }

    fun cancelRecoveryRequest(
        entityId: EntityId,
        requestId: UUID,
        canceller: ActorRef,
        passkeyAssertion: WebAuthnAssertion,
        expectedRpId: String = "approval.os.kr",
        expectedOrigin: String = "https://approval.os.kr",
        tlsVersion: String = "TLSv1.3",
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
            "UPDATE approval_desk.recovery_quorum_request SET state = 'CANCELLED', cancelled_act_id = ?, updated_at_utc = ? WHERE request_id = ?",
        ) { ps ->
            ps.setObject(1, cancelActId)
            ps.setTimestamp(2, Timestamp.from(effNow))
            ps.setObject(3, requestId)
        }
        reqRow.copy(state = RecoveryQuorumState.CANCELLED)
    }

    private data class QuorumDef(val recoverySeatIds: Set<String>, val minApprovals: Int, val timelockHours: Int)

    private fun loadActiveRecoveryQuorum(conn: Connection, entityId: EntityId, quorumId: String): QuorumDef {
        conn.prepareStatement(
            """
            SELECT recovery_seat_ids, min_approvals, timelock_hours, status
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
                @Suppress("UNCHECKED_CAST")
                val seats = (rs.getArray("recovery_seat_ids").array as Array<String>).toSet()
                return QuorumDef(seats, rs.getInt("min_approvals"), rs.getInt("timelock_hours"))
            }
        }
    }

    private fun loadActiveRecoveryQuorum(exec: ModuleTxExecutor, entityId: EntityId, quorumId: String): QuorumDef =
        exec.queryReadOnly(
            """
            SELECT recovery_seat_ids, min_approvals, timelock_hours, status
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
            @Suppress("UNCHECKED_CAST")
            val seats = (rs.getArray("recovery_seat_ids").array as Array<String>).toSet()
            QuorumDef(seats, rs.getInt("min_approvals"), rs.getInt("timelock_hours"))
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
