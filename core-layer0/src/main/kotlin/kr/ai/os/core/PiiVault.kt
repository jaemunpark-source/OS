package kr.ai.os.core

import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.sql.Connection
import java.sql.Timestamp
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

data class SealedEnvelope(
    val slot: String,
    val keyTokenId: String,
    val alg: String,
    val aadCtx: String,
    val ciphertextB64: String,
    val plaintextSha256: String,
    val ciphertextSha256: String,
    val piiSubjectTokens: List<String>,
) {
    fun toCanonicalMap(): Map<String, Any?> = linkedMapOf(
        "slot" to slot,
        "key_token_id" to keyTokenId,
        "alg" to alg,
        "aad_ctx" to aadCtx,
        "ciphertext_b64" to ciphertextB64,
        "plaintext_sha256" to plaintextSha256,
        "ciphertext_sha256" to ciphertextSha256,
        "pii_subject_tokens" to piiSubjectTokens,
    )
}

data class HourBatchMerkleResult(
    val hourBucket: String,
    val logCount: Int,
    val merkleRootSha256: String,
    val tamperedRows: Int,
    val minTsUtc: String?,
    val maxTsUtc: String?,
)

data class DeletionProofV1(
    val schemaVersion: String = "DeletionProofV1",
    val tokenId: String,
    val smtRootSha256: String,
    val nonDefaultSiblings: List<Pair<Int, String>>,
) {
    fun toCanonicalMap(): Map<String, Any> = linkedMapOf(
        "schema_version" to schemaVersion,
        "token_id" to tokenId,
        "smt_root_sha256" to smtRootSha256,
        "non_default_siblings" to nonDefaultSiblings.map { listOf(it.first, it.second) },
    )
}

/**
 * Deterministic 256-bit SHA-256 Sparse Merkle Tree for non-inclusion DeletionProofV1 certificates.
 */
class SparseMerkleTree256(activeKeyTokens: Collection<String>) {
    private val leaves = LinkedHashMap<BigInteger, ByteArray>()
    val rootBytes: ByteArray
    val rootSha256: String

    init {
        for (tok in activeKeyTokens.toSet().sorted()) {
            val idx = tokenIndex(tok)
            leaves[idx] = CanonicalJson.sha256Bytes(
                "\u0000ACTIVE:$tok".toByteArray(StandardCharsets.UTF_8),
            )
        }
        rootBytes = subtreeHash(leaves.keys.sorted(), 256)
        rootSha256 = toTaggedHex(rootBytes)
    }

    private fun subtreeHash(keys: List<BigInteger>, height: Int): ByteArray {
        if (keys.isEmpty()) return EMPTY_HASHES[height]
        if (height == 0) return leaves.getValue(keys[0])
        val bitIdx = height - 1
        val left = ArrayList<BigInteger>()
        val right = ArrayList<BigInteger>()
        for (k in keys) {
            if (k.testBit(bitIdx)) right.add(k) else left.add(k)
        }
        val lh = subtreeHash(left, height - 1)
        val rh = subtreeHash(right, height - 1)
        return hashNode(lh, rh)
    }

    fun proveNonInclusion(tokenId: String): DeletionProofV1 {
        val idx = tokenIndex(tokenId)
        if (idx in leaves) {
            throw Layer0Error("ERR_SMT_KEY_STILL_ACTIVE", "Key $tokenId still active in SMT")
        }
        val siblings = mutableListOf<Pair<Int, String>>()
        var keys = leaves.keys.sorted()
        for (height in 256 downTo 1) {
            val bitIdx = height - 1
            val goRight = idx.testBit(bitIdx)
            val left = ArrayList<BigInteger>()
            val right = ArrayList<BigInteger>()
            for (k in keys) {
                if (k.testBit(bitIdx)) right.add(k) else left.add(k)
            }
            val sibKeys = if (goRight) left else right
            val sibHash = subtreeHash(sibKeys, height - 1)
            if (!sibHash.contentEquals(EMPTY_HASHES[height - 1])) {
                siblings.add((height - 1) to sibHash.joinToString("") { String.format("%02x", it) })
            }
            keys = if (goRight) right else left
        }
        return DeletionProofV1(
            tokenId = tokenId,
            smtRootSha256 = rootSha256,
            nonDefaultSiblings = siblings,
        )
    }

    companion object {
        private val ZERO_LEAF = ByteArray(32)
        private val EMPTY_HASHES: Array<ByteArray> = Array(257) { ZERO_LEAF }.also { arr ->
            for (h in 1..256) {
                arr[h] = hashNode(arr[h - 1], arr[h - 1])
            }
        }

        private fun tokenIndex(tokenId: String): BigInteger {
            val digest = CanonicalJson.sha256Bytes(tokenId.toByteArray(StandardCharsets.UTF_8))
            return BigInteger(1, digest)
        }

        private fun hashNode(left: ByteArray, right: ByteArray): ByteArray =
            CanonicalJson.sha256Bytes(byteArrayOf(0x01) + left + right)

        private fun toTaggedHex(bytes: ByteArray): String =
            "sha256:" + bytes.joinToString("") { String.format("%02x", it) }

        fun verifyNonInclusion(proof: DeletionProofV1, expectedRootSha256: String): Boolean {
            if (proof.schemaVersion != "DeletionProofV1") return false
            val idx = tokenIndex(proof.tokenId)
            val sibMap = proof.nonDefaultSiblings.associate { (lvl, hx) ->
                lvl to ByteArray(hx.length / 2) { i -> hx.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
            }
            var cur = ZERO_LEAF
            for (lvl in 0 until 256) {
                val sib = sibMap[lvl] ?: EMPTY_HASHES[lvl]
                cur = if (idx.testBit(lvl)) hashNode(sib, cur) else hashNode(cur, sib)
            }
            val computed = toTaggedHex(cur)
            return computed == proof.smtRootSha256 && computed == expectedRootSha256
        }
    }
}

object PiiVault {
    private val secureRandom = SecureRandom()
    private val HOUR_BUCKET_FMT: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH").withZone(ZoneOffset.UTC)

    private fun generateAes256Key(): ByteArray {
        val kg = KeyGenerator.getInstance("AES")
        kg.init(256, secureRandom)
        return kg.generateKey().encoded
    }

    private fun encryptAesGcm(keyBytes: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray {
        val nonce = ByteArray(12)
        secureRandom.nextBytes(nonce)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        val cipherBytes = cipher.doFinal(plaintext)
        return nonce + cipherBytes
    }

    private fun decryptAesGcm(keyBytes: ByteArray, nonceAndCiphertext: ByteArray, aad: ByteArray): ByteArray {
        if (nonceAndCiphertext.size < 28) {
            throw Layer0Error("ERR_CIPHERTEXT_TAMPERED", "Ciphertext too short")
        }
        val nonce = nonceAndCiphertext.copyOfRange(0, 12)
        val body = nonceAndCiphertext.copyOfRange(12, nonceAndCiphertext.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(body)
    }

    fun computeMerkleRoot(leafHashes: List<String>): String {
        if (leafHashes.isEmpty()) return CanonicalJson.sha256Tagged("MERKLE_EMPTY_BATCH")
        var level = leafHashes
        while (level.size > 1) {
            val next = ArrayList<String>((level.size + 1) / 2)
            var i = 0
            while (i < level.size) {
                val left = level[i]
                val right = if (i + 1 < level.size) level[i + 1] else left
                next.add(CanonicalJson.sha256Tagged("NODE:$left|$right"))
                i += 2
            }
            level = next
        }
        return level[0]
    }

    fun computeReadLogEntryHash(
        logId: String,
        entityId: String,
        sealedHourBucket: String,
        actorId: String,
        principalKeyId: String?,
        targetKind: String,
        targetIds: List<String>,
        piiVaultRefs: List<String>,
        accessAction: String,
        reasonCode: String?,
        sessionOrIp: String,
        accessedAtEpochMicros: Long,
    ): String {
        return CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                mapOf(
                    "log_id" to logId,
                    "entity_id" to entityId,
                    "sealed_hour_bucket" to sealedHourBucket,
                    "actor_id" to actorId,
                    "principal_key_id" to principalKeyId,
                    "target_kind" to targetKind,
                    "target_ids" to targetIds,
                    "pii_vault_refs" to piiVaultRefs,
                    "access_action" to accessAction,
                    "reason_code" to (reasonCode ?: ""),
                    "session_or_ip" to sessionOrIp,
                    "accessed_at_epoch_us" to accessedAtEpochMicros,
                ),
            ),
        )
    }

    private fun toEpochMicros(ts: Instant): Long = ts.epochSecond * 1_000_000L + (ts.nano / 1_000L)

    fun upsertPersonPii(
        conn: Connection,
        entityId: EntityId,
        subjectKind: String,
        fullName: String,
        govIdNumber: String? = null,
        email: String? = null,
        phone: String? = null,
        personalBankAcct: String? = null,
        piiTokenId: String = "pii_${UUID.randomUUID().toString().replace("-", "").take(16)}",
    ): String {
        val sql = """
            INSERT INTO pii_vault.person_pii
              (pii_token_id, entity_id, subject_kind, full_name, gov_id_number, email, phone, personal_bank_acct)
            VALUES (?,?,?,?,?,?,?,?)
            ON CONFLICT (pii_token_id) DO NOTHING
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, piiTokenId)
            ps.setString(2, entityId.value)
            ps.setString(3, subjectKind)
            ps.setString(4, CanonicalJson.normalizeNfc(fullName))
            ps.setString(5, govIdNumber)
            ps.setString(6, email)
            ps.setString(7, phone)
            ps.setString(8, personalBankAcct)
            ps.executeUpdate()
        }
        return piiTokenId
    }

    private fun insertKeyAndDek(
        conn: Connection,
        entityId: EntityId,
        keyTokenId: String,
        keyKind: String,
        targetId: UUID?,
        slotName: String?,
        keyBytes: ByteArray,
    ) {
        conn.prepareStatement(
            "INSERT INTO pii_vault.key_ownership (entity_id, key_token_id, key_kind) VALUES (?,?,?)",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, keyTokenId)
            ps.setString(3, keyKind)
            ps.executeUpdate()
        }
        conn.prepareStatement(
            """
            INSERT INTO pii_vault.dek (key_token_id, entity_id, key_kind, target_id, slot_name, key_material_b64)
            VALUES (?,?,?,?,?,?)
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, keyTokenId)
            ps.setString(2, entityId.value)
            ps.setString(3, keyKind)
            if (targetId != null) ps.setObject(4, targetId) else ps.setNull(4, java.sql.Types.OTHER)
            if (slotName != null) ps.setString(5, slotName) else ps.setNull(5, java.sql.Types.VARCHAR)
            ps.setString(6, Base64.getEncoder().encodeToString(keyBytes))
            ps.executeUpdate()
        }
    }

    fun registerBlobKey(conn: Connection, entityId: EntityId, evidenceId: UUID? = null): Pair<String, ByteArray> {
        val keyBytes = generateAes256Key()
        val keyTok = "bkey_${UUID.randomUUID().toString().replace("-", "").take(16)}"
        insertKeyAndDek(conn, entityId, keyTok, "BLOB_KEY", evidenceId, null, keyBytes)
        return keyTok to keyBytes
    }

    fun sealTextSlot(
        conn: Connection,
        entityId: EntityId,
        targetId: UUID,
        slotName: String,
        plaintext: String,
        piiSubjectTokens: List<String> = emptyList(),
    ): SealedEnvelope {
        val norm = CanonicalJson.normalizeNfc(plaintext)
        val ptBytes = norm.toByteArray(StandardCharsets.UTF_8)
        val keyBytes = generateAes256Key()
        val keyTok = "fkey_${UUID.randomUUID().toString().replace("-", "").take(16)}"
        val aadCtx = "${entityId.value}:$targetId:$slotName"
        val ctBytes = encryptAesGcm(keyBytes, ptBytes, aadCtx.toByteArray(StandardCharsets.UTF_8))

        insertKeyAndDek(conn, entityId, keyTok, "FIELD_KEY", targetId, slotName, keyBytes)

        return SealedEnvelope(
            slot = slotName,
            keyTokenId = keyTok,
            alg = "AES-256-GCM",
            aadCtx = aadCtx,
            ciphertextB64 = Base64.getEncoder().encodeToString(ctBytes),
            plaintextSha256 = CanonicalJson.sha256Tagged(ptBytes),
            ciphertextSha256 = CanonicalJson.sha256Tagged(ctBytes),
            piiSubjectTokens = piiSubjectTokens,
        )
    }

    /**
     * Lock-free append-only PII read-access audit log (Spec 4A v5.2 Upgrade #1).
     */
    fun recordReadAccess(
        conn: Connection,
        entityId: EntityId,
        actor: ActorRef,
        targetKind: String,
        targetIds: List<String>,
        piiVaultRefs: List<String>,
        accessAction: String,
        reasonCode: String = "OPERATIONAL_VIEW",
        sessionOrIp: String = "room1_proxy",
        nowUtc: Instant = Instant.now(),
    ): UUID {
        val logId = UUID.randomUUID()
        val ts = Instant.ofEpochSecond(nowUtc.epochSecond, (nowUtc.nano / 1_000) * 1_000L)
        val hourBucket = HOUR_BUCKET_FMT.format(ts)
        val entrySha = computeReadLogEntryHash(
            logId = logId.toString(),
            entityId = entityId.value,
            sealedHourBucket = hourBucket,
            actorId = actor.actorId,
            principalKeyId = actor.principalKeyId,
            targetKind = targetKind,
            targetIds = targetIds,
            piiVaultRefs = piiVaultRefs,
            accessAction = accessAction,
            reasonCode = reasonCode,
            sessionOrIp = sessionOrIp,
            accessedAtEpochMicros = toEpochMicros(ts),
        )
        val sql = """
            INSERT INTO pii_vault.read_access_log
              (log_id, entity_id, sealed_hour_bucket, actor_ref_json, principal_key_id, target_kind,
               target_ids, pii_vault_refs, access_action, reason_code, session_or_ip, accessed_at_utc, entry_sha256)
            VALUES (?,?,?,?::jsonb,?,?,?,?,?,?,?,?,?)
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setObject(1, logId)
            ps.setString(2, entityId.value)
            ps.setString(3, hourBucket)
            ps.setString(4, CanonicalJson.serialize(actor.toCanonicalMap()))
            ps.setString(5, actor.principalKeyId)
            ps.setString(6, targetKind)
            ps.setArray(7, conn.createArrayOf("text", targetIds.toTypedArray()))
            ps.setArray(8, conn.createArrayOf("text", piiVaultRefs.toTypedArray()))
            ps.setString(9, accessAction)
            ps.setString(10, reasonCode)
            ps.setString(11, sessionOrIp)
            ps.setTimestamp(12, Timestamp.from(ts))
            ps.setString(13, entrySha)
            ps.executeUpdate()
        }
        return logId
    }

    fun decryptTextSlot(
        conn: Connection,
        entityId: EntityId,
        envelope: SealedEnvelope,
        actor: ActorRef,
        reasonCode: String = "OPERATIONAL_VIEW",
        nowUtc: Instant = Instant.now(),
    ): String {
        val sql = """
            SELECT key_material_b64, vault_state
            FROM pii_vault.dek
            WHERE entity_id = ? AND key_kind = 'FIELD_KEY' AND key_token_id = ?
        """.trimIndent()
        var keyB64: String? = null
        var vaultState: String? = null
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, envelope.keyTokenId)
            ps.executeQuery().use { rs ->
                if (rs.next()) {
                    keyB64 = rs.getString("key_material_b64")
                    vaultState = rs.getString("vault_state")
                }
            }
        }
        if (keyB64 == null) {
            throw Layer0Error("ERR_FIELD_KEY_SHREDDED", "Field key ${envelope.keyTokenId} shredded or unavailable")
        }
        if (vaultState == "SEPARATED_STORAGE") {
            throw Layer0Error("ERR_FIELD_KEY_SEPARATED", "Field key ${envelope.keyTokenId} in separated storage")
        }
        if (!envelope.aadCtx.startsWith("${entityId.value}:")) {
            throw Layer0Error("ERR_CROSS_TENANT_KEY_DENIED", "Envelope AAD entity prefix mismatch")
        }
        val ctBytes = Base64.getDecoder().decode(envelope.ciphertextB64)
        if (CanonicalJson.sha256Tagged(ctBytes) != envelope.ciphertextSha256) {
            throw Layer0Error("ERR_CIPHERTEXT_TAMPERED", "Ciphertext digest mismatch on ${envelope.keyTokenId}")
        }
        val keyBytes = Base64.getDecoder().decode(keyB64)
        val ptBytes = decryptAesGcm(keyBytes, ctBytes, envelope.aadCtx.toByteArray(StandardCharsets.UTF_8))
        recordReadAccess(
            conn = conn,
            entityId = entityId,
            actor = actor,
            targetKind = "FIELD_ENVELOPE",
            targetIds = listOf(envelope.aadCtx),
            piiVaultRefs = envelope.piiSubjectTokens,
            accessAction = "DECRYPT",
            reasonCode = reasonCode,
            nowUtc = nowUtc,
        )
        return String(ptBytes, StandardCharsets.UTF_8)
    }

    fun placeLegalHold(
        conn: Connection,
        entityId: EntityId,
        targetKind: String,
        targetId: String,
        reasonCode: String,
    ): UUID {
        val holdId = UUID.randomUUID()
        conn.prepareStatement(
            "INSERT INTO pii_vault.legal_hold (hold_id, entity_id, target_kind, target_id, reason_code) VALUES (?,?,?,?,?)",
        ).use { ps ->
            ps.setObject(1, holdId)
            ps.setString(2, entityId.value)
            ps.setString(3, targetKind)
            ps.setString(4, targetId)
            ps.setString(5, reasonCode)
            ps.executeUpdate()
        }
        return holdId
    }

    fun releaseLegalHold(conn: Connection, holdId: UUID) {
        conn.prepareStatement("UPDATE pii_vault.legal_hold SET active = FALSE WHERE hold_id = ?").use { ps ->
            ps.setObject(1, holdId)
            ps.executeUpdate()
        }
    }

    fun assertNoLegalHold(conn: Connection, entityId: EntityId, targetKind: String, targetId: String) {
        val sql = """
            SELECT hold_id, reason_code FROM pii_vault.legal_hold
            WHERE entity_id = ? AND active = TRUE
              AND ((target_kind = 'ENTITY' AND target_id = ?) OR (target_kind = ? AND target_id = ?))
            LIMIT 1
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, entityId.value)
            ps.setString(3, targetKind)
            ps.setString(4, targetId)
            ps.executeQuery().use { rs ->
                if (rs.next()) {
                    throw Layer0Error(
                        "ERR_LEGAL_HOLD_ACTIVE",
                        "Active legal hold ${rs.getString("hold_id")}: ${rs.getString("reason_code")}",
                    )
                }
            }
        }
    }

    fun scrubStagedFieldKeysInTx(conn: Connection, entityId: EntityId, proposalId: UUID): Int {
        conn.prepareStatement(
            "DELETE FROM pii_vault.dek WHERE entity_id = ? AND key_kind = 'FIELD_KEY' AND target_id = ?",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setObject(2, proposalId)
            return ps.executeUpdate()
        }
    }

    fun rebindStagedFieldKeysInTx(conn: Connection, entityId: EntityId, proposalId: UUID, eventId: UUID): Int {
        conn.prepareStatement(
            "UPDATE pii_vault.dek SET target_id = ? WHERE entity_id = ? AND key_kind = 'FIELD_KEY' AND target_id = ?",
        ).use { ps ->
            ps.setObject(1, eventId)
            ps.setString(2, entityId.value)
            ps.setObject(3, proposalId)
            return ps.executeUpdate()
        }
    }

    private fun updateKeySmtAndIssueCert(
        conn: Connection,
        entityId: EntityId,
        targetKind: String,
        tokenId: String,
        legalBasis: String,
        deletedByActor: String,
        authorityActId: UUID,
        withSmtProof: Boolean,
    ): UUID {
        var proofJson: String? = null
        if (withSmtProof) {
            val activeTokens = mutableListOf<String>()
            conn.prepareStatement("SELECT key_token_id FROM pii_vault.dek WHERE entity_id = ?").use { ps ->
                ps.setString(1, entityId.value)
                ps.executeQuery().use { rs ->
                    while (rs.next()) activeTokens.add(rs.getString(1))
                }
            }
            val smt = SparseMerkleTree256(activeTokens)
            val proof = smt.proveNonInclusion(tokenId)
            proofJson = CanonicalJson.serialize(proof.toCanonicalMap())
            conn.prepareStatement(
                "UPDATE t3.entity_chain_head SET key_state_smt_root_sha256 = ? WHERE entity_id = ? AND chain_id = 'default'",
            ).use { ps ->
                ps.setString(1, smt.rootSha256)
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
        }
        val certId = UUID.randomUUID()
        conn.prepareStatement(
            """
            INSERT INTO pii_vault.deletion_certificate
              (cert_id, entity_id, target_kind, token_id, legal_basis, deleted_by_actor, smt_proof_json, authority_act_id)
            VALUES (?,?,?,?,?,?,?::jsonb,?)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, certId)
            ps.setString(2, entityId.value)
            ps.setString(3, targetKind)
            ps.setString(4, tokenId)
            ps.setString(5, legalBasis)
            ps.setString(6, deletedByActor)
            if (proofJson != null) ps.setString(7, proofJson) else ps.setNull(7, java.sql.Types.OTHER)
            ps.setObject(8, authorityActId)
            ps.executeUpdate()
        }
        return certId
    }

    fun shredFieldKeyInTx(
        conn: Connection,
        entityId: EntityId,
        eventId: UUID,
        slotName: String,
        legalBasis: String,
        deletedByActor: String,
        authorityActId: UUID,
    ): Pair<UUID, String> {
        assertNoLegalHold(conn, entityId, "EVENT", eventId.toString())
        var keyTok: String? = null
        conn.prepareStatement(
            "SELECT key_token_id FROM pii_vault.dek WHERE entity_id = ? AND key_kind = 'FIELD_KEY' AND target_id = ? AND slot_name = ?",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setObject(2, eventId)
            ps.setString(3, slotName)
            ps.executeQuery().use { rs ->
                if (rs.next()) keyTok = rs.getString("key_token_id")
            }
        }
        val tok = keyTok ?: throw Layer0Error("ERR_FIELD_KEY_NOT_FOUND", "No active field key for $eventId/$slotName")
        conn.prepareStatement(
            "DELETE FROM pii_vault.dek WHERE entity_id = ? AND key_kind = 'FIELD_KEY' AND key_token_id = ?",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, tok)
            ps.executeUpdate()
        }
        val certId = updateKeySmtAndIssueCert(
            conn, entityId, "FIELD_KEY", tok, legalBasis, deletedByActor, authorityActId, withSmtProof = true,
        )
        return certId to tok
    }

    fun shredBlobKeyInTx(
        conn: Connection,
        entityId: EntityId,
        keyTokenId: String,
        legalBasis: String,
        deletedByActor: String,
        authorityActId: UUID,
    ): UUID {
        assertNoLegalHold(conn, entityId, "EVIDENCE", keyTokenId)
        val deleted = conn.prepareStatement(
            "DELETE FROM pii_vault.dek WHERE entity_id = ? AND key_kind = 'BLOB_KEY' AND key_token_id = ?",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, keyTokenId)
            ps.executeUpdate()
        }
        if (deleted != 1) {
            throw Layer0Error("ERR_BLOB_KEY_NOT_FOUND", "No active blob key $keyTokenId")
        }
        return updateKeySmtAndIssueCert(
            conn, entityId, "BLOB_KEY", keyTokenId, legalBasis, deletedByActor, authorityActId, withSmtProof = true,
        )
    }

    fun erasePersonPiiInTx(
        conn: Connection,
        entityId: EntityId,
        piiTokenId: String,
        legalBasis: String,
        deletedByActor: String,
        authorityActId: UUID,
    ): UUID {
        assertNoLegalHold(conn, entityId, "PERSON_PII", piiTokenId)
        val deleted = conn.prepareStatement(
            "DELETE FROM pii_vault.person_pii WHERE entity_id = ? AND pii_token_id = ?",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, piiTokenId)
            ps.executeUpdate()
        }
        if (deleted != 1) {
            throw Layer0Error("ERR_PERSON_PII_NOT_FOUND", "No active person_pii row for $piiTokenId")
        }
        return updateKeySmtAndIssueCert(
            conn, entityId, "PERSON_PII", piiTokenId, legalBasis, deletedByActor, authorityActId, withSmtProof = false,
        )
    }

    fun computeHourBatchMerkle(conn: Connection, entityId: EntityId, hourBucket: String): HourBatchMerkleResult {
        val sql = """
            SELECT log_id, entity_id, sealed_hour_bucket, actor_ref_json->>'actor_id' AS actor_id,
                   principal_key_id, target_kind, target_ids, pii_vault_refs,
                   access_action, reason_code, session_or_ip, accessed_at_utc, entry_sha256
            FROM pii_vault.read_access_log
            WHERE entity_id = ? AND sealed_hour_bucket = ?
            ORDER BY accessed_at_utc ASC, log_id ASC
        """.trimIndent()
        val leafHashes = mutableListOf<String>()
        var tampered = 0
        var minTs: Instant? = null
        var maxTs: Instant? = null
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, hourBucket)
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    val ts = rs.getTimestamp("accessed_at_utc").toInstant()
                    if (minTs == null) minTs = ts
                    maxTs = ts
                    @Suppress("UNCHECKED_CAST")
                    val tIds = (rs.getArray("target_ids").array as Array<String>).toList()
                    @Suppress("UNCHECKED_CAST")
                    val pRefs = (rs.getArray("pii_vault_refs").array as Array<String>).toList()
                    val recomp = computeReadLogEntryHash(
                        logId = rs.getObject("log_id").toString(),
                        entityId = rs.getString("entity_id"),
                        sealedHourBucket = rs.getString("sealed_hour_bucket"),
                        actorId = rs.getString("actor_id"),
                        principalKeyId = rs.getString("principal_key_id"),
                        targetKind = rs.getString("target_kind"),
                        targetIds = tIds,
                        piiVaultRefs = pRefs,
                        accessAction = rs.getString("access_action"),
                        reasonCode = rs.getString("reason_code"),
                        sessionOrIp = rs.getString("session_or_ip"),
                        accessedAtEpochMicros = toEpochMicros(ts),
                    )
                    if (recomp != rs.getString("entry_sha256")) tampered++
                    leafHashes.add(recomp)
                }
            }
        }
        return HourBatchMerkleResult(
            hourBucket = hourBucket,
            logCount = leafHashes.size,
            merkleRootSha256 = computeMerkleRoot(leafHashes),
            tamperedRows = tampered,
            minTsUtc = minTs?.toString(),
            maxTsUtc = maxTs?.toString(),
        )
    }
}
