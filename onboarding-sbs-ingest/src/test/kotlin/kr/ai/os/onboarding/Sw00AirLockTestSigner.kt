package kr.ai.os.onboarding

import kr.ai.os.core.CanonicalJson
import java.nio.charset.StandardCharsets
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Test-only air-lock artifact signer (`G2-B01`).
 * Lives strictly under `src/test` so production `src/main` bytecode exposes ZERO test signing helpers
 * and ZERO default verifier keys.
 */
object Sw00AirLockTestSigner {
    val TEST_AIRLOCK_VERIFIER_KEY: ByteArray =
        "test-only-sw00-airlock-verifier-key-32b!".toByteArray(StandardCharsets.UTF_8).copyOf(32)

    fun sealArtifactWithTestVerifierKey(
        artifact: Sw00ScrubbedArtifact,
        verifierKey: ByteArray = TEST_AIRLOCK_VERIFIER_KEY,
    ): Sw00ScrubbedArtifact {
        val c = artifact.certificate
        val cleanName = CanonicalJson.normalizeNfc(artifact.fileName.trim())
        val outputSha = CanonicalJson.sha256Tagged(artifact.scrubbedBytes)
        val fpKey = hmacHexFullBytes(
            verifierKey,
            "AIRLOCK_FP_KEY_V2|${c.entityId.value}|${c.scanId}|${c.certId}",
        )
        val fpCanonical = CanonicalJson.serialize(
            linkedMapOf(
                "cert_id" to c.certId.toString(),
                "fingerprints" to c.harvestedLeakFingerprints.sorted(),
            ),
        )
        val fpSeal = "hmac-sha256:${hmacHexFullBytes(fpKey.toByteArray(StandardCharsets.UTF_8), "FP_SEAL_V2|$fpCanonical")}"
        val certSha = Sw00LocalPiiScrubber.computeCertificateSha256(
            certId = c.certId,
            entityId = c.entityId,
            scanId = c.scanId,
            inputFormat = c.inputFormat,
            erpProfile = c.erpProfile,
            inputSha256 = c.inputSha256,
            scrubbedOutputSha256 = outputSha,
            redactionCountsByKind = c.redactionCountsByKind,
            totalRedactions = c.totalRedactions,
            residualLeakCount = c.residualLeakCount,
            pipaBasis = c.pipaBasis,
            issuedAtUtc = c.issuedAtUtc,
            discoveredProfileId = c.discoveredProfileId,
            leakFingerprintsSealSha256 = fpSeal,
        )
        val authKey = hmacRawBytes(verifierKey, "SW00_CERT_AUTH_V2|${c.entityId.value}")
        val macPayload = CanonicalJson.serialize(
            linkedMapOf(
                "cert_id" to c.certId.toString(),
                "entity_id" to c.entityId.value,
                "scan_id" to c.scanId.toString(),
                "input_format" to c.inputFormat.name,
                "erp_profile" to c.erpProfile.name,
                "discovered_profile_id" to c.discoveredProfileId,
                "sanitized_file_name" to cleanName,
                "detected_encoding" to artifact.detectedEncoding,
                "nul_bytes_stripped" to artifact.nulBytesStripped,
                "input_sha256" to c.inputSha256,
                "scrubbed_output_sha256" to outputSha,
                "redaction_counts" to c.redactionCountsByKind.toSortedMap(),
                "total_redactions" to c.totalRedactions,
                "residual_leak_count" to c.residualLeakCount,
                "pipa_basis" to c.pipaBasis,
                "issued_at_utc" to c.issuedAtUtc.toString(),
                "certificate_sha256" to certSha,
                "leak_fingerprints_seal_sha256" to fpSeal,
            ),
        )
        val mac = "hmac-sha256:${hmacHexFullBytes(authKey, macPayload)}"
        return artifact.copy(
            fileName = cleanName,
            certificate = c.copy(
                scrubbedOutputSha256 = outputSha,
                leakFingerprintKey = null,
                leakFingerprintsSealSha256 = fpSeal,
                certificateSha256 = certSha,
                verifierAuthMacSha256 = mac,
                sanitizedFileName = cleanName,
            ),
        )
    }

    private fun hmacRawBytes(key: ByteArray, payload: String): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(payload.toByteArray(StandardCharsets.UTF_8))
    }

    private fun hmacHexFullBytes(key: ByteArray, payload: String): String {
        val digest = hmacRawBytes(key, payload)
        val hex = StringBuilder(digest.size * 2)
        for (b in digest) {
            hex.append(String.format("%02x", b))
        }
        return hex.toString()
    }
}
