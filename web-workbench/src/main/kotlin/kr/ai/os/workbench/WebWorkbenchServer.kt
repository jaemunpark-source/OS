package kr.ai.os.workbench

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.onboarding.DisabledBranchId
import kr.ai.os.onboarding.Firm1ShadowScopeConfig
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.IOException
import java.net.InetSocketAddress
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.time.Instant
import java.util.Base64
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Server-side authenticated workbench session bound to an active verified human [ActorRef],
 * an opaque per-session CSRF token (`BL-03`), and a non-secret one-way [sessionBindingId] (`PR28-R2-M02`)
 * so raw session credentials NEVER appear in HTML DOM, challenge JSON, or signing payloads.
 */
data class WorkbenchSession(
    val sessionId: String,
    val actor: ActorRef,
    val entityId: EntityId,
    val csrfToken: String,
    val expiresAtUtc: Instant,
    val sessionBindingId: String = deriveSessionBindingId(sessionId),
) {
    init {
        require(sessionBindingId.isNotBlank() && sessionBindingId != sessionId && !sessionBindingId.contains(sessionId)) {
            "sessionBindingId must be a non-secret identifier distinct from raw sessionId"
        }
    }

    companion object {
        fun deriveSessionBindingId(rawSessionId: String): String =
            "sbid:" + CanonicalJson.sha256Tagged("wb_session_binding_v1:$rawSessionId").removePrefix("sha256:")
    }
}

class WorkbenchSessionRegistry(
    private val clock: () -> Instant = { Instant.now() },
) {
    private val sessionsByToken = ConcurrentHashMap<String, WorkbenchSession>()
    private val rng = SecureRandom()

    fun issueSession(
        actor: ActorRef,
        entityId: EntityId,
        ttlSeconds: Long = 3_600L,
    ): WorkbenchSession {
        val sessionId = randomHexToken(32)
        val csrfToken = randomHexToken(32)
        val session = WorkbenchSession(
            sessionId = sessionId,
            actor = actor,
            entityId = entityId,
            csrfToken = csrfToken,
            expiresAtUtc = clock().plusSeconds(ttlSeconds),
            sessionBindingId = WorkbenchSession.deriveSessionBindingId(sessionId),
        )
        sessionsByToken[sessionId] = session
        return session
    }

    fun resolveActive(token: String?): WorkbenchSession? {
        if (token.isNullOrBlank()) return null
        val session = sessionsByToken[token] ?: return null
        if (!session.expiresAtUtc.isAfter(clock())) {
            sessionsByToken.remove(token, session)
            return null
        }
        return session
    }

    fun revoke(sessionId: String) {
        sessionsByToken.remove(sessionId)
    }

    private fun randomHexToken(numBytes: Int): String {
        val bytes = ByteArray(numBytes)
        rng.nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }
}

/**
 * Short-lived, single-use server step-up 2FA challenge issued before `POST /cases/{id}/step-up`
 * (`PR28-B03`, `PR28-M06`, `PR28-R2-M02`, `PR28-R2-M03`). Cryptographically binds `(challengeNonce, expiresAtUtc)`
 * and non-secret [sessionBindingId] plus the exact target [decision] into the signed hardware assertion.
 */
data class StepUpChallenge(
    val challengeNonce: String,
    val sessionBindingId: String,
    val caseId: UUID,
    val diffSha256: String,
    val diffRevision: Int,
    val decision: ReviewerDecisionKind,
    val canonicalMessagePreview: String,
    val expiresAtUtc: Instant,
)

/**
 * Short-lived, single-use, cryptographically bound step-up 2FA grant token issued by `POST /cases/{id}/step-up`
 * (`CG4-WB-B02`, `PR28-B03`, `PR28-R2-M02`). Never reusable across cases, diff revisions, decisions, sessions, or actors.
 */
data class StepUpChallengeToken(
    val token: String,
    val tokenId: String,
    val sessionBindingId: String,
    val caseId: UUID,
    val diffSha256: String,
    val diffRevision: Int,
    val decision: ReviewerDecisionKind,
    val expiresAtUtc: Instant,
)

/**
 * Verified single-use step-up proof emitted exclusively by [WorkbenchStepUpRegistry.verifyAndConsume].
 */
class WorkbenchStepUpProof internal constructor(
    val tokenId: String,
    val sessionBindingId: String,
    val actor: ActorRef,
    val entityId: EntityId,
    val caseId: UUID,
    val diffSha256: String,
    val diffRevision: Int,
    val decision: ReviewerDecisionKind,
    val proofSha256: String,
    val consumedAtUtc: Instant,
)

/**
 * Server-side registry for fresh single-use challenge-response hardware 2FA step-up tokens (`CG4-WB-B02`, `PR28-B03`).
 * Every step-up MUST verify an ECDSA P-256 or Ed25519 signature from a registered principal hardware key over
 * a fresh single-use server `(challenge_nonce, challenge_expires_at_epoch_ms)` bound to
 * `(session_binding_id, actor, entity, case, diff_sha256, diff_revision, decision)` — zero silent static-flag self-minting
 * and zero raw session secret exposure (`PR28-R2-M02`).
 */
class WorkbenchStepUpRegistry(
    private val clock: () -> Instant = { Instant.now() },
    private val defaultTtlSeconds: Long = DEFAULT_TTL_SECONDS,
) {
    private val rng = SecureRandom()
    private val hmacKeyBytes = ByteArray(32).also { rng.nextBytes(it) }
    private val challengesByNonce = ConcurrentHashMap<String, StoredChallenge>()
    private val grantsByTokenId = ConcurrentHashMap<String, StepUpGrant>()
    private val registeredPublicKeys = ConcurrentHashMap<String, PublicKey>()

    fun registerPrincipalPublicKey(principalKeyId: String, publicKey: PublicKey) {
        require(principalKeyId.isNotBlank()) { "principalKeyId must not be blank" }
        registeredPublicKeys[principalKeyId] = publicKey
    }

    fun hasRegisteredPublicKey(principalKeyId: String): Boolean =
        registeredPublicKeys.containsKey(principalKeyId)

    fun canonicalAssertionMessage(
        session: WorkbenchSession,
        caseId: UUID,
        diffSha256: String,
        diffRevision: Int,
        decision: ReviewerDecisionKind,
        challengeNonce: String,
        challengeExpiresAtUtc: Instant,
    ): ByteArray = CanonicalJson.serialize(
        linkedMapOf(
            "purpose" to "WORKBENCH_STEPUP_2FA_V1",
            "challenge_nonce" to challengeNonce,
            "challenge_expires_at_epoch_ms" to challengeExpiresAtUtc.toEpochMilli(),
            "session_binding_id" to session.sessionBindingId,
            "actor_id" to session.actor.actorId,
            "seat_id" to session.actor.seatId,
            "person_token_id" to session.actor.personTokenId,
            "principal_key_id" to session.actor.principalKeyId,
            "entity_id" to session.entityId.value,
            "case_id" to caseId.toString(),
            "diff_sha256" to diffSha256,
            "diff_revision" to diffRevision,
            "decision" to decision.name,
        ),
    ).toByteArray(StandardCharsets.UTF_8)

    private data class StoredChallenge(
        val challengeNonce: String,
        val sessionBindingId: String,
        val actor: ActorRef,
        val entityId: EntityId,
        val caseId: UUID,
        val diffSha256: String,
        val diffRevision: Int,
        val decision: ReviewerDecisionKind,
        val expiresAtUtc: Instant,
        val consumed: AtomicBoolean = AtomicBoolean(false),
    )

    private data class StepUpGrant(
        val tokenId: String,
        val macHex: String,
        val sessionBindingId: String,
        val actor: ActorRef,
        val entityId: EntityId,
        val caseId: UUID,
        val diffSha256: String,
        val diffRevision: Int,
        val decision: ReviewerDecisionKind,
        val expiresAtUtc: Instant,
        val consumed: AtomicBoolean = AtomicBoolean(false),
    )

    fun issueChallenge(
        session: WorkbenchSession,
        caseId: UUID,
        diffSha256: String,
        diffRevision: Int,
        decision: ReviewerDecisionKind = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
        ttlSeconds: Long = defaultTtlSeconds,
    ): StepUpChallenge {
        validateReviewerIdentity(session.actor)
        if (!session.actor.hw2faVerified) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_REVIEWER_2FA_REQUIRED",
                "Hardware 2FA verification required before issuing step-up challenge",
                httpStatus = 403,
            )
        }
        if (!SHA256_TAGGED_REGEX.matches(diffSha256) || diffRevision < 1) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                "Step-up challenge requires valid diff_sha256 and diff_revision >= 1",
                httpStatus = 403,
            )
        }
        if (ttlSeconds !in 1L..MAX_TTL_SECONDS) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                "Step-up challenge TTL must be bounded within 1..${MAX_TTL_SECONDS}s",
                httpStatus = 403,
            )
        }
        if (!registeredPublicKeys.containsKey(session.actor.principalKeyId!!)) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                "Registered hardware public key required before issuing step-up 2FA challenge",
                httpStatus = 403,
            )
        }

        val now = clock()
        pruneExpired(now)
        val expiresAt = now.plusSeconds(ttlSeconds)
        val challengeNonce = randomHex(32)
        val stored = StoredChallenge(
            challengeNonce = challengeNonce,
            sessionBindingId = session.sessionBindingId,
            actor = session.actor,
            entityId = session.entityId,
            caseId = caseId,
            diffSha256 = diffSha256,
            diffRevision = diffRevision,
            decision = decision,
            expiresAtUtc = expiresAt,
        )
        challengesByNonce[challengeNonce] = stored
        val preview = String(
            canonicalAssertionMessage(
                session = session,
                caseId = caseId,
                diffSha256 = diffSha256,
                diffRevision = diffRevision,
                decision = decision,
                challengeNonce = challengeNonce,
                challengeExpiresAtUtc = expiresAt,
            ),
            StandardCharsets.UTF_8,
        )
        return StepUpChallenge(
            challengeNonce = challengeNonce,
            sessionBindingId = session.sessionBindingId,
            caseId = caseId,
            diffSha256 = diffSha256,
            diffRevision = diffRevision,
            decision = decision,
            canonicalMessagePreview = preview,
            expiresAtUtc = expiresAt,
        )
    }

    fun issueStepUp(
        session: WorkbenchSession,
        caseId: UUID,
        diffSha256: String,
        diffRevision: Int,
        decision: ReviewerDecisionKind,
        challengeNonce: String?,
        assertionSignatureBase64: String?,
        ttlSeconds: Long = defaultTtlSeconds,
    ): StepUpChallengeToken {
        validateReviewerIdentity(session.actor)
        if (!session.actor.hw2faVerified) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_REVIEWER_2FA_REQUIRED",
                "Hardware 2FA verification required before issuing single-use step-up token",
                httpStatus = 403,
            )
        }
        if (!SHA256_TAGGED_REGEX.matches(diffSha256) || diffRevision < 1) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                "Step-up token requires valid diff_sha256 and diff_revision >= 1",
                httpStatus = 403,
            )
        }
        if (ttlSeconds !in 1L..MAX_TTL_SECONDS) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                "Step-up TTL must be bounded within 1..${MAX_TTL_SECONDS}s",
                httpStatus = 403,
            )
        }
        val registeredPubKey = registeredPublicKeys[session.actor.principalKeyId!!]
            ?: throw WebWorkbenchError(
                "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                "Registered hardware public key required for fresh cryptographic step-up verification",
                httpStatus = 403,
            )
        val cleanNonce = challengeNonce?.trim()?.ifBlank { null }
            ?: throw WebWorkbenchError(
                "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                "Fresh single-use server challenge_nonce required for step-up verification",
                httpStatus = 403,
            )
        val now = clock()
        pruneExpired(now)
        val storedChallenge = challengesByNonce[cleanNonce]
            ?: throw WebWorkbenchError(
                "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                "Unknown, expired, or already consumed step-up challenge_nonce",
                httpStatus = 403,
            )
        if (!storedChallenge.expiresAtUtc.isAfter(now)) {
            challengesByNonce.remove(cleanNonce, storedChallenge)
            throw WebWorkbenchError(
                "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                "Step-up challenge expired",
                httpStatus = 403,
            )
        }
        val challengeMatches = storedChallenge.sessionBindingId == session.sessionBindingId &&
            storedChallenge.actor == session.actor &&
            storedChallenge.entityId == session.entityId &&
            storedChallenge.caseId == caseId &&
            storedChallenge.diffSha256 == diffSha256 &&
            storedChallenge.diffRevision == diffRevision &&
            storedChallenge.decision == decision
        if (!challengeMatches) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                "Step-up challenge binding mismatch against (session, actor, entity, case, diff, decision)",
                httpStatus = 403,
            )
        }
        // PR28-B03 / PR28-m01: Atomically gate single-use challenge consumption BEFORE removing from map
        // so concurrent replay of a captured assertion yields strictly 1 winner and 1 403.
        if (!storedChallenge.consumed.compareAndSet(false, true)) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                "Single-use step-up challenge replay rejected",
                httpStatus = 403,
            )
        }
        challengesByNonce.remove(cleanNonce, storedChallenge)

        verifyHardwareAssertion(
            publicKey = registeredPubKey,
            session = session,
            caseId = caseId,
            diffSha256 = diffSha256,
            diffRevision = diffRevision,
            decision = decision,
            challengeNonce = storedChallenge.challengeNonce,
            challengeExpiresAtUtc = storedChallenge.expiresAtUtc,
            assertionSignatureBase64 = assertionSignatureBase64,
        )

        val expiresAt = now.plusSeconds(ttlSeconds)
        val tokenId = randomHex(16)
        val macHex = computeBindingMacHex(
            tokenId = tokenId,
            sessionBindingId = session.sessionBindingId,
            actor = session.actor,
            entityId = session.entityId,
            caseId = caseId,
            diffSha256 = diffSha256,
            diffRevision = diffRevision,
            decision = decision,
            expiresAtUtc = expiresAt,
        )
        val grant = StepUpGrant(
            tokenId = tokenId,
            macHex = macHex,
            sessionBindingId = session.sessionBindingId,
            actor = session.actor,
            entityId = session.entityId,
            caseId = caseId,
            diffSha256 = diffSha256,
            diffRevision = diffRevision,
            decision = decision,
            expiresAtUtc = expiresAt,
        )
        grantsByTokenId[tokenId] = grant
        return StepUpChallengeToken(
            token = "$tokenId.$macHex",
            tokenId = tokenId,
            sessionBindingId = session.sessionBindingId,
            caseId = caseId,
            diffSha256 = diffSha256,
            diffRevision = diffRevision,
            decision = decision,
            expiresAtUtc = expiresAt,
        )
    }

    fun verifyAndConsume(
        rawToken: String?,
        session: WorkbenchSession,
        caseId: UUID,
        diffSha256: String,
        diffRevision: Int,
        decision: ReviewerDecisionKind,
    ): WorkbenchStepUpProof {
        if (rawToken.isNullOrBlank()) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                "Fresh single-use step-up 2FA token required for /review signing",
                httpStatus = 403,
            )
        }
        val parts = rawToken.trim().split('.')
        if (parts.size != 2 || parts[0].isBlank() || parts[1].isBlank()) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                "Malformed single-use step-up 2FA token",
                httpStatus = 403,
            )
        }
        val tokenId = parts[0]
        val providedMac = parts[1]
        val now = clock()
        val grant = grantsByTokenId[tokenId]
            ?: throw WebWorkbenchError(
                "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                "Unknown or already consumed single-use step-up 2FA token",
                httpStatus = 403,
            )

        if (!grant.expiresAtUtc.isAfter(now)) {
            grantsByTokenId.remove(tokenId, grant)
            throw WebWorkbenchError(
                "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                "Single-use step-up 2FA token expired",
                httpStatus = 403,
            )
        }

        val expectedMac = computeBindingMacHex(
            tokenId = tokenId,
            sessionBindingId = session.sessionBindingId,
            actor = session.actor,
            entityId = session.entityId,
            caseId = caseId,
            diffSha256 = diffSha256,
            diffRevision = diffRevision,
            decision = decision,
            expiresAtUtc = grant.expiresAtUtc,
        )
        val macMatchesStored = MessageDigest.isEqual(
            expectedMac.toByteArray(StandardCharsets.UTF_8),
            grant.macHex.toByteArray(StandardCharsets.UTF_8),
        )
        val macMatchesProvided = MessageDigest.isEqual(
            expectedMac.toByteArray(StandardCharsets.UTF_8),
            providedMac.toByteArray(StandardCharsets.UTF_8),
        )
        val fieldsMatch = grant.sessionBindingId == session.sessionBindingId &&
            grant.actor == session.actor &&
            grant.entityId == session.entityId &&
            grant.caseId == caseId &&
            grant.diffSha256 == diffSha256 &&
            grant.diffRevision == diffRevision &&
            grant.decision == decision

        if (!macMatchesStored || !macMatchesProvided || !fieldsMatch) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                "Step-up 2FA token binding mismatch against (session, actor, entity, case, diff, decision)",
                httpStatus = 403,
            )
        }

        // PR28-m01: Atomically gate on compareAndSet BEFORE map removal so concurrent submission of the
        // same valid token yields strictly 1 winner and 1 403.
        if (!grant.consumed.compareAndSet(false, true)) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                "Single-use step-up 2FA token replay rejected",
                httpStatus = 403,
            )
        }
        grantsByTokenId.remove(tokenId, grant)

        return WorkbenchStepUpProof(
            tokenId = tokenId,
            sessionBindingId = session.sessionBindingId,
            actor = session.actor,
            entityId = session.entityId,
            caseId = caseId,
            diffSha256 = diffSha256,
            diffRevision = diffRevision,
            decision = decision,
            proofSha256 = CanonicalJson.sha256Tagged("$tokenId:$expectedMac"),
            consumedAtUtc = now,
        )
    }

    fun revokeForSession(sessionIdOrBindingId: String) {
        val derivedBindingId = WorkbenchSession.deriveSessionBindingId(sessionIdOrBindingId)
        grantsByTokenId.entries.removeIf {
            it.value.sessionBindingId == derivedBindingId || it.value.sessionBindingId == sessionIdOrBindingId
        }
        challengesByNonce.entries.removeIf {
            it.value.sessionBindingId == derivedBindingId || it.value.sessionBindingId == sessionIdOrBindingId
        }
    }

    private fun pruneExpired(now: Instant) {
        grantsByTokenId.entries.removeIf { !it.value.expiresAtUtc.isAfter(now) }
        challengesByNonce.entries.removeIf { !it.value.expiresAtUtc.isAfter(now) }
    }

    private fun verifyHardwareAssertion(
        publicKey: PublicKey,
        session: WorkbenchSession,
        caseId: UUID,
        diffSha256: String,
        diffRevision: Int,
        decision: ReviewerDecisionKind,
        challengeNonce: String,
        challengeExpiresAtUtc: Instant,
        assertionSignatureBase64: String?,
    ) {
        if (assertionSignatureBase64.isNullOrBlank()) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                "Registered hardware key requires cryptographic step_up_assertion signature",
                httpStatus = 403,
            )
        }
        val sigBytes = runCatching { Base64.getDecoder().decode(assertionSignatureBase64.trim()) }.getOrElse {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                "Malformed base64 step_up_assertion signature",
                httpStatus = 403,
            )
        }
        val alg = when (publicKey.algorithm.uppercase()) {
            "EC" -> "SHA256withECDSA"
            "EDDSA", "ED25519" -> "Ed25519"
            else -> throw WebWorkbenchError(
                "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                "Unsupported hardware key algorithm",
                httpStatus = 403,
            )
        }
        val msg = canonicalAssertionMessage(
            session = session,
            caseId = caseId,
            diffSha256 = diffSha256,
            diffRevision = diffRevision,
            decision = decision,
            challengeNonce = challengeNonce,
            challengeExpiresAtUtc = challengeExpiresAtUtc,
        )
        val verified = runCatching {
            val sig = Signature.getInstance(alg)
            sig.initVerify(publicKey)
            sig.update(msg)
            sig.verify(sigBytes)
        }.getOrElse {
            false
        }
        if (!verified) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                "Hardware key step_up_assertion signature verification failed",
                httpStatus = 403,
            )
        }
    }

    private fun validateReviewerIdentity(actor: ActorRef) {
        if (actor.actorKind != ActorKind.HUMAN ||
            actor.seatId.isNullOrBlank() ||
            actor.personTokenId.isNullOrBlank() ||
            actor.principalKeyId.isNullOrBlank() ||
            actor.seatId!!.uppercase().startsWith("AI_") ||
            actor.seatId!!.uppercase().startsWith("AGENT_")
        ) {
            throw WebWorkbenchError(
                "ERR_AGENT_NO_JEONGYEOL",
                "Authenticated human active seat with personTokenId and principalKeyId required",
                httpStatus = 403,
            )
        }
    }

    private fun computeBindingMacHex(
        tokenId: String,
        sessionBindingId: String,
        actor: ActorRef,
        entityId: EntityId,
        caseId: UUID,
        diffSha256: String,
        diffRevision: Int,
        decision: ReviewerDecisionKind,
        expiresAtUtc: Instant,
    ): String {
        val canonicalBinding = CanonicalJson.serialize(
            linkedMapOf(
                "token_id" to tokenId,
                "session_binding_id" to sessionBindingId,
                "actor_id" to actor.actorId,
                "seat_id" to actor.seatId,
                "person_token_id" to actor.personTokenId,
                "principal_key_id" to actor.principalKeyId,
                "entity_id" to entityId.value,
                "case_id" to caseId.toString(),
                "diff_sha256" to diffSha256,
                "diff_revision" to diffRevision,
                "decision" to decision.name,
                "expires_at_epoch_ms" to expiresAtUtc.toEpochMilli(),
            ),
        )
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(hmacKeyBytes, "HmacSHA256"))
        return mac.doFinal(canonicalBinding.toByteArray(StandardCharsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
    }

    private fun randomHex(numBytes: Int): String {
        val bytes = ByteArray(numBytes)
        rng.nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    companion object {
        const val DEFAULT_TTL_SECONDS: Long = 120L
        const val MAX_TTL_SECONDS: Long = 300L
        private val SHA256_TAGGED_REGEX = Regex("^sha256:[0-9a-f]{64}$")
    }
}

/**
 * Thin Week-1 HTTP Workbench server built strictly on JDK built-in `com.sun.net.httpserver.HttpServer`
 * (zero external HTTP server POM dependencies, zero `.js`/`.ts`/`.py` assets).
 * Enforces mandatory session/bearer authentication, strict same-origin `Origin`/`Sec-Fetch-Site` validation,
 * constant-time per-session CSRF token verification, fresh single-use step-up 2FA binding on `/review`,
 * and bounded body-read timeouts on all mutating endpoints.
 */
class WebWorkbenchServer(
    private val service: WebWorkbenchService,
    private val sessionRegistry: WorkbenchSessionRegistry,
    port: Int = 0,
    private val maxUploadBodyBytes: Long = MAX_UPLOAD_BODY_BYTES,
    private val maxFormBodyBytes: Long = MAX_FORM_BODY_BYTES,
    val stepUpRegistry: WorkbenchStepUpRegistry = WorkbenchStepUpRegistry(),
    private val bodyReadTimeoutMs: Long = DEFAULT_BODY_READ_TIMEOUT_MS,
) : Closeable {
    private val server: HttpServer = run {
        configureTransportTimeouts()
        HttpServer.create(InetSocketAddress("127.0.0.1", port), 0)
    }
    private val workerIdx = AtomicInteger(0)
    private val executor = Executors.newFixedThreadPool(8) { r ->
        Thread(r, "wb-http-worker-${workerIdx.incrementAndGet()}").apply { isDaemon = true }
    }
    private val timeoutScheduler: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "wb-read-timeout-watchdog").apply { isDaemon = true }
    }
    private val timeoutCloseCount = AtomicLong(0L)
    private val earlyErrorDrainAbortCount = AtomicLong(0L)
    private val currentRequestBodyConsumed = ThreadLocal<Boolean>()

    init {
        require(bodyReadTimeoutMs > 0L) { "bodyReadTimeoutMs must be > 0 (got $bodyReadTimeoutMs)" }
        server.executor = executor
        server.createContext("/") { ex -> handleSafely(ex, ::routeRequest) }
    }

    fun start(): Int {
        server.start()
        return server.address.port
    }

    fun boundPort(): Int = server.address.port

    fun observedTimeoutCloses(): Long = timeoutCloseCount.get()

    fun observedEarlyErrorDrainAborts(): Long = earlyErrorDrainAbortCount.get()

    override fun close() {
        server.stop(0)
        timeoutScheduler.shutdownNow()
        executor.shutdownNow()
    }

    private fun routeRequest(ex: HttpExchange, auth: AuthenticatedRequest, requestTimedOut: AtomicBoolean) {
        val session = auth.session
        val method = ex.requestMethod.uppercase()
        val path = ex.requestURI.path.trimEnd('/').ifEmpty { "/" }

        if (method != "GET" && method != "HEAD") {
            enforceSameOrigin(ex, viaCookie = auth.viaCookie)
        }

        // Wired server-side fail-closed DISABLED_VERIFIED endpoints (`0` DB rows, `0` model calls).
        if (path.startsWith("/api/disabled/")) {
            if (method != "GET" && method != "HEAD") {
                val form = if (isFormUrlEncoded(ex)) {
                    parseFormUrlEncoded(String(readBoundedBody(ex, maxFormBodyBytes, requestTimedOut), StandardCharsets.UTF_8))
                } else {
                    emptyMap()
                }
                verifyCsrfToken(ex, session, form["_csrf"])
            }
            val branch = when (path) {
                "/api/disabled/ocr-intake" -> DisabledBranchId.BT02_OCR_IMAGE_PDF_INTAKE
                "/api/disabled/fixed-assets" -> DisabledBranchId.BT05_FIXED_ASSETS_20XX_8180
                "/api/disabled/consolidation" -> DisabledBranchId.BT05_MULTI_ENTITY_CONSOLIDATION
                "/api/disabled/tx03b-plant-costing" -> DisabledBranchId.BT05_TX03B_PLANT_STANDARD_COSTING
                "/api/disabled/hr03-payroll" -> DisabledBranchId.BT05_HR03_PAYROLL
                "/api/disabled/staff-ai" -> DisabledBranchId.M4_STAFF_AI_PRE_CUTOVER
                "/api/disabled/lane5a-live-autopost" -> DisabledBranchId.BT01_LANE5A_LIVE_AUTOPOST
                "/api/disabled/daily-double-approval" -> DisabledBranchId.BT03_DAILY_DOUBLE_APPROVAL
                else -> throw WebWorkbenchError("ERR_WORKBENCH_NOT_FOUND", "Unknown disabled workbench route", 404)
            }
            service.refuseDisabledBranch(branch, "route=$path")
        }

        if (method == "GET" && path == "/") {
            val html = WorkbenchHtmlRenderer.renderDashboard(
                scope = service.scopeConfig,
                cases = service.listCases(),
                isolatedScreens = service.listIsolatedCustomerScreens(),
                csrfToken = session.csrfToken,
            )
            sendHtml(ex, 200, html)
            return
        }

        if (method == "POST" && path == "/cases/upload") {
            val formEncoded = isFormUrlEncoded(ex)
            if (!formEncoded) {
                verifyCsrfToken(ex, session, null)
            }
            val bodyBytes = readBoundedBody(ex, maxUploadBodyBytes, requestTimedOut)
            val (entityIdStr, fileName, workflowCode, payloadBytes) = if (formEncoded) {
                val form = parseFormUrlEncoded(String(bodyBytes, StandardCharsets.UTF_8))
                verifyCsrfToken(ex, session, form["_csrf"])
                val eid = form["entity_id"]?.ifBlank { null } ?: service.scopeConfig.allowedEntityId.value
                val fname = form["file_name"]?.ifBlank { null } ?: "upload.csv"
                val wf = form["workflow_code"]?.ifBlank { null } ?: Firm1ShadowScopeConfig.P2P_SHADOW_WORKFLOW_CODE
                val csv = form["csv_payload"].orEmpty().toByteArray(StandardCharsets.UTF_8)
                Quad(eid, fname, wf, csv)
            } else {
                val eid = ex.requestHeaders.getFirst("X-Entity-Id")?.ifBlank { null } ?: service.scopeConfig.allowedEntityId.value
                val fname = ex.requestHeaders.getFirst("X-File-Name")?.ifBlank { null } ?: "upload.csv"
                val wf = ex.requestHeaders.getFirst("X-Workflow-Code")?.ifBlank { null } ?: Firm1ShadowScopeConfig.P2P_SHADOW_WORKFLOW_CODE
                Quad(eid, fname, wf, bodyBytes)
            }

            val created = service.stage1UploadSourceDoc(
                entityId = EntityId(entityIdStr),
                fileName = fileName,
                contentBytes = payloadBytes,
                makerActor = session.actor,
                workflowCode = workflowCode,
            )
            if (wantsJson(ex)) {
                sendJson(
                    ex,
                    201,
                    mapOf(
                        "case_id" to created.caseId.toString(),
                        "stage" to created.stage.name,
                        "source_file_name" to created.sourceFileName,
                    ),
                )
            } else {
                sendRedirect(ex, "/cases/${created.caseId}")
            }
            return
        }

        val caseSegments = path.removePrefix("/").split("/")
        if (caseSegments.size >= 2 && caseSegments[0] == "cases") {
            val caseId = parseUuidOrThrow(caseSegments[1])
            when {
                method == "GET" && caseSegments.size == 2 -> {
                    val view = service.loadCaseOrThrow(caseId)
                    val activeChallenge = maybeIssuePageStepUpChallenge(session, view)
                    sendHtml(
                        ex,
                        200,
                        WorkbenchHtmlRenderer.renderCaseDetail(
                            scope = service.scopeConfig,
                            c = view,
                            csrfToken = session.csrfToken,
                            activeChallenge = activeChallenge,
                        ),
                    )
                    return
                }
                method == "POST" && caseSegments.size == 3 && caseSegments[2] == "draft" -> {
                    val form = parseFormUrlEncoded(String(readBoundedBody(ex, maxFormBodyBytes, requestTimedOut), StandardCharsets.UTF_8))
                    verifyCsrfToken(ex, session, form["_csrf"])
                    val reqLive = form["lane5a_live_autopost"].equals("true", ignoreCase = true)
                    val updated = service.stage2GenerateDraft(
                        caseId = caseId,
                        actor = session.actor,
                        requestLane5aLiveAutoPost = reqLive,
                    )
                    if (wantsJson(ex)) {
                        sendJson(ex, 200, mapOf("case_id" to updated.caseId.toString(), "stage" to updated.stage.name, "lane5a_mode" to updated.lane5aMode))
                    } else {
                        sendRedirect(ex, "/cases/$caseId")
                    }
                    return
                }
                method == "POST" && caseSegments.size == 3 && caseSegments[2] == "diff" -> {
                    val form = parseFormUrlEncoded(String(readBoundedBody(ex, maxUploadBodyBytes, requestTimedOut), StandardCharsets.UTF_8))
                    verifyCsrfToken(ex, session, form["_csrf"])
                    val incCsv = form["incumbent_csv"].orEmpty().toByteArray(StandardCharsets.UTF_8)
                    val updated = service.stage3ComputeIncumbentDiff(
                        caseId = caseId,
                        incumbentErpCsvBytes = incCsv,
                        actor = session.actor,
                    )
                    if (wantsJson(ex)) {
                        sendJson(
                            ex,
                            200,
                            mapOf(
                                "case_id" to updated.caseId.toString(),
                                "stage" to updated.stage.name,
                                "diff_exception_count" to updated.diffExceptionCount,
                                "diff_sha256" to updated.diffSha256,
                                "diff_revision" to updated.diffRevision,
                            ),
                        )
                    } else {
                        sendRedirect(ex, "/cases/$caseId")
                    }
                    return
                }
                method == "POST" && caseSegments.size == 4 && caseSegments[2] == "step-up" && caseSegments[3] == "challenge" -> {
                    val form = parseFormUrlEncoded(String(readBoundedBody(ex, maxFormBodyBytes, requestTimedOut), StandardCharsets.UTF_8))
                    verifyCsrfToken(ex, session, form["_csrf"])
                    requireVerifiedHumanReviewer(session.actor)
                    val rawDec = form["decision"]?.trim()?.ifBlank { null }
                    val decision = if (rawDec == null) {
                        ReviewerDecisionKind.ACCEPT_OS_DRAFT
                    } else {
                        ReviewerDecisionKind.entries.firstOrNull { it.name == rawDec }
                            ?: throw WebWorkbenchError("ERR_WORKBENCH_INVALID_DECISION", "Invalid reviewer decision", 400)
                    }
                    val view = service.loadCaseOrThrow(caseId)
                    if (view.stage != WorkbenchStage.DIFF_READY || view.signedB1Ref != null || view.signedT3Ref != null) {
                        throw WebWorkbenchError("ERR_WORKBENCH_STAGE_ORDER", "Case must be in unsigned DIFF_READY for step-up challenge", 409)
                    }
                    val currentDiffSha = view.diffSha256
                        ?: throw WebWorkbenchError("ERR_WORKBENCH_DIFF_STALE", "Case is missing diff_sha256", 409)
                    val formDiffSha = form["diff_sha256"]?.trim()?.ifBlank { null }
                    val formDiffRev = form["diff_revision"]?.trim()?.ifBlank { null }?.toIntOrNull()
                    if (formDiffSha == null || formDiffRev == null || formDiffSha != currentDiffSha || formDiffRev != view.diffRevision) {
                        throw WebWorkbenchError(
                            "ERR_WORKBENCH_DIFF_STALE",
                            "Step-up challenge diff binding mismatch against current case diff",
                            httpStatus = 409,
                        )
                    }
                    if (view.makerPersonTokenId == session.actor.personTokenId ||
                        view.makerPrincipalKeyId == session.actor.principalKeyId ||
                        view.makerSeatId == session.actor.seatId
                    ) {
                        throw WebWorkbenchError(
                            "ERR_WORKBENCH_MAKER_CHECKER_VIOLATION",
                            "Case maker cannot issue step-up challenge or sign own shadow case",
                            httpStatus = 403,
                        )
                    }
                    val challenge = stepUpRegistry.issueChallenge(
                        session = session,
                        caseId = caseId,
                        diffSha256 = currentDiffSha,
                        diffRevision = view.diffRevision,
                        decision = decision,
                    )
                    if (wantsJson(ex)) {
                        sendJson(
                            ex,
                            200,
                            linkedMapOf(
                                "case_id" to caseId.toString(),
                                "session_binding_id" to challenge.sessionBindingId,
                                "challenge_nonce" to challenge.challengeNonce,
                                "challenge_expires_at_utc" to challenge.expiresAtUtc.toString(),
                                "canonical_message" to challenge.canonicalMessagePreview,
                                "diff_sha256" to challenge.diffSha256,
                                "diff_revision" to challenge.diffRevision,
                                "decision" to challenge.decision.name,
                            ),
                        )
                    } else {
                        sendHtml(
                            ex,
                            200,
                            WorkbenchHtmlRenderer.renderCaseDetail(
                                scope = service.scopeConfig,
                                c = view,
                                csrfToken = session.csrfToken,
                                activeChallenge = challenge,
                            ),
                        )
                    }
                    return
                }
                method == "POST" && caseSegments.size == 3 && caseSegments[2] == "step-up" -> {
                    val form = parseFormUrlEncoded(String(readBoundedBody(ex, maxFormBodyBytes, requestTimedOut), StandardCharsets.UTF_8))
                    verifyCsrfToken(ex, session, form["_csrf"])
                    requireVerifiedHumanReviewer(session.actor)
                    val decStr = form["decision"]?.ifBlank { null } ?: ReviewerDecisionKind.ACCEPT_OS_DRAFT.name
                    val decision = ReviewerDecisionKind.entries.firstOrNull { it.name == decStr }
                        ?: throw WebWorkbenchError("ERR_WORKBENCH_INVALID_DECISION", "Invalid reviewer decision", 400)
                    val view = service.loadCaseOrThrow(caseId)
                    if (view.stage != WorkbenchStage.DIFF_READY || view.signedB1Ref != null || view.signedT3Ref != null) {
                        throw WebWorkbenchError("ERR_WORKBENCH_STAGE_ORDER", "Case must be in unsigned DIFF_READY for step-up", 409)
                    }
                    val currentDiffSha = view.diffSha256
                        ?: throw WebWorkbenchError("ERR_WORKBENCH_DIFF_STALE", "Case is missing diff_sha256", 409)
                    val formDiffSha = form["diff_sha256"]?.trim()?.ifBlank { null }
                    val formDiffRev = form["diff_revision"]?.trim()?.ifBlank { null }?.toIntOrNull()
                    if (formDiffSha == null || formDiffRev == null || formDiffSha != currentDiffSha || formDiffRev != view.diffRevision) {
                        throw WebWorkbenchError(
                            "ERR_WORKBENCH_DIFF_STALE",
                            "Step-up diff binding mismatch against current case diff",
                            httpStatus = 409,
                        )
                    }
                    if (view.makerPersonTokenId == session.actor.personTokenId ||
                        view.makerPrincipalKeyId == session.actor.principalKeyId ||
                        view.makerSeatId == session.actor.seatId
                    ) {
                        throw WebWorkbenchError(
                            "ERR_WORKBENCH_MAKER_CHECKER_VIOLATION",
                            "Case maker cannot issue step-up or sign own shadow case",
                            httpStatus = 403,
                        )
                    }
                    val stepUpToken = stepUpRegistry.issueStepUp(
                        session = session,
                        caseId = caseId,
                        diffSha256 = currentDiffSha,
                        diffRevision = view.diffRevision,
                        decision = decision,
                        challengeNonce = form["challenge_nonce"]?.trim()?.ifBlank { null },
                        assertionSignatureBase64 = form["step_up_assertion"]?.trim()?.ifBlank { null },
                    )
                    if (wantsJson(ex)) {
                        sendJson(
                            ex,
                            200,
                            linkedMapOf(
                                "case_id" to caseId.toString(),
                                "step_up_token" to stepUpToken.token,
                                "diff_sha256" to stepUpToken.diffSha256,
                                "diff_revision" to stepUpToken.diffRevision,
                                "decision" to stepUpToken.decision.name,
                                "expires_at_utc" to stepUpToken.expiresAtUtc.toString(),
                            ),
                        )
                    } else {
                        sendHtml(
                            ex,
                            200,
                            WorkbenchHtmlRenderer.renderCaseDetail(
                                scope = service.scopeConfig,
                                c = view,
                                csrfToken = session.csrfToken,
                                activeStepUp = stepUpToken,
                            ),
                        )
                    }
                    return
                }
                method == "POST" && caseSegments.size == 3 && caseSegments[2] == "review" -> {
                    val form = parseFormUrlEncoded(String(readBoundedBody(ex, maxFormBodyBytes, requestTimedOut), StandardCharsets.UTF_8))
                    verifyCsrfToken(ex, session, form["_csrf"])
                    requireVerifiedHumanReviewer(session.actor)
                    val decStr = form["decision"]?.ifBlank { null } ?: ReviewerDecisionKind.ACCEPT_OS_DRAFT.name
                    val decision = ReviewerDecisionKind.entries.firstOrNull { it.name == decStr }
                        ?: throw WebWorkbenchError("ERR_WORKBENCH_INVALID_DECISION", "Invalid reviewer decision", 400)
                    val rawStepUpToken = form["step_up_token"]?.trim()?.ifBlank { null }
                        ?: throw WebWorkbenchError(
                            "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                            "Fresh single-use step-up 2FA token required for /review signing",
                            httpStatus = 403,
                        )
                    val formDiffSha = form["diff_sha256"]?.trim()?.ifBlank { null }
                        ?: throw WebWorkbenchError(
                            "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                            "Missing diff_sha256 binding on /review request",
                            httpStatus = 403,
                        )
                    val formDiffRev = form["diff_revision"]?.trim()?.toIntOrNull()
                        ?: throw WebWorkbenchError(
                            "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
                            "Missing or invalid diff_revision binding on /review request",
                            httpStatus = 403,
                        )
                    val proof = stepUpRegistry.verifyAndConsume(
                        rawToken = rawStepUpToken,
                        session = session,
                        caseId = caseId,
                        diffSha256 = formDiffSha,
                        diffRevision = formDiffRev,
                        decision = decision,
                    )
                    val rationale = form["rationale"].orEmpty()
                    val reqDouble = form["daily_double_approval"].equals("true", ignoreCase = true)
                    val updated = service.stage4SubmitReviewerDecision(
                        caseId = caseId,
                        reviewerActor = session.actor,
                        decision = decision,
                        rationaleNote = rationale,
                        expectedDiffSha256 = formDiffSha,
                        expectedDiffRevision = formDiffRev,
                        stepUpProof = proof,
                        requestDailyDoubleApproval = reqDouble,
                    )
                    if (wantsJson(ex)) {
                        sendJson(
                            ex,
                            200,
                            mapOf(
                                "case_id" to updated.caseId.toString(),
                                "stage" to updated.stage.name,
                                "diff_sha256" to updated.diffSha256,
                                "diff_revision" to updated.diffRevision,
                                "signed_t3_ref" to updated.signedT3Ref.toString(),
                                "signed_b1_ref" to updated.signedB1Ref.toString(),
                            ),
                        )
                    } else {
                        sendRedirect(ex, "/cases/$caseId")
                    }
                    return
                }
                method == "POST" && caseSegments.size == 3 && caseSegments[2] == "verify-sw01" -> {
                    val form = parseFormUrlEncoded(String(readBoundedBody(ex, maxFormBodyBytes, requestTimedOut), StandardCharsets.UTF_8))
                    verifyCsrfToken(ex, session, form["_csrf"])
                    val (updated, report) = service.stage5VerifySw01Receipt(
                        caseId = caseId,
                        auditorActor = session.actor,
                    )
                    if (wantsJson(ex)) {
                        sendJson(ex, 200, report.toCanonicalMap())
                    } else {
                        sendRedirect(ex, "/cases/${updated.caseId}")
                    }
                    return
                }
                method == "GET" && caseSegments.size == 3 && caseSegments[2] == "receipt" -> {
                    val view = service.loadCaseOrThrow(caseId)
                    if (wantsJson(ex)) {
                        sendJson(
                            ex,
                            200,
                            linkedMapOf(
                                "case_id" to view.caseId.toString(),
                                "entity_id" to view.entityId,
                                "stage" to view.stage.name,
                                "diff_sha256" to view.diffSha256,
                                "diff_revision" to view.diffRevision,
                                "signed_t3_ref" to view.signedT3Ref?.toString(),
                                "signed_b1_ref" to view.signedB1Ref?.toString(),
                                "sw01_verdict" to view.sw01Verdict,
                                "sw01_manifest_sha256" to view.sw01ManifestSha256,
                                "sw01_checks_passed" to view.sw01ChecksPassed,
                                "sw01_checks_total" to view.sw01ChecksTotal,
                                "sw01_verified_at_utc" to view.sw01VerifiedAtUtc?.toString(),
                            ),
                        )
                    } else {
                        sendHtml(ex, 200, WorkbenchHtmlRenderer.renderSw01ReceiptHtml(service.scopeConfig, view))
                    }
                    return
                }
            }
        }

        throw WebWorkbenchError("ERR_WORKBENCH_NOT_FOUND", "Requested workbench route not found", 404)
    }

    private fun maybeIssuePageStepUpChallenge(
        session: WorkbenchSession,
        view: ShadowWorkflowCaseView,
    ): StepUpChallenge? {
        if (view.stage != WorkbenchStage.DIFF_READY || view.signedB1Ref != null || view.signedT3Ref != null) return null
        val diffSha = view.diffSha256 ?: return null
        if (view.diffRevision < 1) return null
        val actor = session.actor
        if (actor.actorKind != ActorKind.HUMAN ||
            !actor.hw2faVerified ||
            actor.seatId.isNullOrBlank() ||
            actor.personTokenId.isNullOrBlank() ||
            actor.principalKeyId.isNullOrBlank() ||
            actor.seatId!!.uppercase().startsWith("AI_") ||
            actor.seatId!!.uppercase().startsWith("AGENT_")
        ) {
            return null
        }
        if (view.makerPersonTokenId == actor.personTokenId ||
            view.makerPrincipalKeyId == actor.principalKeyId ||
            view.makerSeatId == actor.seatId
        ) {
            return null
        }
        if (!stepUpRegistry.hasRegisteredPublicKey(actor.principalKeyId!!)) {
            return null
        }
        return stepUpRegistry.issueChallenge(
            session = session,
            caseId = view.caseId,
            diffSha256 = diffSha,
            diffRevision = view.diffRevision,
            decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
        )
    }

    private data class AuthenticatedRequest(
        val session: WorkbenchSession,
        val viaCookie: Boolean,
    )

    private fun authenticateRequest(ex: HttpExchange): AuthenticatedRequest {
        val (token, viaCookie) = extractSessionToken(ex)
        val session = sessionRegistry.resolveActive(token)
            ?: throw WebWorkbenchError(
                "ERR_WORKBENCH_UNAUTHORIZED",
                "Valid authenticated workbench session cookie or bearer token required",
                httpStatus = 401,
            )
        if (session.entityId != service.scopeConfig.allowedEntityId) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_UNAUTHORIZED",
                "Authenticated session entity '${session.entityId.value}' does not match scoped tenant",
                httpStatus = 401,
            )
        }
        return AuthenticatedRequest(session = session, viaCookie = viaCookie)
    }

    private fun extractSessionToken(ex: HttpExchange): Pair<String?, Boolean> {
        val authHeaders = ex.requestHeaders["Authorization"].orEmpty()
        if (authHeaders.size > 1) {
            throw WebWorkbenchError("ERR_WORKBENCH_UNAUTHORIZED", "Duplicate Authorization headers rejected", 401)
        }
        val authHeader = authHeaders.firstOrNull()?.trim()
        if (!authHeader.isNullOrBlank() && authHeader.length > 7 && authHeader.substring(0, 7).equals("Bearer ", ignoreCase = true)) {
            val tok = authHeader.substring(7).trim()
            if (tok.isNotEmpty()) return tok to false
        }
        val cookieHeaders = ex.requestHeaders["Cookie"] ?: return null to false
        for (rawCookieHeader in cookieHeaders) {
            for (part in rawCookieHeader.split(';')) {
                val eq = part.indexOf('=')
                if (eq <= 0) continue
                val name = part.substring(0, eq).trim()
                if (name == SESSION_COOKIE_NAME) {
                    val value = part.substring(eq + 1).trim()
                    if (value.isNotEmpty()) return value to true
                }
            }
        }
        return null to false
    }

    private fun resolveExpectedRequestHost(ex: HttpExchange, expectedPort: Int): String {
        val rawHostHeaders = ex.requestHeaders["Host"].orEmpty()
        if (rawHostHeaders.size > 1) {
            throw WebWorkbenchError("ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH", "Duplicate Host headers rejected", 403)
        }
        val rawHost = rawHostHeaders.firstOrNull()?.trim() ?: return "127.0.0.1"
        if (rawHost.isBlank() || rawHost.contains(',') || rawHost.any { it.isWhitespace() } || rawHost.contains('@') || rawHost.contains('/')) {
            throw WebWorkbenchError("ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH", "Malformed Host header", 403)
        }
        val parsed = runCatching { URI.create("http://$rawHost") }.getOrNull()
            ?: throw WebWorkbenchError("ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH", "Malformed Host header", 403)
        val parsedHost = parsed.host?.lowercase()
            ?: throw WebWorkbenchError("ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH", "Missing Host authority", 403)
        if (parsed.rawUserInfo != null || !parsed.rawPath.isNullOrEmpty() || parsed.rawQuery != null || parsed.rawFragment != null) {
            throw WebWorkbenchError("ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH", "Invalid Host authority components", 403)
        }
        val port = if (parsed.port >= 0) parsed.port else 80
        if (parsedHost !in ALLOWED_LOOPBACK_HOSTS || port != expectedPort) {
            throw WebWorkbenchError("ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH", "Host header does not match bound workbench authority", 403)
        }
        return parsedHost
    }

    private fun validateSameOriginUri(rawValue: String, headerName: String, expectedHost: String, expectedPort: Int) {
        if (rawValue.isBlank() ||
            rawValue.equals("null", ignoreCase = true) ||
            rawValue.contains(',') ||
            rawValue.any { it.isWhitespace() }
        ) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH",
                "Invalid or smuggled $headerName header",
                httpStatus = 403,
            )
        }
        val parsed = runCatching { URI.create(rawValue) }.getOrNull()
            ?: throw WebWorkbenchError("ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH", "Malformed $headerName header", 403)
        if (parsed.rawUserInfo != null) {
            throw WebWorkbenchError("ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH", "Userinfo forbidden in $headerName header", 403)
        }
        if (headerName == "Origin" && (!parsed.rawPath.isNullOrEmpty() || parsed.rawQuery != null || parsed.rawFragment != null)) {
            throw WebWorkbenchError("ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH", "Non-origin components forbidden in Origin header", 403)
        }
        val port = if (parsed.port >= 0) parsed.port else if (parsed.scheme.equals("https", ignoreCase = true)) 443 else 80
        // PR28-m02: Require strict exact host match against the resolved request Host authority
        // (never accept localhost and 127.0.0.1 interchangeably).
        val hostOk = parsed.host.equals(expectedHost, ignoreCase = true)
        if (!parsed.scheme.equals("http", ignoreCase = true) || !hostOk || port != expectedPort) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH",
                "Cross-origin $headerName does not match workbench origin",
                httpStatus = 403,
            )
        }
    }

    private fun enforceSameOrigin(ex: HttpExchange, viaCookie: Boolean) {
        val rawSecFetch = ex.requestHeaders["Sec-Fetch-Site"].orEmpty()
        val rawOrigin = ex.requestHeaders["Origin"].orEmpty()
        val rawReferer = ex.requestHeaders["Referer"].orEmpty()

        if (rawSecFetch.size > 1) {
            throw WebWorkbenchError("ERR_WORKBENCH_CSRF_CROSS_SITE", "Duplicate Sec-Fetch-Site headers rejected", 403)
        }
        if (rawOrigin.size > 1) {
            throw WebWorkbenchError("ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH", "Duplicate Origin headers rejected", 403)
        }
        if (rawReferer.size > 1) {
            throw WebWorkbenchError("ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH", "Duplicate Referer headers rejected", 403)
        }

        var hasSameOriginFetchSite = false
        if (rawSecFetch.isNotEmpty()) {
            val secFetchSite = rawSecFetch.single().trim().lowercase()
            if (secFetchSite != "same-origin" && secFetchSite != "none") {
                throw WebWorkbenchError(
                    "ERR_WORKBENCH_CSRF_CROSS_SITE",
                    "Cross-site request blocked by Sec-Fetch-Site policy",
                    httpStatus = 403,
                )
            }
            if (secFetchSite == "same-origin") {
                hasSameOriginFetchSite = true
            }
        }

        val expectedPort = boundPort()
        val expectedHost = resolveExpectedRequestHost(ex, expectedPort)

        var hasValidOrigin = false
        if (rawOrigin.isNotEmpty()) {
            validateSameOriginUri(rawOrigin.single().trim(), "Origin", expectedHost, expectedPort)
            hasValidOrigin = true
        }

        var hasValidReferer = false
        if (rawReferer.isNotEmpty()) {
            validateSameOriginUri(rawReferer.single().trim(), "Referer", expectedHost, expectedPort)
            hasValidReferer = true
        }

        val hasCookieHeader = !ex.requestHeaders["Cookie"].isNullOrEmpty()
        if ((viaCookie || hasCookieHeader) && !hasValidOrigin && !hasValidReferer && !hasSameOriginFetchSite) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_CSRF_ORIGIN_REQUIRED",
                "Cookie-authenticated mutating requests require same-origin Origin, Referer, or Sec-Fetch-Site header",
                httpStatus = 403,
            )
        }
    }

    private fun verifyCsrfToken(ex: HttpExchange, session: WorkbenchSession, formCsrf: String?) {
        val headerCsrfValues = ex.requestHeaders[CSRF_HEADER_NAME].orEmpty()
        if (headerCsrfValues.size > 1) {
            throw WebWorkbenchError("ERR_WORKBENCH_CSRF_TOKEN_INVALID", "Duplicate $CSRF_HEADER_NAME headers rejected", 403)
        }
        val headerCsrf = headerCsrfValues.firstOrNull()?.trim()?.ifBlank { null }
        val formClean = formCsrf?.trim()?.ifBlank { null }
        if (formClean != null && headerCsrf != null && !MessageDigest.isEqual(
                formClean.toByteArray(StandardCharsets.UTF_8),
                headerCsrf.toByteArray(StandardCharsets.UTF_8),
            )
        ) {
            throw WebWorkbenchError("ERR_WORKBENCH_CSRF_TOKEN_INVALID", "Conflicting _csrf form and $CSRF_HEADER_NAME header tokens", 403)
        }
        val provided = formClean ?: headerCsrf
        if (provided.isNullOrBlank()) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_CSRF_TOKEN_INVALID",
                "Missing per-session CSRF token (_csrf form field or $CSRF_HEADER_NAME header)",
                httpStatus = 403,
            )
        }
        val expectedBytes = session.csrfToken.toByteArray(StandardCharsets.UTF_8)
        val providedBytes = provided.toByteArray(StandardCharsets.UTF_8)
        if (!MessageDigest.isEqual(expectedBytes, providedBytes)) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_CSRF_TOKEN_INVALID",
                "Per-session CSRF token mismatch",
                httpStatus = 403,
            )
        }
    }

    private fun requireVerifiedHumanReviewer(actor: ActorRef) {
        if (actor.actorKind != ActorKind.HUMAN ||
            actor.seatId.isNullOrBlank() ||
            actor.personTokenId.isNullOrBlank() ||
            actor.principalKeyId.isNullOrBlank() ||
            actor.seatId!!.uppercase().startsWith("AI_") ||
            actor.seatId!!.uppercase().startsWith("AGENT_")
        ) {
            throw WebWorkbenchError("ERR_AGENT_NO_JEONGYEOL", "Authenticated human active seat required for /review", 403)
        }
        if (!actor.hw2faVerified) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_REVIEWER_2FA_REQUIRED",
                "Hardware 2FA verification required for /review legal-act signing",
                httpStatus = 403,
            )
        }
    }

    private fun handleSafely(ex: HttpExchange, handler: (HttpExchange, AuthenticatedRequest, AtomicBoolean) -> Unit) {
        var authedSession: WorkbenchSession? = null
        val requestTimedOut = AtomicBoolean(false)
        currentRequestBodyConsumed.set(false)
        try {
            val auth = authenticateRequest(ex)
            authedSession = auth.session
            handler(ex, auth, requestTimedOut)
        } catch (err: WebWorkbenchError) {
            if (requestTimedOut.get()) {
                return
            }
            if (wantsJson(ex) || ex.requestURI.path.startsWith("/api/") || err.httpStatus == 401 || err.httpStatus == 408 || err.code.startsWith("ERR_WORKBENCH_CSRF_") || authedSession == null) {
                return sendJson(
                    ex,
                    err.httpStatus,
                    linkedMapOf(
                        "status" to "REFUSED",
                        "error_code" to err.code,
                        "message" to err.message,
                        "disabled_verified" to err.code.contains("DISABLED_VERIFIED"),
                    ),
                )
            } else {
                val html = WorkbenchHtmlRenderer.renderDashboard(
                    scope = service.scopeConfig,
                    cases = service.listCases(),
                    isolatedScreens = service.listIsolatedCustomerScreens(),
                    bannerError = "${err.code}: ${err.message}",
                    csrfToken = authedSession.csrfToken,
                )
                return sendHtml(ex, err.httpStatus, html)
            }
        } catch (err: kr.ai.os.core.Layer0Error) {
            if (requestTimedOut.get()) {
                return
            }
            val status = if (err.code.contains("FORBIDDEN") || err.code.contains("NOT_LIVE") || err.code.contains("ABOLISHED")) 403 else 400
            return sendJson(
                ex,
                status,
                linkedMapOf(
                    "status" to "REFUSED",
                    "error_code" to err.code,
                    "message" to err.message,
                ),
            )
        } catch (e: Exception) {
            if (requestTimedOut.get()) {
                return
            }
            return sendJson(
                ex,
                500,
                linkedMapOf(
                    "status" to "ERROR",
                    "error_code" to "ERR_WORKBENCH_INTERNAL",
                    "message" to (e.message ?: e.javaClass.simpleName),
                ),
            )
        } finally {
            currentRequestBodyConsumed.remove()
            closeExchangeBounded(ex, requestTimedOut.get())
        }
    }

    /**
     * PR28-M01: Guard `ex.close()` against unread-body drain blocking if `ServerConfig` was initialized
     * with a non-zero `drainAmount` before [WebWorkbenchServer] configured `sun.net.httpserver.drainAmount=0`.
     */
    private fun drainRequestBodyBounded(ex: HttpExchange): Boolean {
        if (currentRequestBodyConsumed.get() == true) {
            return true
        }
        val declaredLen = ex.requestHeaders.getFirst("Content-Length")?.trim()?.toLongOrNull()
        val isChunked = !ex.requestHeaders.getFirst("Transfer-Encoding").isNullOrBlank()
        if ((declaredLen == null || declaredLen <= 0L) && !isChunked) {
            return true
        }
        if (declaredLen != null && declaredLen > EARLY_ERROR_DRAIN_MAX_BYTES.toLong()) {
            earlyErrorDrainAbortCount.incrementAndGet()
            return false
        }
        // OpenJDK sun.net.httpserver buffers only 8 KiB in user space, so available() stops early while
        // 16-64 KiB rejected uploads remain in the kernel receive queue and trigger TCP RST on close.
        // Drain up to 64 KiB within a 50 ms watchdog AFTER flushing the error response, returning true
        // ONLY when EOF (`read() < 0`) is confirmed within both the byte cap and deadline.
        val timeoutMs = minOf(bodyReadTimeoutMs, EARLY_ERROR_DRAIN_TIMEOUT_MS)
        val workerThread = Thread.currentThread()
        val drainLock = Any()
        val drainingActive = AtomicBoolean(true)
        val drainTimedOut = AtomicBoolean(false)
        val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs)
        val watchdog = timeoutScheduler.schedule(
            {
                synchronized(drainLock) {
                    if (drainingActive.get() && drainTimedOut.compareAndSet(false, true)) {
                        workerThread.interrupt()
                    }
                }
            },
            timeoutMs,
            TimeUnit.MILLISECONDS,
        )
        return try {
            val stream = ex.requestBody
            var remaining = EARLY_ERROR_DRAIN_MAX_BYTES
            val scratch = ByteArray(8192)
            var eofConfirmed = false
            while (remaining > 0 && !drainTimedOut.get() && System.nanoTime() < deadlineNanos) {
                val toRead = minOf(remaining, scratch.size)
                val n = stream.read(scratch, 0, toRead)
                if (n < 0) {
                    eofConfirmed = true
                    break
                }
                if (n == 0) break
                remaining -= n
            }
            if (!eofConfirmed && remaining == 0 && !drainTimedOut.get() && System.nanoTime() < deadlineNanos) {
                if (stream.read(scratch, 0, 1) < 0) {
                    eofConfirmed = true
                }
            }
            if (eofConfirmed) {
                true
            } else {
                earlyErrorDrainAbortCount.incrementAndGet()
                false
            }
        } catch (_: IOException) {
            earlyErrorDrainAbortCount.incrementAndGet()
            false
        } finally {
            synchronized(drainLock) {
                drainingActive.set(false)
                watchdog.cancel(false)
                Thread.interrupted()
            }
        }
    }

    private fun closeExchangeBounded(ex: HttpExchange, alreadyTimedOut: Boolean) {
        Thread.interrupted()
        val hasDeclaredBody = (ex.requestHeaders.getFirst("Content-Length")?.trim()?.toLongOrNull() ?: 0L) > 0L ||
            !ex.requestHeaders.getFirst("Transfer-Encoding").isNullOrBlank()
        val responseStatus = ex.responseCode
        val needsCloseGuard = !alreadyTimedOut && hasDeclaredBody && (responseStatus >= 400 || responseStatus < 0)
        if (!needsCloseGuard) {
            ex.close()
            return
        }
        val workerThread = Thread.currentThread()
        val closeLock = Any()
        val closingActive = AtomicBoolean(true)
        val closeWatchdog = timeoutScheduler.schedule(
            {
                synchronized(closeLock) {
                    if (closingActive.get()) {
                        workerThread.interrupt()
                    }
                }
            },
            minOf(bodyReadTimeoutMs, EARLY_ERROR_CLOSE_GUARD_MS),
            TimeUnit.MILLISECONDS,
        )
        try {
            ex.close()
        } finally {
            synchronized(closeLock) {
                closingActive.set(false)
                closeWatchdog.cancel(false)
                Thread.interrupted()
            }
        }
    }

    private fun isFormUrlEncoded(ex: HttpExchange): Boolean =
        ex.requestHeaders.getFirst("Content-Type")?.lowercase()?.contains("application/x-www-form-urlencoded") == true

    private fun readBoundedBody(ex: HttpExchange, maxBytes: Long, requestTimedOut: AtomicBoolean): ByteArray {
        val declaredLen = ex.requestHeaders.getFirst("Content-Length")?.trim()?.toLongOrNull()
        if (declaredLen != null && declaredLen > maxBytes) {
            throw WebWorkbenchError(
                "ERR_WORKBENCH_PAYLOAD_TOO_LARGE",
                "Request Content-Length ($declaredLen bytes) exceeds limit ($maxBytes bytes)",
                httpStatus = 413,
            )
        }
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0L
        val workerThread = Thread.currentThread()
        val timeoutLock = Any()
        val readingActive = AtomicBoolean(true)
        val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(bodyReadTimeoutMs)
        val watchdog = timeoutScheduler.schedule(
            {
                synchronized(timeoutLock) {
                    if (readingActive.get() && requestTimedOut.compareAndSet(false, true)) {
                        timeoutCloseCount.incrementAndGet()
                        // Interrupting the worker aborts blocking SocketChannel.read() via ClosedByInterruptException
                        // without deadlocking on LeftOverInputStream's synchronized close/drain monitor.
                        workerThread.interrupt()
                    }
                }
            },
            bodyReadTimeoutMs,
            TimeUnit.MILLISECONDS,
        )
        try {
            val stream = ex.requestBody
            while (true) {
                if (requestTimedOut.get() || System.nanoTime() > deadlineNanos) {
                    synchronized(timeoutLock) {
                        if (requestTimedOut.compareAndSet(false, true)) {
                            timeoutCloseCount.incrementAndGet()
                        }
                    }
                    Thread.currentThread().interrupt()
                    runCatching { stream.read(buf) }.isFailure
                    throw WebWorkbenchError(
                        "ERR_WORKBENCH_REQUEST_TIMEOUT",
                        "Request body read exceeded bounded timeout (${bodyReadTimeoutMs}ms)",
                        httpStatus = 408,
                    )
                }
                val n = try {
                    stream.read(buf)
                } catch (ioe: IOException) {
                    if (requestTimedOut.get() || System.nanoTime() > deadlineNanos) {
                        synchronized(timeoutLock) {
                            if (requestTimedOut.compareAndSet(false, true)) {
                                timeoutCloseCount.incrementAndGet()
                            }
                        }
                        throw WebWorkbenchError(
                            "ERR_WORKBENCH_REQUEST_TIMEOUT",
                            "Request body read aborted after bounded timeout (${bodyReadTimeoutMs}ms)",
                            httpStatus = 408,
                        )
                    }
                    throw ioe
                }
                if (n < 0) break
                total += n
                if (total > maxBytes) {
                    throw WebWorkbenchError(
                        "ERR_WORKBENCH_PAYLOAD_TOO_LARGE",
                        "Request body exceeded limit ($maxBytes bytes)",
                        httpStatus = 413,
                    )
                }
                out.write(buf, 0, n)
            }
            currentRequestBodyConsumed.set(true)
            stream.close()
        } finally {
            synchronized(timeoutLock) {
                readingActive.set(false)
                watchdog.cancel(false)
                Thread.interrupted()
            }
        }
        return out.toByteArray()
    }

    private fun addSecurityHeaders(ex: HttpExchange) {
        ex.responseHeaders.set(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
        )
        ex.responseHeaders.set("X-Content-Type-Options", "nosniff")
        ex.responseHeaders.set("X-Frame-Options", "DENY")
        ex.responseHeaders.set("Cache-Control", "no-store")
        // PR28-B01: `same-origin` leaks zero referrer cross-origin while preserving real same-origin `Origin`
        // on browser `<form method="POST">` navigations (unlike `no-referrer`, which forces `Origin: null`).
        ex.responseHeaders.set("Referrer-Policy", "same-origin")
    }

    private fun sendHtml(ex: HttpExchange, status: Int, html: String) {
        sendResponseBytes(ex, status, "text/html; charset=utf-8", html.toByteArray(StandardCharsets.UTF_8))
    }

    private fun sendJson(ex: HttpExchange, status: Int, payload: Map<String, Any?>) {
        sendResponseBytes(ex, status, "application/json; charset=utf-8", CanonicalJson.serialize(payload).toByteArray(StandardCharsets.UTF_8))
    }

    private fun sendResponseBytes(ex: HttpExchange, status: Int, contentType: String, bytes: ByteArray) {
        addSecurityHeaders(ex)
        if (status >= 400) {
            ex.responseHeaders.set("Connection", "close")
        }
        ex.responseHeaders.set("Content-Type", contentType)
        ex.sendResponseHeaders(status, bytes.size.toLong())
        val respOut = ex.responseBody
        respOut.write(bytes)
        respOut.flush()
        val drainClean = if (status >= 400) {
            drainRequestBodyBounded(ex)
        } else {
            true
        }
        if (drainClean) {
            respOut.close()
        }
    }

    private fun sendRedirect(ex: HttpExchange, location: String) {
        addSecurityHeaders(ex)
        ex.responseHeaders.set("Location", location)
        ex.sendResponseHeaders(303, -1L)
    }

    private fun wantsJson(ex: HttpExchange): Boolean =
        ex.requestHeaders.getFirst("Accept")?.contains("application/json", ignoreCase = true) == true

    private fun parseUuidOrThrow(raw: String): UUID =
        runCatching { UUID.fromString(raw) }.getOrElse {
            throw WebWorkbenchError("ERR_WORKBENCH_INVALID_CASE_ID", "Invalid case UUID format", 400)
        }

    private fun parseFormUrlEncoded(body: String): Map<String, String> {
        if (body.isBlank()) return emptyMap()
        val out = linkedMapOf<String, String>()
        for (pair in body.split("&")) {
            if (pair.isBlank()) continue
            val eqIdx = pair.indexOf('=')
            val key = URLDecoder.decode(if (eqIdx >= 0) pair.substring(0, eqIdx) else pair, StandardCharsets.UTF_8)
            val value = URLDecoder.decode(if (eqIdx >= 0) pair.substring(eqIdx + 1) else "", StandardCharsets.UTF_8)
            out[key] = value
        }
        return out
    }

    private data class Quad<A, B, C, D>(val a: A, val b: B, val c: C, val d: D)

    companion object {
        const val SESSION_COOKIE_NAME: String = "wb_session"
        const val CSRF_HEADER_NAME: String = "X-CSRF-Token"
        const val MAX_UPLOAD_BODY_BYTES: Long = 50L * 1024L * 1024L
        const val MAX_FORM_BODY_BYTES: Long = 1L * 1024L * 1024L
        const val DEFAULT_BODY_READ_TIMEOUT_MS: Long = 10_000L
        private const val EARLY_ERROR_CLOSE_GUARD_MS: Long = 250L
        private const val EARLY_ERROR_DRAIN_MAX_BYTES: Int = 64 * 1024
        private const val EARLY_ERROR_DRAIN_TIMEOUT_MS: Long = 50L
        private val ALLOWED_LOOPBACK_HOSTS: Set<String> = setOf("127.0.0.1", "localhost")

        init {
            configureTransportTimeouts()
        }

        /**
         * PR28-M01: Configure OpenJDK `sun.net.httpserver.ServerConfig` transport bounds before `HttpServer.create`
         * loads `ServerConfig`: zero unread-body drain on error close (`drainAmount=0`), bounded request-header/body
         * time (`maxReqTime=2s`) and response time (`maxRspTime=30s`) with `250ms` reaper ticks so incomplete-header
         * slowloris sockets and unauthenticated `Content-Length` floods cannot exhaust worker threads.
         */
        internal fun configureTransportTimeouts() {
            setDefaultSystemProperty("sun.net.httpserver.drainAmount", "0")
            setDefaultSystemProperty("sun.net.httpserver.maxReqTime", "2")
            setDefaultSystemProperty("sun.net.httpserver.maxRspTime", "30")
            setDefaultSystemProperty("sun.net.httpserver.timerMillis", "250")
            setDefaultSystemProperty("sun.net.httpserver.maxIdleConnections", "64")
            setDefaultSystemProperty("jdk.httpserver.maxConnections", "128")
        }

        private fun setDefaultSystemProperty(key: String, value: String) {
            if (System.getProperty(key) == null) {
                System.setProperty(key, value)
            }
        }
    }
}
