package com.github.teamjegl.auth.account

import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.HexFormat
import java.util.UUID

interface AccountStore {
    fun register(
        id: UUID,
        email: String,
        passwordHash: String,
        digest: String,
        expires: Instant,
    ): Boolean

    fun activate(
        digest: String,
        at: Instant,
    ): Boolean
}

fun interface VerificationEmail {
    fun send(
        email: String,
        token: String,
    )
}

class Accounts(
    private val store: AccountStore,
    private val hash: (String) -> String,
    private val mail: VerificationEmail,
    private val clock: Clock,
    private val minimumPasswordLength: Int,
    private val verificationLifetime: Duration,
) {
    fun register(
        email: String,
        password: String,
    ) {
        require(password.length in minimumPasswordLength..128)
        val now = clock.instant()
        val token = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32).also(random::nextBytes))
        val address = email.trim().lowercase()
        if (store.register(uuidV7(now), address, hash(password), digest(token), now.plus(verificationLifetime))) {
            mail.send(address, token)
        }
    }

    fun verify(token: String): Boolean = token.length in 1..128 && store.activate(digest(token), clock.instant())

    companion object {
        private const val VERSION_7_BITS = 0x7000L
        private const val VARIANT_RANDOM_MASK = 0x3fff_ffff_ffff_ffffL
        private val random = SecureRandom()

        internal fun uuidV7(now: Instant): UUID =
            UUID(
                (now.toEpochMilli() shl 16) or VERSION_7_BITS or random.nextInt(4096).toLong(),
                (random.nextLong() and VARIANT_RANDOM_MASK) or Long.MIN_VALUE,
            )

        internal fun digest(value: String): String =
            HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.toByteArray()))
    }
}
