package com.github.teamjegl.auth.account

import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.HexFormat
import java.util.UUID

data class AiAccount(
    val id: UUID,
    val accountType: AccountType,
    val provisioningKey: String,
    val createdAt: Instant,
    val activatedAt: Instant,
)

data class ProvisionedAiAccount(
    val account: AiAccount,
    val created: Boolean,
)

interface AccountStore {
    fun register(
        id: UUID,
        email: String,
        passwordHash: String,
        token: String,
        expires: Instant,
    )

    fun activate(
        digest: String,
        at: Instant,
    ): Boolean

    fun provisionAiAccount(
        id: UUID,
        provisioningKey: String,
        at: Instant,
    ): ProvisionedAiAccount

    fun findAiAccount(id: UUID): AiAccount?
}

fun interface VerificationEmail {
    fun send(
        id: UUID,
        accountId: UUID,
        email: String,
        token: String,
        expiresAt: Instant,
    )
}

class Accounts(
    private val store: AccountStore,
    private val hash: (String) -> String,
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
        store.register(uuidV7(now), address, hash(password), token, now.plus(verificationLifetime))
    }

    fun verify(token: String): Boolean = token.length in 1..128 && store.activate(digest(token), clock.instant())

    fun provisionAiAccount(provisioningKey: String): ProvisionedAiAccount {
        require(PROVISIONING_KEY_PATTERN.matches(provisioningKey))
        val now = clock.instant()
        return store.provisionAiAccount(uuidV7(now), provisioningKey, now)
    }

    fun findAiAccount(id: UUID): AiAccount? = store.findAiAccount(id)

    companion object {
        private const val VERSION_7_BITS = 0x7000L
        private const val VARIANT_RANDOM_MASK = 0x3fff_ffff_ffff_ffffL
        private val PROVISIONING_KEY_PATTERN = Regex("^[A-Za-z0-9._:@/-]{1,128}$")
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
