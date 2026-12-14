package com.github.teamjegl.auth.account

import com.github.teamjegl.auth.oauth.LoginSessions
import org.springframework.beans.factory.annotation.Value
import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.security.core.Authentication
import org.springframework.stereotype.Component
import org.springframework.transaction.support.TransactionTemplate
import java.io.Serializable
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.OffsetDateTime
import java.time.ZoneOffset
import java.util.UUID

@ConfigurationProperties("auth.mfa")
data class MfaPolicy(
    val challengeLifetime: Duration = Duration.ofMinutes(5),
    val maximumFailures: Int = 3,
    val lockDuration: Duration = Duration.ofMinutes(1),
    val hardLockFailures: Int = 10,
    val backoffMultiplier: Int = 2,
    val pastSteps: Int = 1,
    val recoveryCodeCount: Int = 8,
) {
    init {
        require(!challengeLifetime.isNegative && !challengeLifetime.isZero)
        require(lockDuration in Duration.ofMinutes(1)..Duration.ofHours(1))
        require(maximumFailures in 1..3 && hardLockFailures in maximumFailures..10)
        require(backoffMultiplier in 2..4 && pastSteps in 0..1 && recoveryCodeCount > 0)
        require(requireNotNull(cooldownAfterFailure(hardLockFailures, MfaAction.RECOVER)) <= Duration.ofDays(1))
    }

    internal fun cooldownAfterFailure(
        failures: Int,
        action: MfaAction,
    ): Duration? {
        val hardLocked = failures >= hardLockFailures
        if (hardLocked && action == MfaAction.VERIFY) return null
        if (!hardLocked && failures % maximumFailures != 0) return null
        val previousIntervals = (minOf(failures, hardLockFailures) - 1) / maximumFailures
        var duration = lockDuration
        repeat(previousIntervals) {
            duration = duration.multipliedBy(backoffMultiplier.toLong())
        }
        return duration
    }
}

internal class MfaChallenge(
    val account: UUID,
    val generation: Long,
    val expires: Instant,
    val seed: ByteArray?,
    val replacement: Boolean = false,
) : Serializable {
    private companion object {
        const val serialVersionUID = 1L
    }
}

internal enum class MfaAction { VERIFY, RECOVER }

internal sealed interface MfaResult {
    data object Invalid : MfaResult

    data object Locked : MfaResult

    data object Expired : MfaResult

    class Recovered(
        val challenge: MfaChallenge,
    ) : MfaResult

    class Verified(
        val authentication: Authentication,
        val recoveryCodes: List<String>,
    ) : MfaResult
}

@Component
internal class AdministratorMfa(
    private val jdbc: JdbcClient,
    private val transaction: TransactionTemplate,
    private val sessions: LoginSessions,
    private val clock: Clock,
    private val policy: MfaPolicy,
    @Value("\${auth.mfa.encryption-key:}") encryptionKey: String,
) {
    private val cipher = encryptionKey.takeIf(String::isNotBlank)?.let(::SecretCipher)

    val configured: Boolean get() = cipher != null

    fun begin(
        account: UUID,
        generation: Long,
    ): MfaChallenge =
        MfaChallenge(account, generation, clock.instant().plus(policy.challengeLifetime), cipher?.encrypt(account, Totp.secret()))

    fun enrollment(challenge: MfaChallenge): Enrollment? {
        val state = load(challenge) ?: return null
        val canEnroll = canEnroll(challenge, state)
        val hardLocked = state.failures >= policy.hardLockFailures
        val seed = if (canEnroll && !hardLocked) decrypt(challenge, requireNotNull(challenge.seed)) else null
        return Enrollment(seed, !canEnroll, hardLocked || (state.recoveryRequired && !challenge.replacement))
    }

    fun submit(
        challenge: MfaChallenge,
        action: MfaAction,
        code: String,
    ): MfaResult =
        requireNotNull(
            transaction.execute {
                val state = load(challenge, lock = true) ?: return@execute MfaResult.Expired
                val now = clock.instant().atOffset(ZoneOffset.UTC)
                if (state.lockedUntil?.isAfter(now) == true ||
                    (action == MfaAction.VERIFY && state.failures >= policy.hardLockFailures)
                ) {
                    return@execute MfaResult.Locked
                }
                val result =
                    when (action) {
                        MfaAction.VERIFY -> verify(challenge, state, code, now.toInstant())
                        MfaAction.RECOVER -> recover(challenge, state, code)
                    }
                if (result == null) {
                    val failures = if (state.failures == Int.MAX_VALUE) Int.MAX_VALUE else state.failures + 1
                    val lockUntil = policy.cooldownAfterFailure(failures, action)?.let(now::plus)
                    attempts(challenge.account, failures, lockUntil)
                    if (lockUntil != null || failures >= policy.hardLockFailures) MfaResult.Locked else MfaResult.Invalid
                } else {
                    attempts(challenge.account, 0, null)
                    result
                }
            },
        )

    private fun verify(
        challenge: MfaChallenge,
        state: State,
        code: String,
        now: Instant,
    ): MfaResult.Verified? {
        val enrolling = canEnroll(challenge, state)
        val encrypted = if (enrolling) challenge.seed else state.secret
        val secret = encrypted?.let { decrypt(challenge, it) } ?: return null
        val step = Totp.match(secret, code, now.epochSecond, state.lastStep, policy.pastSteps) ?: return null
        val codes = if (enrolling) enroll(challenge.account, encrypted) else emptyList()
        jdbc
            .sql("update account set mfa_last_step = :step where id = :account")
            .param("step", step)
            .param("account", challenge.account)
            .update()
        val authentication = LoginDetails.open(jdbc, challenge.account, now, administrator = true)
        return MfaResult.Verified(authentication, codes)
    }

    private fun enroll(
        account: UUID,
        encrypted: ByteArray,
    ): List<String> {
        jdbc
            .sql(
                """
                update account set mfa_secret = :secret, mfa_generation = mfa_generation + 1, mfa_recovery_required = false
                where id = :account
                """.trimIndent(),
            ).param("secret", encrypted)
            .param("account", account)
            .update()
        jdbc.sql("delete from mfa_recovery_code where account_id = :account").param("account", account).update()
        return List(policy.recoveryCodeCount) {
            Totp.recoveryCode().also { code ->
                jdbc
                    .sql("insert into mfa_recovery_code (account_id, digest) values (:account, :digest)")
                    .param("account", account)
                    .param("digest", Accounts.digest(code))
                    .update()
            }
        }
    }

    private fun recover(
        challenge: MfaChallenge,
        state: State,
        code: String,
    ): MfaResult.Recovered? {
        if (canEnroll(challenge, state) || code.length != RECOVERY_CODE_LENGTH) return null
        val consumed =
            jdbc
                .sql("delete from mfa_recovery_code where account_id = :account and digest = :digest")
                .param("account", challenge.account)
                .param("digest", Accounts.digest(code))
                .update()
        if (consumed == 0) return null
        jdbc
            .sql(
                """
                update account set mfa_secret = null, mfa_last_step = null, mfa_recovery_required = true,
                    mfa_generation = mfa_generation + 1 where id = :account
                """.trimIndent(),
            ).param("account", challenge.account)
            .update()
        check(sessions.revoke(challenge.account.toString(), null))
        val next = begin(challenge.account, challenge.generation + 1)
        return MfaResult.Recovered(MfaChallenge(next.account, next.generation, next.expires, next.seed, replacement = true))
    }

    private fun load(
        challenge: MfaChallenge,
        lock: Boolean = false,
    ): State? {
        if (!configured || !challenge.expires.isAfter(clock.instant())) return null
        val locking = if (lock) "for update" else ""
        return jdbc
            .sql(
                """
                select mfa_secret, mfa_last_step, mfa_recovery_required, mfa_failures, mfa_locked_until from account
                where id = :account and account_type = 'HUMAN'
                    and activated_at is not null and administrator and mfa_generation = :generation
                $locking
                """.trimIndent(),
            ).param("account", challenge.account)
            .param("generation", challenge.generation)
            .query { row, _ ->
                State(
                    row.getBytes("mfa_secret"),
                    row.getObject("mfa_last_step", Long::class.javaObjectType),
                    row.getBoolean("mfa_recovery_required"),
                    row.getInt("mfa_failures"),
                    row.getObject("mfa_locked_until", OffsetDateTime::class.java),
                )
            }.optional()
            .orElse(null)
    }

    private fun attempts(
        account: UUID,
        failures: Int,
        lockedUntil: OffsetDateTime?,
    ) {
        jdbc
            .sql("update account set mfa_failures = :failures, mfa_locked_until = :locked where id = :account")
            .param("account", account)
            .param("failures", failures)
            .param("locked", lockedUntil, java.sql.Types.TIMESTAMP_WITH_TIMEZONE)
            .update()
    }

    private fun canEnroll(
        challenge: MfaChallenge,
        state: State,
    ): Boolean = state.secret == null && (!state.recoveryRequired || challenge.replacement)

    private fun decrypt(
        challenge: MfaChallenge,
        seed: ByteArray,
    ): String = requireNotNull(cipher).decrypt(challenge.account, seed)

    class Enrollment(
        val seed: String?,
        val canRecover: Boolean,
        val recoveryRequired: Boolean,
    )

    private class State(
        val secret: ByteArray?,
        val lastStep: Long?,
        val recoveryRequired: Boolean,
        val failures: Int,
        val lockedUntil: OffsetDateTime?,
    )

    private companion object {
        const val RECOVERY_CODE_LENGTH = 22
    }
}
