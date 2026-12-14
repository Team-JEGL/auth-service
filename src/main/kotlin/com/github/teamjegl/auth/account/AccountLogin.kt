package com.github.teamjegl.auth.account

import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.security.authentication.AuthenticationProvider
import org.springframework.security.authentication.BadCredentialsException
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.Authentication
import org.springframework.security.core.AuthenticationException
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.stereotype.Component
import org.springframework.transaction.support.TransactionTemplate
import java.time.Clock
import java.time.OffsetDateTime
import java.time.ZoneOffset
import java.util.UUID

@Component
internal class AccountLogin(
    private val jdbc: JdbcClient,
    private val transaction: TransactionTemplate,
    private val encoder: PasswordEncoder,
    private val policy: AccountPolicy,
    private val clock: Clock,
    private val mfa: AdministratorMfa,
) : AuthenticationProvider {
    private val dummyHash = encoder.encode(UUID.randomUUID().toString())

    override fun authenticate(authentication: Authentication): Authentication {
        val password = authentication.credentials.toString()
        if (password.length > 128) throw BadCredentialsException("Invalid credentials")
        return when (val result = transaction.execute { login(authentication.name.trim().lowercase(), password) }) {
            is LoginResult.Complete -> result.authentication
            is LoginResult.Challenge -> throw AdministratorMfaRequired(result.challenge)
            null -> throw BadCredentialsException("Invalid credentials")
        }
    }

    private fun login(
        email: String,
        password: String,
    ): LoginResult? {
        val account =
            jdbc
                .sql(
                    """
                    select id, account_type, password_hash, activated_at, failures, locked_until, administrator, mfa_generation
                    from account where email = :email and account_type = 'HUMAN' for update
                    """.trimIndent(),
                ).param("email", email)
                .query { row, _ ->
                    LoginRecord(
                        row.getObject("id", UUID::class.java),
                        AccountType.valueOf(row.getString("account_type")),
                        row.getString("password_hash"),
                        row.getObject("activated_at", OffsetDateTime::class.java) != null,
                        row.getInt("failures"),
                        row.getObject("locked_until", OffsetDateTime::class.java),
                        row.getBoolean("administrator"),
                        row.getLong("mfa_generation"),
                    )
                }.optional()
                .orElse(null)
        val now = clock.instant().atOffset(ZoneOffset.UTC)
        val interactiveAccount =
            account?.takeIf {
                it.accountType == AccountType.HUMAN && it.accountType.allowsInteractiveLogin && it.hash != null
            }
        val locked = interactiveAccount?.lockedUntil?.isAfter(now) == true
        val hash = if (locked) dummyHash else interactiveAccount?.hash ?: dummyHash
        val matches = encoder.matches(password, hash)
        if (locked || interactiveAccount == null) return null
        if (!matches || !interactiveAccount.active) {
            val failures = if (interactiveAccount.lockedUntil == null) interactiveAccount.failures + 1 else 1
            val lock = if (failures >= policy.maximumFailures) now.plus(policy.lockDuration) else null
            updateAttempts(interactiveAccount.id, failures, lock)
            return null
        }
        updateAttempts(interactiveAccount.id, 0, null)
        return if (interactiveAccount.administrator) {
            LoginResult.Challenge(mfa.begin(interactiveAccount.id, interactiveAccount.generation))
        } else {
            LoginResult.Complete(LoginDetails.open(jdbc, interactiveAccount.id, now.toInstant()))
        }
    }

    private fun updateAttempts(
        id: UUID,
        failures: Int,
        lock: OffsetDateTime?,
    ) {
        jdbc
            .sql("update account set failures = :failures, locked_until = :lock where id = :id")
            .param("id", id)
            .param("failures", failures)
            .param("lock", lock, java.sql.Types.TIMESTAMP_WITH_TIMEZONE)
            .update()
    }

    override fun supports(authentication: Class<*>): Boolean =
        UsernamePasswordAuthenticationToken::class.java.isAssignableFrom(authentication)

    private data class LoginRecord(
        val id: UUID,
        val accountType: AccountType,
        val hash: String?,
        val active: Boolean,
        val failures: Int,
        val lockedUntil: OffsetDateTime?,
        val administrator: Boolean,
        val generation: Long,
    )

    private sealed interface LoginResult {
        class Complete(
            val authentication: Authentication,
        ) : LoginResult

        class Challenge(
            val challenge: MfaChallenge,
        ) : LoginResult
    }
}

internal class AdministratorMfaRequired(
    val challenge: MfaChallenge,
) : AuthenticationException("Second factor required")
