package com.github.teamjegl.auth.account

import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.security.authentication.AuthenticationProvider
import org.springframework.security.authentication.BadCredentialsException
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.Authentication
import org.springframework.security.core.userdetails.User
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.stereotype.Component
import org.springframework.transaction.support.TransactionTemplate
import java.time.Clock
import java.time.OffsetDateTime
import java.time.ZoneOffset
import java.util.UUID

@Component
class AccountLogin(
    private val jdbc: JdbcClient,
    private val transaction: TransactionTemplate,
    private val encoder: PasswordEncoder,
    private val policy: AccountPolicy,
    private val clock: Clock,
) : AuthenticationProvider {
    private val dummyHash = encoder.encode(UUID.randomUUID().toString())

    override fun authenticate(authentication: Authentication): Authentication {
        val password = authentication.credentials.toString()
        if (password.length > 128) throw BadCredentialsException("Invalid credentials")
        return transaction.execute { login(authentication.name.trim().lowercase(), password) }
            ?: throw BadCredentialsException("Invalid credentials")
    }

    private fun login(
        email: String,
        password: String,
    ): Authentication? {
        val account =
            jdbc
                .sql("select id, password_hash, activated_at, failures, locked_until from accounts where email = :email for update")
                .param("email", email)
                .query { row, _ ->
                    LoginRecord(
                        row.getObject("id", UUID::class.java),
                        row.getString("password_hash"),
                        row.getObject("activated_at", OffsetDateTime::class.java) != null,
                        row.getInt("failures"),
                        row.getObject("locked_until", OffsetDateTime::class.java),
                    )
                }.optional()
                .orElse(null)
        val now = clock.instant().atOffset(ZoneOffset.UTC)
        if (account?.lockedUntil?.isAfter(now) == true) return null
        if (!encoder.matches(password, account?.hash ?: dummyHash) || account?.active != true) {
            if (account != null) {
                val failures = if (account.lockedUntil == null) account.failures + 1 else 1
                val lock = if (failures >= policy.maximumFailures) now.plus(policy.lockDuration) else null
                updateAttempts(account.id, failures, lock)
            }
            return null
        }
        updateAttempts(account.id, 0, null)
        val principal =
            User
                .withUsername(account.id.toString())
                .password("")
                .roles("USER")
                .build()
        return UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.authorities).apply {
            details = linkedMapOf("auth_time" to now.toEpochSecond())
        }
    }

    private fun updateAttempts(
        id: UUID,
        failures: Int,
        lock: OffsetDateTime?,
    ) {
        jdbc
            .sql("update accounts set failures = :failures, locked_until = :lock where id = :id")
            .param("id", id)
            .param("failures", failures)
            .param("lock", lock, java.sql.Types.TIMESTAMP_WITH_TIMEZONE)
            .update()
    }

    override fun supports(authentication: Class<*>): Boolean =
        UsernamePasswordAuthenticationToken::class.java.isAssignableFrom(authentication)

    private data class LoginRecord(
        val id: UUID,
        val hash: String,
        val active: Boolean,
        val failures: Int,
        val lockedUntil: OffsetDateTime?,
    )
}
