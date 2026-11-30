package com.github.teamjegl.auth.account

import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.Authentication
import org.springframework.security.core.authority.FactorGrantedAuthority
import org.springframework.security.core.userdetails.User
import java.time.Instant
import java.util.UUID

/**
 * Authenticated login state stored with OAuth2 authorizations.
 *
 * The authorization service persists this authentication through the Spring Security
 * Jackson allowlist, so details hold only allowlisted types: a LinkedHashMap of strings.
 * The token claim converts auth_time back to the numeric contract type.
 */
object LoginDetails {
    private const val AUTH_TIME = "auth_time"
    private const val OP_LOGIN_ID = "op_login_id"
    private const val MFA = "mfa"

    fun authentication(
        accountId: UUID,
        authTime: Instant,
        opLoginId: UUID? = null,
        administrator: Boolean = false,
    ): Authentication {
        val principal =
            User
                .withUsername(accountId.toString())
                .password("")
                .authorities("ROLE_USER")
                .let { if (administrator) it.authorities("ROLE_USER", "ROLE_ADMIN") else it }
                .build()
        val passwordFactor =
            FactorGrantedAuthority
                .withAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY)
                .issuedAt(authTime)
                .build()
        return UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.authorities + passwordFactor).apply {
            details =
                linkedMapOf(AUTH_TIME to authTime.epochSecond.toString()).apply {
                    if (opLoginId != null) put(OP_LOGIN_ID, opLoginId.toString())
                    if (administrator) put(MFA, "true")
                }
        }
    }

    internal fun open(
        jdbc: JdbcClient,
        account: UUID,
        at: Instant,
        administrator: Boolean = false,
    ): Authentication {
        val id = UUID.randomUUID()
        jdbc
            .sql("insert into op_login (id, account_id) values (:id, :account)")
            .param("id", id)
            .param("account", account)
            .update()
        return authentication(account, at, id, administrator)
    }

    internal fun completedMfa(details: Any?): Boolean = (details as? Map<*, *>)?.get(MFA) == "true"

    fun authTime(details: Any?): Long = requireNotNull((details as? Map<*, *>)?.get(AUTH_TIME) as? String).toLong()

    internal fun opLoginId(details: Any?): UUID? = ((details as? Map<*, *>)?.get(OP_LOGIN_ID) as? String)?.let(UUID::fromString)
}
