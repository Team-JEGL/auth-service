package com.github.teamjegl.auth.oauth

import com.github.teamjegl.auth.account.LoginDetails
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.security.core.Authentication
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationToken
import org.springframework.stereotype.Component
import java.util.UUID

/**
 * D-B16 & D-V41-28: Administrator scopes (`kind: admin` from E1 `scopes.yaml` plus AI management and kill-switch
 * scopes) are delegated only to an account that currently holds the ADMIN role and whose authentication behind the
 * grant completed MFA. Ineligible requests lose these scopes instead of failing, as RFC 6749 §3.3 allows, so a BFF
 * that asks every user for one fixed scope set keeps working for regular users.
 */
@Component
class AdministratorScopes(
    private val jdbc: JdbcClient,
) {
    /** Whether [principal] may hold administrator scopes now: ADMIN authority, MFA login and the stored role. */
    fun permits(principal: Authentication?): Boolean =
        principal != null &&
            principal.authorities.any { it.authority == ADMIN_AUTHORITY } &&
            LoginDetails.completedMfa(principal.details) &&
            currentAdministrator(principal.name)

    /** [scopes] without the administrator scopes [principal] may not hold. Used where the grant itself is narrowed. */
    fun narrow(
        scopes: Set<String>,
        principal: Authentication?,
    ): Set<String> = if (scopes.none(audiences::containsKey) || permits(principal)) scopes else scopes - audiences.keys

    private fun currentAdministrator(accountId: String): Boolean {
        val id = runCatching { UUID.fromString(accountId) }.getOrNull() ?: return false
        return jdbc
            .sql("select administrator from account where id = :id and account_type = 'HUMAN'")
            .param("id", id)
            .query(Boolean::class.javaObjectType)
            .optional()
            .orElse(false)
    }

    companion object {
        private const val ADMIN_AUTHORITY = "ROLE_ADMIN"

        /**
         * Administrator scopes requiring ADMIN role and completed MFA: E1 `scopes.yaml` `kind: admin` entries
         * (content, challenge, badge; D-B16), AI management / kill-switch scopes (D-V41-28) and the platform
         * administrator scope of community-v0.2.0 `scopes.yaml`.
         */
        val audiences: Map<String, String> =
            mapOf(
                "content.review:manage" to "content-service",
                "content.category:manage" to "content-service",
                "challenge:manage" to "challenge-service",
                "badge:manage" to "reward-service",
                "ai.agent:admin" to "ai-agent-service",
                "ai.kill-switch:approve" to "ai-agent-service",
                "ai.kill-switch:release" to "ai-agent-service",
                "community.space:admin" to "community-service",
            )
    }
}

/**
 * A refresh grant whose access token scopes were narrowed by one D-B16 decision ([administratorPermitted]), so the
 * token customizer reuses it instead of querying the role a second time.
 */
class AdministratorCheckedRefresh(
    grant: OAuth2RefreshTokenAuthenticationToken,
    scopes: Set<String>,
    val administratorPermitted: Boolean,
) : OAuth2RefreshTokenAuthenticationToken(
        grant.refreshToken,
        grant.principal as Authentication,
        scopes,
        grant.additionalParameters,
    )
