package com.github.teamjegl.auth.oauth

import com.github.teamjegl.auth.account.Accounts
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.jdbc.core.JdbcOperations
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.security.authentication.AuthenticationProvider
import org.springframework.security.core.Authentication
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.core.OAuth2ErrorCodes
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationToken
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.transaction.support.TransactionTemplate
import java.time.ZoneOffset

@Configuration(proxyBeanMethods = false)
class AuthorizationPersistence {
    @Bean
    fun authorizations(
        operations: JdbcOperations,
        clients: RegisteredClientRepository,
        jdbc: JdbcClient,
        transaction: TransactionTemplate,
    ): OAuth2AuthorizationService {
        val delegate = JdbcOAuth2AuthorizationService(operations, clients)
        return object : OAuth2AuthorizationService by delegate {
            override fun save(authorization: OAuth2Authorization) {
                transaction.executeWithoutResult {
                    delegate.save(authorization)
                    val token = authorization.refreshToken?.token ?: return@executeWithoutResult
                    jdbc
                        .sql(
                            """
                            insert into refresh_history (digest, family, client_id, expires_at)
                            values (:digest, :family, :client, :expires) on conflict (digest) do nothing
                            """.trimIndent(),
                        ).param("digest", Accounts.digest(token.tokenValue))
                        .param("family", authorization.id)
                        .param("client", authorization.registeredClientId)
                        .param("expires", requireNotNull(token.expiresAt).atOffset(ZoneOffset.UTC))
                        .update()
                }
            }
        }
    }

    @Bean
    fun refreshRotation(
        jdbc: JdbcClient,
        transaction: TransactionTemplate,
        authorizations: OAuth2AuthorizationService,
    ) = RefreshRotation(jdbc, transaction, authorizations)
}

class RefreshRotation(
    private val jdbc: JdbcClient,
    private val transaction: TransactionTemplate,
    private val authorizations: OAuth2AuthorizationService,
) {
    fun wrap(delegate: AuthenticationProvider): AuthenticationProvider =
        object : AuthenticationProvider by delegate {
            override fun authenticate(authentication: Authentication): Authentication? {
                val grant = authentication as OAuth2RefreshTokenAuthenticationToken
                val client = grant.principal as? OAuth2ClientAuthenticationToken
                val clientId = client?.registeredClient?.id
                if (client?.isAuthenticated != true || clientId == null) return delegate.authenticate(grant)
                return transaction.execute { rotate(grant, clientId, delegate) }
                    ?: throw OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT)
            }
        }

    private fun rotate(
        grant: OAuth2RefreshTokenAuthenticationToken,
        clientId: String,
        delegate: AuthenticationProvider,
    ): Authentication? {
        val family =
            jdbc
                .sql(
                    """
                    select authz.id from refresh_history history
                    join oauth2_authorization authz on authz.id = history.family
                    where history.digest = :digest and history.client_id = :client
                    for update of authz
                    """.trimIndent(),
                ).param("digest", Accounts.digest(grant.refreshToken))
                .param("client", clientId)
                .query(String::class.java)
                .optional()
                .orElse(null) ?: return null

        val current = authorizations.findById(family) ?: return null
        if (current.refreshToken?.token?.tokenValue != grant.refreshToken) {
            authorizations.remove(current)
            return null
        }

        return delegate.authenticate(grant)
    }
}
