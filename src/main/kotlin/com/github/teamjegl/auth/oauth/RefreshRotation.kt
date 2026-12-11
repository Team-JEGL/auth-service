package com.github.teamjegl.auth.oauth

import com.github.teamjegl.auth.account.Accounts
import com.github.teamjegl.auth.account.LoginDetails
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.jdbc.core.JdbcOperations
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.security.authentication.AuthenticationProvider
import org.springframework.security.core.Authentication
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.core.OAuth2ErrorCodes
import org.springframework.security.oauth2.core.OAuth2RefreshToken
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationToken
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenRevocationAuthenticationToken
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.transaction.support.TransactionTemplate
import java.security.Principal
import java.time.Instant
import java.time.ZoneOffset

@Configuration(proxyBeanMethods = false)
class AuthorizationPersistence {
    @Bean
    fun authorizations(
        operations: JdbcOperations,
        clients: RegisteredClientRepository,
        jdbc: JdbcClient,
        transaction: TransactionTemplate,
        administratorScopes: AdministratorScopes,
    ): OAuth2AuthorizationService {
        val delegate = JdbcOAuth2AuthorizationService(operations, clients)
        return object : OAuth2AuthorizationService by delegate {
            override fun findById(id: String): OAuth2Authorization? = delegate.findById(id)?.takeUnless(::revoked)

            override fun findByToken(
                token: String,
                tokenType: OAuth2TokenType?,
            ): OAuth2Authorization? = delegate.findByToken(token, tokenType)?.takeUnless(::revoked)

            private fun revoked(authorization: OAuth2Authorization): Boolean =
                jdbc
                    .sql("select session_revoked from oauth2_authorization where id = :id")
                    .param("id", authorization.id)
                    .query(Boolean::class.javaObjectType)
                    .optional()
                    .orElse(true)

            /**
             * Code issuance stores the scopes the token endpoint will grant, so administrator scopes the user may not
             * hold are dropped here (this also covers pushed authorization requests). Later saves of the same family
             * drop them for good once the role is revoked.
             */
            private fun withoutIneligibleAdministratorScopes(authorization: OAuth2Authorization): OAuth2Authorization {
                if (authorization.authorizationGrantType != AuthorizationGrantType.AUTHORIZATION_CODE) return authorization
                val principal = authorization.getAttribute<Authentication>(Principal::class.java.name)
                val scopes = administratorScopes.narrow(authorization.authorizedScopes, principal)
                if (scopes == authorization.authorizedScopes) return authorization
                return OAuth2Authorization.from(authorization).authorizedScopes(scopes).build()
            }

            private fun lockActiveAuthorization(id: String) {
                jdbc
                    .sql("select id from oauth2_authorization where id = :id and not session_revoked for update")
                    .param("id", id)
                    .query(String::class.java)
                    .optional()
                    .orElseThrow { OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT) }
            }

            override fun save(requested: OAuth2Authorization) {
                transaction.executeWithoutResult {
                    val authorization = withoutIneligibleAdministratorScopes(requested)
                    val opLoginId =
                        if (authorization.authorizationGrantType == AuthorizationGrantType.AUTHORIZATION_CODE &&
                            authorization.accessToken == null
                        ) {
                            authorization
                                .getAttribute<Authentication>(Principal::class.java.name)
                                ?.let { LoginDetails.opLoginId(it.details) }
                                ?: throw OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT)
                        } else {
                            null
                        }
                    if (opLoginId != null) {
                        val active =
                            jdbc
                                .sql("select not revoked from op_login where id = :id for update")
                                .param("id", opLoginId)
                                .query(Boolean::class.javaObjectType)
                                .optional()
                                .orElse(false)
                        if (!active) throw OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT)
                    }
                    if (authorization.accessToken != null &&
                        authorization.authorizationGrantType == AuthorizationGrantType.AUTHORIZATION_CODE
                    ) {
                        lockActiveAuthorization(authorization.id)
                    }
                    delegate.save(authorization)
                    if (opLoginId != null) {
                        jdbc
                            .sql("update oauth2_authorization set op_login_id = :login where id = :id")
                            .param("login", opLoginId)
                            .param("id", authorization.id)
                            .update()
                    }
                    if (authorization.authorizationGrantType == AuthorizationGrantType.AUTHORIZATION_CODE) {
                        jdbc
                            .sql("update oauth2_authorization set session_id = :sid where id = :id and session_id is null")
                            .param("sid", Accounts.uuidV7(Instant.now()))
                            .param("id", authorization.id)
                            .update()
                    }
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
        revocations: SessionRevocations,
        administratorScopes: AdministratorScopes,
    ) = RefreshRotation(jdbc, transaction, authorizations, revocations, administratorScopes)
}

class RefreshRotation(
    private val jdbc: JdbcClient,
    private val transaction: TransactionTemplate,
    private val authorizations: OAuth2AuthorizationService,
    private val revocations: SessionRevocations,
    private val administratorScopes: AdministratorScopes,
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

    fun wrapRevocation(delegate: AuthenticationProvider): AuthenticationProvider =
        object : AuthenticationProvider by delegate {
            override fun authenticate(authentication: Authentication): Authentication? {
                val request = authentication as OAuth2TokenRevocationAuthenticationToken
                val client = request.principal as? OAuth2ClientAuthenticationToken
                val clientId = client?.registeredClient?.id
                if (client?.isAuthenticated != true || clientId == null) return delegate.authenticate(request)

                return transaction.execute {
                    val family = lockFamily(request.token, clientId)
                    if (family != null) {
                        revocations.mark("id = :id", mapOf("id" to family))
                        OAuth2TokenRevocationAuthenticationToken(OAuth2RefreshToken(request.token, Instant.now()), client)
                    } else {
                        lockAccessToken(request.token, clientId)
                        delegate.authenticate(request)
                    }
                }
            }
        }

    private fun lockAccessToken(
        token: String,
        clientId: String,
    ) {
        jdbc
            .sql(
                """
                select id from oauth2_authorization
                where access_token_value = :token and registered_client_id = :client
                for update
                """.trimIndent(),
            ).param("token", token)
            .param("client", clientId)
            .query(String::class.java)
            .optional()
    }

    private fun rotate(
        grant: OAuth2RefreshTokenAuthenticationToken,
        clientId: String,
        delegate: AuthenticationProvider,
    ): Authentication? {
        val family = lockFamily(grant.refreshToken, clientId) ?: return null

        val current = authorizations.findById(family) ?: return null
        if (current.refreshToken?.token?.tokenValue != grant.refreshToken) {
            revocations.mark("id = :id", mapOf("id" to family))
            return null
        }

        return delegate.authenticate(withEligibleScopes(grant, current))
    }

    /** Re-checks D-B16 on refresh: a revoked ADMIN role drops the administrator scopes from the new tokens. */
    private fun withEligibleScopes(
        grant: OAuth2RefreshTokenAuthenticationToken,
        current: OAuth2Authorization,
    ): OAuth2RefreshTokenAuthenticationToken {
        val requested = grant.scopes.ifEmpty { current.authorizedScopes }
        val scopes = administratorScopes.narrow(requested, current.getAttribute<Authentication>(Principal::class.java.name))
        if (scopes == requested) return grant
        // An empty scope parameter means "all authorized scopes" to the delegate, so never pass one through.
        if (scopes.isEmpty()) throw OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_SCOPE)
        return OAuth2RefreshTokenAuthenticationToken(
            grant.refreshToken,
            grant.principal as Authentication,
            scopes,
            grant.additionalParameters,
        )
    }

    private fun lockFamily(
        token: String,
        clientId: String,
    ): String? =
        jdbc
            .sql(
                """
                select authz.id from refresh_history history
                join oauth2_authorization authz on authz.id = history.family
                where history.digest = :digest and history.client_id = :client and not authz.session_revoked
                for update of authz
                """.trimIndent(),
            ).param("digest", Accounts.digest(token))
            .param("client", clientId)
            .query(String::class.java)
            .optional()
            .orElse(null)
}
