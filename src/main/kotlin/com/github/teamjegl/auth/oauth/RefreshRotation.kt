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
             * Code issuance (a code grant saved before any access token) stores the scopes the token endpoint will
             * grant, so administrator scopes the user may not hold are dropped from the grant here. Later saves keep
             * the grant as is: refresh only narrows the access token it issues (see [RefreshRotation]).
             *
             * Pushed authorization requests are disabled (pushedAuthorizationRequestEndpoint is not configured).
             * Enabling them needs this hook to tell the pushed request record (saved without a user principal, which
             * the OP login check below rejects) from code issuance, plus a test of the request_uri path.
             */
            private fun withoutIneligibleAdministratorScopes(authorization: OAuth2Authorization): OAuth2Authorization {
                if (authorization.authorizationGrantType != AuthorizationGrantType.AUTHORIZATION_CODE ||
                    authorization.accessToken != null
                ) {
                    return authorization
                }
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

            private fun lockActiveHumanOpLogin(opLoginId: java.util.UUID) {
                val active =
                    jdbc
                        .sql(
                            """
                            select not login.revoked and account.account_type = 'HUMAN'
                            from op_login login join account on account.id = login.account_id
                            where login.id = :id for update of login
                            """.trimIndent(),
                        ).param("id", opLoginId)
                        .query(Boolean::class.javaObjectType)
                        .optional()
                        .orElse(false)
                if (!active) throw OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT)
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
                    if (opLoginId != null) lockActiveHumanOpLogin(opLoginId)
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

    /**
     * Re-checks D-B16 on every refresh (RFC 6749 §6). The request must stay within the original grant, checked
     * before anything is narrowed, so a scope that was never granted is `invalid_scope`. Administrator scopes the
     * user may not hold now are then left out of the access token only: the delegate keeps the authorization's
     * scopes, so the replacement refresh token has the same scope and a restored role applies on the next refresh.
     * The single eligibility decision travels with the grant to the token customizer.
     */
    private fun withEligibleScopes(
        grant: OAuth2RefreshTokenAuthenticationToken,
        current: OAuth2Authorization,
    ): AdministratorCheckedRefresh {
        val granted = current.authorizedScopes
        val client = (grant.principal as OAuth2ClientAuthenticationToken).registeredClient
        val refreshAllowed = client?.authorizationGrantTypes?.contains(AuthorizationGrantType.REFRESH_TOKEN) == true
        // SAS order: a client not allowed the refresh grant is unauthorized_client, then an expired or invalidated
        // refresh token is invalid_grant, both before the scope is compared.
        val rejection =
            when {
                !refreshAllowed -> OAuth2ErrorCodes.UNAUTHORIZED_CLIENT
                current.refreshToken?.isActive != true -> OAuth2ErrorCodes.INVALID_GRANT
                !granted.containsAll(grant.scopes) -> OAuth2ErrorCodes.INVALID_SCOPE
                else -> null
            }
        if (rejection != null) throw OAuth2AuthenticationException(rejection)
        val requested = grant.scopes.ifEmpty { granted }
        val permitted =
            requested.none(AdministratorScopes.audiences::containsKey) ||
                administratorScopes.permits(current.getAttribute<Authentication>(Principal::class.java.name))
        val scopes = if (permitted) requested else requested - AdministratorScopes.audiences.keys
        // An empty scope parameter means "all authorized scopes" to the delegate, so never pass one through.
        if (scopes.isEmpty()) throw OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_SCOPE)
        return AdministratorCheckedRefresh(grant, scopes, permitted)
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
