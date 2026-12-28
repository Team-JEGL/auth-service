package com.github.teamjegl.auth.oauth

import com.github.teamjegl.auth.account.AccountLogin
import com.github.teamjegl.auth.account.AdministratorMfaHttp
import com.github.teamjegl.auth.account.LoginDetails
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.KeyUse
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.source.ImmutableJWKSet
import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jose.proc.SecurityContext
import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.core.annotation.Order
import org.springframework.http.HttpMethod
import org.springframework.http.MediaType
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.security.authorization.AuthorizationDecision
import org.springframework.security.config.Customizer.withDefaults
import org.springframework.security.config.ObjectPostProcessor
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.core.OAuth2Error
import org.springframework.security.oauth2.core.OAuth2ErrorCodes
import org.springframework.security.oauth2.core.OAuth2TokenValidator
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.jwt.JwtValidators
import org.springframework.security.oauth2.jwt.MappedJwtClaimSetConverter
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationToken
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationProvider
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenRevocationAuthenticationProvider
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationProvider
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.security.web.SecurityFilterChain
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter
import org.springframework.security.web.context.SecurityContextHolderFilter
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher
import java.net.URI
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.time.Instant
import java.util.Date
import java.util.UUID

@ConfigurationProperties("auth.oauth")
data class OAuthPolicy(
    val issuer: URI,
    val signingJwk: Path,
    val clients: List<Client>,
    val backChannelLogout: BackChannelLogoutDelivery = BackChannelLogoutDelivery(),
) {
    /** Retry policy of the durable back-channel logout outbox. */
    data class BackChannelLogoutDelivery(
        val maxAttempts: Int = 8,
        val initialBackoff: Duration = Duration.ofSeconds(1),
        val maxBackoff: Duration = Duration.ofMinutes(5),
        val lease: Duration = Duration.ofSeconds(30),
        val timeout: Duration = Duration.ofSeconds(2),
        val batchSize: Int = 100,
    ) {
        init {
            require(maxAttempts >= 1 && batchSize >= 1)
            require(!initialBackoff.isNegative && !initialBackoff.isZero && maxBackoff >= initialBackoff)
            require(!timeout.isNegative && !timeout.isZero)
            require(lease > timeout.multipliedBy(2)) { "lease must exceed the HTTP connect and read timeouts" }
        }

        /** Delay before the next attempt after [attempts] failed ones: initial, 2x, 4x, ... capped at [maxBackoff]. */
        fun backoff(attempts: Int): Duration {
            val delay = initialBackoff.multipliedBy(1L shl (attempts - 1).coerceIn(0, MAX_DOUBLINGS))
            return if (delay > maxBackoff) maxBackoff else delay
        }

        private companion object {
            const val MAX_DOUBLINGS = 30
        }
    }

    data class Client(
        val id: String,
        val jwksUri: URI,
        val redirectUri: URI?,
        val userScopes: Set<String> = emptySet(),
        val serviceScopes: Set<String> = emptySet(),
        val postLogoutRedirectUri: URI? = null,
        val backChannelLogoutUri: URI? = null,
    )
}

@Configuration(proxyBeanMethods = false)
@Suppress("TooManyFunctions")
class OAuthConfiguration(
    private val policy: OAuthPolicy,
) {
    @Bean
    @Order(1)
    fun authorizationServer(
        http: HttpSecurity,
        rotation: RefreshRotation,
        settings: AuthorizationServerSettings,
        jdbc: JdbcClient,
        logout: OidcSessionLogout,
    ): SecurityFilterChain {
        val backChannelEnabled = policy.clients.any { it.backChannelLogoutUri != null }
        http
            .oauth2AuthorizationServer { server ->
                http.securityMatcher(server.endpointsMatcher)
                server
                    .oidc { oidc ->
                        oidc
                            .providerConfigurationEndpoint { endpoint ->
                                endpoint.providerConfigurationCustomizer {
                                    it
                                        .tokenEndpointAuthenticationMethods { methods ->
                                            methods.retainAll(setOf(ClientAuthenticationMethod.PRIVATE_KEY_JWT.value))
                                        }.claim("backchannel_logout_supported", backChannelEnabled)
                                        .claim("backchannel_logout_session_supported", backChannelEnabled)
                                }
                            }.logoutEndpoint { endpoint ->
                                endpoint.logoutResponseHandler(logout::complete)
                                endpoint.authenticationProviders { providers ->
                                    providers.replaceAll {
                                        if (it is OidcLogoutAuthenticationProvider) logout.wrap(it) else it
                                    }
                                }
                            }
                    }.tokenRevocationEndpoint { endpoint ->
                        endpoint.authenticationProviders { providers ->
                            providers.replaceAll {
                                if (it is OAuth2TokenRevocationAuthenticationProvider) rotation.wrapRevocation(it) else it
                            }
                        }
                    }.tokenEndpoint { endpoint ->
                        endpoint.authenticationProviders { providers ->
                            providers.replaceAll { if (it is OAuth2RefreshTokenAuthenticationProvider) rotation.wrap(it) else it }
                        }
                    }
            }.authorizeHttpRequests { it.anyRequest().authenticated() }
            .exceptionHandling {
                it.defaultAuthenticationEntryPointFor(
                    LoginUrlAuthenticationEntryPoint("/login"),
                    MediaTypeRequestMatcher(MediaType.TEXT_HTML),
                )
            }.oauth2ResourceServer { it.jwt(withDefaults()) }
        http.addFilterAfter(OpLoginFilter(settings.authorizationEndpoint, jdbc), SecurityContextHolderFilter::class.java)
        return http.build()
    }

    @Bean
    @Order(2)
    fun accountsApi(
        http: HttpSecurity,
        errors: SessionSecurityErrors,
        sessions: LoginSessions,
    ): SecurityFilterChain =
        http
            .securityMatcher("/api/**")
            .authorizeHttpRequests {
                it
                    .requestMatchers(HttpMethod.POST, "/api/v1/accounts", "/api/v1/email-verifications")
                    .access { principal, _ ->
                        val token = (principal.get() as? JwtAuthenticationToken)?.token
                        org.springframework.security.authorization
                            .AuthorizationDecision(token.canRegister())
                    }.requestMatchers(HttpMethod.GET, "/api/v1/sessions")
                    .access { principal, _ ->
                        AuthorizationDecision((principal.get() as? JwtAuthenticationToken)?.token.canManageSessions(sessions))
                    }.requestMatchers(HttpMethod.DELETE, "/api/v1/sessions", "/api/v1/sessions/{sessionId}")
                    .access { principal, _ ->
                        AuthorizationDecision((principal.get() as? JwtAuthenticationToken)?.token.canManageSessions(sessions))
                    }.requestMatchers(HttpMethod.POST, "/api/v1/internal/ai-accounts")
                    .access { principal, _ ->
                        AuthorizationDecision((principal.get() as? JwtAuthenticationToken)?.token.canProvisionAiAccounts())
                    }.requestMatchers(HttpMethod.GET, "/api/v1/internal/ai-accounts/{accountId}")
                    .access { principal, _ ->
                        AuthorizationDecision((principal.get() as? JwtAuthenticationToken)?.token.canProvisionAiAccounts())
                    }.anyRequest()
                    .denyAll()
            }.csrf { it.disable() }
            .sessionManagement { it.sessionCreationPolicy(org.springframework.security.config.http.SessionCreationPolicy.STATELESS) }
            .exceptionHandling { it.authenticationEntryPoint(errors).accessDeniedHandler(errors) }
            .oauth2ResourceServer { it.jwt(withDefaults()).authenticationEntryPoint(errors).accessDeniedHandler(errors) }
            .build()

    private fun Jwt?.canRegister(): Boolean =
        this != null && subject == "web-bff" && getClaimAsString("client_id") == "web-bff" &&
            "auth-service" in audience.orEmpty() && !hasClaim("roles") &&
            getClaimAsString("scope").orEmpty().split(' ').contains("auth.account:register")

    @Bean
    @Order(3)
    internal fun login(
        http: HttpSecurity,
        provider: AccountLogin,
        mfaHttp: AdministratorMfaHttp,
    ): SecurityFilterChain =
        http
            .authenticationProvider(provider)
            .authorizeHttpRequests {
                it
                    .requestMatchers("/login", "/login/mfa", "/error")
                    .permitAll()
                    .anyRequest()
                    .denyAll()
            }.formLogin {
                // Calling failureHandler here clears the generated page's failure URL.
                // Install MFA on the password filter after the page has been configured.
                it.failureUrl("/login?error").successHandler(mfaHttp::passwordSucceeded)
                it.withObjectPostProcessor(
                    object : ObjectPostProcessor<UsernamePasswordAuthenticationFilter> {
                        override fun <O : UsernamePasswordAuthenticationFilter> postProcess(filter: O): O =
                            filter.apply { setAuthenticationFailureHandler(mfaHttp::passwordFailed) }
                    },
                )
            }.build()

    @Bean
    fun authorizationServerSettings(): AuthorizationServerSettings {
        require(policy.issuer.scheme == "https" && policy.issuer.host != null && !policy.issuer.toString().endsWith("/"))
        return AuthorizationServerSettings.builder().issuer(policy.issuer.toString()).build()
    }

    @Bean
    fun registeredClients(): InMemoryRegisteredClientRepository = InMemoryRegisteredClientRepository(policy.clients.map(::registeredClient))

    private fun registeredClient(client: OAuthPolicy.Client): RegisteredClient {
        require(client.jwksUri.isAbsolute)
        require(client.userScopes.all { it in delegatedAudiences || it in oidcScopes })
        require(client.redirectUri != null || client.userScopes.isEmpty())
        require(client.serviceScopes.all { it in serviceScopes[client.id].orEmpty() })
        require(client.redirectUri == null || client.id == "web-bff")
        require(client.redirectUri == null || client.userScopes.any { it in userAudiences })
        val builder =
            RegisteredClient
                .withId(client.id)
                .clientId(client.id)
                .clientAuthenticationMethod(ClientAuthenticationMethod.PRIVATE_KEY_JWT)
                .clientSettings(
                    ClientSettings
                        .builder()
                        .jwkSetUrl(client.jwksUri.toString())
                        .tokenEndpointAuthenticationSigningAlgorithm(SignatureAlgorithm.RS256)
                        .requireProofKey(client.redirectUri != null)
                        .build(),
                ).tokenSettings(
                    TokenSettings
                        .builder()
                        .accessTokenTimeToLive(Duration.ofMinutes(15))
                        .refreshTokenTimeToLive(Duration.ofDays(30))
                        .reuseRefreshTokens(false)
                        .build(),
                )
        if (client.redirectUri != null) {
            builder
                .redirectUri(client.redirectUri.toString())
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
        }
        validateBackChannelLogout(client)
        client.postLogoutRedirectUri?.let { uri ->
            require(client.redirectUri != null && uri.scheme == "https" && uri.host != null)
            require(uri.fragment == null && uri.userInfo == null)
            builder.postLogoutRedirectUri(uri.toString())
        }
        if (client.serviceScopes.isNotEmpty()) builder.authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
        return builder.scopes { it.addAll(client.userScopes + client.serviceScopes) }.build()
    }

    private fun validateBackChannelLogout(client: OAuthPolicy.Client) {
        val uri = client.backChannelLogoutUri ?: return
        require(client.redirectUri != null && "openid" in client.userScopes)
        require(uri.scheme == "https" && uri.host != null && uri.fragment == null && uri.userInfo == null)
    }

    @Bean
    fun signingKey(): RSAKey {
        val key = RSAKey.parse(Files.readString(policy.signingJwk))
        require(key.isPrivate && key.size() >= 2048 && !key.keyID.isNullOrBlank())
        require(key.algorithm == JWSAlgorithm.RS256 && key.keyUse == KeyUse.SIGNATURE)
        return key
    }

    @Bean
    fun jwkSource(key: RSAKey): JWKSource<SecurityContext> = ImmutableJWKSet(JWKSet(key))

    @Bean
    fun jwtDecoder(key: RSAKey): JwtDecoder {
        val defaults = MappedJwtClaimSetConverter.withDefaults(emptyMap())
        return NimbusJwtDecoder.withPublicKey(key.toRSAPublicKey()).signatureAlgorithm(SignatureAlgorithm.RS256).build().apply {
            setClaimSetConverter { raw ->
                val converted = LinkedHashMap(defaults.convert(raw))
                // MappedJwtClaimSetConverter synthesizes iat = exp - 1s when absent; drop it so missing iat fails closed.
                if (raw["iat"] == null) converted.remove("iat")
                converted
            }
            setJwtValidator(
                DelegatingOAuth2TokenValidator(
                    JwtValidators.createDefaultWithIssuer(policy.issuer.toString()),
                    accessTokenContractValidator(key.keyID),
                ),
            )
        }
    }

    // AUTH_INTERFACE.md §4.1–4.2: enforce kid match, mandatory exp/iat (<= 60s skew), and mandatory jti.
    private fun accessTokenContractValidator(expectedKid: String): OAuth2TokenValidator<Jwt> =
        OAuth2TokenValidator { jwt ->
            val maxIssuedAt = Instant.now().plus(MAX_CLOCK_SKEW)
            val valid =
                jwt.headers["kid"] == expectedKid &&
                    jwt.expiresAt != null &&
                    jwt.issuedAt != null &&
                    !requireNotNull(jwt.issuedAt).isAfter(maxIssuedAt) &&
                    !jwt.id.isNullOrBlank()
            if (valid) {
                OAuth2TokenValidatorResult.success()
            } else {
                OAuth2TokenValidatorResult.failure(OAuth2Error("invalid_token", "The access token is invalid", null))
            }
        }

    @Bean
    fun tokenClaims(
        sessions: LoginSessions,
        administratorScopes: AdministratorScopes,
    ): OAuth2TokenCustomizer<JwtEncodingContext> =
        OAuth2TokenCustomizer { context ->
            when (context.tokenType.value) {
                OAuth2TokenType.ACCESS_TOKEN.value -> {
                    customizeAccessToken(context, sessions, administratorScopes)
                }

                OidcParameterNames.ID_TOKEN -> {
                    context.claims.claim(
                        "sid",
                        sessions.idFor(requireNotNull(context.authorization).id).toString(),
                    )
                }
            }
        }

    private fun customizeAccessToken(
        context: JwtEncodingContext,
        sessions: LoginSessions,
        administratorScopes: AdministratorScopes,
    ) {
        val client = context.registeredClient.clientId
        val service = context.authorizationGrantType == AuthorizationGrantType.CLIENT_CREDENTIALS
        val scopes = context.authorizedScopes
        val mapping = if (service) serviceScopes[client].orEmpty() else delegatedAudiences
        // D-B16: code issuance and refresh already narrow the scopes; this re-check fails closed if the role was
        // revoked after the code was issued. A refresh carries its single decision, so the role is not read twice.
        val ineligibleAdministrator =
            !service && scopes.any(AdministratorScopes.audiences::containsKey) && !administratorPermitted(context, administratorScopes)
        val unregistered = scopes.any { it !in mapping && (service || it !in oidcScopes) }
        if (ineligibleAdministrator || unregistered) {
            throw OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_SCOPE)
        }
        val audience = scopes.mapNotNull(mapping::get).distinct().sorted()
        if (audience.isEmpty()) throw OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_SCOPE)
        if (client == "svc-community") validateCommunityTarget(context, audience.single())
        val claims = context.claims
        claims
            .audience(audience)
            .id(UUID.randomUUID().toString())
            .claim("client_id", client)
            .claim("scope", scopes.sorted().joinToString(" "))
        if (!service) {
            val principal = requireNotNull(context.getPrincipal<org.springframework.security.core.Authentication>())
            val roles =
                principal.authorities
                    .mapNotNull { it.authority }
                    .filter { it.startsWith("ROLE_") }
                    .map { it.removePrefix("ROLE_") }
            val authTime = Date.from(Instant.ofEpochSecond(LoginDetails.authTime(principal.details)))
            claims
                .subject(principal.name)
                .claim("roles", roles)
                .claim("auth_time", authTime)
                .claim("amr", if (LoginDetails.completedMfa(principal.details)) listOf("pwd", "otp", "mfa") else listOf("pwd"))
                .claim("sid", sessions.idFor(requireNotNull(context.authorization).id).toString())
        } else {
            claims.subject(client)
        }
    }

    private fun validateCommunityTarget(
        context: JwtEncodingContext,
        audience: String,
    ) {
        val grant = requireNotNull(context.getAuthorizationGrant<OAuth2ClientCredentialsAuthenticationToken>())
        for (name in listOf("audience", "resource")) {
            val target = grant.additionalParameters[name] ?: continue
            if (target != audience) throw OAuth2AuthenticationException("invalid_target")
        }
    }

    private fun administratorPermitted(
        context: JwtEncodingContext,
        administratorScopes: AdministratorScopes,
    ): Boolean =
        when (val grant = context.getAuthorizationGrant<org.springframework.security.core.Authentication>()) {
            is AdministratorCheckedRefresh -> grant.administratorPermitted
            else -> administratorScopes.permits(context.getPrincipal())
        }

    companion object {
        private val MAX_CLOCK_SKEW: Duration = Duration.ofSeconds(60)
        private val oidcScopes = setOf("openid", "profile", "email", "offline_access")
        internal val userAudiences =
            mapOf(
                "auth.account:read" to "auth-service",
                "auth.session:manage" to "auth-service",
                "user.profile:read" to "user-service",
                "user.profile:write" to "user-service",
                // E1 / Q-04 (D-V41-09·104, DL-U01): other-user profile view/search and profile privacy settings.
                "user.profile.public:read" to "user-service",
                "user.privacy:read" to "user-service",
                "user.privacy:write" to "user-service",
                "challenge.participation:read" to "challenge-service",
                "challenge.participation:write" to "challenge-service",
                "reward:read" to "reward-service",
                "badge.award:read" to "reward-service",
                "notification:read" to "notification-service",
                "notification:write" to "notification-service",
                // E1 (contracts/common-platform/e1-v0.1.0/auth-service/scopes.yaml): social.group:* and
                // social.membership:read are held. Administrator scopes (D-B16 content/challenge/badge and
                // D-V41-28 AI admin/kill-switch) are in AdministratorScopes (ADMIN role and MFA).
                "social.relationship:read" to "social-service",
                "social.relationship:write" to "social-service",
                "content.catalog:read" to "content-service",
                "content.catalog:write" to "content-service",
                "activity.record:read" to "activity-service",
                "activity.record:write" to "activity-service",
                // DL-AI01 / DL-A01 (Duet-D75, D-V41-115): AI info-desk shift/handoff user scopes.
                "ai.info-desk:read" to "ai-agent-service",
                "ai.info-desk.handoff:write" to "ai-agent-service",
                // community-v0.2.0 scopes.yaml: community.space:admin is in AdministratorScopes.
                "community.space:read" to "community-service",
                "community.space:write" to "community-service",
            )
        private val delegatedAudiences = userAudiences + AdministratorScopes.audiences
        private val serviceScopes =
            mapOf(
                "web-bff" to mapOf("auth.account:register" to "auth-service"),
                "svc-auth-service" to mapOf("notification.email:send" to "notification-service"),
                "svc-notification-service" to mapOf("auth.account.contact:read" to "auth-service"),
                "svc-ai-agent" to
                    mapOf(
                        "auth.ai-account:provision" to "auth-service",
                        "ai.inference:invoke" to "ai-gateway",
                        "user.ai-profile:write" to "user-service",
                    ),
                "svc-ai-gateway" to mapOf("ai.task:read" to "ai-agent-service"),
                "svc-content" to mapOf("social.relationship.internal:read" to "social-service"),
                "svc-activity" to mapOf("social.relationship.internal:read" to "social-service"),
                "svc-community" to mapOf("social.relationship.internal:read" to "social-service"),
                "svc-user" to mapOf("social.relationship.internal:read" to "social-service"),
                "svc-challenge" to mapOf("reward.badge:verify" to "reward-service"),
            )

        /**
         * Service scopes whose contract (community-v0.2.0 `scopes.yaml`) lists no client yet (`clients: []`). They are
         * deliberately absent from [serviceScopes] and [delegatedAudiences], so no client can register or obtain them.
         * Once the contract names a consumer, move the entry to that client in [serviceScopes].
         */
        internal val unassignedServiceScopes = mapOf("community.access:check" to "community-service")
    }
}
