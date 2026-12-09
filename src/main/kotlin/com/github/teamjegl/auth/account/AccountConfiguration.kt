package com.github.teamjegl.auth.account

import com.github.teamjegl.auth.oauth.OAuthPolicy
import org.springframework.beans.factory.annotation.Value
import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.http.MediaType
import org.springframework.http.client.JdkClientHttpRequestFactory
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings
import org.springframework.web.client.RestClient
import org.springframework.web.util.UriComponentsBuilder
import tools.jackson.databind.json.JsonMapper
import java.net.URI
import java.net.http.HttpClient
import java.time.Clock
import java.time.Duration

@ConfigurationProperties("auth.account")
data class AccountPolicy(
    val minimumPasswordLength: Int,
    val verificationLifetime: Duration,
    val maximumFailures: Int,
    val lockDuration: Duration,
    val notificationUrl: URI,
    val verificationPage: URI,
    val notificationTimeout: Duration,
) {
    init {
        require(minimumPasswordLength in 1..128 && maximumFailures > 0)
        require(listOf(verificationLifetime, lockDuration, notificationTimeout).all { it > Duration.ZERO })
    }
}

@ConfigurationProperties("auth.account.argon2")
class Argon2Policy(
    val memoryKib: Int = MINIMUM_MEMORY_KIB,
    val iterations: Int = MINIMUM_ITERATIONS,
    val parallelism: Int = 1,
) {
    init {
        require(memoryKib >= MINIMUM_MEMORY_KIB && iterations >= MINIMUM_ITERATIONS && parallelism >= 1)
    }

    private companion object {
        const val MINIMUM_MEMORY_KIB = 19 * 1024
        const val MINIMUM_ITERATIONS = 2
    }
}

@Configuration(proxyBeanMethods = false)
class AccountConfiguration {
    @Bean
    fun clock(): Clock = Clock.systemUTC()

    @Bean
    fun passwordEncoder(policy: Argon2Policy): PasswordEncoder =
        Argon2PasswordEncoder(16, 32, policy.parallelism, policy.memoryKib, policy.iterations)

    @Bean
    fun verificationCipher(
        @Value("\${auth.account.verification-outbox-key}") encodedKey: String,
    ) = SecretCipher(encodedKey)

    @Bean
    fun accounts(
        store: AccountStore,
        encoder: PasswordEncoder,
        clock: Clock,
        policy: AccountPolicy,
    ) = Accounts(store, { requireNotNull(encoder.encode(it)) }, clock, policy.minimumPasswordLength, policy.verificationLifetime)

    @Bean
    fun notificationAccessTokens(
        account: AccountPolicy,
        client: NotificationClientPolicy,
        oauth: OAuthPolicy,
        settings: AuthorizationServerSettings,
        clock: Clock,
    ): ServiceAccessTokens {
        val registered = oauth.clients.firstOrNull { it.id == client.clientId }
        require(registered != null && NOTIFICATION_SCOPE in registered.serviceScopes) {
            "auth.oauth.clients must register ${client.clientId} with service scope $NOTIFICATION_SCOPE"
        }
        val endpoint = "${settings.issuer}${settings.tokenEndpoint}"
        return ServiceAccessTokens(
            http = restClient(account.notificationTimeout),
            tokenUri = client.tokenUri ?: URI.create(endpoint),
            credentials = ServiceClientCredentials(client.clientId, client.signingKey(), endpoint),
            scope = NOTIFICATION_SCOPE,
            clock = clock,
            refreshSkew = client.refreshSkew,
        )
    }

    @Bean
    fun verificationEmail(
        policy: AccountPolicy,
        tokens: ServiceAccessTokens,
    ): VerificationEmail {
        val client =
            restClient(policy.notificationTimeout)
                .mutate()
                .baseUrl(policy.notificationUrl.toString())
                .build()
        return VerificationEmail { id, accountId, recipient, token, expiresAt ->
            val actionUrl =
                UriComponentsBuilder
                    .fromUri(policy.verificationPage)
                    .queryParam("token", token)
                    .build()
                    .toUriString()
            // Serialized here so the body, which carries the verification link, never passes the converters' DEBUG logging.
            val body =
                MAPPER.writeValueAsBytes(
                    mapOf(
                        "userId" to accountId.toString(),
                        "recipient" to recipient,
                        "template" to "EMAIL_VERIFICATION",
                        "locale" to "ko-KR",
                        "params" to mapOf("actionUrl" to actionUrl, "expiresAt" to expiresAt.toString()),
                    ),
                )
            val send = { access: String ->
                client
                    .post()
                    .uri("/api/v1/emails")
                    .headers { it.setBearerAuth(access) }
                    .header("Idempotency-Key", id.toString())
                    .contentType(MediaType.APPLICATION_JSON)
                    .opaqueBody(body)
                    // Only a 2xx means the mail was accepted. Anything else, including redirects, fails with the status
                    // alone so the outbox keeps the entry; response bodies and headers are never read or retained.
                    .exchange { _, response ->
                        val status = response.statusCode
                        if (!status.is2xxSuccessful) throw NotificationDeliveryException(status.value())
                    }
            }
            val access = tokens.current()
            try {
                send(access)
            } catch (failure: NotificationDeliveryException) {
                if (!failure.unauthorized) throw failure
                // The token may have been revoked or rotated keys; reissue once, then leave retries to the outbox.
                tokens.reject(access)
                send(tokens.current())
            }
        }
    }

    // The JDK client does not follow redirects by default, so the bearer token never leaves the configured host.
    private fun restClient(timeout: Duration): RestClient {
        val http = HttpClient.newBuilder().connectTimeout(timeout).build()
        val factory = JdkClientHttpRequestFactory(http).apply { setReadTimeout(timeout) }
        return RestClient.builder().requestFactory(factory).build()
    }

    private companion object {
        const val NOTIFICATION_SCOPE = "notification.email:send"
        val MAPPER: JsonMapper = JsonMapper.shared()
    }
}
