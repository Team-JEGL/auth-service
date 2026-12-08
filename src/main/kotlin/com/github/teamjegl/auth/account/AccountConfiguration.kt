package com.github.teamjegl.auth.account

import org.springframework.beans.factory.annotation.Value
import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.http.MediaType
import org.springframework.http.client.JdkClientHttpRequestFactory
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.web.client.RestClient
import org.springframework.web.util.UriComponentsBuilder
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
    fun verificationEmail(policy: AccountPolicy): VerificationEmail {
        val http = HttpClient.newBuilder().connectTimeout(policy.notificationTimeout).build()
        val factory = JdkClientHttpRequestFactory(http).apply { setReadTimeout(policy.notificationTimeout) }
        val client =
            RestClient
                .builder()
                .baseUrl(policy.notificationUrl.toString())
                .requestFactory(factory)
                .build()
        return VerificationEmail { id, accountId, recipient, token, expiresAt ->
            val actionUrl =
                UriComponentsBuilder
                    .fromUri(policy.verificationPage)
                    .queryParam("token", token)
                    .build()
                    .toUriString()
            client
                .post()
                .uri("/api/v1/emails")
                .header("Idempotency-Key", id.toString())
                .contentType(MediaType.APPLICATION_JSON)
                .body(
                    mapOf(
                        "userId" to accountId.toString(),
                        "recipient" to recipient,
                        "template" to "EMAIL_VERIFICATION",
                        "locale" to "ko-KR",
                        "params" to mapOf("actionUrl" to actionUrl, "expiresAt" to expiresAt.toString()),
                    ),
                ).retrieve()
                .toBodilessEntity()
        }
    }
}
