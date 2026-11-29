package com.github.teamjegl.auth.account

import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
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
class AccountPolicy(
    val minimumPasswordLength: Int,
    val verificationLifetime: Duration,
    val maximumFailures: Int,
    val lockDuration: Duration,
    val notificationUrl: URI,
    val verificationPage: URI,
    val notificationTimeout: Duration,
    val verificationOutboxKey: String,
    val argon2MemoryKib: Int = MINIMUM_MEMORY_KIB,
    val argon2Iterations: Int = MINIMUM_ITERATIONS,
    val argon2Parallelism: Int = 1,
) {
    init {
        require(minimumPasswordLength in 1..128 && maximumFailures > 0)
        require(listOf(verificationLifetime, lockDuration, notificationTimeout).all { it > Duration.ZERO })
        require(argon2MemoryKib >= MINIMUM_MEMORY_KIB && argon2Iterations >= MINIMUM_ITERATIONS && argon2Parallelism >= 1)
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
    fun passwordEncoder(policy: AccountPolicy): PasswordEncoder =
        Argon2PasswordEncoder(16, 32, policy.argon2Parallelism, policy.argon2MemoryKib, policy.argon2Iterations)

    @Bean
    fun verificationCipher(policy: AccountPolicy) = VerificationCipher(policy.verificationOutboxKey)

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
        return VerificationEmail { id, recipient, token ->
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
                .body(
                    mapOf(
                        "recipient" to recipient,
                        "template" to "EMAIL_VERIFICATION",
                        "locale" to "ko-KR",
                        "variables" to mapOf("actionUrl" to actionUrl),
                    ),
                ).retrieve()
                .toBodilessEntity()
        }
    }
}
