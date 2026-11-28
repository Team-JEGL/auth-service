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
import java.util.UUID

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

@Configuration(proxyBeanMethods = false)
class AccountConfiguration {
    @Bean
    fun clock(): Clock = Clock.systemUTC()

    @Bean
    fun passwordEncoder(): PasswordEncoder = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8()

    @Bean
    fun accounts(
        store: AccountStore,
        encoder: PasswordEncoder,
        email: VerificationEmail,
        clock: Clock,
        policy: AccountPolicy,
    ) = Accounts(store, { requireNotNull(encoder.encode(it)) }, email, clock, policy.minimumPasswordLength, policy.verificationLifetime)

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
        return VerificationEmail { recipient, token ->
            val actionUrl =
                UriComponentsBuilder
                    .fromUri(policy.verificationPage)
                    .queryParam("token", token)
                    .build()
                    .toUriString()
            client
                .post()
                .uri("/api/v1/emails")
                .header("Idempotency-Key", UUID.randomUUID().toString())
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
