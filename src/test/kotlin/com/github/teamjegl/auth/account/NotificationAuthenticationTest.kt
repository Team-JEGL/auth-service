package com.github.teamjegl.auth.account

import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.read.ListAppender
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.SignedJWT
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import org.slf4j.LoggerFactory
import org.springframework.web.client.HttpClientErrorException
import org.springframework.web.client.RestClient
import org.springframework.web.client.RestClientException
import java.net.InetSocketAddress
import java.net.URI
import java.net.URLDecoder
import java.nio.file.Files
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

class NotificationAuthenticationTest {
    private val clientKey = RSAKeyGenerator(2048).keyID("svc-auth-service-test").generate()
    private val clock = MutableClock(Instant.parse("2026-12-08T00:00:00Z"))
    private val tokenRequests = CopyOnWriteArrayList<Map<String, String>>()
    private val mailAuthorizations = CopyOnWriteArrayList<String?>()
    private val issued = AtomicInteger()

    @Volatile private var tokenStatus = 200

    @Volatile private var redirectStatus = 302

    @Volatile private var tokenLifetime = 900L

    @Volatile private var grantedScope: String? = "notification.email:send"

    @Volatile private var rejectedTokens: (String?) -> Boolean = { false }

    private val server =
        HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/oauth2/token", ::token)
            createContext("/api/v1/emails", ::email)
            start()
        }
    private val base = "http://127.0.0.1:${server.address.port}"

    @AfterEach
    fun stop() = server.stop(0)

    @Test
    fun `mail carries a cached client credentials token obtained with a private key JWT`() {
        val mail = mail()
        mail.sendTo("first@example.test")
        mail.sendTo("second@example.test")

        assertThat(tokenRequests).hasSize(1)
        val form = tokenRequests.single()
        assertThat(form).containsEntry("grant_type", "client_credentials")
        assertThat(form).containsEntry("scope", "notification.email:send")
        assertThat(form).containsEntry("client_id", "svc-auth-service")
        assertThat(form).containsEntry("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
        assertThat(form).doesNotContainKey("client_secret")
        val assertion = SignedJWT.parse(form.getValue("client_assertion"))
        assertThat(assertion.header.algorithm).isEqualTo(JWSAlgorithm.RS256)
        assertThat(assertion.header.keyID).isEqualTo(clientKey.keyID)
        assertThat(assertion.verify(RSASSAVerifier(clientKey.toRSAPublicKey()))).isTrue()
        val claims = assertion.jwtClaimsSet
        assertThat(claims.issuer).isEqualTo("svc-auth-service")
        assertThat(claims.subject).isEqualTo("svc-auth-service")
        assertThat(claims.audience).containsExactly(ASSERTION_AUDIENCE)
        assertThat(claims.jwtid).isNotBlank()
        assertThat(Duration.between(claims.issueTime.toInstant(), claims.expirationTime.toInstant())).isEqualTo(Duration.ofMinutes(1))
        assertThat(mailAuthorizations).containsExactly("Bearer access-1", "Bearer access-1")
    }

    @Test
    fun `token is renewed before it expires`() {
        tokenLifetime = 300
        val mail = mail()
        mail.sendTo("a@example.test")
        clock.advance(Duration.ofSeconds(239))
        mail.sendTo("b@example.test")
        clock.advance(Duration.ofSeconds(1))
        mail.sendTo("c@example.test")

        assertThat(tokenRequests).hasSize(2)
        assertThat(mailAuthorizations).containsExactly("Bearer access-1", "Bearer access-1", "Bearer access-2")
    }

    @Test
    fun `short lived tokens are renewed at half their lifetime`() {
        tokenLifetime = 60
        val mail = mail()
        mail.sendTo("a@example.test")
        clock.advance(Duration.ofSeconds(29))
        mail.sendTo("b@example.test")
        clock.advance(Duration.ofSeconds(1))
        mail.sendTo("c@example.test")

        assertThat(mailAuthorizations).containsExactly("Bearer access-1", "Bearer access-1", "Bearer access-2")
    }

    @Test
    fun `an unauthorized response reissues the token once and retries`() {
        rejectedTokens = { it == "Bearer access-1" }
        mail().sendTo("retry@example.test")

        assertThat(tokenRequests).hasSize(2)
        assertThat(mailAuthorizations).containsExactly("Bearer access-1", "Bearer access-2")
    }

    @Test
    fun `persistent unauthorized responses stop after one reissue without logging secrets`() {
        rejectedTokens = { true }
        val logs = captureLogs()
        val failure = runCatching { mail().sendTo("denied@example.test") }.exceptionOrNull()

        assertThat(failure).isInstanceOf(HttpClientErrorException.Unauthorized::class.java)
        assertThat(tokenRequests).hasSize(2)
        assertThat(mailAuthorizations).containsExactly("Bearer access-1", "Bearer access-2")
        assertNoSecrets(logs, failure)
    }

    @Test
    fun `forbidden responses are not retried`() {
        rejectedTokens = { false }
        val forbidden =
            HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
                createContext("/api/v1/emails") { exchange ->
                    exchange.use {
                        mailAuthorizations.add(it.requestHeaders.getFirst("Authorization"))
                        it.sendResponseHeaders(403, -1)
                    }
                }
                start()
            }
        try {
            val mail = mail(notificationUrl = "http://127.0.0.1:${forbidden.address.port}")
            assertThatThrownBy { mail.sendTo("forbidden@example.test") }.isInstanceOf(HttpClientErrorException.Forbidden::class.java)
            assertThat(tokenRequests).hasSize(1)
            assertThat(mailAuthorizations).hasSize(1)
        } finally {
            forbidden.stop(0)
        }
    }

    @Test
    fun `redirects are not followed and fail delivery so the outbox keeps the entry`() {
        val followed = AtomicInteger()
        val redirecting =
            HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
                createContext("/api/v1/emails") { exchange ->
                    exchange.use {
                        mailAuthorizations.add(it.requestHeaders.getFirst("Authorization"))
                        it.requestBody.readAllBytes()
                        it.responseHeaders.add("Location", "$base/redirected")
                        it.sendResponseHeaders(redirectStatus, -1)
                    }
                }
                start()
            }
        server.createContext("/redirected") { exchange ->
            exchange.use {
                followed.incrementAndGet()
                it.sendResponseHeaders(202, -1)
            }
        }
        try {
            val mail = mail(notificationUrl = "http://127.0.0.1:${redirecting.address.port}")
            listOf(301, 302, 303, 307, 308).forEach { status ->
                redirectStatus = status
                val failure = runCatching { mail.sendTo("redirect@example.test") }.exceptionOrNull()
                assertThat(failure).isInstanceOf(NotificationDeliveryException::class.java).isInstanceOf(RestClientException::class.java)
                assertThat(failure?.message).contains("$status").doesNotContain("access-1")
            }
            assertThat(followed.get()).isZero()
            assertThat(tokenRequests).hasSize(1)
            assertThat(mailAuthorizations).hasSize(5)
        } finally {
            redirecting.stop(0)
        }
    }

    @Test
    fun `token endpoint redirects are rejected`() {
        tokenStatus = 302
        assertThatThrownBy { tokens().current() }.isInstanceOf(ServiceTokenException::class.java).hasMessageContaining("302")
    }

    @Test
    fun `token endpoint failures surface as retryable client errors without secrets`() {
        tokenStatus = 401
        val logs = captureLogs()
        val failure = runCatching { mail().sendTo("no-token@example.test") }.exceptionOrNull()

        assertThat(failure).isInstanceOf(ServiceTokenException::class.java).isInstanceOf(RestClientException::class.java)
        assertThat(failure?.message).contains("401").doesNotContain(ERROR_BODY_MARKER)
        assertThat(mailAuthorizations).isEmpty()
        assertNoSecrets(logs, failure)
    }

    @Test
    fun `token responses without the requested scope or lifetime are rejected`() {
        grantedScope = "notification:read"
        assertThatThrownBy { tokens().current() }.isInstanceOf(ServiceTokenException::class.java)
        grantedScope = null
        tokenLifetime = 0
        assertThatThrownBy { tokens().current() }.isInstanceOf(ServiceTokenException::class.java)
        assertThat(mailAuthorizations).isEmpty()
    }

    @Test
    fun `rejecting a stale token keeps the newer cached token`() {
        val tokens = tokens()
        val first = tokens.current()
        tokens.reject(first)
        val second = tokens.current()
        tokens.reject(first)

        assertThat(tokens.current()).isEqualTo(second).isNotEqualTo(first)
        assertThat(tokenRequests).hasSize(2)
        assertThat(tokens.toString()).doesNotContain(second)
    }

    @Test
    fun `client policy validates the signing key`() {
        val file = Files.createTempFile("svc-auth-", ".jwk")
        try {
            Files.writeString(file, clientKey.toJSONString())
            assertThat(NotificationClientPolicy(file).signingKey().keyID).isEqualTo(clientKey.keyID)
            Files.writeString(file, clientKey.toPublicJWK().toJSONString())
            assertThatThrownBy { NotificationClientPolicy(file).signingKey() }.isInstanceOf(IllegalArgumentException::class.java)
            assertThatThrownBy { NotificationClientPolicy(file, tokenUri = URI.create("/relative")) }
                .isInstanceOf(IllegalArgumentException::class.java)
        } finally {
            Files.deleteIfExists(file)
        }
    }

    private fun tokens() =
        ServiceAccessTokens(
            http = RestClient.create(),
            tokenUri = URI.create("$base/oauth2/token"),
            credentials = ServiceClientCredentials("svc-auth-service", clientKey, ASSERTION_AUDIENCE),
            scope = "notification.email:send",
            clock = clock,
            refreshSkew = Duration.ofMinutes(1),
        )

    private fun mail(notificationUrl: String = base): VerificationEmail =
        AccountConfiguration().verificationEmail(
            AccountPolicy(
                minimumPasswordLength = 12,
                verificationLifetime = Duration.ofMinutes(15),
                maximumFailures = 5,
                lockDuration = Duration.ofMinutes(1),
                notificationUrl = URI.create(notificationUrl),
                verificationPage = URI.create("https://bff.example.test/verify"),
                notificationTimeout = Duration.ofSeconds(5),
            ),
            tokens(),
        )

    private fun VerificationEmail.sendTo(recipient: String) =
        send(UUID.randomUUID(), UUID.randomUUID(), recipient, "verification-token", clock.instant().plusSeconds(900))

    private fun token(exchange: HttpExchange) =
        exchange.use {
            val form =
                it.requestBody
                    .readAllBytes()
                    .decodeToString()
                    .split('&')
                    .associate { pair ->
                        val (name, value) = pair.split('=', limit = 2)
                        URLDecoder.decode(name, Charsets.UTF_8) to URLDecoder.decode(value, Charsets.UTF_8)
                    }
            tokenRequests.add(form)
            val body =
                if (tokenStatus == 200) {
                    val scope = grantedScope?.let { scope -> ""","scope":"$scope"""" }.orEmpty()
                    """{"access_token":"access-${issued.incrementAndGet()}","token_type":"Bearer","expires_in":$tokenLifetime$scope}"""
                } else {
                    """{"error":"invalid_client","error_description":"$ERROR_BODY_MARKER"}"""
                }
            val bytes = body.toByteArray()
            it.responseHeaders.add("Content-Type", "application/json")
            it.sendResponseHeaders(tokenStatus, bytes.size.toLong())
            it.responseBody.write(bytes)
        }

    private fun email(exchange: HttpExchange) =
        exchange.use {
            val authorization = it.requestHeaders.getFirst("Authorization")
            mailAuthorizations.add(authorization)
            it.requestBody.readAllBytes()
            it.sendResponseHeaders(if (rejectedTokens(authorization)) 401 else 202, -1)
        }

    private fun captureLogs(): ListAppender<ILoggingEvent> {
        val root = LoggerFactory.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME) as Logger
        return ListAppender<ILoggingEvent>().apply {
            start()
            root.addAppender(this)
        }
    }

    private fun assertNoSecrets(
        logs: ListAppender<ILoggingEvent>,
        failure: Throwable?,
    ) {
        (LoggerFactory.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME) as Logger).detachAppender(logs)
        val secrets = listOf("access-1", "access-2") + tokenRequests.map { it.getValue("client_assertion") }
        val messages =
            logs.list.flatMap { event -> listOfNotNull(event.formattedMessage, event.throwableProxy?.message) } +
                generateSequence(failure) { it.cause }.mapNotNull { it.message }.toList()
        messages.forEach { message -> secrets.forEach { assertThat(message).doesNotContain(it) } }
    }

    private class MutableClock(
        private var now: Instant,
    ) : Clock() {
        fun advance(duration: Duration) {
            now = now.plus(duration)
        }

        override fun instant(): Instant = now

        override fun getZone(): ZoneOffset = ZoneOffset.UTC

        override fun withZone(zone: java.time.ZoneId?): Clock = this
    }

    private companion object {
        const val ASSERTION_AUDIENCE = "https://auth.example.test/oauth2/token"
        const val ERROR_BODY_MARKER = "token-endpoint-error-detail"
    }
}
