package com.github.teamjegl.auth.account

import ch.qos.logback.classic.Level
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
import org.springframework.web.client.RestClient
import org.springframework.web.client.RestClientException
import tools.jackson.databind.json.JsonMapper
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
    private val mailBodies = CopyOnWriteArrayList<String>()
    private val issued = AtomicInteger()

    @Volatile private var tokenStatus = 200

    @Volatile private var redirectStatus = 302

    @Volatile private var mailFailure: Int? = null

    @Volatile private var malformedToken = false

    @Volatile private var tokenBody: String? = null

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

        assertThat(failure).isInstanceOfSatisfying(NotificationDeliveryException::class.java) { assertThat(it.status).isEqualTo(401) }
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
            assertThatThrownBy { mail.sendTo("forbidden@example.test") }
                .isInstanceOfSatisfying(NotificationDeliveryException::class.java) { assertThat(it.status).isEqualTo(403) }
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
    fun `notification error responses fail with the status alone`() {
        listOf(400, 404, 409, 422, 429, 500, 502, 503).forEach { status ->
            mailFailure = status
            val logs = captureLogs()
            val failure = runCatching { mail().sendTo("failure@example.test") }.exceptionOrNull()

            assertThat(failure).isInstanceOfSatisfying(NotificationDeliveryException::class.java) {
                assertThat(it.status).isEqualTo(status)
                assertThat(it.cause).isNull()
                assertThat(it.message).isEqualTo("Notification did not accept the verification email: status $status")
            }
            assertNoSecrets(logs, failure)
        }
        assertThat(tokenRequests).hasSize(8)
    }

    @Test
    fun `request bodies stay out of DEBUG logs`() {
        val logs = captureLogs()
        val levels = DEBUG_LOGGERS.associateWith { (LoggerFactory.getLogger(it) as Logger).level }
        try {
            DEBUG_LOGGERS.forEach { (LoggerFactory.getLogger(it) as Logger).level = Level.DEBUG }
            // Control: a converter-written body is logged at DEBUG, so the capture below would see a leak.
            RestClient
                .create()
                .post()
                .uri("$base/api/v1/emails")
                .body(mapOf("canary" to DEBUG_CANARY))
                .retrieve()
                .toBodilessEntity()
            mail().sendTo("debug@example.test")
            tokenStatus = 400
            runCatching { tokens().current() }
            tokenStatus = 200
            mailFailure = 500
            runCatching { mail().sendTo("debug@example.test") }
        } finally {
            levels.forEach { (name, level) -> (LoggerFactory.getLogger(name) as Logger).level = level }
        }

        assertThat(logs.list.map { it.formattedMessage }).anySatisfy { assertThat(it).contains(DEBUG_CANARY) }
        assertThat(mailBodies[1]).contains(VERIFICATION_TOKEN)
        assertThat(tokenRequests).hasSize(3)
        assertNoSecrets(logs, null)
    }

    @Test
    fun `token endpoint server errors keep bodies out of exceptions`() {
        tokenStatus = 500
        val logs = captureLogs()
        val failure = runCatching { tokens().current() }.exceptionOrNull()

        assertThat(failure).isInstanceOf(ServiceTokenException::class.java).hasMessageContaining("500").hasNoCause()
        assertNoSecrets(logs, failure)
    }

    @Test
    fun `malformed token responses are rejected without quoting them`() {
        malformedToken = true
        val failure = runCatching { tokens().current() }.exceptionOrNull()

        assertThat(failure).isInstanceOf(ServiceTokenException::class.java).hasNoCause()
        assertThat(failure?.message).doesNotContain(ERROR_BODY_MARKER)
    }

    @Test
    fun `access tokens outside the RFC 6750 b64token syntax are rejected before use`() {
        val invalid =
            listOf(
                "$TOKEN_SECRET\nInjected: header",
                "$TOKEN_SECRET\r",
                "$TOKEN_SECRET\u0000",
                "$TOKEN_SECRET with-space",
                "$TOKEN_SECRET@",
                "$TOKEN_SECRET=padding-inside",
                "=$TOKEN_SECRET",
                "$TOKEN_SECRET\u00e9",
                TOKEN_SECRET + "a".repeat(4097 - TOKEN_SECRET.length),
            )
        invalid.forEach { value ->
            tokenBody = tokenResponse(value)
            val logs = captureLogs()
            val failure = runCatching { mail().sendTo("control@example.test") }.exceptionOrNull()

            assertThat(failure).isInstanceOf(ServiceTokenException::class.java).hasNoCause()
            assertThat(failure?.message).doesNotContain(TOKEN_SECRET)
            assertNoSecrets(logs, failure)
            assertThat(logs.list.map { it.formattedMessage }).noneSatisfy { assertThat(it).contains(TOKEN_SECRET) }
        }
        assertThat(mailAuthorizations).isEmpty()
    }

    @Test
    fun `access tokens using the whole b64token alphabet up to the length limit are accepted`() {
        val alphabet = "AZaz09-._~+/"
        listOf("$alphabet==", alphabet + "a".repeat(4096 - alphabet.length)).forEach { value ->
            tokenBody = tokenResponse(value)
            mail().sendTo("alphabet@example.test")
            assertThat(mailAuthorizations.last()).isEqualTo("Bearer $value")
        }
    }

    @Test
    fun `token responses are accepted up to exactly 64 KiB`() {
        tokenBody = padded(tokenResponse("access-padded"), 64 * 1024)
        assertThat(tokens().current()).isEqualTo("access-padded")
    }

    @Test
    fun `token responses over 64 KiB are rejected even when their prefix parses`() {
        tokenBody = padded(tokenResponse("access-padded"), 64 * 1024 + 1)
        val failure = runCatching { tokens().current() }.exceptionOrNull()

        assertThat(failure).isInstanceOf(ServiceTokenException::class.java).hasNoCause()
        assertThat(failure?.message).doesNotContain("access-padded")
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
        send(UUID.randomUUID(), UUID.randomUUID(), recipient, VERIFICATION_TOKEN, clock.instant().plusSeconds(900))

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
                if (tokenBody != null) {
                    requireNotNull(tokenBody)
                } else if (malformedToken) {
                    """{"access_token":"$ERROR_BODY_MARKER","""
                } else if (tokenStatus == 200) {
                    val scope = grantedScope?.let { scope -> ""","scope":"$scope"""" }.orEmpty()
                    """{"access_token":"access-${issued.incrementAndGet()}","token_type":"Bearer","expires_in":$tokenLifetime$scope}"""
                } else {
                    """{"error":"invalid_client","error_description":"$ERROR_BODY_MARKER"}"""
                }
            val bytes = body.toByteArray()
            it.responseHeaders.add("Content-Type", "application/json")
            if (tokenStatus != 200) it.responseHeaders.add("X-Debug", ERROR_HEADER_MARKER)
            it.sendResponseHeaders(tokenStatus, bytes.size.toLong())
            it.responseBody.write(bytes)
        }

    private fun email(exchange: HttpExchange) =
        exchange.use {
            val authorization = it.requestHeaders.getFirst("Authorization")
            mailAuthorizations.add(authorization)
            mailBodies.add(it.requestBody.readAllBytes().decodeToString())
            val failure = mailFailure
            if (failure == null) {
                it.sendResponseHeaders(if (rejectedTokens(authorization)) 401 else 202, -1)
            } else {
                val bytes = """{"error":"$ERROR_BODY_MARKER"}""".toByteArray()
                it.responseHeaders.add("Content-Type", "application/json")
                it.responseHeaders.add("X-Debug", ERROR_HEADER_MARKER)
                it.sendResponseHeaders(failure, bytes.size.toLong())
                it.responseBody.write(bytes)
            }
        }

    private fun tokenResponse(value: String) =
        """{"access_token":${MAPPER.writeValueAsString(value)},"token_type":"Bearer","expires_in":900}"""

    // Trailing whitespace keeps the JSON valid, so only the size decides.
    private fun padded(
        json: String,
        bytes: Int,
    ) = json + " ".repeat(bytes - json.toByteArray().size)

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
        val secrets =
            listOf("access-1", "access-2", ERROR_BODY_MARKER, ERROR_HEADER_MARKER, VERIFICATION_TOKEN, "bff.example.test/verify") +
                tokenRequests.map { it.getValue("client_assertion") }
        val messages =
            logs.list.flatMap { event ->
                listOfNotNull(event.formattedMessage, event.throwableProxy?.message) + event.argumentArray.orEmpty().map { "$it" }
            } + generateSequence(failure) { it.cause }.flatMap { listOfNotNull(it.message, it.toString()) }.toList()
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
        const val ERROR_BODY_MARKER = "synthetic-error-body-secret"
        const val ERROR_HEADER_MARKER = "synthetic-error-header-secret"
        const val VERIFICATION_TOKEN = "synthetic-verification-token"
        const val DEBUG_CANARY = "converter-body-canary"
        const val TOKEN_SECRET = "synthetic-control-token-secret"
        val MAPPER: JsonMapper = JsonMapper.shared()
        val DEBUG_LOGGERS = listOf(org.slf4j.Logger.ROOT_LOGGER_NAME, "org.springframework")
    }
}
