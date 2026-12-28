package com.github.teamjegl.auth

import com.github.teamjegl.auth.account.AccountLogin
import com.github.teamjegl.auth.account.AccountPolicy
import com.github.teamjegl.auth.account.AdministratorMfa
import com.github.teamjegl.auth.account.LoginDetails
import com.github.teamjegl.auth.account.MfaAction
import com.github.teamjegl.auth.account.MfaResult
import com.github.teamjegl.auth.account.ServiceAccessTokens
import com.github.teamjegl.auth.oauth.AdministratorScopes
import com.github.teamjegl.auth.oauth.LoginSessions
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.jwk.KeyUse
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import com.sun.net.httpserver.HttpServer
import org.apache.kafka.clients.consumer.ConsumerConfig
import org.apache.kafka.clients.consumer.KafkaConsumer
import org.apache.kafka.common.serialization.StringDeserializer
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.flywaydb.core.Flyway
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.any
import org.mockito.Mockito.clearInvocations
import org.mockito.Mockito.doAnswer
import org.mockito.Mockito.doReturn
import org.mockito.Mockito.mockingDetails
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.dao.DataIntegrityViolationException
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.mock.web.MockHttpSession
import org.springframework.security.authentication.BadCredentialsException
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.Authentication
import org.springframework.security.core.authority.FactorGrantedAuthority
import org.springframework.security.core.context.SecurityContext
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity
import org.springframework.security.web.context.HttpSessionSecurityContextRepository
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import org.springframework.transaction.support.TransactionTemplate
import org.springframework.web.context.WebApplicationContext
import org.springframework.web.util.UriComponentsBuilder
import org.testcontainers.kafka.KafkaContainer
import org.testcontainers.postgresql.PostgreSQLContainer
import org.testcontainers.utility.DockerImageName
import tools.jackson.databind.json.JsonMapper
import java.net.InetSocketAddress
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.security.MessageDigest
import java.security.Principal
import java.security.SecureRandom
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.OffsetDateTime
import java.util.Base64
import java.util.Date
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

// Keep the authorization flows in one integration fixture so they share PostgreSQL and Kafka.
@Suppress("LargeClass")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.DEFINED_PORT)
class Phase04Test {
    @Autowired
    private lateinit var context: WebApplicationContext

    @Autowired
    private lateinit var json: JsonMapper

    @MockitoSpyBean
    private lateinit var authorizations: OAuth2AuthorizationService

    @MockitoSpyBean
    private lateinit var clients: RegisteredClientRepository

    @Autowired
    private lateinit var jdbc: JdbcClient

    @MockitoSpyBean
    private lateinit var encoder: PasswordEncoder

    @MockitoSpyBean
    private lateinit var serviceTokens: ServiceAccessTokens

    @Autowired
    private lateinit var loginSessions: LoginSessions

    @Autowired
    private lateinit var administratorScopes: AdministratorScopes

    @Autowired
    private lateinit var administratorMfa: AdministratorMfa

    @Autowired
    private lateinit var transaction: TransactionTemplate

    private lateinit var mvc: MockMvc

    @BeforeEach
    fun setup() {
        mvc =
            MockMvcBuilders
                .webAppContextSetup(context)
                .apply<org.springframework.test.web.servlet.setup.DefaultMockMvcBuilder>(
                    springSecurity(),
                ).build()
    }

    @Test
    fun `discovery and JWKS advertise the public signing key`() {
        val discovery =
            json.readTree(
                mvc
                    .perform(get("/.well-known/openid-configuration"))
                    .andReturn()
                    .response.contentAsString,
            )
        assertThat(discovery.get("issuer").asText()).isEqualTo(ISSUER)
        val methods = discovery.get("token_endpoint_auth_methods_supported")
        assertThat(methods.size()).isEqualTo(1)
        assertThat(methods.get(0).asText()).isEqualTo("private_key_jwt")
        assertThat(discovery.get("code_challenge_methods_supported").get(0).asText()).isEqualTo("S256")
        val jwks =
            json.readTree(
                mvc
                    .perform(get("/oauth2/jwks"))
                    .andReturn()
                    .response.contentAsString,
            )
        val key = jwks.get("keys").get(0)
        assertThat(key.get("kid").asText()).isEqualTo("phase04-signing")
        assertThat(key.get("alg").asText()).isEqualTo("RS256")
        assertThat(key.has("d")).isFalse()
    }

    @Test
    fun `activation publishes once and code flow issues and invalidates a rotated family`() {
        val access = serviceToken()
        val email = "phase04-${UUID.randomUUID()}@example.test"
        assertThat(accountPost("/api/v1/accounts", """{"email":"$email","password":"$PASSWORD"}""", access)).isEqualTo(202)
        assertThat(login(email).first).isFalse()
        val message = json.readTree(requireNotNull(mail.poll(5, TimeUnit.SECONDS)))
        assertThat(message.get("recipient").asText()).isEqualTo(email)
        val action = message.get("params").get("actionUrl").asText()
        val verification =
            UriComponentsBuilder
                .fromUriString(action)
                .build()
                .queryParams
                .getFirst("token")
        val request = """{"token":"$verification"}"""
        assertThat(accountPost("/api/v1/email-verifications", request, access)).isEqualTo(204)
        val invalid = accountResponse("/api/v1/email-verifications", request, access)
        assertThat(invalid.status).isEqualTo(400)
        assertThat(json.readTree(invalid.contentAsString).get("traceId").asText()).matches("[0-9a-f]{32}")
        val accountId = activationEvent()
        val session = login(email).also { assertThat(it.first).isTrue() }.second
        val response = exchangeCode(issueCode(session))
        val encoded = response.get("access_token").asText()
        val claims = signedClaims(encoded)
        assertThat(claims.subject).isEqualTo(accountId)
        assertThat(UUID.fromString(claims.subject).version()).isEqualTo(7)
        assertThat(json.readTree(SignedJWT.parse(encoded).payload.toString()).get("aud").isArray).isTrue()
        assertThat(claims.audience).containsExactly("auth-service", "user-service")
        assertThat(claims.getStringListClaim("roles")).containsExactly("USER")
        assertThat(claims.getStringListClaim("amr")).containsExactly("pwd")
        assertThat(claims.getLongClaim("auth_time")).isPositive()
        val idToken = SignedJWT.parse(response.get("id_token").asText()).jwtClaimsSet
        assertThat(idToken.getLongClaim("auth_time")).isEqualTo(claims.getLongClaim("auth_time"))
        assertThat(claims.getStringClaim("sid")).isNotBlank()
        assertThat(idToken.getStringClaim("sid")).isEqualTo(claims.getStringClaim("sid"))
        assertThat(claims.getClaim("email")).isNull()
        val old = response.get("refresh_token").asText()
        val rotated = refresh(old)
        assertThat(rotated.first).isEqualTo(200)
        val replacement = json.readTree(rotated.second).get("refresh_token").asText()
        assertThat(replacement).isNotEqualTo(old)
        assertThat(signedClaims(json.readTree(rotated.second).get("access_token").asText()).getStringClaim("sid"))
            .isEqualTo(claims.getStringClaim("sid"))
        assertThat(refresh(old).first).isEqualTo(400)
        assertThat(refresh(replacement).first).isEqualTo(400)
        assertThat(queuedLogouts(UUID.fromString(claims.getStringClaim("sid")))).isEqualTo(1)
    }

    @Test
    fun `users can list and revoke only their own sessions`() {
        val first = newSession()
        val second = exchangeCode(issueCode(first.first))
        val other = newSession().second
        val access = first.second.get("access_token").asText()
        val sid = signedClaims(access).getStringClaim("sid")
        assertThat(UUID.fromString(sid).version()).isEqualTo(7)
        val path = "/api/v1/sessions"
        assertThat(
            mvc
                .perform(get(path))
                .andReturn()
                .response.status,
        ).isEqualTo(401)
        val forbidden = mvc.perform(get(path).header("Authorization", "Bearer ${serviceToken()}")).andReturn().response
        assertSessionProblem(forbidden, 403, "AUTH_INSUFFICIENT_SCOPE")
        val firstPage = mvc.perform(get(path).param("limit", "1").header("Authorization", "Bearer $access")).andReturn().response
        assertThat(firstPage.status).isEqualTo(200)
        val page = json.readTree(firstPage.contentAsString)
        assertThat(page.get("hasNext").asBoolean()).isTrue()
        val next =
            mvc
                .perform(
                    get(path).param("cursor", page.get("nextCursor").asText()).header("Authorization", "Bearer $access"),
                ).andReturn()
                .response
        assertThat(next.status).isEqualTo(200)
        val items = listOf(page.get("items").get(0), json.readTree(next.contentAsString).get("items").get(0))
        assertThat(items.single { it.get("current").asBoolean() }.get("sessionId").asText()).isEqualTo(sid)
        val otherSid = signedClaims(other.get("access_token").asText()).getStringClaim("sid")
        assertThat(revoke("$path/$otherSid", access)).isEqualTo(404)
        assertThat(revoke("$path/$sid", access)).isEqualTo(204)
        assertThat(refresh(first.second.get("refresh_token").asText()).first).isEqualTo(400)
        val inactive = mvc.perform(get(path).header("Authorization", "Bearer $access")).andReturn().response
        assertSessionProblem(inactive, 401, "AUTH_UNAUTHENTICATED")
        assertThat(revoke(path, access)).isEqualTo(401)
        val secondAccess = second.get("access_token").asText()
        assertThat(revoke(path, secondAccess)).isEqualTo(204)
        assertThat(queuedLogouts(UUID.fromString(sid))).isEqualTo(1)
        assertThat(queuedLogouts(UUID.fromString(signedClaims(secondAccess).getStringClaim("sid")))).isEqualTo(1)
        assertThat(refresh(second.get("refresh_token").asText()).first).isEqualTo(400)
        assertThat(refresh(other.get("refresh_token").asText()).first).isEqualTo(200)
    }

    @Test
    fun `a rolled back session revocation leaves the session active without notifying the client`() {
        val (_, tokens) = newSession()
        val claims = signedClaims(tokens.get("access_token").asText())
        val sid = UUID.fromString(claims.getStringClaim("sid"))
        transaction.executeWithoutResult {
            assertThat(loginSessions.revoke(claims.subject, sid)).isTrue()
            it.setRollbackOnly()
        }

        assertThat(queuedLogouts(sid)).isZero()
        assertThat(refresh(tokens.get("refresh_token").asText()).first).isEqualTo(200)
    }

    @Test
    fun `session revocation forces OP reauthentication for the affected browsers`() {
        val email = createSessionAccount()
        val (firstBrowser, firstTokens) = newSession(email)
        val (secondBrowser, secondTokens) = newSession(email)
        val unissued = login(email)
        assertThat(unissued.first).isTrue()
        val (otherBrowser, _) = newSession()
        val original = firstTokens.get("access_token").asText()
        val sid = signedClaims(original).getStringClaim("sid")
        val rotated = refresh(firstTokens.get("refresh_token").asText())
        assertThat(rotated.first).isEqualTo(200)
        val access = json.readTree(rotated.second).get("access_token").asText()
        assertThat(signedClaims(access).getStringClaim("sid")).isEqualTo(sid)
        val pendingFirst = issueCode(firstBrowser)
        val pendingSecond = issueCode(secondBrowser)

        assertThat(revoke("/api/v1/sessions/$sid", access)).isEqualTo(204)
        assertCodeRejected(exchangeCodeResponse(pendingFirst))
        assertLoginRequired(firstBrowser)
        assertThat(issueCode(secondBrowser)).isNotBlank()

        assertThat(revoke("/api/v1/sessions", secondTokens.get("access_token").asText())).isEqualTo(204)
        assertCodeRejected(exchangeCodeResponse(pendingSecond))
        assertLoginRequired(secondBrowser)
        assertLoginRequired(unissued.second)
        assertThat(issueCode(otherBrowser)).isNotBlank()
        assertThat(issueCode(login(email).second)).isNotBlank()
    }

    @Test
    fun `code exchange cannot save tokens after concurrent session revocation commits`() {
        val (browser, tokens) = newSession()
        val access = tokens.get("access_token").asText()
        val sid = signedClaims(access).getStringClaim("sid")
        val code = issueCode(browser)
        val pending = requireNotNull(authorizations.findByToken(code, OAuth2TokenType("code")))
        val saving = CountDownLatch(1)
        val revoked = CountDownLatch(1)
        doAnswer { invocation ->
            val authorization = invocation.getArgument<OAuth2Authorization>(0)
            if (authorization.id == pending.id && authorization.accessToken != null) {
                saving.countDown()
                check(revoked.await(10, TimeUnit.SECONDS))
            }
            invocation.callRealMethod()
        }.`when`(authorizations).save(any(OAuth2Authorization::class.java) ?: pending)

        val worker = Executors.newSingleThreadExecutor()
        try {
            val exchange = worker.submit<Pair<Int, String>> { exchangeCodeResponse(code) }
            assertThat(saving.await(10, TimeUnit.SECONDS)).isTrue()
            assertThat(revoke("/api/v1/sessions/$sid", access)).isEqualTo(204)
            revoked.countDown()
            assertCodeRejected(exchange.get(10, TimeUnit.SECONDS))
        } finally {
            revoked.countDown()
            worker.shutdownNow()
        }
    }

    @Test
    fun `administrator enrollment and recovery require TOTP and revoke prior sessions`() {
        val email = createAdministrator()
        val first = login(email).second
        assertThat(URI.create(requireNotNull(authorize(first).redirectedUrl)).path).isEqualTo("/login")
        val seed = enrollmentSeed(first)
        val initialCode = totp(seed, Instant.now().epochSecond / 30)
        val enrollment = mfa(first, "verify", initialCode)
        assertThat(enrollment.status).isEqualTo(200)
        val recovery = requireNotNull(Regex("""<li>([A-Za-z0-9_-]+)</li>""").find(enrollment.contentAsString)).groupValues[1]
        val tokens = exchangeCode(issueCode(first))
        val claims = signedClaims(tokens.get("access_token").asText())
        assertThat(claims.getStringListClaim("amr")).containsExactly("pwd", "otp", "mfa")
        assertThat(claims.getStringListClaim("roles")).contains("ADMIN")

        val pending = login(email).second
        assertThat(mfa(pending, "verify", initialCode).status).isEqualTo(401)
        assertThat(mfa(pending, "recover", recovery).status).isEqualTo(302)
        assertLoginRequired(first)
        assertThat(refresh(tokens.get("refresh_token").asText()).first).isEqualTo(400)
        assertThat(URI.create(requireNotNull(authorize(pending).redirectedUrl)).path).isEqualTo("/login")

        val passwordOnly = login(email).second
        assertThat(mfa(passwordOnly, "recover", recovery).status).isEqualTo(401)
        assertThat(mfa(passwordOnly, "verify", initialCode).status).isEqualTo(401)
        assertThat(URI.create(requireNotNull(authorize(passwordOnly).redirectedUrl)).path).isEqualTo("/login")

        val replacement = enrollmentSeed(pending)
        assertThat(replacement).isNotEqualTo(seed)
        assertThat(mfa(pending, "verify", totp(replacement, Instant.now().epochSecond / 30)).status).isEqualTo(200)
        assertThat(issueCode(pending)).isNotBlank()
        assertThat(mfa(login(email).second, "recover", recovery).status).isEqualTo(401)
    }

    @Test
    fun `administrator second factor limits attempts across browser sessions`() {
        val email = createAdministrator()
        val first = login(email).second
        val seed = enrollmentSeed(first)
        repeat(3) { assertThat(mfa(first, "verify", "wrong").status).isEqualTo(if (it == 2) 429 else 401) }
        val second = login(email).second
        val currentSeed = enrollmentSeed(second)
        assertThat(currentSeed).isNotEqualTo(seed)
        assertThat(mfa(second, "verify", totp(currentSeed, Instant.now().epochSecond / 30)).status).isEqualTo(429)
        assertThat(URI.create(requireNotNull(authorize(second).redirectedUrl)).path).isEqualTo("/login")
    }

    @Test
    fun `expired administrator cooldown retains failures and doubles subsequent waits`() {
        val email = createAdministrator()
        val session = login(email).second
        repeat(3) { mfa(session, "verify", "wrong") }
        assertThat(cooldownSeconds(email)).isBetween(55L, 60L)
        expireMfaCooldown(email)

        assertThat(mfa(session, "verify", "wrong").status).isEqualTo(401)
        assertThat(mfaFailures(email)).isEqualTo(4)
        assertThat(mfa(session, "verify", "wrong").status).isEqualTo(401)
        assertThat(mfa(session, "verify", "wrong").status).isEqualTo(429)
        assertThat(mfaFailures(email)).isEqualTo(6)
        assertThat(cooldownSeconds(email)).isBetween(115L, 120L)
    }

    @Test
    fun `hard lock requires recovery and paces invalid recovery codes`() {
        val email = createAdministrator()
        val browser = login(email).second
        val code = totp(enrollmentSeed(browser), Instant.now().epochSecond / 30)
        val enrollment = mfa(browser, "verify", code)
        val recovery = requireNotNull(Regex("""<li>([A-Za-z0-9_-]+)</li>""").find(enrollment.contentAsString)).groupValues[1]

        val pending = login(email).second
        repeat(9) {
            val response = mfa(pending, "verify", "wrong")
            if ((it + 1) % 3 == 0) {
                assertThat(response.status).isEqualTo(429)
                expireMfaCooldown(email)
            }
        }
        assertThat(mfa(pending, "verify", "wrong").status).isEqualTo(429)
        assertThat(mfaFailures(email)).isEqualTo(10)
        assertThat(mfa(login(email).second, "verify", code).status).isEqualTo(429)
        assertThat(mfaFailures(email)).isEqualTo(10)

        assertThat(mfa(pending, "recover", "invalid").status).isEqualTo(429)
        assertThat(mfa(pending, "recover", recovery).status).isEqualTo(429)
        assertThat(mfaFailures(email)).isEqualTo(11)
        expireMfaCooldown(email)
        assertThat(mfa(pending, "recover", recovery).status).isEqualTo(302)
        assertThat(mfaFailures(email)).isZero()
        assertLoginRequired(browser)
        assertThat(mfa(pending, "verify", totp(enrollmentSeed(pending), Instant.now().epochSecond / 30)).status).isEqualTo(200)
    }

    @Test
    fun `concurrent MFA failures cannot bypass the account cooldown`() {
        val email = createAdministrator()
        val first = login(email).second
        val second = login(email).second
        repeat(2) { mfa(first, "verify", "wrong") }
        val start = CyclicBarrier(2)
        val workers = Executors.newFixedThreadPool(2)
        try {
            val results =
                listOf(first, second).map { browser ->
                    workers.submit<Int> {
                        start.await(10, TimeUnit.SECONDS)
                        mfa(browser, "verify", "wrong").status
                    }
                }
            assertThat(results.map { it.get(10, TimeUnit.SECONDS) }).containsExactly(429, 429)
        } finally {
            workers.shutdownNow()
        }
        assertThat(mfaFailures(email)).isEqualTo(3)
    }

    private fun expireMfaCooldown(email: String) {
        jdbc
            .sql("update account set mfa_locked_until = current_timestamp - interval '1 second' where email = :email")
            .param("email", email)
            .update()
    }

    private fun mfaFailures(email: String): Int =
        jdbc
            .sql("select mfa_failures from account where email = :email")
            .param("email", email)
            .query(Int::class.javaObjectType)
            .single()

    private fun cooldownSeconds(email: String): Long =
        jdbc
            .sql("select floor(extract(epoch from mfa_locked_until - current_timestamp)) from account where email = :email")
            .param("email", email)
            .query(Long::class.javaObjectType)
            .single()

    private fun createAdministrator(): String =
        createSessionAccount().also {
            jdbc.sql("update account set administrator = true where email = :email").param("email", it).update()
        }

    private fun enrollmentSeed(session: MockHttpSession): String {
        val response = mvc.perform(get("/login/mfa").session(session)).andReturn().response
        assertThat(response.getHeader("Cache-Control")).contains("no-store")
        return requireNotNull(Regex("""<code>([A-Z2-7]+)</code>""").find(response.contentAsString)).groupValues[1]
    }

    private fun mfa(
        session: MockHttpSession,
        action: String,
        code: String,
    ): MockHttpServletResponse =
        mvc
            .perform(
                post("/login/mfa")
                    .session(session)
                    .with(csrf())
                    .param("action", action)
                    .param("code", code),
            ).andReturn()
            .response

    @Suppress("MagicNumber")
    private fun totp(
        seed: String,
        counter: Long,
    ): String {
        val bytes =
            seed
                .chunked(8)
                .flatMap { part ->
                    val bits = part.map { "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(it).toString(2).padStart(5, '0') }.joinToString("")
                    bits.chunked(8).map { it.toInt(2).toByte() }
                }.toByteArray()
        val mac = javax.crypto.Mac.getInstance("HmacSHA1")
        mac.init(javax.crypto.spec.SecretKeySpec(bytes, "HmacSHA1"))
        val digest =
            mac.doFinal(
                java.nio.ByteBuffer
                    .allocate(8)
                    .putLong(counter)
                    .array(),
            )
        val offset = digest.last().toInt() and 15
        val number =
            java.nio.ByteBuffer
                .wrap(digest, offset, 4)
                .int and Int.MAX_VALUE
        return (number % 1_000_000).toString().padStart(6, '0')
    }

    private fun assertLoginRequired(session: MockHttpSession) {
        val response = authorize(session)
        assertThat(response.status).isEqualTo(302)
        assertThat(URI.create(requireNotNull(response.redirectedUrl)).path).isEqualTo("/login")
        assertThat(session.isInvalid).isTrue()
    }

    @Test
    fun `session API distinguishes invalid audience and missing scope`() {
        val (session) = newSession()
        val wrongAudience = listSessionsWith(session, "openid user.profile:read")
        assertSessionProblem(wrongAudience, 401, "AUTH_UNAUTHENTICATED")
        assertThat(wrongAudience.getHeader("WWW-Authenticate")).contains("error=\"invalid_token\"").doesNotContain("audience")

        val missingScope = listSessionsWith(session, "openid auth.account:read")
        assertSessionProblem(missingScope, 403, "AUTH_INSUFFICIENT_SCOPE")
        assertThat(missingScope.getHeader("WWW-Authenticate"))
            .isEqualTo("Bearer error=\"insufficient_scope\", scope=\"auth.session:manage\"")
    }

    @Test
    fun `session API checks scope before token kind`() {
        val path = "/api/v1/sessions"
        val service = serviceToken()
        val noScope = mvc.perform(get(path).header("Authorization", "Bearer $service")).andReturn().response
        assertSessionProblem(noScope, 403, "AUTH_INSUFFICIENT_SCOPE")
        assertThat(noScope.getHeader("WWW-Authenticate"))
            .isEqualTo("Bearer error=\"insufficient_scope\", scope=\"auth.session:manage\"")

        val original = SignedJWT.parse(service)
        val claims = JWTClaimsSet.Builder(original.jwtClaimsSet).claim("scope", "auth.session:manage").build()
        val withScope = SignedJWT(original.header, claims).apply { sign(RSASSASigner(signingKey)) }.serialize()
        val wrongKind = mvc.perform(get(path).header("Authorization", "Bearer $withScope")).andReturn().response
        assertSessionProblem(wrongKind, 403, "AUTH_FORBIDDEN")
        assertThat(wrongKind.getHeader("WWW-Authenticate")).isEqualTo("Bearer")
    }

    private fun listSessionsWith(
        session: MockHttpSession,
        scope: String,
    ): MockHttpServletResponse {
        val access = exchangeCode(issueCode(session, scope)).get("access_token").asText()
        return mvc.perform(get("/api/v1/sessions").header("Authorization", "Bearer $access")).andReturn().response
    }

    private fun assertSessionProblem(
        response: MockHttpServletResponse,
        status: Int,
        code: String,
        expectedInstance: String = "/api/v1/sessions",
    ) {
        assertThat(response.status).isEqualTo(status)
        assertThat(response.contentType).startsWith("application/problem+json")
        assertThat(response.getHeader("WWW-Authenticate")).startsWith("Bearer")
        val problem = json.readTree(response.contentAsString)
        assertThat(problem.get("status").asInt()).isEqualTo(status)
        assertThat(problem.get("code").asText()).isEqualTo(code)
        assertThat(problem.get("instance").asText()).isEqualTo(expectedInstance)
        assertThat(problem.get("traceId").asText()).matches("[0-9a-f]{32}")
    }

    @Test
    fun `RFC 7009 revokes the family regardless of refresh ordering`() {
        val tokens = newSession().second
        val revokedFirst = tokens.get("refresh_token").asText()
        assertThat(revokeRefresh(revokedFirst)).isEqualTo(200)
        assertThat(refresh(revokedFirst).first).isEqualTo(400)
        val sid = UUID.fromString(signedClaims(tokens.get("access_token").asText()).getStringClaim("sid"))
        assertThat(queuedLogouts(sid)).isEqualTo(1)

        val rotatedFirst = newSession().second.get("refresh_token").asText()
        val rotated = refresh(rotatedFirst)
        assertThat(rotated.first).isEqualTo(200)
        val replacement = json.readTree(rotated.second).get("refresh_token").asText()
        assertThat(revokeRefresh(rotatedFirst)).isEqualTo(200)
        assertThat(refresh(replacement).first).isEqualTo(400)
    }

    private fun queuedLogouts(sid: UUID): Int =
        jdbc
            .sql("select count(*) from backchannel_logout_outbox where session_id = :sid and client_id = 'web-bff'")
            .param("sid", sid)
            .query(Int::class.java)
            .single()

    private fun revokeRefresh(token: String): Int =
        mvc
            .perform(
                post("/oauth2/revoke")
                    .contentType("application/x-www-form-urlencoded")
                    .param("token", token)
                    .param("token_type_hint", "refresh_token")
                    .param("client_id", "web-bff")
                    .param("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
                    .param("client_assertion", assertion()),
            ).andReturn()
            .response.status

    @Test
    fun `OP logout redirects only to a registered URI`() {
        val (session, tokens) = newSession()
        val idToken = tokens.get("id_token").asText()
        val rejected = logout(session, idToken, "https://unregistered.example.test/")
        assertThat(rejected.status).isEqualTo(400)
        assertThat(rejected.redirectedUrl).isNull()
        val accepted = logout(session, idToken, LOGOUT_REDIRECT)
        assertThat(accepted.status).isEqualTo(302)
        assertThat(accepted.redirectedUrl).isEqualTo(LOGOUT_REDIRECT)
        assertThat(session.isInvalid).isTrue()
        assertThat(refresh(tokens.get("refresh_token").asText()).first).isEqualTo(400)
        val sid = UUID.fromString(signedClaims(tokens.get("access_token").asText()).getStringClaim("sid"))
        assertThat(queuedLogouts(sid)).isEqualTo(1)
    }

    @Test
    fun `OP logout without a browser session preserves the token family`() {
        val (_, tokens) = newSession()
        val response =
            mvc
                .perform(get("/connect/logout").queryParam("id_token_hint", tokens.get("id_token").asText()))
                .andReturn()
                .response
        assertThat(response.status).isEqualTo(302)
        val access = tokens.get("access_token").asText()
        assertThat(
            mvc
                .perform(get("/api/v1/sessions").header("Authorization", "Bearer $access"))
                .andReturn()
                .response.status,
        ).isEqualTo(200)
        assertThat(refresh(tokens.get("refresh_token").asText()).first).isEqualTo(200)
    }

    private fun logout(
        session: MockHttpSession,
        idToken: String,
        redirect: String,
    ): MockHttpServletResponse =
        mvc
            .perform(
                get("/connect/logout")
                    .session(session)
                    .queryParam("id_token_hint", idToken)
                    .queryParam("post_logout_redirect_uri", redirect),
            ).andReturn()
            .response

    private fun revoke(
        path: String,
        access: String,
    ): Int =
        mvc
            .perform(delete(path).header("Authorization", "Bearer $access"))
            .andReturn()
            .response.status

    private class Browser {
        private val client = HttpClient.newHttpClient()
        private val base = URI.create("http://127.0.0.1:$serverPort")
        var session: String? = null
            private set

        fun request(
            path: String,
            vararg fields: Pair<String, String>,
        ): HttpResponse<String> {
            val uri = base.resolve(path)
            require(uri.scheme == base.scheme && uri.authority == base.authority)
            val builder = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(10)).header("Accept", "text/html")
            if (fields.isNotEmpty()) {
                val body = fields.joinToString("&") { (key, value) -> "$key=${URLEncoder.encode(value, Charsets.UTF_8)}" }
                builder.header("Content-Type", "application/x-www-form-urlencoded").POST(HttpRequest.BodyPublishers.ofString(body))
            }
            // Relay the Secure cookie only to the loopback test server, which uses plain HTTP.
            session?.let { builder.header("Cookie", it) }
            return client.send(builder.build(), HttpResponse.BodyHandlers.ofString()).also { response ->
                response.headers().allValues("Set-Cookie").firstOrNull { it.startsWith("JSESSIONID=") }?.let {
                    assertThat(it).contains("Secure", "HttpOnly")
                    session = it.substringBefore(';')
                }
            }
        }
    }

    private fun HttpResponse<String>.location(): String {
        assertThat(statusCode()).isEqualTo(302)
        return headers().firstValue("Location").orElseThrow()
    }

    private fun HttpResponse<String>.token(): Pair<String, String> =
        "_csrf" to requireNotNull(Regex("""name="_csrf"[^>]*value="([^"]+)"""").find(body())).groupValues[1]

    @Test
    fun `HTTP login pages include CSRF and hide failure details`() {
        val browser = Browser()
        for (path in listOf("/login", "/login?error", "/login?logout")) {
            val page = browser.request(path)
            assertThat(page.statusCode()).isEqualTo(200)
            assertThat(page.headers().firstValue("Cache-Control").orElseThrow()).contains("no-store")
            assertThat(page.body()).contains("name=\"username\"", "name=\"password\"")
            assertThat(page.body().contains("Invalid credentials")).isEqualTo(path == "/login?error")
            page.token()
        }
    }

    private fun Browser.login(
        email: String,
        password: String = PASSWORD,
        page: String = "/login",
    ): String = request("/login", request(page).token(), "username" to email, "password" to password).location()

    @Test
    fun `one password failure counts once`() {
        val email = createSessionAccount()
        assertThat(Browser().login(email, "incorrect")).isEqualTo("/login?error")
        assertThat(passwordFailures(email)).isEqualTo(1)
    }

    @Test
    fun `five failures lock for fifteen minutes and success after four resets the count`() {
        val email = createSessionAccount()
        val policy = context.getBean(AccountPolicy::class.java).copy(maximumFailures = 5, lockDuration = Duration.ofMinutes(15))
        val now = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        val provider = AccountLogin(jdbc, transaction, encoder, policy, Clock.fixed(now, java.time.ZoneOffset.UTC), administratorMfa)

        fun attempt(password: String) = provider.authenticate(UsernamePasswordAuthenticationToken.unauthenticated(email, password))

        fun fail(count: Int) {
            repeat(count) {
                assertThatThrownBy { attempt("incorrect") }.isInstanceOf(BadCredentialsException::class.java)
                assertThat(passwordFailures(email)).isEqualTo(it + 1)
            }
        }

        fail(4)
        assertThat(attempt(PASSWORD).isAuthenticated).isTrue()
        assertThat(passwordFailures(email)).isZero()
        fail(5)
        val until =
            jdbc
                .sql("select locked_until from account where email = :email")
                .param("email", email)
                .query(OffsetDateTime::class.java)
                .single()
        assertThat(until.toInstant()).isEqualTo(now.plus(policy.lockDuration))
        assertThatThrownBy { attempt(PASSWORD) }.isInstanceOf(BadCredentialsException::class.java)
        assertThat(passwordFailures(email)).isEqualTo(5)
    }

    @Test
    fun `concurrent password failures reach the configured three attempt limit`() {
        val email = createSessionAccount()
        assertThat(Browser().login(email, "incorrect")).isEqualTo("/login?error")
        val start = CyclicBarrier(2)
        val workers = Executors.newFixedThreadPool(2)
        try {
            val results =
                List(2) {
                    workers.submit<String> {
                        start.await(10, TimeUnit.SECONDS)
                        Browser().login(email, "incorrect")
                    }
                }
            assertThat(results.map { it.get(10, TimeUnit.SECONDS) }).containsExactly("/login?error", "/login?error")
        } finally {
            workers.shutdownNow()
        }
        assertThat(passwordFailures(email)).isEqualTo(3)
        assertThat(Browser().login(email)).isEqualTo("/login?error")
        assertThat(passwordFailures(email)).isEqualTo(3)
    }

    private fun passwordFailures(email: String): Int =
        jdbc
            .sql("select failures from account where email = :email")
            .param("email", email)
            .query(Int::class.javaObjectType)
            .single()

    @Test
    fun `HTTP failures share one page and retain password lockout`() {
        val active = createSessionAccount()
        val inactive = createSessionAccount()
        jdbc.sql("update account set activated_at = null where email = :email").param("email", inactive).update()
        val browser = Browser()
        assertThat(browser.request("/login", "username" to active, "password" to PASSWORD).statusCode()).isEqualTo(403)
        val error = "/login?error"
        val expected = browser.request(error)
        assertThat(expected.statusCode()).isEqualTo(200)
        val attempts =
            listOf("missing@example.test" to PASSWORD, inactive to PASSWORD) +
                List(3) { active to "incorrect" } + (active to PASSWORD)
        for ((email, password) in attempts) {
            clearInvocations(encoder)
            assertThat(browser.login(email, password)).isEqualTo(error)
            // Each rejected request must perform exactly one real or dummy password check.
            assertThat(checkedHashes()).hasSize(1)
            val page = browser.request(error)
            assertThat(page.statusCode()).isEqualTo(200)
            assertThat(page.body().replace(page.token().second, "")).isEqualTo(expected.body().replace(expected.token().second, ""))
        }
    }

    @Test
    fun `HTTP retry resumes the saved PKCE request and rotates the session`() {
        val browser = Browser()
        val email = createSessionAccount()
        val state = UUID.randomUUID().toString()
        val challenge =
            Base64.getUrlEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray()),
            )
        val path =
            "/oauth2/authorize?response_type=code&client_id=web-bff&redirect_uri=$REDIRECT" +
                "&scope=openid%20auth.account:read&state=$state&code_challenge=$challenge&code_challenge_method=S256"
        assertThat(URI.create(browser.request(path).location()).path).isEqualTo("/login")
        val error = browser.login(email, "incorrect")
        assertThat(error).isEqualTo("/login?error")
        val before = browser.session
        val resume = browser.login(email, page = error)
        assertThat(browser.session).isNotEqualTo(before)
        assertThat(resume).doesNotContain(email, PASSWORD)
        val callback = browser.request(resume).location()
        assertThat(callback).startsWith("$REDIRECT?")
        val params = UriComponentsBuilder.fromUriString(callback).build().queryParams
        assertThat(params.getFirst("state")).isEqualTo(state)
        exchangeCode(requireNotNull(params.getFirst("code")))
        val logout = browser.request("/logout", browser.request("/login").token()).location()
        assertThat(browser.request(logout).statusCode()).isEqualTo(200)
    }

    @Test
    fun `HTTP administrator challenge handles expired sessions and invalid then valid codes`() {
        val browser = Browser()
        val path = browser.login(createAdministrator())
        assertThat(path).isEqualTo("/login/mfa")
        val fresh = Browser()
        val expired = fresh.request(path).location()
        assertThat(expired).isEqualTo("/login")
        assertThat(fresh.request(expired).statusCode()).isEqualTo(200)
        val page = browser.request(path)
        val seed = requireNotNull(Regex("""<code>([A-Z2-7]+)</code>""").find(page.body())).groupValues[1]
        val failed = browser.request(path, page.token(), "action" to "verify", "code" to "invalid")
        assertThat(failed.statusCode()).isEqualTo(401)
        val code = totp(seed, Instant.now().epochSecond / 30)
        val before = browser.session
        assertThat(browser.request(path, failed.token(), "action" to "verify", "code" to code).statusCode()).isEqualTo(200)
        assertThat(browser.session).isNotEqualTo(before)
    }

    private fun createSessionAccount(): String {
        val email = "session-${UUID.randomUUID()}@example.test"
        jdbc
            .sql("insert into account (id, email, password_hash, activated_at) values (:id, :email, :hash, current_timestamp)")
            .param(
                "id",
                com.github.teamjegl.auth.account.Accounts
                    .uuidV7(Instant.now()),
            ).param("email", email)
            .param("hash", encoder.encode(PASSWORD))
            .update()
        return email
    }

    private fun newSession(email: String = createSessionAccount()): Pair<MockHttpSession, tools.jackson.databind.JsonNode> {
        val session = login(email).also { assertThat(it.first).isTrue() }.second
        return session to exchangeCode(issueCode(session))
    }

    @Test
    fun `mail failure leaves an encrypted retry and both registrations have the same response`() {
        val access = serviceToken()
        val address = "outbox-${UUID.randomUUID()}@example.test"
        val request = """{"email":"$address","password":"$PASSWORD"}"""
        val registration = accountResponse("/api/v1/accounts", request, access)
        val failed = requireNotNull(outboxMail.poll(MAIL_WAIT_SECONDS, TimeUnit.SECONDS))
        val duplicate = accountResponse("/api/v1/accounts", request, access)
        assertThat(registration.status).isEqualTo(202)
        assertThat(duplicate.status).isEqualTo(registration.status)
        assertThat(duplicate.contentAsString).isEqualTo(registration.contentAsString)
        val key = UUID.fromString(failed.first)
        val saved =
            jdbc
                .sql("select encrypted_token from verification_email_outbox where id = :id")
                .param("id", key)
                .query { row, _ -> row.getBytes("encrypted_token") }
                .single()
        val message = json.readTree(failed.second)
        val params = message.get("params")
        val expectedParams =
            jdbc
                .sql("select account_id, expires_at from verification_email_outbox where id = :id")
                .param("id", key)
                .query { row, _ ->
                    row.getObject("account_id", UUID::class.java).toString() to
                        row.getObject("expires_at", OffsetDateTime::class.java).toInstant().toString()
                }.single()
        assertThat(message.get("userId").asText()).isEqualTo(expectedParams.first)
        assertThat(params.get("expiresAt").asText()).isEqualTo(expectedParams.second)
        val actionUrl = params.get("actionUrl").asText()
        val link = UriComponentsBuilder.fromUriString(actionUrl).build()
        val token = link.queryParams.getFirst("token")
        assertThat(saved.decodeToString()).doesNotContain(address, requireNotNull(token))
        assertThat(outboxMail.poll(MAIL_WAIT_SECONDS, TimeUnit.SECONDS)).isEqualTo(failed)
        assertThat(unauthorizedMail.get()).isZero()
    }

    @Test
    fun `a redirect from Notification keeps the outbox entry for a retry`() {
        val address = "redirect-${UUID.randomUUID()}@example.test"
        val registration = accountResponse("/api/v1/accounts", """{"email":"$address","password":"$PASSWORD"}""", serviceToken())
        assertThat(registration.status).isEqualTo(202)
        val (key, redirected) = requireNotNull(redirectedMail.poll(MAIL_WAIT_SECONDS, TimeUnit.SECONDS))
        assertThat(redirected).isTrue()
        val id = UUID.fromString(key)
        val pending = {
            jdbc
                .sql("select count(*) from verification_email_outbox where id = :id")
                .param("id", id)
                .query(Long::class.javaObjectType)
                .single()
        }
        assertThat(pending()).isEqualTo(1L)
        assertThat(redirectedMail.poll(MAIL_WAIT_SECONDS, TimeUnit.SECONDS)).isEqualTo(key to false)
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(MAIL_WAIT_SECONDS)
        while (pending() != 0L && System.nanoTime() < deadline) Thread.sleep(OUTBOX_POLL_MILLIS)
        assertThat(pending()).isZero()
    }

    @Test
    fun `an unexpected delivery failure keeps the outbox entry and logs no secret`() {
        val armed = AtomicBoolean(true)
        // A header value the JDK client rejects with an IllegalArgumentException quoting it.
        doAnswer { invocation ->
            if (armed.getAndSet(false)) "$HEADER_SECRET\nInjected: header" else invocation.callRealMethod()
        }.`when`(serviceTokens).current()
        val logs = CapturedLogs.attach()
        try {
            val address = "unexpected-${UUID.randomUUID()}@example.test"
            val registration = accountResponse("/api/v1/accounts", """{"email":"$address","password":"$PASSWORD"}""", serviceToken())
            assertThat(registration.status).isEqualTo(202)
            val key = requireNotNull(unexpectedMail.poll(MAIL_WAIT_SECONDS, TimeUnit.SECONDS))
            val failure =
                logs.events.single { it.formattedMessage.startsWith("Verification email delivery failed unexpectedly") }
            assertThat(failure.formattedMessage).contains(IllegalArgumentException::class.java.name)
            assertThat(failure.throwableProxy).isNull()
            val failedId = failure.argumentArray.first().toString()
            assertThat(failedId).isEqualTo(key)
            logs.events.forEach { event ->
                val proxies = generateSequence(event.throwableProxy) { it.cause }.toList()
                val texts = listOf(event.formattedMessage) + proxies.mapNotNull { it.message } + event.argumentArray.orEmpty().map { "$it" }
                texts.forEach { text -> assertThat(text).doesNotContain(HEADER_SECRET) }
            }
        } finally {
            logs.close()
            armed.set(false)
        }
    }

    @Test
    fun `locked and missing accounts both verify the dummy hash`() {
        val address = "locked-${UUID.randomUUID()}@example.test"
        val accountHash = requireNotNull(encoder.encode(PASSWORD))
        assertThat(accountHash).startsWith("\$argon2id\$v=19\$m=19456,t=2,p=1\$")
        jdbc
            .sql(
                """
                insert into account (id, email, password_hash, activated_at, locked_until)
                values (:id, :email, :hash, current_timestamp, current_timestamp + interval '1 minute')
                """.trimIndent(),
            ).param("id", UUID.randomUUID())
            .param("email", address)
            .param("hash", accountHash)
            .update()
        clearInvocations(encoder)
        assertThat(login(address).first).isFalse()
        val lockedHashes = checkedHashes()
        clearInvocations(encoder)
        assertThat(login("missing-${UUID.randomUUID()}@example.test").first).isFalse()
        val missingHashes = checkedHashes()
        assertThat(lockedHashes).isNotEmpty().doesNotContain(accountHash)
        assertThat(lockedHashes).isEqualTo(missingHashes)
        assertThat(lockedHashes.distinct()).hasSize(1)
    }

    private fun checkedHashes(): List<String> =
        mockingDetails(encoder)
            .invocations
            .filter { it.method.name == "matches" }
            .map { it.getArgument<String>(1) }

    @Test
    fun `login authentication survives authorization persistence`() {
        val authTime = Instant.ofEpochSecond(AUTH_TIME)
        val email = createSessionAccount()
        val account =
            jdbc
                .sql("select id from account where email = :email")
                .param("email", email)
                .query(UUID::class.java)
                .single()
        val principal = LoginDetails.open(jdbc, account, authTime)
        val authorization = userAuthorization(principal)
        authorizations.save(authorization)
        val stored = requireNotNull(authorizations.findById(authorization.id))
        val restored = requireNotNull(stored.getAttribute<Authentication>(Principal::class.java.name))
        assertThat(restored.isAuthenticated).isTrue()
        assertThat(restored.name).isEqualTo(principal.name)
        assertThat(restored.authorities.map { it.authority })
            .containsExactlyInAnyOrder("ROLE_USER", FactorGrantedAuthority.PASSWORD_AUTHORITY)
        val factor = restored.authorities.filterIsInstance<FactorGrantedAuthority>().single()
        assertThat(factor.issuedAt).isEqualTo(authTime)
        assertThat(LoginDetails.authTime(restored.details)).isEqualTo(AUTH_TIME)
        authorizations.remove(stored)
    }

    @Test
    fun `user authorization without an OP login ID is rejected at save`() {
        val principal = LoginDetails.authentication(UUID.randomUUID(), Instant.ofEpochSecond(AUTH_TIME))
        val authorization = userAuthorization(principal)
        assertThatThrownBy { authorizations.save(authorization) }
            .isInstanceOfSatisfying(OAuth2AuthenticationException::class.java) { failure ->
                assertThat(failure.error.errorCode).isEqualTo("invalid_grant")
            }
        assertThat(authorizations.findById(authorization.id)).isNull()
    }

    private fun userAuthorization(
        principal: Authentication,
        scopes: Set<String> = setOf("openid", "user.profile:read"),
    ): OAuth2Authorization =
        OAuth2Authorization
            .withRegisteredClient(requireNotNull(clients.findByClientId("web-bff")))
            .id(UUID.randomUUID().toString())
            .principalName(principal.name)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .authorizedScopes(scopes)
            .attribute(Principal::class.java.name, principal)
            .build()

    @Test
    fun `bound service credential cannot request delegated scopes`() {
        val response = tokenRequest("client_credentials", mapOf("scope" to "user.profile:read"))
        assertThat(response.first).isEqualTo(400)
        assertThat(json.readTree(response.second).get("error").asText()).isEqualTo("invalid_scope")
    }

    @Test
    fun `delegated social and content scopes issue tokens for those resource servers`() {
        val (session) = newSession()
        val scope = "openid social.relationship:read social.relationship:write content.catalog:read content.catalog:write"
        val encoded = exchangeCode(issueCode(session, scope)).get("access_token").asText()
        val claims = signedClaims(encoded)
        assertThat(json.readTree(SignedJWT.parse(encoded).payload.toString()).get("aud").isArray).isTrue()
        assertThat(claims.audience).containsExactly("content-service", "social-service")
        assertThat(claims.getStringClaim("scope"))
            .isEqualTo("content.catalog:read content.catalog:write openid social.relationship:read social.relationship:write")
        assertThat(UUID.fromString(claims.subject).version()).isEqualTo(7)
        assertThat(claims.subject).isNotEqualTo(claims.getStringClaim("client_id"))
        assertThat(claims.getStringListClaim("roles")).containsExactly("USER")
        assertThat(claims.getStringListClaim("amr")).containsExactly("pwd")
        assertThat(claims.getLongClaim("auth_time")).isPositive()
        assertThat(claims.getStringClaim("sid")).isNotBlank()

        val social = signedClaims(exchangeCode(issueCode(session, "openid social.relationship:read")).get("access_token").asText())
        assertThat(social.audience).containsExactly("social-service")
        assertThat(social.getStringClaim("scope")).isEqualTo("openid social.relationship:read")
        val content = signedClaims(exchangeCode(issueCode(session, "content.catalog:read")).get("access_token").asText())
        assertThat(content.audience).containsExactly("content-service")
        assertThat(content.getStringClaim("scope")).isEqualTo("content.catalog:read")
    }

    @Test
    fun `clients without delegated social and content scopes cannot obtain them`() {
        for (scope in listOf("social.relationship:read", "social.relationship:write", "content.catalog:read", "content.catalog:write")) {
            val bff = tokenRequest("client_credentials", mapOf("scope" to scope))
            assertThat(bff.first).isEqualTo(400)
            assertThat(json.readTree(bff.second).get("error").asText()).isEqualTo("invalid_scope")
            val service = tokenRequest("client_credentials", mapOf("scope" to scope), "svc-auth-service", serviceClientKey)
            assertThat(service.first).isEqualTo(400)
            assertThat(json.readTree(service.second).get("error").asText()).isEqualTo("invalid_scope")
        }
    }

    @Test
    fun `delegated badge award read scope issues a token for reward-service`() {
        val (session) = newSession()
        val claims = signedClaims(exchangeCode(issueCode(session, "openid badge.award:read")).get("access_token").asText())
        assertThat(claims.audience).containsExactly("reward-service")
        assertThat(claims.getStringClaim("scope")).isEqualTo("badge.award:read openid")

        val badgeOnly = signedClaims(exchangeCode(issueCode(session, "badge.award:read")).get("access_token").asText())
        assertThat(badgeOnly.audience).containsExactly("reward-service")
        assertThat(badgeOnly.getStringClaim("scope")).isEqualTo("badge.award:read")

        val clientCredentialsCallers =
            listOf(
                "web-bff" to clientKey,
                "svc-auth-service" to serviceClientKey,
                "svc-ai-agent" to aiAgentClientKey,
                "svc-ai-gateway" to aiGatewayClientKey,
                "svc-challenge" to challengeClientKey,
            )
        for ((clientId, key) in clientCredentialsCallers) {
            val rejected = tokenRequest("client_credentials", mapOf("scope" to "badge.award:read"), clientId, key)
            assertThat(rejected.first).isEqualTo(400)
            assertThat(json.readTree(rejected.second).get("error").asText()).isEqualTo("invalid_scope")
        }
    }

    @Test
    fun `only content, activity and user service credentials can obtain the internal relationship scope`() {
        for ((clientId, key) in relationshipClients) {
            serviceToken(clientId, key, INTERNAL_RELATIONSHIP_SCOPE, "social-service")
            assertInvalidScope(tokenRequest("client_credentials", mapOf("scope" to "social.relationship:read"), clientId, key))
        }

        for ((clientId, key) in existingServiceClients + mapOf("svc-challenge" to challengeClientKey)) {
            assertInvalidScope(tokenRequest("client_credentials", mapOf("scope" to INTERNAL_RELATIONSHIP_SCOPE), clientId, key))
        }
    }

    @Test
    fun `only svc-challenge service credentials can obtain the reward badge verify scope`() {
        serviceToken("svc-challenge", challengeClientKey, BADGE_VERIFY_SCOPE, "reward-service")

        val forbiddenScopes =
            listOf(
                "badge.award:read",
                "badge:manage",
                "reward.point:debit",
                "challenge:manage",
                INTERNAL_RELATIONSHIP_SCOPE,
                "auth.account:register",
            )
        for (scope in forbiddenScopes) {
            assertInvalidScope(tokenRequest("client_credentials", mapOf("scope" to scope), "svc-challenge", challengeClientKey))
        }

        for ((clientId, key) in existingServiceClients + relationshipClients) {
            assertInvalidScope(tokenRequest("client_credentials", mapOf("scope" to BADGE_VERIFY_SCOPE), clientId, key))
        }
    }

    @Test
    fun `BFF user authorization and refresh cannot obtain the reward badge verify scope`() {
        val (session) = newSession()
        val response = authorize(session, "openid badge.award:read $BADGE_VERIFY_SCOPE")
        val error =
            UriComponentsBuilder
                .fromUriString(requireNotNull(response.redirectedUrl))
                .build()
                .queryParams
                .getFirst("error")
        assertThat(error).isEqualTo("invalid_scope")

        val token = exchangeCode(issueCode(session, "openid badge.award:read"))
        assertInvalidScope(refresh(token.get("refresh_token").asText(), BADGE_VERIFY_SCOPE))
    }

    @Test
    fun `BFF user authorization and refresh cannot obtain the internal relationship scope`() {
        val (session) = newSession()
        val response = authorize(session, "openid social.relationship:read $INTERNAL_RELATIONSHIP_SCOPE")
        val error =
            UriComponentsBuilder
                .fromUriString(requireNotNull(response.redirectedUrl))
                .build()
                .queryParams
                .getFirst("error")
        assertThat(error).isEqualTo("invalid_scope")

        val token = exchangeCode(issueCode(session, "openid social.relationship:read"))
        assertInvalidScope(refresh(token.get("refresh_token").asText(), INTERNAL_RELATIONSHIP_SCOPE))
    }

    @Test
    fun `activity record scopes are issued to BFF users with the activity audience`() {
        val (session) = newSession()
        for (scope in listOf("activity.record:read", "activity.record:write")) {
            val claims = signedClaims(exchangeCode(issueCode(session, "openid $scope")).get("access_token").asText())
            assertThat(claims.audience).containsExactly("activity-service")
            assertThat(claims.getStringClaim("scope")).isEqualTo("$scope openid")
            assertThat(UUID.fromString(claims.subject).version()).isEqualTo(7)

            for ((clientId, key) in existingServiceClients + relationshipClients + mapOf("svc-challenge" to challengeClientKey)) {
                assertInvalidScope(tokenRequest("client_credentials", mapOf("scope" to scope), clientId, key))
            }
        }
    }

    @Test
    fun `AI info-desk user scopes are issued only to BFF users with ai-agent-service audience`() {
        val (session) = newSession()
        val infoDeskScopes = listOf("ai.info-desk:read", "ai.info-desk.handoff:write")
        val allClientCredentialsCallers = existingServiceClients + relationshipClients + mapOf("svc-challenge" to challengeClientKey)

        for (scope in infoDeskScopes) {
            val tokenResponse = exchangeCode(issueCode(session, "openid $scope"))
            val claims = signedClaims(tokenResponse.get("access_token").asText())
            assertThat(claims.audience).containsExactly("ai-agent-service")
            assertThat(claims.getStringClaim("scope")).isEqualTo("$scope openid")
            assertThat(UUID.fromString(claims.subject).version()).isEqualTo(7)
            assertThat(claims.subject).isNotEqualTo(claims.getStringClaim("client_id"))
            assertThat(claims.getStringListClaim("roles")).containsExactly("USER")

            // Refresh preserves granted scope and rejects ungranted scopes.
            val refreshed = json.readTree(refresh(tokenResponse.get("refresh_token").asText(), scope).second)
            assertThat(signedClaims(refreshed.get("access_token").asText()).audience).containsExactly("ai-agent-service")
            val otherScope = infoDeskScopes.first { it != scope }
            assertInvalidScope(refresh(refreshed.get("refresh_token").asText(), otherScope))

            for ((clientId, key) in allClientCredentialsCallers) {
                assertInvalidScope(tokenRequest("client_credentials", mapOf("scope" to scope), clientId, key))
            }
        }

        val combinedToken =
            exchangeCode(issueCode(session, "ai.info-desk:read ai.info-desk.handoff:write"))
                .get("access_token")
                .asText()
        val combined = signedClaims(combinedToken)
        assertThat(combined.audience).containsExactly("ai-agent-service")
        assertThat(combined.getStringClaim("scope")).isEqualTo("ai.info-desk.handoff:write ai.info-desk:read")
    }

    @Test
    fun `public profile and privacy user scopes are issued only to BFF users with user-service audience`() {
        val (session) = newSession()
        val userScopes = listOf("user.profile.public:read", "user.privacy:read", "user.privacy:write")
        val allClientCredentialsCallers = existingServiceClients + relationshipClients + mapOf("svc-challenge" to challengeClientKey)

        for (scope in userScopes) {
            val tokenResponse = exchangeCode(issueCode(session, "openid $scope"))
            val claims = signedClaims(tokenResponse.get("access_token").asText())
            assertThat(claims.audience).containsExactly("user-service")
            assertThat(claims.getStringClaim("scope")).isEqualTo("openid $scope")
            assertThat(UUID.fromString(claims.subject).version()).isEqualTo(7)
            assertThat(claims.subject).isNotEqualTo(claims.getStringClaim("client_id"))

            val refreshed = json.readTree(refresh(tokenResponse.get("refresh_token").asText(), scope).second)
            assertThat(signedClaims(refreshed.get("access_token").asText()).audience).containsExactly("user-service")
            assertInvalidScope(refresh(refreshed.get("refresh_token").asText(), "ai.info-desk:read"))

            for ((clientId, key) in allClientCredentialsCallers) {
                assertInvalidScope(tokenRequest("client_credentials", mapOf("scope" to scope), clientId, key))
            }
        }
    }

    @Test
    fun `service clients receive tokens only for their exact allowed scopes and reject all disallowed scopes`() {
        val allowedByClient =
            mapOf(
                "web-bff" to (clientKey to mapOf("auth.account:register" to "auth-service")),
                "svc-auth-service" to (serviceClientKey to mapOf("notification.email:send" to "notification-service")),
                "svc-ai-agent" to
                    (
                        aiAgentClientKey to
                            mapOf(
                                "auth.ai-account:provision" to "auth-service",
                                "ai.inference:invoke" to "ai-gateway",
                                "user.ai-profile:write" to "user-service",
                            )
                    ),
                "svc-ai-gateway" to (aiGatewayClientKey to mapOf("ai.task:read" to "ai-agent-service")),
                "svc-content" to
                    (requireNotNull(relationshipClients["svc-content"]) to mapOf(INTERNAL_RELATIONSHIP_SCOPE to "social-service")),
                "svc-activity" to
                    (requireNotNull(relationshipClients["svc-activity"]) to mapOf(INTERNAL_RELATIONSHIP_SCOPE to "social-service")),
                "svc-user" to
                    (requireNotNull(relationshipClients["svc-user"]) to mapOf(INTERNAL_RELATIONSHIP_SCOPE to "social-service")),
                "svc-community" to
                    (requireNotNull(relationshipClients["svc-community"]) to mapOf(INTERNAL_RELATIONSHIP_SCOPE to "social-service")),
                "svc-challenge" to (challengeClientKey to mapOf(BADGE_VERIFY_SCOPE to "reward-service")),
            )
        val extraDisallowed =
            setOf(
                "ai.info-desk:read",
                "ai.info-desk.handoff:write",
                "user.profile.public:read",
                "user.privacy:read",
                "user.privacy:write",
                "badge:manage",
                "reward.point:debit",
                "asset.wallet:issue",
                "community.space:read",
                "community.space:write",
                "community.space:admin",
                COMMUNITY_ACCESS_SCOPE,
            )
        val allKnownServiceScopes = allowedByClient.values.flatMap { (_, scopes) -> scopes.keys }.toSet()

        for ((clientId, entry) in allowedByClient) {
            val (key, allowedScopes) = entry
            for ((scope, audience) in allowedScopes) {
                serviceToken(clientId, key, scope, audience)
            }
            val disallowedScopes = (allKnownServiceScopes - allowedScopes.keys) + extraDisallowed
            for (disallowed in disallowedScopes) {
                assertInvalidScope(tokenRequest("client_credentials", mapOf("scope" to disallowed), clientId, key))
            }
        }
    }

    @Test
    fun `community cannot expand relationship access or change the target`() {
        val client = "svc-community"
        val key = relationshipClients.getValue(client)
        val scope = INTERNAL_RELATIONSHIP_SCOPE
        val forbiddenExtras =
            listOf(
                "social.relationship:read",
                "social.relationship:write",
                BADGE_VERIFY_SCOPE,
                "community.space:read",
                COMMUNITY_ACCESS_SCOPE,
            )
        for (extra in forbiddenExtras) {
            assertInvalidScope(tokenRequest("client_credentials", mapOf("scope" to "$scope $extra"), client, key))
        }
        for (target in listOf("audience", "resource")) {
            for (audience in listOf("reward-service", "community-service")) {
                val parameters = mapOf("scope" to scope, target to audience)
                val (status, body) = tokenRequest("client_credentials", parameters, client, key)
                assertThat(status).isEqualTo(400)
                assertThat(json.readTree(body).get("error").asText()).isEqualTo("invalid_target")
                assertThat(json.readTree(body).has("access_token")).isFalse()
            }
        }
    }

    @Test
    fun `community space user scopes are issued only to BFF users with community-service audience`() {
        val (session) = newSession()
        val userScopes = listOf("community.space:read", "community.space:write")
        for (scope in userScopes) {
            val response = exchangeCode(issueCode(session, "openid $scope"))
            val claims = signedClaims(response.get("access_token").asText())
            assertThat(claims.audience).containsExactly("community-service")
            assertThat(claims.getStringClaim("scope")).isEqualTo("$scope openid")
            assertThat(UUID.fromString(claims.subject).version()).isEqualTo(7)
            assertThat(claims.getStringListClaim("roles")).containsExactly("USER")

            // A refresh cannot widen the grant to the other user scope, the administrator scope or the service scope.
            for (other in userScopes - scope + "community.space:admin" + COMMUNITY_ACCESS_SCOPE) {
                assertInvalidScope(refresh(response.get("refresh_token").asText(), "$scope $other"))
            }
        }

        // The administrator scope is dropped for a regular user, alone or mixed with user scopes.
        val mixed = exchangeCode(issueCode(session, "community.space:read community.space:write community.space:admin"))
        val mixedClaims = signedClaims(mixed.get("access_token").asText())
        assertThat(mixedClaims.audience).containsExactly("community-service")
        assertThat(mixedClaims.getStringClaim("scope")).isEqualTo("community.space:read community.space:write")
        assertInvalidScope(exchangeCodeResponse(issueCode(session, "community.space:admin")))

        // Tokens for other resource servers do not carry the community audience.
        val profile = signedClaims(exchangeCode(issueCode(session, "openid user.profile:read")).get("access_token").asText())
        assertThat(profile.audience).containsExactly("user-service")
    }

    @Test
    fun `MFA administrators receive the community administrator scope only for community-service`() {
        val claims =
            signedClaims(exchangeCode(issueCode(administratorSession(), "community.space:admin")).get("access_token").asText())
        assertThat(claims.audience).containsExactly("community-service")
        assertThat(claims.getStringClaim("scope")).isEqualTo("community.space:admin")
        assertThat(claims.getStringListClaim("roles")).contains("ADMIN")
        assertThat(claims.getStringListClaim("amr")).contains("mfa")
    }

    @Test
    fun `community access check scope is never issued to users, administrators or any client`() {
        for (session in listOf(newSession().first, administratorSession())) {
            for (scope in listOf(COMMUNITY_ACCESS_SCOPE, "openid community.space:read $COMMUNITY_ACCESS_SCOPE")) {
                val redirect = UriComponentsBuilder.fromUriString(requireNotNull(authorize(session, scope).redirectedUrl)).build()
                assertThat(redirect.queryParams.getFirst("error")).isEqualTo("invalid_scope")
                assertThat(redirect.queryParams.getFirst("code")).isNull()
            }
        }

        val clients = existingServiceClients + relationshipClients + mapOf("svc-challenge" to challengeClientKey)
        for ((clientId, key) in clients) {
            assertInvalidScope(tokenRequest("client_credentials", mapOf("scope" to COMMUNITY_ACCESS_SCOPE), clientId, key))
        }
    }

    private fun assertInvalidScope(response: Pair<Int, String>) {
        assertThat(response.first).isEqualTo(400)
        val body = json.readTree(response.second)
        assertThat(body.get("error").asText()).isEqualTo("invalid_scope")
        assertThat(body.has("access_token")).isFalse()
    }

    @Test
    fun `held social scopes are not issued to the BFF`() {
        val (session) = newSession()
        for (scope in listOf("social.group:read", "social.group:write")) {
            val response = authorize(session, "openid $scope")
            val error =
                UriComponentsBuilder
                    .fromUriString(requireNotNull(response.redirectedUrl))
                    .build()
                    .queryParams
                    .getFirst("error")
            assertThat(error).isEqualTo("invalid_scope")
        }
    }

    @Test
    fun `regular users do not receive administrator scopes`() {
        val (session) = newSession()
        val response = exchangeCode(issueCode(session, "openid user.profile:read $ADMIN_SCOPES"))
        assertThat(response.get("scope").asText()).isEqualTo("openid user.profile:read")
        val claims = signedClaims(response.get("access_token").asText())
        assertThat(claims.audience).containsExactly("user-service")
        assertThat(claims.getStringClaim("scope")).isEqualTo("openid user.profile:read")
        assertThat(claims.getStringListClaim("roles")).containsExactly("USER")

        val refreshed = json.readTree(refresh(response.get("refresh_token").asText()).second)
        assertThat(refreshed.get("scope").asText()).isEqualTo("openid user.profile:read")
        assertThat(signedClaims(refreshed.get("access_token").asText()).audience).containsExactly("user-service")

        val adminOnly = exchangeCodeResponse(issueCode(session, ADMIN_SCOPES))
        assertThat(adminOnly.first).isEqualTo(400)
        assertThat(json.readTree(adminOnly.second).get("error").asText()).isEqualTo("invalid_scope")
    }

    @Test
    fun `administrators without MFA in this authentication do not receive administrator scopes`() {
        val email = createSessionAccount()
        val session = login(email).also { assertThat(it.first).isTrue() }.second
        jdbc.sql("update account set administrator = true where email = :email").param("email", email).update()
        // The password-only OP session of a now-ADMIN account cannot authorize at all; it must log in with MFA.
        val promoted = authorize(session, "openid user.profile:read $ADMIN_SCOPES")
        assertThat(URI.create(requireNotNull(promoted.redirectedUrl)).path).isEqualTo("/login")

        val account = accountId(email)
        val passwordOnlyAdmin = LoginDetails.open(jdbc, account, Instant.now(), administrator = true)
        @Suppress("UNCHECKED_CAST")
        (passwordOnlyAdmin.details as MutableMap<String, String>).remove("mfa")
        assertThat(passwordOnlyAdmin.authorities.map { it.authority }).contains("ROLE_ADMIN")
        val requestedScopes = setOf("openid", "user.profile:read") + ADMIN_SCOPE_SET + P1_ADMIN_SCOPE_SET
        val authorization = userAuthorization(passwordOnlyAdmin, requestedScopes)
        authorizations.save(authorization)
        assertThat(requireNotNull(authorizations.findById(authorization.id)).authorizedScopes)
            .containsExactlyInAnyOrder("openid", "user.profile:read")
        authorizations.remove(authorization)
    }

    @Test
    fun `MFA administrators receive administrator scopes for content-service`() {
        val session = administratorSession()
        val response = exchangeCode(issueCode(session, "openid user.profile:read $ADMIN_SCOPES"))
        assertThat(response.get("scope").asText().split(' '))
            .containsExactlyInAnyOrder("openid", "user.profile:read", "content.review:manage", "content.category:manage")
        val claims = signedClaims(response.get("access_token").asText())
        assertThat(claims.audience).containsExactly("content-service", "user-service")
        assertThat(claims.getStringClaim("scope"))
            .isEqualTo("content.category:manage content.review:manage openid user.profile:read")
        assertThat(claims.getStringListClaim("roles")).contains("ADMIN")
        assertThat(claims.getStringListClaim("amr")).containsExactly("pwd", "otp", "mfa")

        val review = signedClaims(exchangeCode(issueCode(session, "content.review:manage")).get("access_token").asText())
        assertThat(review.audience).containsExactly("content-service")
        assertThat(review.getStringClaim("scope")).isEqualTo("content.review:manage")

        val refreshed = json.readTree(refresh(response.get("refresh_token").asText()).second)
        assertThat(signedClaims(refreshed.get("access_token").asText()).getStringClaim("scope"))
            .isEqualTo("content.category:manage content.review:manage openid user.profile:read")
    }

    @Test
    fun `refresh re-checks the role for each access token and keeps the refresh token scope`() {
        val email = createAdministrator()
        val session = administratorSession(email)
        val response = exchangeCode(issueCode(session, "openid user.profile:read $ADMIN_SCOPES"))
        setAdministrator(email, false)

        val rotated = refresh(response.get("refresh_token").asText())
        assertThat(rotated.first).isEqualTo(200)
        val refreshed = json.readTree(rotated.second)
        assertThat(refreshed.get("scope").asText()).isEqualTo("openid user.profile:read")
        val claims = signedClaims(refreshed.get("access_token").asText())
        assertThat(claims.audience).containsExactly("user-service")
        assertThat(claims.getStringClaim("scope")).isEqualTo("openid user.profile:read")
        // RFC 6749 §6: the replacement refresh token keeps the scope of the one it replaces.
        val replacement = refreshed.get("refresh_token").asText()
        assertThat(requireNotNull(authorizations.findByToken(replacement, OAuth2TokenType.REFRESH_TOKEN)).authorizedScopes)
            .containsExactlyInAnyOrder("openid", "user.profile:read", "content.review:manage", "content.category:manage")
        val adminOnly = refresh(replacement, ADMIN_SCOPES)
        assertThat(adminOnly.first).isEqualTo(400)
        assertThat(json.readTree(adminOnly.second).get("error").asText()).isEqualTo("invalid_scope")

        setAdministrator(email, true)
        val restored = json.readTree(refresh(replacement).second)
        assertThat(restored.get("scope").asText().split(' '))
            .containsExactlyInAnyOrder("openid", "user.profile:read", "content.review:manage", "content.category:manage")
        val restoredClaims = signedClaims(restored.get("access_token").asText())
        assertThat(restoredClaims.audience).containsExactly("content-service", "user-service")

        val narrower = json.readTree(refresh(restored.get("refresh_token").asText(), "content.review:manage").second)
        assertThat(signedClaims(narrower.get("access_token").asText()).getStringClaim("scope")).isEqualTo("content.review:manage")
        val widened = refresh(narrower.get("refresh_token").asText(), "content.review:manage content.catalog:read")
        assertThat(widened.first).isEqualTo(400)
        assertThat(json.readTree(widened.second).get("error").asText()).isEqualTo("invalid_scope")

        val code = issueCode(session, ADMIN_SCOPES)
        setAdministrator(email, false)
        val exchange = exchangeCodeResponse(code)
        assertThat(exchange.first).isEqualTo(400)
        assertThat(json.readTree(exchange.second).get("error").asText()).isEqualTo("invalid_scope")
    }

    @Test
    fun `regular users cannot obtain administrator scopes by refresh`() {
        val (_, tokens) = newSession()
        for (scope in listOf(ADMIN_SCOPES, "openid content.review:manage")) {
            val response = refresh(tokens.get("refresh_token").asText(), scope)
            assertThat(response.first).isEqualTo(400)
            assertThat(json.readTree(response.second).get("error").asText()).isEqualTo("invalid_scope")
        }
    }

    @Test
    fun `an inactive refresh token is invalid_grant before the requested scope is checked`() {
        // SAS rejects an expired or invalidated refresh token before it compares the requested scope.
        for (token in listOf(expiredRefreshToken(), invalidatedRefreshToken())) {
            for (scope in listOf("content.catalog:read", ADMIN_SCOPES)) {
                val response = refresh(token, scope)
                assertThat(response.first).isEqualTo(400)
                assertThat(json.readTree(response.second).get("error").asText()).isEqualTo("invalid_grant")
            }
        }
    }

    private fun expiredRefreshToken(): String {
        val token = newSession().second.get("refresh_token").asText()
        jdbc
            .sql(
                """
                update oauth2_authorization
                set refresh_token_issued_at = current_timestamp - interval '2 seconds',
                    refresh_token_expires_at = current_timestamp - interval '1 second'
                where id = :id
                """.trimIndent(),
            ).param("id", requireNotNull(authorizations.findByToken(token, OAuth2TokenType.REFRESH_TOKEN)).id)
            .update()
        return token
    }

    private fun invalidatedRefreshToken(): String {
        val token = newSession().second.get("refresh_token").asText()
        val authorization = requireNotNull(authorizations.findByToken(token, OAuth2TokenType.REFRESH_TOKEN))
        authorizations.save(OAuth2Authorization.from(authorization).invalidate(requireNotNull(authorization.refreshToken).token).build())
        return token
    }

    @Test
    fun `a client no longer allowed the refresh grant is unauthorized_client before the requested scope is checked`() {
        // SAS checks the client's refresh_token grant before the token's state and the requested scope.
        val active = newSession().second.get("refresh_token").asText()
        // Inactive tokens pin the grant check ahead of the isActive check: they must not be invalid_grant.
        val tokens = listOf(active, expiredRefreshToken(), invalidatedRefreshToken())
        val bff = requireNotNull(clients.findByClientId("web-bff"))
        val withoutRefresh =
            RegisteredClient
                .from(bff)
                .authorizationGrantTypes { it.remove(AuthorizationGrantType.REFRESH_TOKEN) }
                .build()
        doReturn(withoutRefresh).`when`(clients).findByClientId("web-bff")
        doReturn(withoutRefresh).`when`(clients).findById(bff.id)

        for (token in tokens) {
            for (scope in listOf("content.catalog:read", ADMIN_SCOPES)) {
                val response = refresh(token, scope)
                assertThat(response.first).isEqualTo(400)
                assertThat(json.readTree(response.second).get("error").asText()).isEqualTo("unauthorized_client")
            }
        }
    }

    @Test
    fun `an administrator cannot authorize administrator scopes before completing MFA`() {
        val email = createAdministrator()
        val (passwordAccepted, pending) = login(email)
        // The password step must have parked the browser at the MFA challenge, unauthenticated.
        assertThat(passwordAccepted).isTrue()
        assertThat(
            (pending.getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY) as? SecurityContext)
                ?.authentication,
        ).isNull()
        val challenge = mvc.perform(get("/login/mfa").session(pending)).andReturn().response
        assertThat(challenge.status).isEqualTo(200)
        assertThat(challenge.contentAsString).contains("""name="action" value="verify"""")
        val beforeMfa = authorize(pending, "openid user.profile:read $ADMIN_SCOPES")
        assertThat(beforeMfa.status).isEqualTo(302)
        assertThat(URI.create(requireNotNull(beforeMfa.redirectedUrl)).path).isEqualTo("/login")
        assertThat(beforeMfa.redirectedUrl).doesNotContain("code=")

        val session = login(email).second
        assertThat(mfa(session, "verify", totp(enrollmentSeed(session), Instant.now().epochSecond / 30)).status).isEqualTo(200)
        val claims = signedClaims(exchangeCode(issueCode(session, ADMIN_SCOPES)).get("access_token").asText())
        assertThat(claims.audience).containsExactly("content-service")
        assertThat(claims.getStringListClaim("amr")).contains("mfa")
    }

    private fun setAdministrator(
        email: String,
        administrator: Boolean,
    ) {
        jdbc
            .sql("update account set administrator = :administrator where email = :email")
            .param("administrator", administrator)
            .param("email", email)
            .update()
    }

    @Test
    fun `client credentials cannot obtain administrator scopes`() {
        val allAdminScopes = ADMIN_SCOPE_SET + P1_ADMIN_SCOPE_SET
        for (scope in allAdminScopes) {
            val bff = tokenRequest("client_credentials", mapOf("scope" to scope))
            assertThat(bff.first).isEqualTo(400)
            assertThat(json.readTree(bff.second).get("error").asText()).isEqualTo("invalid_scope")
            val service = tokenRequest("client_credentials", mapOf("scope" to scope), "svc-auth-service", serviceClientKey)
            assertThat(service.first).isEqualTo(400)
            assertThat(json.readTree(service.second).get("error").asText()).isEqualTo("invalid_scope")
            val aiAgent = tokenRequest("client_credentials", mapOf("scope" to scope), "svc-ai-agent", aiAgentClientKey)
            assertThat(aiAgent.first).isEqualTo(400)
            assertThat(json.readTree(aiAgent.second).get("error").asText()).isEqualTo("invalid_scope")
            val aiGateway = tokenRequest("client_credentials", mapOf("scope" to scope), "svc-ai-gateway", aiGatewayClientKey)
            assertThat(aiGateway.first).isEqualTo(400)
            assertThat(json.readTree(aiGateway.second).get("error").asText()).isEqualTo("invalid_scope")
        }
    }

    @Test
    fun `MFA administrators receive challenge, badge, AI admin, kill-switch and community scopes and lose them when revoked`() {
        val (regularSession) = newSession()
        val regularResponse = exchangeCode(issueCode(regularSession, "openid user.profile:read $P1_ADMIN_SCOPES"))
        assertThat(regularResponse.get("scope").asText()).isEqualTo("openid user.profile:read")
        assertThat(signedClaims(regularResponse.get("access_token").asText()).audience).containsExactly("user-service")
        val regularOnly = exchangeCodeResponse(issueCode(regularSession, P1_ADMIN_SCOPES))
        assertThat(regularOnly.first).isEqualTo(400)
        assertThat(json.readTree(regularOnly.second).get("error").asText()).isEqualTo("invalid_scope")

        val email = createAdministrator()
        val session = administratorSession(email)
        val response = exchangeCode(issueCode(session, "openid user.profile:read $P1_ADMIN_SCOPES"))
        assertThat(response.get("scope").asText().split(' '))
            .containsExactlyInAnyOrderElementsOf(setOf("openid", "user.profile:read") + P1_ADMIN_SCOPE_SET)
        val claims = signedClaims(response.get("access_token").asText())
        assertThat(claims.audience)
            .containsExactly("ai-agent-service", "challenge-service", "community-service", "reward-service", "user-service")
        assertThat(claims.getStringListClaim("roles")).contains("ADMIN")
        assertThat(claims.getStringListClaim("amr")).containsExactly("pwd", "otp", "mfa")

        val badgeManage = signedClaims(exchangeCode(issueCode(session, "badge:manage")).get("access_token").asText())
        assertThat(badgeManage.audience).containsExactly("reward-service")
        assertThat(badgeManage.getStringClaim("scope")).isEqualTo("badge:manage")

        val killSwitch =
            signedClaims(
                exchangeCode(issueCode(session, "ai.kill-switch:approve ai.kill-switch:release"))
                    .get("access_token")
                    .asText(),
            )
        assertThat(killSwitch.audience).containsExactly("ai-agent-service")
        assertThat(killSwitch.getStringClaim("scope")).isEqualTo("ai.kill-switch:approve ai.kill-switch:release")

        setAdministrator(email, false)
        val revokedRefresh = json.readTree(refresh(response.get("refresh_token").asText()).second)
        assertThat(revokedRefresh.get("scope").asText()).isEqualTo("openid user.profile:read")
        assertThat(signedClaims(revokedRefresh.get("access_token").asText()).audience).containsExactly("user-service")
    }

    @Test
    fun `AI service clients receive only their least-privilege service scopes`() {
        val provisionToken = serviceToken("svc-ai-agent", aiAgentClientKey, "auth.ai-account:provision", "auth-service")
        assertThat(provisionToken).isNotBlank()
        val inferenceToken = serviceToken("svc-ai-agent", aiAgentClientKey, "ai.inference:invoke", "ai-gateway")
        assertThat(inferenceToken).isNotBlank()
        val aiProfileToken = serviceToken("svc-ai-agent", aiAgentClientKey, "user.ai-profile:write", "user-service")
        assertThat(aiProfileToken).isNotBlank()
        val taskReadToken = serviceToken("svc-ai-gateway", aiGatewayClientKey, "ai.task:read", "ai-agent-service")
        assertThat(taskReadToken).isNotBlank()

        val forbiddenForAiAgent =
            listOf("ai.task:read", "auth.account:register", "notification.email:send", "user.profile:read", "user.ai-profile:read")
        for (forbidden in forbiddenForAiAgent) {
            val rejected = tokenRequest("client_credentials", mapOf("scope" to forbidden), "svc-ai-agent", aiAgentClientKey)
            assertThat(rejected.first).isEqualTo(400)
            assertThat(json.readTree(rejected.second).get("error").asText()).isEqualTo("invalid_scope")
        }
        val forbiddenForAiGateway =
            listOf(
                "ai.inference:invoke",
                "auth.ai-account:provision",
                "user.ai-profile:write",
                "auth.account:register",
                "user.profile:read",
            )
        for (forbidden in forbiddenForAiGateway) {
            val rejected = tokenRequest("client_credentials", mapOf("scope" to forbidden), "svc-ai-gateway", aiGatewayClientKey)
            assertThat(rejected.first).isEqualTo(400)
            assertThat(json.readTree(rejected.second).get("error").asText()).isEqualTo("invalid_scope")
        }
        for ((clientId, key) in listOf("web-bff" to clientKey, "svc-auth-service" to serviceClientKey)) {
            val rejected = tokenRequest("client_credentials", mapOf("scope" to "user.ai-profile:write"), clientId, key)
            assertThat(rejected.first).isEqualTo(400)
            assertThat(json.readTree(rejected.second).get("error").asText()).isEqualTo("invalid_scope")
        }
    }

    @Test
    fun `AI account provisioning rejects unauthenticated, human, and unauthorized service tokens`() {
        val path = "/api/v1/internal/ai-accounts"
        val body = """{"provisioningKey":"agent-authz-${UUID.randomUUID()}"}"""

        val unauthenticated =
            mvc
                .perform(post(path).contentType("application/json").content(body))
                .andReturn()
                .response
        assertSessionProblem(unauthenticated, 401, "AUTH_UNAUTHENTICATED", path)

        val (_, userTokens) = newSession()
        val humanAttempt = accountResponse(path, body, userTokens.get("access_token").asText())
        assertSessionProblem(humanAttempt, 403, "AUTH_INSUFFICIENT_SCOPE", path)
        assertThat(humanAttempt.getHeader("WWW-Authenticate")).contains("auth.ai-account:provision")

        val adminToken =
            exchangeCode(issueCode(administratorSession(), "openid auth.account:read $P1_ADMIN_SCOPES"))
                .get("access_token")
                .asText()
        assertSessionProblem(accountResponse(path, body, adminToken), 403, "AUTH_INSUFFICIENT_SCOPE", path)

        assertSessionProblem(accountResponse(path, body, serviceToken()), 403, "AUTH_INSUFFICIENT_SCOPE", path)
        val gatewayToken = serviceToken("svc-ai-gateway", aiGatewayClientKey, "ai.task:read", "ai-agent-service")
        assertSessionProblem(accountResponse(path, body, gatewayToken), 401, "AUTH_UNAUTHENTICATED", path)
        val inferenceOnlyToken = serviceToken("svc-ai-agent", aiAgentClientKey, "ai.inference:invoke", "ai-gateway")
        assertSessionProblem(accountResponse(path, body, inferenceOnlyToken), 401, "AUTH_UNAUTHENTICATED", path)
        val aiProfileOnlyToken = serviceToken("svc-ai-agent", aiAgentClientKey, "user.ai-profile:write", "user-service")
        assertSessionProblem(accountResponse(path, body, aiProfileOnlyToken), 401, "AUTH_UNAUTHENTICATED", path)
    }

    @Test
    fun `AI account provisioning rejects tokens violating kid, exp, iat, or jti JWT contract rules`() {
        val path = "/api/v1/internal/ai-accounts"
        val body = """{"provisioningKey":"agent-jwt-${UUID.randomUUID()}"}"""
        val now = Instant.now()
        val base =
            JWTClaimsSet
                .Builder()
                .issuer(ISSUER)
                .subject("svc-ai-agent")
                .audience("auth-service")
                .claim("client_id", "svc-ai-agent")
                .claim("scope", "auth.ai-account:provision")
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(300)))
                .jwtID(UUID.randomUUID().toString())
        val malformedTokens =
            listOf(
                signTestJwt(base.build(), kid = "wrong-kid"),
                signTestJwt(JWTClaimsSet.Builder(base.build()).expirationTime(null).build()),
                // Short exp (45s < 60s skew) pins that missing raw iat is rejected rather than synthesized as exp - 1s.
                signTestJwt(
                    JWTClaimsSet
                        .Builder(base.build())
                        .issueTime(null)
                        .expirationTime(Date.from(now.plusSeconds(45)))
                        .build(),
                ),
                signTestJwt(JWTClaimsSet.Builder(base.build()).issueTime(Date.from(now.plusSeconds(120))).build()),
                signTestJwt(JWTClaimsSet.Builder(base.build()).jwtID(null).build()),
            )
        for (token in malformedTokens) {
            assertSessionProblem(accountResponse(path, body, token), 401, "AUTH_UNAUTHENTICATED", path)
        }
    }

    private fun signTestJwt(
        claims: JWTClaimsSet,
        kid: String = signingKey.keyID,
    ): String =
        SignedJWT(JWSHeader.Builder(JWSAlgorithm.RS256).keyID(kid).build(), claims)
            .apply { sign(RSASSASigner(signingKey)) }
            .serialize()

    @Test
    fun `AI account provisioning is idempotent under replay and concurrency and hides human accounts`() {
        val humanId = accountId(createSessionAccount())
        val provisionToken = serviceToken("svc-ai-agent", aiAgentClientKey, "auth.ai-account:provision", "auth-service")
        val key = "agent-cfg-${UUID.randomUUID()}"
        val body = """{"provisioningKey":"$key"}"""

        val created = accountResponse("/api/v1/internal/ai-accounts", body, provisionToken)
        assertThat(created.status).isEqualTo(201)
        val createdJson = json.readTree(created.contentAsString)
        val aiAccountId = createdJson.get("accountId").asText()
        assertThat(UUID.fromString(aiAccountId).version()).isEqualTo(7)
        assertThat(createdJson.get("accountType").asText()).isEqualTo("AI_AGENT")
        assertThat(createdJson.get("provisioningKey").asText()).isEqualTo(key)
        assertThat(createdJson.get("status").asText()).isEqualTo("ACTIVE")

        val replayed = accountResponse("/api/v1/internal/ai-accounts", body, provisionToken)
        assertThat(replayed.status).isEqualTo(200)
        assertThat(json.readTree(replayed.contentAsString).get("accountId").asText()).isEqualTo(aiAccountId)

        val concurrentBody = """{"provisioningKey":"agent-race-${UUID.randomUUID()}"}"""
        val barrier = CyclicBarrier(3)
        val executor = Executors.newFixedThreadPool(3)
        try {
            val futures =
                (1..3).map {
                    executor.submit<Pair<Int, String>> {
                        barrier.await(5, TimeUnit.SECONDS)
                        val resp = accountResponse("/api/v1/internal/ai-accounts", concurrentBody, provisionToken)
                        resp.status to json.readTree(resp.contentAsString).get("accountId").asText()
                    }
                }
            val results = futures.map { it.get(15, TimeUnit.SECONDS) }
            assertThat(results.map { it.second }.distinct()).hasSize(1)
            assertThat(results.count { it.first == 201 }).isEqualTo(1)
            assertThat(results.count { it.first == 200 }).isEqualTo(2)
        } finally {
            executor.shutdownNow()
        }

        val found =
            mvc
                .perform(get("/api/v1/internal/ai-accounts/$aiAccountId").header("Authorization", "Bearer $provisionToken"))
                .andReturn()
                .response
        assertThat(found.status).isEqualTo(200)
        assertThat(json.readTree(found.contentAsString).get("provisioningKey").asText()).isEqualTo(key)
        val humanLookup =
            mvc
                .perform(get("/api/v1/internal/ai-accounts/$humanId").header("Authorization", "Bearer $provisionToken"))
                .andReturn()
                .response
        assertThat(humanLookup.status).isEqualTo(404)
        assertThat(json.readTree(humanLookup.contentAsString).get("code").asText()).isEqualTo("AUTH_ACCOUNT_NOT_FOUND")
        val regStatus = accountPost("/api/v1/accounts", """{"email":"ai-try@example.test","password":"$PASSWORD"}""", provisionToken)
        assertThat(regStatus).isEqualTo(403)
    }

    @Test
    fun `V9 migration upgrades existing V8 human rows and enforces AI_AGENT invariants without outbox events`() {
        val upgradeSchema = "v9_upgrade_${UUID.randomUUID().toString().replace("-", "")}"
        jdbc.sql("create schema $upgradeSchema").update()
        try {
            Flyway
                .configure()
                .dataSource(postgres.jdbcUrl, postgres.username, postgres.password)
                .schemas(upgradeSchema)
                .locations("classpath:db/migration")
                .target("8")
                .load()
                .migrate()
            val legacyId = UUID.randomUUID()
            jdbc
                .sql("insert into $upgradeSchema.account (id, email, password_hash) values (:id, :email, 'legacy-hash')")
                .param("id", legacyId)
                .param("email", "legacy-$legacyId@example.test")
                .update()
            Flyway
                .configure()
                .dataSource(postgres.jdbcUrl, postgres.username, postgres.password)
                .schemas(upgradeSchema)
                .locations("classpath:db/migration")
                .load()
                .migrate()
            val upgradedType =
                jdbc
                    .sql("select account_type from $upgradeSchema.account where id = :id")
                    .param("id", legacyId)
                    .query(String::class.java)
                    .single()
            assertThat(upgradedType).isEqualTo("HUMAN")
        } finally {
            jdbc.sql("drop schema if exists $upgradeSchema cascade").update()
        }

        val provisionToken = serviceToken("svc-ai-agent", aiAgentClientKey, "auth.ai-account:provision", "auth-service")
        val created =
            accountResponse("/api/v1/internal/ai-accounts", """{"provisioningKey":"agent-v9-${UUID.randomUUID()}"}""", provisionToken)
        assertThat(created.status).isEqualTo(201)
        val aiUuid = UUID.fromString(json.readTree(created.contentAsString).get("accountId").asText())
        assertThat(countByAccount("verification_email_outbox", aiUuid)).isZero()
        assertThat(countByAccount("activation_outbox", aiUuid)).isZero()
        assertV9ConstraintsRejectInvalidStates(aiUuid, accountId(createSessionAccount()))
    }

    private fun countByAccount(
        table: String,
        accountId: UUID,
    ): Int =
        jdbc
            .sql("select count(*) from $table where account_id = :id")
            .param("id", accountId)
            .query(Int::class.java)
            .single()

    private fun assertV9ConstraintsRejectInvalidStates(
        aiUuid: UUID,
        humanUuid: UUID,
    ) {
        val invalidStatements =
            listOf(
                """
                insert into account (id, email, password_hash, account_type, provisioning_key, activated_at)
                values ('${UUID.randomUUID()}', 'bad-ai-${UUID.randomUUID()}@example.test', 'hash',
                    'AI_AGENT', 'bad-key-${UUID.randomUUID()}', current_timestamp)
                """.trimIndent(),
                "update account set administrator = true where id = '$aiUuid'",
                "update account set mfa_recovery_required = true where id = '$aiUuid'",
                "update account set mfa_failures = 1 where id = '$aiUuid'",
                "update account set failures = 1 where id = '$aiUuid'",
                "insert into mfa_recovery_code (account_id, digest) values ('$aiUuid', '${"a".repeat(64)}')",
                """
                update account
                set account_type = 'AI_AGENT', email = null, password_hash = null, administrator = false,
                    mfa_secret = null, mfa_last_step = null, mfa_recovery_required = false, mfa_failures = 0,
                    mfa_locked_until = null, failures = 0, locked_until = null, verification_digest = null,
                    verification_expires = null, provisioning_key = 'converted-${UUID.randomUUID()}'
                where id = '$humanUuid'
                """.trimIndent(),
                "insert into account (id, account_type, provisioning_key, activated_at) " +
                    "values ('${UUID.randomUUID()}', 'HUMAN', null, current_timestamp)",
            )
        for (sql in invalidStatements) {
            assertThatThrownBy { jdbc.sql(sql).update() }.isInstanceOf(DataIntegrityViolationException::class.java)
        }
    }

    @Test
    fun `AI_AGENT accounts are blocked from interactive login, OAuth authorization, admin scopes, password reset and social login paths`() {
        val provisionToken = serviceToken("svc-ai-agent", aiAgentClientKey, "auth.ai-account:provision", "auth-service")
        val key = "agent-login-block-${UUID.randomUUID()}"
        val created = accountResponse("/api/v1/internal/ai-accounts", """{"provisioningKey":"$key"}""", provisionToken)
        assertThat(created.status).isEqualTo(201)
        val aiId = UUID.fromString(json.readTree(created.contentAsString).get("accountId").asText())

        // Form login with AI ID, provisioning key, or blank fails
        assertThat(login(aiId.toString()).first).isFalse()
        assertThat(login(key).first).isFalse()
        assertThat(login("").first).isFalse()

        // Even with a forged op_login, OpLoginFilter logs out and redirects to /login, and AuthorizationPersistence rejects code save
        val forgedAuth = LoginDetails.open(jdbc, aiId, Instant.now(), administrator = true)
        val forgedSession =
            MockHttpSession().apply {
                val securityContext =
                    org.springframework.security.core.context.SecurityContextHolder
                        .createEmptyContext()
                securityContext.authentication = forgedAuth
                setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, securityContext)
            }
        val authzResponse = authorize(forgedSession, "openid user.profile:read")
        assertThat(authzResponse.status).isEqualTo(302)
        assertThat(URI.create(requireNotNull(authzResponse.redirectedUrl)).path).isEqualTo("/login")
        assertThat(authzResponse.redirectedUrl).doesNotContain("code=")

        val forgedAuthorization = userAuthorization(forgedAuth, setOf("openid", "user.profile:read"))
        assertThatThrownBy { authorizations.save(forgedAuthorization) }
            .isInstanceOf(OAuth2AuthenticationException::class.java)
        assertThat(administratorScopes.permits(forgedAuth)).isFalse()

        // Direct AdministratorMfa challenge rejects AI_AGENT accounts
        val aiMfaChallenge = administratorMfa.begin(aiId, 0)
        assertThat(administratorMfa.enrollment(aiMfaChallenge)).isNull()
        assertThat(administratorMfa.submit(aiMfaChallenge, MfaAction.VERIFY, "000000")).isEqualTo(MfaResult.Expired)

        // Password reset and social login endpoints are not exposed and remain denied
        val passwordReset =
            mvc
                .perform(post("/password-reset").with(csrf()))
                .andReturn()
                .response.status
        assertThat(passwordReset).isEqualTo(302)
        val socialLogin =
            mvc
                .perform(get("/oauth2/authorization/google"))
                .andReturn()
                .response.status
        assertThat(socialLogin).isEqualTo(302)
        val passwordResetApi =
            mvc
                .perform(post("/api/v1/password-resets").contentType("application/json").content("{}"))
                .andReturn()
                .response.status
        assertThat(passwordResetApi).isEqualTo(401)
    }

    private fun administratorSession(email: String = createAdministrator()): MockHttpSession {
        val session = login(email).second
        assertThat(mfa(session, "verify", totp(enrollmentSeed(session), Instant.now().epochSecond / 30)).status).isEqualTo(200)
        return session
    }

    private fun accountId(email: String): UUID =
        jdbc
            .sql("select id from account where email = :email")
            .param("email", email)
            .query(UUID::class.java)
            .single()

    @Test
    fun `registration requires the BFF service token`() {
        val response = mvc.perform(post("/api/v1/accounts").contentType("application/json").content("{}")).andReturn().response
        assertThat(response.status).isEqualTo(401)
    }

    private fun serviceToken(): String {
        val response = tokenRequest("client_credentials", mapOf("scope" to "auth.account:register"))
        assertThat(response.first).isEqualTo(200)
        return json.readTree(response.second).get("access_token").asText().also {
            val claims = signedClaims(it)
            assertThat(claims.subject).isEqualTo("web-bff")
            assertThat(claims.audience).containsExactly("auth-service")
            assertThat(claims.getStringClaim("scope")).isEqualTo("auth.account:register")
            assertThat(claims.getClaim("roles")).isNull()
        }
    }

    private fun serviceToken(
        clientId: String,
        key: com.nimbusds.jose.jwk.RSAKey,
        scope: String,
        expectedAudience: String,
    ): String {
        val response = tokenRequest("client_credentials", mapOf("scope" to scope), clientId, key)
        assertThat(response.first).isEqualTo(200)
        return json.readTree(response.second).get("access_token").asText().also {
            val claims = signedClaims(it, clientId)
            assertThat(claims.subject).isEqualTo(clientId)
            assertThat(claims.audience).containsExactly(expectedAudience)
            assertThat(claims.getStringClaim("scope")).isEqualTo(scope)
            assertThat(claims.getClaim("roles")).isNull()
            assertThat(claims.getClaim("sid")).isNull()
        }
    }

    private fun signedClaims(
        value: String,
        expectedClient: String = "web-bff",
    ): JWTClaimsSet {
        val jwt = SignedJWT.parse(value)
        assertThat(jwt.header.algorithm).isEqualTo(JWSAlgorithm.RS256)
        assertThat(jwt.header.keyID).isEqualTo("phase04-signing")
        assertThat(jwt.verify(RSASSAVerifier(signingKey.toRSAPublicKey()))).isTrue()
        assertThat(jwt.jwtClaimsSet.issuer).isEqualTo(ISSUER)
        assertThat(jwt.jwtClaimsSet.jwtid).isNotBlank()
        assertThat(jwt.jwtClaimsSet.getStringClaim("client_id")).isEqualTo(expectedClient)
        assertThat(Duration.between(jwt.jwtClaimsSet.issueTime.toInstant(), jwt.jwtClaimsSet.expirationTime.toInstant()))
            .isEqualTo(Duration.ofMinutes(15))
        return jwt.jwtClaimsSet
    }

    private fun login(email: String): Pair<Boolean, MockHttpSession> {
        val result =
            mvc
                .perform(post("/login").with(csrf()).param("username", email).param("password", PASSWORD))
                .andReturn()
        return (result.response.redirectedUrl != "/login?error") to (result.request.getSession() as MockHttpSession)
    }

    private fun issueCode(
        session: MockHttpSession,
        scope: String = "openid auth.account:read auth.session:manage user.profile:read",
    ): String {
        val result = authorize(session, scope)
        return requireNotNull(
            UriComponentsBuilder
                .fromUriString(requireNotNull(result.redirectedUrl))
                .build()
                .queryParams
                .getFirst("code"),
        )
    }

    private fun authorize(
        session: MockHttpSession,
        scope: String = "openid auth.account:read auth.session:manage user.profile:read",
    ): MockHttpServletResponse {
        val challenge =
            Base64
                .getUrlEncoder()
                .withoutPadding()
                .encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray()))
        return mvc
            .perform(
                get("/oauth2/authorize")
                    .session(session)
                    .accept("text/html")
                    .queryParam("response_type", "code")
                    .queryParam("client_id", "web-bff")
                    .queryParam("redirect_uri", REDIRECT)
                    .queryParam("scope", scope)
                    .queryParam("state", UUID.randomUUID().toString())
                    .queryParam("code_challenge", challenge)
                    .queryParam("code_challenge_method", "S256"),
            ).andReturn()
            .response
    }

    private fun exchangeCode(code: String): tools.jackson.databind.JsonNode {
        val response = exchangeCodeResponse(code)
        assertThat(response.first).isEqualTo(200)
        return json.readTree(response.second)
    }

    private fun exchangeCodeResponse(code: String): Pair<Int, String> =
        tokenRequest(
            "authorization_code",
            mapOf("code" to code, "redirect_uri" to REDIRECT, "code_verifier" to verifier),
        )

    private fun assertCodeRejected(response: Pair<Int, String>) {
        assertThat(response.first).isEqualTo(400)
        val body = json.readTree(response.second)
        assertThat(body.get("error").asText()).isEqualTo("invalid_grant")
        assertThat(body.has("access_token")).isFalse()
        assertThat(body.has("refresh_token")).isFalse()
    }

    private fun refresh(
        token: String,
        scope: String? = null,
    ) = tokenRequest("refresh_token", mapOf("refresh_token" to token) + listOfNotNull(scope?.let { "scope" to it }))

    private fun tokenRequest(
        grant: String,
        parameters: Map<String, String>,
        client: String = "web-bff",
        key: com.nimbusds.jose.jwk.RSAKey = clientKey,
    ): Pair<Int, String> {
        val request =
            post("/oauth2/token")
                .contentType("application/x-www-form-urlencoded")
                .param("grant_type", grant)
                .param("client_id", client)
                .param("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
                .param("client_assertion", assertion(client, key))
        parameters.forEach { (name, value) -> request.param(name, value) }
        val response = mvc.perform(request).andReturn().response
        return response.status to response.contentAsString
    }

    private fun assertion(
        client: String = "web-bff",
        key: com.nimbusds.jose.jwk.RSAKey = clientKey,
    ): String {
        val now = Instant.now()
        val claims =
            JWTClaimsSet
                .Builder()
                .issuer(client)
                .subject(client)
                .audience("$ISSUER/oauth2/token")
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(60)))
                .jwtID(UUID.randomUUID().toString())
                .build()
        return SignedJWT(JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.keyID).build(), claims)
            .apply {
                sign(RSASSASigner(key))
            }.serialize()
    }

    private fun accountPost(
        path: String,
        body: String,
        token: String,
    ): Int = accountResponse(path, body, token).status

    private fun accountResponse(
        path: String,
        body: String,
        token: String,
    ): MockHttpServletResponse =
        mvc
            .perform(post(path).header("Authorization", "Bearer $token").contentType("application/json").content(body))
            .andReturn()
            .response

    private fun activationEvent(): String {
        val configuration =
            mapOf(
                ConsumerConfig.BOOTSTRAP_SERVERS_CONFIG to kafka.bootstrapServers,
                ConsumerConfig.GROUP_ID_CONFIG to UUID.randomUUID().toString(),
                ConsumerConfig.AUTO_OFFSET_RESET_CONFIG to "earliest",
            )
        KafkaConsumer(configuration, StringDeserializer(), StringDeserializer()).use { consumer ->
            consumer.subscribe(listOf("auth.account.events"))
            repeat(10) {
                val activations =
                    consumer
                        .poll(Duration.ofSeconds(1))
                        .map { it to json.readTree(it.value()) }
                        .filter { (_, envelope) -> envelope.get("type").asText() == "auth.account.activated.v1" }
                if (activations.isNotEmpty()) {
                    assertThat(activations).hasSize(1)
                    val (record, envelope) = activations.single()
                    val id = envelope.get("data").get("accountId").asText()
                    assertThat(record.key()).isEqualTo(id)
                    val laterActivations =
                        consumer.poll(Duration.ofSeconds(3)).filter {
                            json.readTree(it.value()).get("type").asText() == "auth.account.activated.v1"
                        }
                    assertThat(laterActivations).isEmpty()
                    return id
                }
            }
        }
        error("Activation event was not published")
    }

    companion object {
        private const val ISSUER = "https://auth.example.test"
        private const val REDIRECT = "https://bff.example.test/oauth/callback"
        private const val LOGOUT_REDIRECT = "https://bff.example.test/signed-out"
        private const val PASSWORD = "phase04 test password"
        private const val AUTH_TIME = 1_795_000_000L
        private const val MAIL_WAIT_SECONDS = 12L
        private const val SERVICE_UNAVAILABLE = 503
        private const val FOUND = 302
        private const val OUTBOX_POLL_MILLIS = 50L
        private const val HEADER_SECRET = "synthetic-unexpected-header-secret"
        private const val ADMIN_SCOPES = "content.review:manage content.category:manage"
        private val ADMIN_SCOPE_SET = ADMIN_SCOPES.split(' ').toSet()
        private const val P1_ADMIN_SCOPES =
            "challenge:manage badge:manage ai.agent:admin ai.kill-switch:approve ai.kill-switch:release " +
                "community.space:admin"
        private val P1_ADMIN_SCOPE_SET = P1_ADMIN_SCOPES.split(' ').toSet()
        private val verifier = "K".repeat(43)
        private val signingKey =
            RSAKeyGenerator(
                2048,
            ).keyID("phase04-signing").keyUse(KeyUse.SIGNATURE).algorithm(JWSAlgorithm.RS256).generate()
        private val clientKey = RSAKeyGenerator(2048).keyID("phase04-client").generate()
        private val keyFile = Files.createTempFile("auth-test-", ".jwk").apply { Files.writeString(this, signingKey.toJSONString()) }
        private val serviceClientKey = RSAKeyGenerator(2048).keyID("phase04-svc-auth-service").generate()
        private val aiAgentClientKey = RSAKeyGenerator(2048).keyID("phase04-svc-ai-agent").generate()
        private val aiGatewayClientKey = RSAKeyGenerator(2048).keyID("phase04-svc-ai-gateway").generate()
        private const val INTERNAL_RELATIONSHIP_SCOPE = "social.relationship.internal:read"
        private const val COMMUNITY_ACCESS_SCOPE = "community.access:check"
        private const val BADGE_VERIFY_SCOPE = "reward.badge:verify"
        private val challengeClientKey = RSAKeyGenerator(2048).keyID("phase04-svc-challenge").generate()
        private val existingServiceClients =
            mapOf(
                "web-bff" to clientKey,
                "svc-auth-service" to serviceClientKey,
                "svc-ai-agent" to aiAgentClientKey,
                "svc-ai-gateway" to aiGatewayClientKey,
            )
        private val relationshipClients =
            listOf("svc-content", "svc-activity", "svc-user", "svc-community")
                .associateWith { RSAKeyGenerator(2048).keyID("phase04-$it").generate() }
        private val serviceKeyFile =
            Files.createTempFile("auth-svc-", ".jwk").apply { Files.writeString(this, serviceClientKey.toJSONString()) }
        private var serverPort = 0
        private val unauthorizedMail =
            java.util.concurrent.atomic
                .AtomicInteger()
        private val postgres = PostgreSQLContainer(DockerImageName.parse("postgres:17-alpine"))
        private val kafka = KafkaContainer(DockerImageName.parse("apache/kafka-native:3.9.1"))
        private val mail = LinkedBlockingQueue<String>()
        private val outboxMail = LinkedBlockingQueue<Pair<String, String>>()
        private val failOutboxMail = AtomicBoolean(true)
        private val redirectedMail = LinkedBlockingQueue<Pair<String, Boolean>>()
        private val redirectOutboxMail = AtomicBoolean(true)
        private val unexpectedMail = LinkedBlockingQueue<String>()
        private val stub =
            HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
                createContext("/api/v1/emails") { exchange ->
                    exchange.use {
                        val body = it.requestBody.bufferedReader().readText()
                        if (!isNotificationToken(it.requestHeaders.getFirst("Authorization"))) {
                            unauthorizedMail.incrementAndGet()
                            it.sendResponseHeaders(401, -1)
                            return@use
                        }
                        val isOutboxTest = body.contains("\"recipient\":\"outbox-")
                        if (body.contains("\"recipient\":\"unexpected-")) {
                            it.sendResponseHeaders(202, -1)
                            unexpectedMail.add(it.requestHeaders.getFirst("Idempotency-Key"))
                            return@use
                        }
                        if (body.contains("\"recipient\":\"redirect-")) {
                            val redirect = redirectOutboxMail.getAndSet(false)
                            if (redirect) it.responseHeaders.add("Location", "/api/v1/emails-moved")
                            it.sendResponseHeaders(if (redirect) FOUND else 202, -1)
                            redirectedMail.add(it.requestHeaders.getFirst("Idempotency-Key") to redirect)
                            return@use
                        }
                        val status = if (isOutboxTest && failOutboxMail.getAndSet(false)) SERVICE_UNAVAILABLE else 202
                        it.sendResponseHeaders(status, -1)
                        if (isOutboxTest) {
                            outboxMail.add(it.requestHeaders.getFirst("Idempotency-Key") to body)
                        } else {
                            mail.add(body)
                        }
                    }
                }
                createContext("/jwks") { exchange ->
                    exchange.use {
                        val keys =
                            (existingServiceClients + relationshipClients + mapOf("svc-challenge" to challengeClientKey))
                                .values
                                .joinToString(",") { key -> key.toPublicJWK().toJSONString() }
                        val body = """{"keys":[$keys]}""".toByteArray()
                        it.responseHeaders.add("Content-Type", "application/json")
                        it.sendResponseHeaders(200, body.size.toLong())
                        it.responseBody.write(body)
                    }
                }
            }

        // Mirrors Notification's resource server check for the svc-auth-service email token.
        private fun isNotificationToken(authorization: String?): Boolean {
            if (authorization == null || !authorization.startsWith("Bearer ")) return false
            val jwt = runCatching { SignedJWT.parse(authorization.removePrefix("Bearer ")) }.getOrNull() ?: return false
            val claims = jwt.jwtClaimsSet
            return jwt.verify(RSASSAVerifier(signingKey.toRSAPublicKey())) &&
                claims.issuer == ISSUER &&
                claims.subject == "svc-auth-service" &&
                claims.getStringClaim("client_id") == "svc-auth-service" &&
                claims.audience == listOf("notification-service") &&
                claims.getStringClaim("scope") == "notification.email:send" &&
                claims.expirationTime.after(Date())
        }

        @JvmStatic
        @DynamicPropertySource
        fun properties(registry: DynamicPropertyRegistry) {
            postgres.start()
            kafka.start()
            stub.start()
            // Select the port after Docker and the stub have bound their host ports.
            serverPort = java.net.ServerSocket(0).use { it.localPort }
            mapOf(
                "spring.datasource.url" to postgres.jdbcUrl,
                "spring.datasource.username" to postgres.username,
                "spring.datasource.password" to postgres.password,
                "spring.kafka.bootstrap-servers" to kafka.bootstrapServers,
                "auth.oauth.issuer" to ISSUER,
                "auth.mfa.encryption-key" to Base64.getEncoder().encodeToString(SecureRandom().generateSeed(32)),
                "auth.oauth.signing-jwk" to keyFile.toString(),
                "auth.oauth.clients[0].id" to "web-bff",
                "auth.oauth.clients[0].jwks-uri" to "http://127.0.0.1:${stub.address.port}/jwks",
                "auth.oauth.clients[0].redirect-uri" to REDIRECT,
                "auth.oauth.clients[0].post-logout-redirect-uri" to LOGOUT_REDIRECT,
                // Unreachable on purpose: notifications stay in the outbox so the tests can observe them.
                "auth.oauth.clients[0].back-channel-logout-uri" to "https://127.0.0.1:1/backchannel-logout",
                "auth.oauth.clients[0].user-scopes" to
                    "openid,auth.account:read,auth.session:manage,user.profile:read," +
                    "user.profile.public:read,user.privacy:read,user.privacy:write,badge.award:read," +
                    "social.relationship:read,social.relationship:write,content.catalog:read,content.catalog:write," +
                    "activity.record:read,activity.record:write,ai.info-desk:read,ai.info-desk.handoff:write," +
                    "content.review:manage,content.category:manage," +
                    "challenge:manage,badge:manage,ai.agent:admin,ai.kill-switch:approve,ai.kill-switch:release," +
                    "community.space:read,community.space:write,community.space:admin",
                "auth.oauth.clients[0].service-scopes" to "auth.account:register",
                "auth.oauth.clients[1].id" to "svc-auth-service",
                "auth.oauth.clients[1].jwks-uri" to "http://127.0.0.1:${stub.address.port}/jwks",
                "auth.oauth.clients[1].service-scopes" to "notification.email:send",
                "auth.oauth.clients[2].id" to "svc-ai-agent",
                "auth.oauth.clients[2].jwks-uri" to "http://127.0.0.1:${stub.address.port}/jwks",
                "auth.oauth.clients[2].service-scopes" to "auth.ai-account:provision,ai.inference:invoke,user.ai-profile:write",
                "auth.oauth.clients[3].id" to "svc-ai-gateway",
                "auth.oauth.clients[3].jwks-uri" to "http://127.0.0.1:${stub.address.port}/jwks",
                "auth.oauth.clients[3].service-scopes" to "ai.task:read",
                "server.port" to serverPort.toString(),
                "auth.account.notification-client.jwk" to serviceKeyFile.toString(),
                "auth.account.notification-client.token-uri" to "http://127.0.0.1:$serverPort/oauth2/token",
                "auth.account.minimum-password-length" to "12",
                "auth.account.verification-lifetime" to "10m",
                "auth.account.maximum-failures" to "3",
                "auth.account.lock-duration" to "1m",
                "auth.account.notification-url" to "http://127.0.0.1:${stub.address.port}",
                "auth.account.verification-page" to "https://bff.example.test/verify",
                "auth.account.notification-timeout" to "2s",
                "auth.account.verification-outbox-key" to Base64.getEncoder().encodeToString(SecureRandom().generateSeed(32)),
            ).forEach { (name, value) -> registry.add(name) { value } }
            relationshipClients.keys.forEachIndexed { index, clientId ->
                val prefix = "auth.oauth.clients[${index + 4}]"
                registry.add("$prefix.id") { clientId }
                registry.add("$prefix.jwks-uri") { "http://127.0.0.1:${stub.address.port}/jwks" }
                registry.add("$prefix.service-scopes") { INTERNAL_RELATIONSHIP_SCOPE }
            }
            val challengePrefix = "auth.oauth.clients[${4 + relationshipClients.size}]"
            registry.add("$challengePrefix.id") { "svc-challenge" }
            registry.add("$challengePrefix.jwks-uri") { "http://127.0.0.1:${stub.address.port}/jwks" }
            registry.add("$challengePrefix.service-scopes") { BADGE_VERIFY_SCOPE }
        }

        @JvmStatic
        @AfterAll
        fun close() {
            stub.stop(0)
            kafka.stop()
            postgres.stop()
            Files.deleteIfExists(keyFile)
            Files.deleteIfExists(serviceKeyFile)
        }
    }
}
