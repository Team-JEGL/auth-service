package com.github.teamjegl.auth

import com.github.teamjegl.auth.account.LoginDetails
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
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.mock.web.MockHttpSession
import org.springframework.security.core.Authentication
import org.springframework.security.core.authority.FactorGrantedAuthority
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import org.springframework.web.context.WebApplicationContext
import org.springframework.web.util.UriComponentsBuilder
import org.testcontainers.kafka.KafkaContainer
import org.testcontainers.postgresql.PostgreSQLContainer
import org.testcontainers.utility.DockerImageName
import tools.jackson.databind.json.JsonMapper
import java.net.InetSocketAddress
import java.nio.file.Files
import java.security.MessageDigest
import java.security.Principal
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.Date
import java.util.UUID
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

@SpringBootTest
class Phase04Test {
    @Autowired
    private lateinit var context: WebApplicationContext

    @Autowired
    private lateinit var json: JsonMapper

    @Autowired
    private lateinit var authorizations: OAuth2AuthorizationService

    @Autowired
    private lateinit var clients: RegisteredClientRepository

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
        val action = message.get("variables").get("actionUrl").asText()
        val verification =
            UriComponentsBuilder
                .fromUriString(action)
                .build()
                .queryParams
                .getFirst("token")
        val request = """{"token":"$verification"}"""
        assertThat(accountPost("/api/v1/email-verifications", request, access)).isEqualTo(204)
        assertThat(accountPost("/api/v1/email-verifications", request, access)).isEqualTo(400)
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
    }

    @Test
    fun `login authentication survives authorization persistence`() {
        val authTime = Instant.ofEpochSecond(AUTH_TIME)
        val principal = LoginDetails.authentication(UUID.randomUUID(), authTime)
        val authorization =
            OAuth2Authorization
                .withRegisteredClient(requireNotNull(clients.findByClientId("web-bff")))
                .id(UUID.randomUUID().toString())
                .principalName(principal.name)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizedScopes(setOf("openid", "user.profile:read"))
                .attribute(Principal::class.java.name, principal)
                .build()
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
    fun `bound service credential cannot request delegated scopes`() {
        val response = tokenRequest("client_credentials", mapOf("scope" to "user.profile:read"))
        assertThat(response.first).isEqualTo(400)
        assertThat(json.readTree(response.second).get("error").asText()).isEqualTo("invalid_scope")
    }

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

    private fun signedClaims(value: String): JWTClaimsSet {
        val jwt = SignedJWT.parse(value)
        assertThat(jwt.header.algorithm).isEqualTo(JWSAlgorithm.RS256)
        assertThat(jwt.header.keyID).isEqualTo("phase04-signing")
        assertThat(jwt.verify(RSASSAVerifier(signingKey.toRSAPublicKey()))).isTrue()
        assertThat(jwt.jwtClaimsSet.issuer).isEqualTo(ISSUER)
        assertThat(jwt.jwtClaimsSet.jwtid).isNotBlank()
        assertThat(jwt.jwtClaimsSet.getStringClaim("client_id")).isEqualTo("web-bff")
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

    private fun issueCode(session: MockHttpSession): String {
        val challenge =
            Base64
                .getUrlEncoder()
                .withoutPadding()
                .encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray()))
        val result =
            mvc
                .perform(
                    get("/oauth2/authorize")
                        .session(session)
                        .queryParam("response_type", "code")
                        .queryParam("client_id", "web-bff")
                        .queryParam("redirect_uri", REDIRECT)
                        .queryParam("scope", "openid auth.account:read user.profile:read")
                        .queryParam("state", UUID.randomUUID().toString())
                        .queryParam("code_challenge", challenge)
                        .queryParam("code_challenge_method", "S256"),
                ).andReturn()
                .response
        return requireNotNull(
            UriComponentsBuilder
                .fromUriString(requireNotNull(result.redirectedUrl))
                .build()
                .queryParams
                .getFirst("code"),
        )
    }

    private fun exchangeCode(code: String): tools.jackson.databind.JsonNode {
        val response =
            tokenRequest(
                "authorization_code",
                mapOf("code" to code, "redirect_uri" to REDIRECT, "code_verifier" to verifier),
            )
        assertThat(response.first).isEqualTo(200)
        return json.readTree(response.second)
    }

    private fun refresh(token: String) = tokenRequest("refresh_token", mapOf("refresh_token" to token))

    private fun tokenRequest(
        grant: String,
        parameters: Map<String, String>,
    ): Pair<Int, String> {
        val request =
            post("/oauth2/token")
                .contentType("application/x-www-form-urlencoded")
                .param("grant_type", grant)
                .param("client_id", "web-bff")
                .param("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
                .param("client_assertion", assertion())
        parameters.forEach { (name, value) -> request.param(name, value) }
        val response = mvc.perform(request).andReturn().response
        return response.status to response.contentAsString
    }

    private fun assertion(): String {
        val now = Instant.now()
        val claims =
            JWTClaimsSet
                .Builder()
                .issuer("web-bff")
                .subject("web-bff")
                .audience("$ISSUER/oauth2/token")
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(60)))
                .jwtID(UUID.randomUUID().toString())
                .build()
        return SignedJWT(JWSHeader.Builder(JWSAlgorithm.RS256).keyID(clientKey.keyID).build(), claims)
            .apply {
                sign(RSASSASigner(clientKey))
            }.serialize()
    }

    private fun accountPost(
        path: String,
        body: String,
        token: String,
    ): Int =
        mvc
            .perform(post(path).header("Authorization", "Bearer $token").contentType("application/json").content(body))
            .andReturn()
            .response.status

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
                val records = consumer.poll(Duration.ofSeconds(1))
                for (record in records) {
                    val envelope = json.readTree(record.value())
                    assertThat(envelope.get("type").asText()).isEqualTo("auth.account.activated.v1")
                    val id = envelope.get("data").get("accountId").asText()
                    assertThat(record.key()).isEqualTo(id)
                    return id
                }
            }
        }
        error("Activation event was not published")
    }

    companion object {
        private const val ISSUER = "https://auth.example.test"
        private const val REDIRECT = "https://bff.example.test/oauth/callback"
        private const val PASSWORD = "phase04 test password"
        private const val AUTH_TIME = 1_795_000_000L
        private val verifier = "K".repeat(43)
        private val signingKey =
            RSAKeyGenerator(
                2048,
            ).keyID("phase04-signing").keyUse(KeyUse.SIGNATURE).algorithm(JWSAlgorithm.RS256).generate()
        private val clientKey = RSAKeyGenerator(2048).keyID("phase04-client").generate()
        private val keyFile = Files.createTempFile("auth-test-", ".jwk").apply { Files.writeString(this, signingKey.toJSONString()) }
        private val postgres = PostgreSQLContainer(DockerImageName.parse("postgres:17-alpine"))
        private val kafka = KafkaContainer(DockerImageName.parse("apache/kafka-native:3.9.1"))
        private val mail = LinkedBlockingQueue<String>()
        private val stub =
            HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
                createContext("/api/v1/emails") { exchange ->
                    exchange.use {
                        mail.add(it.requestBody.bufferedReader().readText())
                        it.sendResponseHeaders(202, -1)
                    }
                }
                createContext("/jwks") { exchange ->
                    exchange.use {
                        val body = """{"keys":[${clientKey.toPublicJWK().toJSONString()}]}""".toByteArray()
                        it.responseHeaders.add("Content-Type", "application/json")
                        it.sendResponseHeaders(200, body.size.toLong())
                        it.responseBody.write(body)
                    }
                }
            }

        @JvmStatic
        @DynamicPropertySource
        fun properties(registry: DynamicPropertyRegistry) {
            postgres.start()
            kafka.start()
            stub.start()
            mapOf(
                "spring.datasource.url" to postgres.jdbcUrl,
                "spring.datasource.username" to postgres.username,
                "spring.datasource.password" to postgres.password,
                "spring.kafka.bootstrap-servers" to kafka.bootstrapServers,
                "auth.oauth.issuer" to ISSUER,
                "auth.oauth.signing-jwk" to keyFile.toString(),
                "auth.oauth.clients[0].id" to "web-bff",
                "auth.oauth.clients[0].jwks-uri" to "http://127.0.0.1:${stub.address.port}/jwks",
                "auth.oauth.clients[0].redirect-uri" to REDIRECT,
                "auth.oauth.clients[0].user-scopes" to "openid,auth.account:read,user.profile:read",
                "auth.oauth.clients[0].service-scopes" to "auth.account:register",
                "auth.account.minimum-password-length" to "12",
                "auth.account.verification-lifetime" to "10m",
                "auth.account.maximum-failures" to "3",
                "auth.account.lock-duration" to "1m",
                "auth.account.notification-url" to "http://127.0.0.1:${stub.address.port}",
                "auth.account.verification-page" to "https://bff.example.test/verify",
                "auth.account.notification-timeout" to "2s",
            ).forEach { (name, value) -> registry.add(name) { value } }
        }

        @JvmStatic
        @AfterAll
        fun close() {
            stub.stop(0)
            kafka.stop()
            postgres.stop()
            Files.deleteIfExists(keyFile)
        }
    }
}
