package com.github.teamjegl.auth.oauth

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.SignedJWT
import com.sun.net.httpserver.HttpServer
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import java.net.InetSocketAddress
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.Path
import java.time.Duration
import java.util.UUID
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

class BackChannelLogoutTest {
    @Test
    fun `posts a signed logout token for the registered client session`() {
        val requests = LinkedBlockingQueue<Triple<String, String, String>>()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/api/v1/auth/backchannel-logout") { exchange ->
            exchange.use {
                requests.add(Triple(it.requestMethod, it.requestHeaders.getFirst("Content-Type"), it.requestBody.reader().readText()))
                it.sendResponseHeaders(200, -1)
            }
        }
        server.start()
        try {
            val key = RSAKeyGenerator(2048).keyID("test-signing").generate()
            val issuer = URI("https://auth.example.test")
            val client =
                OAuthPolicy.Client(
                    id = "web-bff",
                    jwksUri = URI("https://bff.example.test/jwks"),
                    redirectUri = URI("https://bff.example.test/callback"),
                    backChannelLogoutUri = URI("http://127.0.0.1:${server.address.port}/api/v1/auth/backchannel-logout"),
                )
            val logout = BackChannelLogout(OAuthPolicy(issuer, Path.of("unused"), listOf(client)), key)
            val sid = UUID.randomUUID()
            logout.send(RevokedSession(sid, client.id))

            val (method, contentType, form) = requireNotNull(requests.poll(2, TimeUnit.SECONDS))
            assertThat(method).isEqualTo("POST")
            assertThat(contentType).startsWith("application/x-www-form-urlencoded")
            assertThat(form).startsWith("logout_token=")
            val token = SignedJWT.parse(URLDecoder.decode(form.substringAfter('='), UTF_8))
            assertThat(token.header.type.toString()).isEqualTo("logout+jwt")
            assertThat(token.header.algorithm).isEqualTo(JWSAlgorithm.RS256)
            assertThat(token.header.keyID).isEqualTo(key.keyID)
            assertThat(token.verify(RSASSAVerifier(key.toRSAPublicKey()))).isTrue()
            val claims = token.jwtClaimsSet
            assertThat(claims.issuer).isEqualTo(issuer.toString())
            assertThat(claims.audience).containsExactly(client.id)
            assertThat(claims.getStringClaim("sid")).isEqualTo(sid.toString())
            assertThat(claims.jwtid).isNotBlank()
            assertThat(claims.claims).doesNotContainKey("nonce")
            assertThat(claims.getJSONObjectClaim("events"))
                .containsEntry("http://schemas.openid.net/event/backchannel-logout", emptyMap<String, String>())
            assertThat(Duration.between(claims.issueTime.toInstant(), claims.expirationTime.toInstant())).isEqualTo(Duration.ofMinutes(2))
        } finally {
            server.stop(0)
        }
    }
}
