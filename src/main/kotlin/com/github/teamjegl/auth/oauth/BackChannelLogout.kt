package com.github.teamjegl.auth.oauth

import com.nimbusds.jose.JOSEException
import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.DisposableBean
import org.springframework.context.ApplicationEventPublisher
import org.springframework.http.MediaType
import org.springframework.http.client.JdkClientHttpRequestFactory
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.stereotype.Component
import org.springframework.transaction.event.TransactionalEventListener
import org.springframework.util.LinkedMultiValueMap
import org.springframework.web.client.RestClient
import java.net.URI
import java.net.http.HttpClient
import java.time.Duration
import java.time.Instant
import java.util.Date
import java.util.UUID
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

internal data class RevokedSession(
    val sid: UUID,
    val clientId: String,
)

@Component
class BackChannelLogout(
    private val policy: OAuthPolicy,
    private val key: RSAKey,
) : DisposableBean {
    private val delivery =
        ThreadPoolExecutor(
            2,
            2,
            0,
            TimeUnit.SECONDS,
            ArrayBlockingQueue(128),
            Thread
                .ofPlatform()
                .daemon()
                .name("backchannel-logout-", 0)
                .factory(),
        )
    private val destinations = policy.clients.mapNotNull { client -> client.backChannelLogoutUri?.let { client.id to it } }.toMap()
    private val http =
        RestClient
            .builder()
            .requestFactory(
                JdkClientHttpRequestFactory(
                    HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build(),
                ).apply { setReadTimeout(Duration.ofSeconds(2)) },
            ).build()

    @TransactionalEventListener
    internal fun send(session: RevokedSession) {
        val uri = destinations[session.clientId] ?: return
        try {
            delivery.execute { deliver(session, uri) }
        } catch (_: RejectedExecutionException) {
            logger.warn("Back-channel logout delivery queue did not accept a session")
        }
    }

    override fun destroy() {
        delivery.shutdown()
    }

    private fun deliver(
        session: RevokedSession,
        uri: URI,
    ) {
        try {
            val form = LinkedMultiValueMap<String, String>().apply { add("logout_token", logoutToken(session)) }
            val status =
                http
                    .post()
                    .uri(uri)
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .body(form)
                    .retrieve()
                    .toBodilessEntity()
                    .statusCode
            if (!status.is2xxSuccessful) logger.warn("Back-channel logout delivery was not accepted")
        } catch (_: JOSEException) {
            logger.error("Back-channel logout token signing failed")
        } catch (_: RuntimeException) {
            logger.warn("Back-channel logout delivery failed")
        }
    }

    private fun logoutToken(session: RevokedSession): String {
        val now = Instant.now()
        val claims =
            JWTClaimsSet
                .Builder()
                .issuer(policy.issuer.toString())
                .audience(session.clientId)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plus(TOKEN_LIFETIME)))
                .jwtID(UUID.randomUUID().toString())
                .claim("sid", session.sid.toString())
                .claim("events", mapOf("http://schemas.openid.net/event/backchannel-logout" to emptyMap<String, String>()))
                .build()
        val header =
            JWSHeader
                .Builder(JWSAlgorithm.RS256)
                .keyID(key.keyID)
                .type(JOSEObjectType("logout+jwt"))
                .build()
        return SignedJWT(header, claims).apply { sign(RSASSASigner(key)) }.serialize()
    }

    private companion object {
        val TOKEN_LIFETIME: Duration = Duration.ofMinutes(2)
        val logger = LoggerFactory.getLogger(BackChannelLogout::class.java)
    }
}

@Component
class SessionRevocations(
    private val jdbc: JdbcClient,
    private val events: ApplicationEventPublisher,
) {
    internal fun mark(
        condition: String,
        parameters: Map<String, Any>,
    ): Boolean {
        val changed =
            jdbc
                .sql(
                    """
                    update oauth2_authorization set session_revoked = true
                    where not session_revoked and ($condition)
                    returning session_id, registered_client_id, oidc_id_token_issued_at
                    """.trimIndent(),
                ).params(parameters)
                .query { row, _ ->
                    val sid = row.getObject("session_id", UUID::class.java)
                    if (sid != null && row.getTimestamp("oidc_id_token_issued_at") != null) {
                        RevokedSession(sid, row.getString("registered_client_id"))
                    } else {
                        null
                    }
                }.list()
        changed.filterNotNull().forEach(events::publishEvent)
        return changed.isNotEmpty()
    }
}
