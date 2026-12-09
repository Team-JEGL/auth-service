package com.github.teamjegl.auth.account

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.KeyUse
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.http.MediaType
import org.springframework.http.client.ClientHttpResponse
import org.springframework.web.client.RestClient
import org.springframework.web.client.RestClientException
import tools.jackson.core.JacksonException
import tools.jackson.core.type.TypeReference
import tools.jackson.databind.json.JsonMapper
import java.net.URI
import java.nio.file.Files
import java.nio.file.Path
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.Date
import java.util.UUID

/**
 * Credentials Auth uses as the `svc-auth-service` OAuth client when it calls other services.
 * [jwk] is a mounted private RSA JWK; only its public half belongs at the client's registered `jwks-uri`.
 */
@ConfigurationProperties("auth.account.notification-client")
data class NotificationClientPolicy(
    val jwk: Path,
    val clientId: String = "svc-auth-service",
    val tokenUri: URI? = null,
    val refreshSkew: Duration = Duration.ofMinutes(1),
) {
    init {
        require(clientId.isNotBlank() && !refreshSkew.isNegative)
        require(tokenUri == null || (tokenUri.isAbsolute && tokenUri.userInfo == null && tokenUri.query == null))
    }

    fun signingKey(): RSAKey {
        val key = RSAKey.parse(Files.readString(jwk))
        require(key.isPrivate && key.size() >= MINIMUM_KEY_BITS && !key.keyID.isNullOrBlank())
        require(key.algorithm == null || key.algorithm == JWSAlgorithm.RS256)
        require(key.keyUse == null || key.keyUse == KeyUse.SIGNATURE)
        return key
    }

    private companion object {
        const val MINIMUM_KEY_BITS = 2048
    }
}

/** Raised for token endpoint failures. Messages never carry assertions, tokens or response bodies. */
class ServiceTokenException(
    message: String,
) : RestClientException(message)

/** The OAuth client identity Auth asserts with a `private_key_jwt` to [assertionAudience]. */
class ServiceClientCredentials(
    val clientId: String,
    val key: RSAKey,
    val assertionAudience: String,
) {
    override fun toString() = "ServiceClientCredentials(clientId=$clientId, kid=${key.keyID})"
}

/**
 * Obtains and caches a client-credentials access token from Auth's own token endpoint, authenticating
 * with a `private_key_jwt` client assertion. The cached token is replaced [refreshSkew] before it expires,
 * or immediately after a resource server rejects it through [reject].
 */
class ServiceAccessTokens(
    private val http: RestClient,
    private val tokenUri: URI,
    private val credentials: ServiceClientCredentials,
    private val scope: String,
    private val clock: Clock,
    private val refreshSkew: Duration,
) {
    private val clientId = credentials.clientId
    private var cached: Cached? = null

    @Synchronized
    fun current(): String {
        val now = clock.instant()
        cached?.takeIf { now.isBefore(it.refreshAt) }?.let { return it.value }
        cached = null
        return issue(now).also { cached = it }.value
    }

    /** Drops [token] from the cache so the next [current] call requests a new one. */
    @Synchronized
    fun reject(token: String) {
        if (cached?.value == token) cached = null
    }

    private fun issue(now: Instant): Cached {
        // Pre-encoded so the client assertion never passes the converters' DEBUG body logging.
        val form =
            formBody(
                mapOf(
                    "grant_type" to "client_credentials",
                    "scope" to scope,
                    "client_id" to clientId,
                    "client_assertion_type" to ASSERTION_TYPE,
                    "client_assertion" to assertion(now),
                ),
            )
        val response =
            http
                .post()
                .uri(tokenUri)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .accept(MediaType.APPLICATION_JSON)
                .opaqueBody(form)
                .exchange { _, result -> read(result) }
        return response?.let { parse(it, now) } ?: throw unusable()
    }

    private fun read(result: ClientHttpResponse): Map<String, Any?>? {
        val status = result.statusCode
        // Error bodies and headers are never read, so they cannot reach exception messages or causes.
        if (!status.is2xxSuccessful) {
            throw ServiceTokenException("Token endpoint rejected the $clientId request with status ${status.value()}")
        }
        // One byte past the cap tells an oversized response apart; its prefix may still parse, so reject it.
        val body = result.body.readNBytes(MAXIMUM_RESPONSE_BYTES + 1)
        if (body.size > MAXIMUM_RESPONSE_BYTES) throw unusable()
        return read(body)
    }

    // Parse failures are reported without a cause: parser messages can quote the response, which holds the token.
    @Suppress("SwallowedException")
    private fun read(body: ByteArray): Map<String, Any?>? =
        try {
            MAPPER.readValue(body, RESPONSE_TYPE)
        } catch (_: JacksonException) {
            null
        }

    private fun parse(
        response: Map<String, Any?>,
        now: Instant,
    ): Cached? {
        // The value goes into an Authorization header; anything outside RFC 6750 b64token (e.g. a decoded newline)
        // would make the HTTP client throw with the whole header value in its message.
        val value = (response["access_token"] as? String)?.takeIf { it.length <= MAXIMUM_TOKEN_LENGTH && B64TOKEN.matches(it) }
        val seconds = (response["expires_in"] as? Number)?.toLong()?.takeIf { it > 0 }
        val bearer = (response["token_type"] as? String).equals("Bearer", ignoreCase = true)
        val scoped = (response["scope"] as? String)?.split(' ')?.contains(scope) ?: true
        if (!bearer || !scoped) return null
        if (value == null || seconds == null) return null
        val validity = Duration.ofSeconds(seconds)
        val margin = minOf(refreshSkew, validity.dividedBy(2))
        return Cached(value, now.plus(validity).minus(margin))
    }

    private fun unusable() = ServiceTokenException("Token endpoint returned an unusable response for $clientId")

    private fun assertion(now: Instant): String {
        val claims =
            JWTClaimsSet
                .Builder()
                .issuer(clientId)
                .subject(clientId)
                .audience(credentials.assertionAudience)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plus(ASSERTION_LIFETIME)))
                .jwtID(UUID.randomUUID().toString())
                .build()
        val header = JWSHeader.Builder(JWSAlgorithm.RS256).keyID(credentials.key.keyID).build()
        return SignedJWT(header, claims).apply { sign(RSASSASigner(credentials.key)) }.serialize()
    }

    private class Cached(
        val value: String,
        val refreshAt: Instant,
    ) {
        override fun toString() = "Cached(refreshAt=$refreshAt)"
    }

    override fun toString() = "ServiceAccessTokens(clientId=$clientId, tokenUri=$tokenUri)"

    private companion object {
        const val ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        val ASSERTION_LIFETIME: Duration = Duration.ofMinutes(1)
        const val MAXIMUM_RESPONSE_BYTES = 64 * 1024
        const val MAXIMUM_TOKEN_LENGTH = 4096
        val B64TOKEN = Regex("[A-Za-z0-9._~+/-]+=*")
        val MAPPER: JsonMapper = JsonMapper.shared()
        val RESPONSE_TYPE = object : TypeReference<Map<String, Any?>>() {}
    }
}
