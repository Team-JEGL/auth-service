package com.github.teamjegl.auth.oauth

import com.nimbusds.jose.JOSEException
import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import io.micrometer.core.instrument.Counter
import io.micrometer.core.instrument.Gauge
import io.micrometer.core.instrument.MeterRegistry
import io.micrometer.core.instrument.Metrics
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.DisposableBean
import org.springframework.beans.factory.ObjectProvider
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.context.ApplicationEventPublisher
import org.springframework.http.MediaType
import org.springframework.http.client.JdkClientHttpRequestFactory
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.scheduling.annotation.Scheduled
import org.springframework.stereotype.Component
import org.springframework.transaction.event.TransactionalEventListener
import org.springframework.util.LinkedMultiValueMap
import org.springframework.web.client.ResourceAccessException
import org.springframework.web.client.RestClient
import org.springframework.web.client.RestClientException
import org.springframework.web.client.RestClientResponseException
import java.net.URI
import java.net.http.HttpClient
import java.time.Duration
import java.time.Instant
import java.time.OffsetDateTime
import java.util.Date
import java.util.UUID
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/** Published after back-channel logout notifications were written to the outbox. */
internal object BackChannelLogoutQueued

/**
 * Relays OIDC Back-Channel Logout notifications from the durable `backchannel_logout_outbox` table.
 *
 * Rows are claimed one at a time with `FOR UPDATE SKIP LOCKED` and a lease stored in `available_at`, so several
 * instances never deliver the same row concurrently and a row abandoned by a crashed or stopped instance becomes
 * claimable again once its lease expires. The row id is the logout token `jti` and stays the same across retries.
 */
@Component
class BackChannelLogout(
    private val policy: OAuthPolicy,
    private val key: RSAKey,
    private val jdbc: JdbcClient,
    meters: MeterRegistry,
) : DisposableBean {
    @Autowired
    constructor(
        policy: OAuthPolicy,
        key: RSAKey,
        jdbc: JdbcClient,
        meters: ObjectProvider<MeterRegistry>,
    ) : this(policy, key, jdbc, meters.getIfAvailable { Metrics.globalRegistry })

    private val delivery = policy.backChannelLogout
    private val destinations = policy.clients.mapNotNull { client -> client.backChannelLogoutUri?.let { client.id to it } }.toMap()
    private val stopping = AtomicBoolean(false)

    /** Test seam: runs after the relying party answered and before the outcome is recorded. */
    @Volatile
    internal var beforeOutcome: (() -> Unit)? = null
    private val wakeups =
        ThreadPoolExecutor(
            1,
            1,
            0,
            TimeUnit.SECONDS,
            ArrayBlockingQueue(1),
            Thread
                .ofPlatform()
                .daemon()
                .name("backchannel-logout-", 0)
                .factory(),
            // A dropped wake-up loses nothing: the notification is already stored and the poller picks it up.
            ThreadPoolExecutor.DiscardPolicy(),
        )
    private val http =
        RestClient
            .builder()
            .requestFactory(
                JdkClientHttpRequestFactory(
                    HttpClient
                        .newBuilder()
                        .connectTimeout(delivery.timeout)
                        .followRedirects(HttpClient.Redirect.NEVER)
                        .build(),
                ).apply { setReadTimeout(delivery.timeout) },
            ).build()
    private val delivered = outcome(meters, "delivered")
    private val retried = outcome(meters, "retried")
    private val failed = outcome(meters, "failed")
    private val pendingRows = AtomicLong()
    private val failedRows = AtomicLong()

    init {
        Gauge
            .builder(OUTBOX_METRIC, pendingRows) { it.get().toDouble() }
            .tag("status", "pending")
            .description("Back-channel logout notifications waiting for delivery")
            .register(meters)
        Gauge
            .builder(OUTBOX_METRIC, failedRows) { it.get().toDouble() }
            .tag("status", "failed")
            .description("Back-channel logout notifications that exhausted their delivery attempts")
            .register(meters)
    }

    internal val destinationClients: Collection<String> get() = destinations.keys

    @TransactionalEventListener(classes = [BackChannelLogoutQueued::class], fallbackExecution = true)
    internal fun wake() {
        if (stopping.get()) return
        try {
            wakeups.execute(::relay)
        } catch (_: RejectedExecutionException) {
            // Shutting down; the stored notification is resumed by the next running instance.
        }
    }

    /** Delivers due notifications. Returns how many rows were processed. */
    @Scheduled(fixedDelayString = "\${auth.oauth.back-channel-logout.poll-delay:1s}")
    fun relay(): Int {
        var processed = 0
        while (processed < delivery.batchSize && !stopping.get() && deliverNext()) processed++
        refreshBacklog()
        return processed
    }

    override fun destroy() {
        stopping.set(true)
        wakeups.shutdown()
        if (!wakeups.awaitTermination(delivery.timeout.multipliedBy(2).toMillis(), TimeUnit.MILLISECONDS)) wakeups.shutdownNow()
    }

    private fun deliverNext(): Boolean {
        val claim = claim() ?: return false
        if (claim.exhausted) {
            // The last allowed attempt was claimed but its outcome was never recorded (e.g. the instance crashed).
            // The claim already parked the row as failed; it is never sent again.
            failed.increment()
            logger.error(
                "Back-channel logout notification {} for client {} failed permanently: {}",
                claim.id,
                claim.clientId,
                EXHAUSTED,
            )
            return true
        }
        val uri = destinations[claim.clientId]
        val error = if (uri == null) "client has no back-channel logout URI" else post(claim, uri)
        beforeOutcome?.invoke()
        when {
            error == null -> {
                if (record(claim, "delete from backchannel_logout_outbox")) delivered.increment()
            }

            uri == null || claim.attempts >= delivery.maxAttempts -> {
                if (record(claim, FAIL_SQL, mapOf("error" to error.take(ERROR_LENGTH)))) {
                    failed.increment()
                    logger.error(
                        "Back-channel logout notification {} for client {} failed permanently after {} attempts: {}",
                        claim.id,
                        claim.clientId,
                        claim.attempts,
                        error,
                    )
                }
            }

            else -> {
                val backoff = delivery.backoff(claim.attempts)
                val parameters = mapOf("backoffMillis" to backoff.toMillis(), "error" to error.take(ERROR_LENGTH))
                if (record(claim, RETRY_SQL, parameters)) {
                    retried.increment()
                    logger.warn(
                        "Back-channel logout notification {} for client {} failed on attempt {}; retrying in {}: {}",
                        claim.id,
                        claim.clientId,
                        claim.attempts,
                        backoff,
                        error,
                    )
                }
            }
        }
        return true
    }

    private fun claim(): Claim? =
        jdbc
            .sql(
                """
                with candidate as (
                    select id from backchannel_logout_outbox
                    where status = 'pending' and available_at <= clock_timestamp()
                    order by available_at, id limit 1 for update skip locked
                )
                update backchannel_logout_outbox pending
                set status = case when pending.attempts >= :maxAttempts then 'failed' else 'pending' end,
                    last_error = case when pending.attempts >= :maxAttempts then :exhausted else pending.last_error end,
                    attempts = case when pending.attempts >= :maxAttempts then pending.attempts else pending.attempts + 1 end,
                    -- Parking an exhausted row also replaces available_at, which invalidates the lease of any worker
                    -- still holding the last attempt; record() additionally requires status = 'pending'.
                    available_at = case when pending.attempts >= :maxAttempts then clock_timestamp()
                        else clock_timestamp() + (:leaseMillis * interval '1 millisecond') end
                from candidate where pending.id = candidate.id
                returning pending.id, pending.session_id, pending.client_id, pending.attempts, pending.available_at,
                    pending.status
                """.trimIndent(),
            ).param("leaseMillis", delivery.lease.toMillis())
            .param("maxAttempts", delivery.maxAttempts)
            .param("exhausted", EXHAUSTED)
            .query { row, _ ->
                Claim(
                    row.getObject("id", UUID::class.java),
                    row.getObject("session_id", UUID::class.java),
                    row.getString("client_id"),
                    row.getInt("attempts"),
                    row.getObject("available_at", OffsetDateTime::class.java),
                    row.getString("status") == "failed",
                )
            }.optional()
            .orElse(null)

    /**
     * Applies [statement] to the claimed row only while this instance still holds its lease and the row is still
     * pending. Returns false when the lease was lost or another instance already parked the row as failed, in which
     * case the outcome is not this instance's to record.
     */
    private fun record(
        claim: Claim,
        statement: String,
        parameters: Map<String, Any> = emptyMap(),
    ): Boolean =
        jdbc
            .sql("$statement where id = :id and available_at = :lease and status = 'pending'")
            .params(parameters + mapOf("id" to claim.id, "lease" to claim.lease))
            .update() == 1

    private fun refreshBacklog() {
        jdbc
            .sql("select status, count(*) as total from backchannel_logout_outbox group by status")
            .query { row, _ -> row.getString("status") to row.getLong("total") }
            .list()
            .toMap()
            .let { counts ->
                pendingRows.set(counts["pending"] ?: 0)
                failedRows.set(counts["failed"] ?: 0)
            }
    }

    /**
     * Returns null when the relying party accepted the notification with a 2xx response, otherwise a log-safe reason.
     * Redirects are not followed and count as failures: OIDC Back-Channel Logout only defines 200 as success.
     */
    private fun post(
        claim: Claim,
        uri: URI,
    ): String? =
        try {
            val form = LinkedMultiValueMap<String, String>().apply { add("logout_token", logoutToken(claim)) }
            val status =
                http
                    .post()
                    .uri(uri)
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .body(form)
                    .retrieve()
                    .toBodilessEntity()
                    .statusCode
            if (status.is2xxSuccessful) null else "relying party responded with HTTP ${status.value()}"
        } catch (_: JOSEException) {
            "logout token signing failed"
        } catch (exception: RestClientResponseException) {
            "relying party responded with HTTP ${exception.statusCode.value()}"
        } catch (_: ResourceAccessException) {
            "relying party could not be reached"
        } catch (_: RestClientException) {
            "delivery failed"
        }

    private fun logoutToken(claim: Claim): String {
        val now = Instant.now()
        val claims =
            JWTClaimsSet
                .Builder()
                .issuer(policy.issuer.toString())
                .audience(claim.clientId)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plus(TOKEN_LIFETIME)))
                // Stable across retries so the relying party can drop redeliveries of the same event.
                .jwtID(claim.id.toString())
                .claim("sid", claim.sid.toString())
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

    private data class Claim(
        val id: UUID,
        val sid: UUID,
        val clientId: String,
        val attempts: Int,
        val lease: OffsetDateTime,
        val exhausted: Boolean,
    )

    private companion object {
        const val DELIVERY_METRIC = "auth.backchannel.logout.deliveries"
        const val OUTBOX_METRIC = "auth.backchannel.logout.outbox"
        const val ERROR_LENGTH = 200
        const val FAIL_SQL = "update backchannel_logout_outbox set status = 'failed', last_error = :error"
        const val RETRY_SQL =
            "update backchannel_logout_outbox " +
                "set available_at = clock_timestamp() + (:backoffMillis * interval '1 millisecond'), last_error = :error"
        const val EXHAUSTED = "delivery attempts exhausted before the last outcome was recorded"
        val TOKEN_LIFETIME: Duration = Duration.ofMinutes(2)
        val logger = LoggerFactory.getLogger(BackChannelLogout::class.java)

        fun outcome(
            meters: MeterRegistry,
            outcome: String,
        ): Counter =
            Counter
                .builder(DELIVERY_METRIC)
                .tag("outcome", outcome)
                .description("Back-channel logout delivery attempts by outcome")
                .register(meters)
    }
}

@Component
class SessionRevocations(
    private val jdbc: JdbcClient,
    private val events: ApplicationEventPublisher,
    private val logout: BackChannelLogout,
) {
    /**
     * Revokes matching sessions and, in the same statement and therefore the same transaction, stores one
     * back-channel logout notification per revoked OIDC session of a client with a back-channel logout URI.
     */
    internal fun mark(
        condition: String,
        parameters: Map<String, Any>,
    ): Boolean {
        val clients = logout.destinationClients.toList()
        val destination = if (clients.isEmpty()) "false" else "registered_client_id in (:clients)"
        val result =
            jdbc
                .sql(
                    """
                    with revoked as (
                        update oauth2_authorization set session_revoked = true
                        where not session_revoked and ($condition)
                        returning session_id, registered_client_id, oidc_id_token_issued_at
                    ), queued as (
                        insert into backchannel_logout_outbox (id, session_id, client_id)
                        select gen_random_uuid(), session_id, registered_client_id from revoked
                        where session_id is not null and oidc_id_token_issued_at is not null and $destination
                        returning id
                    )
                    select (select count(*) from revoked) as revoked, (select count(*) from queued) as queued
                    """.trimIndent(),
                ).params(if (clients.isEmpty()) parameters else parameters + ("clients" to clients))
                .query { row, _ -> row.getLong("revoked") to row.getLong("queued") }
                .single()
        if (result.second > 0) events.publishEvent(BackChannelLogoutQueued)
        return result.first > 0
    }
}
