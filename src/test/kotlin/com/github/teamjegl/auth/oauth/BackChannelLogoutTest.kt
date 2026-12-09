package com.github.teamjegl.auth.oauth

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.SignedJWT
import com.sun.net.httpserver.HttpServer
import io.micrometer.core.instrument.MeterRegistry
import io.micrometer.core.instrument.simple.SimpleMeterRegistry
import org.assertj.core.api.Assertions.assertThat
import org.flywaydb.core.Flyway
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.jdbc.datasource.DriverManagerDataSource
import org.testcontainers.postgresql.PostgreSQLContainer
import org.testcontainers.utility.DockerImageName
import java.net.InetSocketAddress
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.Path
import java.time.Duration
import java.util.Collections
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class BackChannelLogoutTest {
    private val key = RSAKeyGenerator(2048).keyID("test-signing").generate()
    private val received = Collections.synchronizedList(mutableListOf<SignedJWT>())
    private val status = AtomicInteger(200)
    private val requests = AtomicInteger()

    @Volatile
    private var onRequest: (() -> Unit)? = null

    @Volatile
    private var hold: CountDownLatch? = null
    private val arrived = CountDownLatch(1)
    private val instances = mutableListOf<BackChannelLogout>()
    private val serverThreads = Executors.newFixedThreadPool(SERVER_THREADS)
    private lateinit var server: HttpServer

    @BeforeEach
    fun start() {
        jdbc.sql("delete from backchannel_logout_outbox").update()
        server =
            HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
                executor = serverThreads
                createContext(PATH) { exchange ->
                    exchange.use {
                        val form = it.requestBody.reader().readText()
                        requests.incrementAndGet()
                        arrived.countDown()
                        hold?.await(HOLD_SECONDS, TimeUnit.SECONDS)
                        onRequest?.invoke()
                        val code = status.get()
                        if (code == 200) received.add(SignedJWT.parse(URLDecoder.decode(form.substringAfter('='), UTF_8)))
                        if (code in 300..399) it.responseHeaders.add("Location", "https://elsewhere.example.test/logout")
                        it.sendResponseHeaders(code, -1)
                    }
                }
                start()
            }
    }

    @AfterEach
    fun stop() {
        hold?.countDown()
        instances.forEach { it.destroy() }
        server.stop(0)
        serverThreads.shutdownNow()
    }

    @Test
    fun `delivers a signed logout token whose jti is the outbox event id`() {
        val meters = SimpleMeterRegistry()
        val logout = instance(meters = meters)
        val sid = UUID.randomUUID()
        val event = enqueue(sid)

        assertThat(logout.relay()).isEqualTo(1)

        val token = received.single()
        assertThat(token.header.type.toString()).isEqualTo("logout+jwt")
        assertThat(token.header.algorithm).isEqualTo(JWSAlgorithm.RS256)
        assertThat(token.header.keyID).isEqualTo(key.keyID)
        assertThat(token.verify(RSASSAVerifier(key.toRSAPublicKey()))).isTrue()
        val claims = token.jwtClaimsSet
        assertThat(claims.issuer).isEqualTo(ISSUER.toString())
        assertThat(claims.audience).containsExactly(CLIENT)
        assertThat(claims.getStringClaim("sid")).isEqualTo(sid.toString())
        assertThat(claims.jwtid).isEqualTo(event.toString())
        assertThat(claims.claims).doesNotContainKey("nonce")
        assertThat(claims.getJSONObjectClaim("events"))
            .containsEntry("http://schemas.openid.net/event/backchannel-logout", emptyMap<String, String>())
        assertThat(Duration.between(claims.issueTime.toInstant(), claims.expirationTime.toInstant())).isEqualTo(Duration.ofMinutes(2))
        assertThat(rows()).isZero()
        assertThat(meters.counter(DELIVERIES, "outcome", "delivered").count()).isEqualTo(1.0)
    }

    @Test
    fun `a saturated wake-up queue loses no notification`() {
        // The previous in-memory executor accepted 2 running + 128 queued deliveries and dropped the rest.
        val logout = instance()
        val events = (1..SATURATION).map { enqueue(UUID.randomUUID()) }.toSet()
        repeat(SATURATION) { logout.wake() }

        drain(logout)

        assertThat(received.map { it.jwtClaimsSet.jwtid })
            .hasSize(SATURATION)
            .containsExactlyInAnyOrderElementsOf(events.map(UUID::toString))
        assertThat(rows()).isZero()
    }

    @Test
    fun `a notification in flight during shutdown is redelivered after restart with the same jti`() {
        val first = instance()
        val event = enqueue(UUID.randomUUID())
        status.set(SERVICE_UNAVAILABLE)
        hold = CountDownLatch(1)
        val inFlight = CompletableFuture.runAsync { first.relay() }
        assertThat(arrived.await(HOLD_SECONDS, TimeUnit.SECONDS)).isTrue()

        first.destroy()
        hold?.countDown()
        inFlight.get(HOLD_SECONDS, TimeUnit.SECONDS)
        first.wake()
        assertThat(received).isEmpty()
        assertThat(state(event)).isEqualTo("pending" to 1)

        status.set(200)
        val restarted = instance()
        drain(restarted)
        assertThat(received.single().jwtClaimsSet.jwtid).isEqualTo(event.toString())
        assertThat(rows()).isZero()
    }

    @Test
    fun `a notification claimed by a crashed instance is resumed once its lease expires`() {
        val event = enqueue(UUID.randomUUID())
        // Simulate an instance that claimed the row and died before recording the outcome.
        jdbc
            .sql(
                """
                update backchannel_logout_outbox
                set attempts = attempts + 1, available_at = clock_timestamp() + interval '600 milliseconds'
                where id = :id
                """.trimIndent(),
            ).param("id", event)
            .update()
        val restarted = instance()

        assertThat(restarted.relay()).isZero()
        drain(restarted)

        assertThat(received.single().jwtClaimsSet.jwtid).isEqualTo(event.toString())
        assertThat(rows()).isZero()
    }

    @Test
    fun `notifications stored before a restart are delivered by the next instance`() {
        val events = (1..5).map { enqueue(UUID.randomUUID()) }
        val restarted = instance()

        drain(restarted)

        assertThat(received.map { it.jwtClaimsSet.jwtid }).containsExactlyInAnyOrderElementsOf(events.map(UUID::toString))
    }

    @Test
    fun `concurrent instances never deliver the same notification twice`() {
        val events = (1..CONCURRENT_EVENTS).map { enqueue(UUID.randomUUID()) }
        val relays = (1..4).map { instance() }
        val pool = Executors.newFixedThreadPool(relays.size)
        try {
            relays.map { relay -> CompletableFuture.runAsync({ drain(relay) }, pool) }.forEach { it.get(30, TimeUnit.SECONDS) }
        } finally {
            pool.shutdownNow()
        }

        val delivered = received.map { it.jwtClaimsSet.jwtid }
        assertThat(delivered).doesNotHaveDuplicates().containsExactlyInAnyOrderElementsOf(events.map(UUID::toString))
    }

    @Test
    fun `retries with exponential backoff and parks the notification as failed after the last attempt`() {
        val meters = SimpleMeterRegistry()
        val logout = instance(meters = meters, maxAttempts = 3)
        val event = enqueue(UUID.randomUUID())
        status.set(SERVICE_UNAVAILABLE)

        assertThat(delivery().backoff(1)).isEqualTo(BACKOFF)
        assertThat(delivery().backoff(2)).isEqualTo(BACKOFF.multipliedBy(2))
        assertThat(delivery().backoff(30)).isEqualTo(Duration.ofSeconds(1))
        assertThat(delivery().backoff(Int.MAX_VALUE)).isEqualTo(Duration.ofSeconds(1))

        assertThat(logout.relay()).isEqualTo(1)
        assertThat(state(event)).isEqualTo("pending" to 1)
        assertThat(logout.relay()).isZero()
        drain(logout)

        assertThat(state(event)).isEqualTo("failed" to 3)
        assertThat(lastError(event)).isEqualTo("relying party responded with HTTP 503")
        assertThat(meters.counter(DELIVERIES, "outcome", "retried").count()).isEqualTo(2.0)
        assertThat(meters.counter(DELIVERIES, "outcome", "failed").count()).isEqualTo(1.0)
        assertThat(gauge(meters, "failed")).isEqualTo(1.0)
        assertThat(gauge(meters, "pending")).isZero()

        status.set(200)
        Thread.sleep(BACKOFF.multipliedBy(4).toMillis())
        assertThat(logout.relay()).isZero()
        assertThat(received).isEmpty()
    }

    @Test
    fun `a notification for a client without a back-channel URI fails without retry`() {
        val logout = instance()
        val event = enqueue(UUID.randomUUID(), client = "retired-client")

        assertThat(logout.relay()).isEqualTo(1)

        assertThat(state(event)).isEqualTo("failed" to 1)
        assertThat(lastError(event)).isEqualTo("client has no back-channel logout URI")
    }

    @Test
    fun `a redirect response is retried and never deletes the notification`() {
        val meters = SimpleMeterRegistry()
        val logout = instance(meters = meters, maxAttempts = 2)
        val event = enqueue(UUID.randomUUID())
        status.set(FOUND)

        assertThat(logout.relay()).isEqualTo(1)
        assertThat(state(event)).isEqualTo("pending" to 1)
        assertThat(lastError(event)).isEqualTo("relying party responded with HTTP 302")
        drain(logout)

        assertThat(state(event)).isEqualTo("failed" to 2)
        assertThat(requests.get()).isEqualTo(2)
        assertThat(meters.counter(DELIVERIES, "outcome", "delivered").count()).isZero()
        assertThat(meters.counter(DELIVERIES, "outcome", "retried").count()).isEqualTo(1.0)
        assertThat(meters.counter(DELIVERIES, "outcome", "failed").count()).isEqualTo(1.0)
    }

    @Test
    fun `every 3xx status is a failed delivery`() {
        val logout = instance(maxAttempts = 1)
        listOf(301, 302, 303, 307, 308).forEach { code ->
            status.set(code)
            val event = enqueue(UUID.randomUUID())

            assertThat(logout.relay()).isEqualTo(1)

            assertThat(state(event)).isEqualTo("failed" to 1)
            assertThat(lastError(event)).isEqualTo("relying party responded with HTTP $code")
        }
        assertThat(received).isEmpty()
    }

    @Test
    fun `a crash right after the last attempt parks the notification without sending it again`() {
        val meters = SimpleMeterRegistry()
        val logout = instance(meters = meters, maxAttempts = 3)
        val exhausted = enqueue(UUID.randomUUID())
        val lastChance = enqueue(UUID.randomUUID())
        // Instances claimed these rows (3 and 2 times) and crashed each time before recording an outcome.
        crashAfterClaims(exhausted, 3)
        crashAfterClaims(lastChance, 2)

        drain(logout)

        assertThat(state(exhausted)).isEqualTo("failed" to 3)
        assertThat(lastError(exhausted)).isEqualTo("delivery attempts exhausted before the last outcome was recorded")
        assertThat(requests.get()).isEqualTo(1)
        assertThat(received.single().jwtClaimsSet.jwtid).isEqualTo(lastChance.toString())
        assertThat(rows()).isEqualTo(1)
        assertThat(meters.counter(DELIVERIES, "outcome", "failed").count()).isEqualTo(1.0)
        assertThat(meters.counter(DELIVERIES, "outcome", "delivered").count()).isEqualTo(1.0)
        assertThat(logout.relay()).isZero()
        assertThat(requests.get()).isEqualTo(1)
    }

    @Test
    fun `a crash on the last attempt of the real relay stops further sends`() {
        val logout = instance(maxAttempts = 2)
        val event = enqueue(UUID.randomUUID())
        // The relay's own claim runs, the request reaches the relying party, then the outcome is lost as if the
        // process died: the lease is expired by hand instead of recording success or failure.
        status.set(SERVICE_UNAVAILABLE)
        assertThat(logout.relay()).isEqualTo(1)
        assertThat(state(event)).isEqualTo("pending" to 1)
        onRequest = {
            jdbc
                .sql("update backchannel_logout_outbox set available_at = clock_timestamp() - interval '1 second' where id = :id")
                .param("id", event)
                .update()
        }
        Thread.sleep(BACKOFF.toMillis() + POLL_MILLIS)
        // Attempt 2 is sent and its outcome lost; the same pass then finds the expired row and parks it as failed.
        assertThat(logout.relay()).isEqualTo(2)
        onRequest = null

        assertThat(state(event)).isEqualTo("failed" to 2)
        assertThat(lastError(event)).isEqualTo("delivery attempts exhausted before the last outcome was recorded")
        assertThat(requests.get()).isEqualTo(2)
    }

    @Test
    fun `outcomes recorded after a lost lease do not move the counters`() {
        val meters = SimpleMeterRegistry()
        val logout = instance(meters = meters, maxAttempts = 3)
        val event = enqueue(UUID.randomUUID())
        onRequest = {
            jdbc
                .sql("update backchannel_logout_outbox set available_at = available_at + interval '1 hour' where id = :id")
                .param("id", event)
                .update()
        }

        assertThat(logout.relay()).isEqualTo(1)
        status.set(SERVICE_UNAVAILABLE)
        jdbc.sql("update backchannel_logout_outbox set available_at = clock_timestamp() where id = :id").param("id", event).update()
        assertThat(logout.relay()).isEqualTo(1)
        // The third attempt is the last one, so its lost outcome would have been recorded as failed.
        jdbc.sql("update backchannel_logout_outbox set available_at = clock_timestamp() where id = :id").param("id", event).update()
        assertThat(logout.relay()).isEqualTo(1)

        assertThat(requests.get()).isEqualTo(3)
        assertThat(state(event)).isEqualTo("pending" to 3)
        assertThat(meters.counter(DELIVERIES, "outcome", "delivered").count()).isZero()
        assertThat(meters.counter(DELIVERIES, "outcome", "retried").count()).isZero()
        assertThat(meters.counter(DELIVERIES, "outcome", "failed").count()).isZero()
    }

    @Test
    fun `a late 2xx from a worker whose last attempt was parked as failed by another worker is ignored`() {
        assertLateOutcomeIsIgnored(200)
    }

    @Test
    fun `a late failure from a worker whose last attempt was parked as failed by another worker is ignored`() {
        assertLateOutcomeIsIgnored(SERVICE_UNAVAILABLE)
    }

    /**
     * Worker A claims the last attempt and gets an answer, but stalls before recording it (e.g. a long GC pause).
     * Its lease expires, worker B claims the row through the normal claim path and parks it as failed, and only
     * then does A record its late outcome. A must not delete or re-mark the parked row, nor move its counters.
     */
    private fun assertLateOutcomeIsIgnored(code: Int) {
        val workerMeters = SimpleMeterRegistry()
        val otherMeters = SimpleMeterRegistry()
        val worker = instance(meters = workerMeters, maxAttempts = 1)
        val other = instance(meters = otherMeters, maxAttempts = 1)
        val event = enqueue(UUID.randomUUID())
        status.set(code)
        val answered = CountDownLatch(1)
        val resume = CountDownLatch(1)
        worker.beforeOutcome = {
            answered.countDown()
            resume.await(HOLD_SECONDS, TimeUnit.SECONDS)
        }
        val late = CompletableFuture.supplyAsync { worker.relay() }
        assertThat(answered.await(HOLD_SECONDS, TimeUnit.SECONDS)).isTrue()
        assertThat(state(event)).isEqualTo("pending" to 1)

        val deadline = System.nanoTime() + Duration.ofSeconds(DRAIN_SECONDS).toNanos()
        while (other.relay() == 0 && System.nanoTime() < deadline) Thread.sleep(POLL_MILLIS)
        assertThat(state(event)).isEqualTo("failed" to 1)
        assertThat(lastError(event)).isEqualTo("delivery attempts exhausted before the last outcome was recorded")
        resume.countDown()
        assertThat(late.get(HOLD_SECONDS, TimeUnit.SECONDS)).isEqualTo(1)

        assertThat(rows()).isEqualTo(1)
        assertThat(state(event)).isEqualTo("failed" to 1)
        assertThat(lastError(event)).isEqualTo("delivery attempts exhausted before the last outcome was recorded")
        assertThat(requests.get()).isEqualTo(1)
        listOf("delivered", "retried", "failed").forEach { outcome ->
            assertThat(workerMeters.counter(DELIVERIES, "outcome", outcome).count()).isZero()
        }
        assertThat(otherMeters.counter(DELIVERIES, "outcome", "failed").count()).isEqualTo(1.0)
        assertThat(otherMeters.counter(DELIVERIES, "outcome", "delivered").count()).isZero()
    }

    private fun crashAfterClaims(
        id: UUID,
        claims: Int,
    ) {
        jdbc
            .sql(
                """
                update backchannel_logout_outbox
                set attempts = :claims, available_at = clock_timestamp() - interval '1 second'
                where id = :id
                """.trimIndent(),
            ).param("claims", claims)
            .param("id", id)
            .update()
    }

    private fun instance(
        meters: MeterRegistry = SimpleMeterRegistry(),
        maxAttempts: Int = 5,
    ): BackChannelLogout {
        val client =
            OAuthPolicy.Client(
                id = CLIENT,
                jwksUri = URI("https://bff.example.test/jwks"),
                redirectUri = URI("https://bff.example.test/callback"),
                backChannelLogoutUri = URI("http://127.0.0.1:${server.address.port}$PATH"),
            )
        val policy = OAuthPolicy(ISSUER, Path.of("unused"), listOf(client), delivery(maxAttempts))
        return BackChannelLogout(policy, key, jdbc, meters).also { instances.add(it) }
    }

    private fun delivery(maxAttempts: Int = 5) =
        OAuthPolicy.BackChannelLogoutDelivery(
            maxAttempts = maxAttempts,
            initialBackoff = BACKOFF,
            maxBackoff = Duration.ofSeconds(1),
            lease = Duration.ofMillis(600),
            timeout = Duration.ofMillis(250),
            batchSize = 1_000,
        )

    private fun drain(logout: BackChannelLogout) {
        val deadline = System.nanoTime() + Duration.ofSeconds(DRAIN_SECONDS).toNanos()
        while (pending() > 0 && System.nanoTime() < deadline) {
            if (logout.relay() == 0) Thread.sleep(POLL_MILLIS)
        }
        assertThat(pending()).isZero()
    }

    private fun enqueue(
        sid: UUID,
        client: String = CLIENT,
    ): UUID =
        UUID.randomUUID().also { id ->
            jdbc
                .sql("insert into backchannel_logout_outbox (id, session_id, client_id) values (:id, :sid, :client)")
                .param("id", id)
                .param("sid", sid)
                .param("client", client)
                .update()
        }

    private fun rows(): Int = jdbc.sql("select count(*) from backchannel_logout_outbox").query(Int::class.java).single()

    private fun pending(): Int =
        jdbc.sql("select count(*) from backchannel_logout_outbox where status = 'pending'").query(Int::class.java).single()

    private fun state(id: UUID): Pair<String, Int> =
        jdbc
            .sql("select status, attempts from backchannel_logout_outbox where id = :id")
            .param("id", id)
            .query { row, _ -> row.getString("status") to row.getInt("attempts") }
            .single()

    private fun lastError(id: UUID): String =
        jdbc
            .sql("select last_error from backchannel_logout_outbox where id = :id")
            .param("id", id)
            .query(String::class.java)
            .single()

    private fun gauge(
        meters: MeterRegistry,
        status: String,
    ): Double =
        meters
            .get("auth.backchannel.logout.outbox")
            .tag("status", status)
            .gauge()
            .value()

    companion object {
        private const val CLIENT = "web-bff"
        private const val PATH = "/api/v1/auth/backchannel-logout"
        private const val DELIVERIES = "auth.backchannel.logout.deliveries"
        private const val SERVICE_UNAVAILABLE = 503
        private const val FOUND = 302
        private const val SATURATION = 300
        private const val CONCURRENT_EVENTS = 120
        private const val SERVER_THREADS = 8
        private const val HOLD_SECONDS = 10L
        private const val DRAIN_SECONDS = 20L
        private const val POLL_MILLIS = 50L
        private val BACKOFF = Duration.ofMillis(300)
        private val ISSUER = URI("https://auth.example.test")
        private val postgres = PostgreSQLContainer(DockerImageName.parse("postgres:17-alpine")).apply { start() }
        private val jdbc =
            DriverManagerDataSource(postgres.jdbcUrl, postgres.username, postgres.password).let { source ->
                Flyway
                    .configure()
                    .dataSource(source)
                    .load()
                    .migrate()
                JdbcClient.create(source)
            }

        @JvmStatic
        @AfterAll
        fun close() {
            postgres.stop()
        }
    }
}
