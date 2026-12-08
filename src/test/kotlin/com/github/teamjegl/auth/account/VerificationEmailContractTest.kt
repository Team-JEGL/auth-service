package com.github.teamjegl.auth.account

import com.sun.net.httpserver.HttpServer
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import tools.jackson.databind.json.JsonMapper
import java.net.InetSocketAddress
import java.net.URI
import java.time.Duration
import java.time.Instant
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.TimeUnit

class VerificationEmailContractTest {
    @Test
    fun `outbound mail uses the notification request contract`() {
        val inbox = ArrayBlockingQueue<Delivery>(1)
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val json = JsonMapper.builder().build()
        captureRequests(server, inbox)
        server.start()
        try {
            val policy =
                AccountPolicy(
                    minimumPasswordLength = 12,
                    verificationLifetime = Duration.ofMinutes(15),
                    maximumFailures = 5,
                    lockDuration = Duration.ofMinutes(1),
                    notificationUrl = URI.create("http://127.0.0.1:${server.address.port}"),
                    verificationPage = URI.create("https://bff.example.test/verify"),
                    notificationTimeout = Duration.ofSeconds(5),
                )
            val createdAt = Instant.parse("2026-12-08T00:00:00Z")
            val accountId = Accounts.uuidV7(createdAt)
            val id = Accounts.uuidV7(createdAt.plusSeconds(1))
            val expiresAt = createdAt.plus(policy.verificationLifetime)
            AccountConfiguration().verificationEmail(policy).send(id, accountId, "signup@example.test", "test-token", expiresAt)

            val request = requireNotNull(inbox.poll(1, TimeUnit.SECONDS))
            assertThat(request.method).isEqualTo("POST")
            assertThat(request.path).isEqualTo("/api/v1/emails")
            assertThat(request.idempotencyKey).isEqualTo(id.toString())
            assertThat(request.contentType).isEqualTo("application/json")
            assertThat(json.readTree(request.body)).isEqualTo(
                json.readTree(
                    """
                    {
                      "userId": "$accountId",
                      "recipient": "signup@example.test",
                      "template": "EMAIL_VERIFICATION",
                      "locale": "ko-KR",
                      "params": {
                        "actionUrl": "https://bff.example.test/verify?token=test-token",
                        "expiresAt": "$expiresAt"
                      }
                    }
                    """.trimIndent(),
                ),
            )
        } finally {
            server.stop(0)
        }
    }

    private fun captureRequests(
        server: HttpServer,
        inbox: ArrayBlockingQueue<Delivery>,
    ) {
        server.createContext("/") { exchange ->
            exchange.use {
                inbox.add(
                    Delivery(
                        exchange.requestMethod,
                        exchange.requestURI.path,
                        exchange.requestHeaders.getFirst("Idempotency-Key"),
                        exchange.requestHeaders.getFirst("Content-Type"),
                        exchange.requestBody.readAllBytes().decodeToString(),
                    ),
                )
                exchange.sendResponseHeaders(202, -1)
            }
        }
    }

    private data class Delivery(
        val method: String,
        val path: String,
        val idempotencyKey: String?,
        val contentType: String?,
        val body: String,
    )
}
