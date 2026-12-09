package com.github.teamjegl.auth.account

import org.apache.kafka.clients.producer.ProducerRecord
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.kafka.core.KafkaTemplate
import org.springframework.scheduling.annotation.Scheduled
import org.springframework.stereotype.Component
import org.springframework.transaction.annotation.Transactional
import tools.jackson.databind.json.JsonMapper
import java.nio.charset.StandardCharsets.UTF_8
import java.time.OffsetDateTime
import java.util.UUID
import java.util.concurrent.TimeUnit

@Component
class ActivationOutbox(
    private val jdbc: JdbcClient,
    private val kafka: KafkaTemplate<String, String>,
    private val json: JsonMapper,
) {
    @Scheduled(fixedDelayString = "\${auth.outbox.poll-delay:1s}")
    @Transactional
    fun publish() {
        val event =
            jdbc
                .sql(
                    """
                    select id, account_id, occurred_at, event_type from activation_outbox event
                    where published_at is null and (
                        event_type = 'REGISTERED' or not exists (
                            select 1 from activation_outbox registration
                            where registration.account_id = event.account_id
                                and registration.event_type = 'REGISTERED'
                                and registration.published_at is null
                        )
                    )
                    order by occurred_at, id limit 1 for update skip locked
                    """.trimIndent(),
                ).query { row, _ ->
                    Event(
                        row.getObject("id", UUID::class.java),
                        row.getObject("account_id", UUID::class.java),
                        row.getObject("occurred_at", OffsetDateTime::class.java),
                        AccountEventType.valueOf(row.getString("event_type")),
                    )
                }.optional()
                .orElse(null) ?: return
        val record = ProducerRecord("auth.account.events", event.account.toString(), json.writeValueAsString(event.envelope()))
        record.headers().add("content-type", "application/cloudevents+json; charset=UTF-8".toByteArray(UTF_8))
        kafka.send(record).get(5, TimeUnit.SECONDS)
        jdbc
            .sql("update activation_outbox set published_at = current_timestamp where id = :id")
            .param("id", event.id)
            .update()
    }

    private data class Event(
        val id: UUID,
        val account: UUID,
        val time: OffsetDateTime,
        val type: AccountEventType,
    ) {
        fun envelope(): Map<String, Any> =
            mapOf(
                "specversion" to "1.0",
                "id" to id.toString(),
                "source" to "/auth-service",
                "type" to type.wireName,
                "subject" to "account/$account",
                "time" to time.toInstant().toString(),
                "datacontenttype" to "application/json",
                "dataschema" to "urn:team-jegl:contracts:auth-service:event:${type.wireName}",
                "partitionkey" to account.toString(),
                "data" to data(),
            )

        private fun data(): Map<String, String> {
            val timestamp = time.toInstant().toString()
            val fields =
                when (type) {
                    AccountEventType.REGISTERED -> {
                        mapOf("registrationMethod" to "EMAIL", "status" to "PENDING_VERIFICATION", "registeredAt" to timestamp)
                    }

                    AccountEventType.ACTIVATED -> {
                        mapOf("activationReason" to "EMAIL_VERIFIED", "activatedAt" to timestamp)
                    }
                }
            return fields + ("accountId" to account.toString())
        }
    }
}

internal enum class AccountEventType(
    val wireName: String,
) {
    REGISTERED("auth.account.registered.v1"),
    ACTIVATED("auth.account.activated.v1"),
}
