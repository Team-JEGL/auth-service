package com.github.teamjegl.auth.account

import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.kafka.core.KafkaTemplate
import org.springframework.scheduling.annotation.Scheduled
import org.springframework.stereotype.Component
import org.springframework.transaction.annotation.Transactional
import tools.jackson.databind.json.JsonMapper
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
                    select id, account_id, activated_at from activation_outbox
                    where published_at is null order by activated_at, id limit 1 for update skip locked
                    """.trimIndent(),
                ).query { row, _ ->
                    Event(
                        row.getObject("id", UUID::class.java),
                        row.getObject("account_id", UUID::class.java),
                        row.getObject("activated_at", OffsetDateTime::class.java),
                    )
                }.optional()
                .orElse(null) ?: return
        kafka
            .send("auth.account.events", event.account.toString(), json.writeValueAsString(event.envelope()))
            .get(5, TimeUnit.SECONDS)
        jdbc
            .sql("update activation_outbox set published_at = current_timestamp where id = :id")
            .param("id", event.id)
            .update()
    }

    private data class Event(
        val id: UUID,
        val account: UUID,
        val time: OffsetDateTime,
    ) {
        fun envelope(): Map<String, Any> =
            mapOf(
                "specversion" to "1.0",
                "id" to id.toString(),
                "source" to "/auth-service",
                "type" to "auth.account.activated.v1",
                "subject" to "account/$account",
                "time" to time.toInstant().toString(),
                "datacontenttype" to "application/json",
                "dataschema" to "urn:team-jegl:contracts:auth-service:event:auth.account.activated.v1",
                "partitionkey" to account.toString(),
                "data" to
                    mapOf(
                        "accountId" to account.toString(),
                        "activationReason" to "EMAIL_VERIFIED",
                        "activatedAt" to time.toInstant().toString(),
                    ),
            )
    }
}
