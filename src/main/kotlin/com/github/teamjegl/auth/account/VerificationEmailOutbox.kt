package com.github.teamjegl.auth.account

import org.slf4j.LoggerFactory
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.scheduling.annotation.Scheduled
import org.springframework.stereotype.Component
import org.springframework.web.client.RestClientException
import java.time.Instant
import java.time.OffsetDateTime
import java.util.UUID

@Component
class VerificationEmailOutbox(
    private val jdbc: JdbcClient,
    private val cipher: SecretCipher,
    private val mail: VerificationEmail,
    policy: AccountPolicy,
) {
    private val leaseMillis =
        policy.notificationTimeout
            .multipliedBy(2)
            .plusSeconds(1)
            .toMillis()

    @Scheduled(fixedDelayString = "\${auth.outbox.email-poll-delay:1s}")
    fun publish() {
        jdbc.sql("delete from verification_email_outbox where expires_at <= current_timestamp").update()
        val delivery = claim() ?: return
        val token = cipher.decrypt(delivery.id, delivery.encryptedToken)
        try {
            mail.send(delivery.id, delivery.accountId, delivery.email, token, delivery.expiresAt)
        } catch (_: RestClientException) {
            logger.warn("Verification email delivery failed for outbox entry {}", delivery.id)
            return
        } catch (
            @Suppress("TooGenericExceptionCaught") unexpected: RuntimeException,
        ) {
            // Unexpected failures (e.g. the JDK rejecting a header value) can quote the bearer token or the link in
            // their message. Log the type only and keep the entry for a retry instead of letting the scheduler log
            // the exception.
            logger.error("Verification email delivery failed unexpectedly for outbox entry {}: {}", delivery.id, unexpected.javaClass.name)
            return
        }
        jdbc
            .sql("delete from verification_email_outbox where id = :id and available_at = :lease")
            .param("id", delivery.id)
            .param("lease", delivery.lease)
            .update()
    }

    private fun claim(): Delivery? =
        jdbc
            .sql(
                """
                with candidate as (
                    select pending.id, account.email
                    from verification_email_outbox pending join account on account.id = pending.account_id
                    where pending.available_at <= current_timestamp and pending.expires_at > current_timestamp
                        and account.verification_digest = pending.verification_digest
                    order by pending.available_at, pending.id limit 1 for update of pending skip locked
                )
                update verification_email_outbox pending
                set available_at = clock_timestamp() + (:leaseMillis * interval '1 millisecond')
                from candidate where pending.id = candidate.id
                returning pending.id, pending.account_id, candidate.email, pending.encrypted_token,
                    pending.expires_at, pending.available_at
                """.trimIndent(),
            ).param("leaseMillis", leaseMillis)
            .query { row, _ ->
                Delivery(
                    row.getObject("id", UUID::class.java),
                    row.getObject("account_id", UUID::class.java),
                    row.getString("email"),
                    row.getBytes("encrypted_token"),
                    row.getObject("expires_at", OffsetDateTime::class.java).toInstant(),
                    row.getObject("available_at", OffsetDateTime::class.java),
                )
            }.optional()
            .orElse(null)

    private data class Delivery(
        val id: UUID,
        val accountId: UUID,
        val email: String,
        val encryptedToken: ByteArray,
        val expiresAt: Instant,
        val lease: OffsetDateTime,
    )

    private companion object {
        val logger = LoggerFactory.getLogger(VerificationEmailOutbox::class.java)
    }
}
