package com.github.teamjegl.auth.account

import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.stereotype.Repository
import org.springframework.transaction.annotation.Transactional
import java.time.Instant
import java.time.OffsetDateTime
import java.time.ZoneOffset
import java.util.UUID

@Repository
class JdbcAccounts(
    private val jdbc: JdbcClient,
    private val cipher: SecretCipher,
) : AccountStore {
    @Transactional
    override fun register(
        id: UUID,
        email: String,
        passwordHash: String,
        token: String,
        expires: Instant,
    ) {
        val protectedToken = cipher.encrypt(id, token)
        val digest = Accounts.digest(token)
        val expiration = expires.atOffset(ZoneOffset.UTC)
        val registeredAt =
            jdbc
                .sql(
                    """
                    insert into account (id, email, password_hash, verification_digest, verification_expires)
                    values (:id, :email, :password, :digest, :expires)
                    on conflict (email) do nothing
                    returning created_at
                    """.trimIndent(),
                ).param("id", id)
                .param("email", email)
                .param("password", passwordHash)
                .param("digest", digest)
                .param("expires", expiration)
                .query(OffsetDateTime::class.java)
                .optional()
        val account =
            if (registeredAt.isPresent) {
                val time = registeredAt.get()
                enqueueEvent(Accounts.uuidV7(time.toInstant()), id, time, AccountEventType.REGISTERED)
                id
            } else {
                jdbc
                    .sql(
                        """
                        update account set password_hash = :password, verification_digest = :digest,
                            verification_expires = :expires, failures = 0, locked_until = null
                        where email = :email and activated_at is null and verification_expires <= current_timestamp
                        returning id
                        """.trimIndent(),
                    ).param("email", email)
                    .param("password", passwordHash)
                    .param("digest", digest)
                    .param("expires", expiration)
                    .query(UUID::class.java)
                    .optional()
                    .orElse(null) ?: return
            }
        jdbc
            .sql(
                """
                insert into verification_email_outbox (id, account_id, verification_digest, encrypted_token, expires_at)
                values (:id, :account, :digest, :encrypted, :expires)
                """.trimIndent(),
            ).param("id", id)
            .param("account", account)
            .param("digest", digest)
            .param("encrypted", protectedToken)
            .param("expires", expiration)
            .update()
    }

    @Transactional
    override fun activate(
        digest: String,
        at: Instant,
    ): Boolean {
        val timestamp = at.atOffset(ZoneOffset.UTC)
        val account =
            jdbc
                .sql(
                    """
                    update account set activated_at = :at, verification_digest = null, verification_expires = null
                    where verification_digest = :digest and verification_expires > :at and activated_at is null
                    returning id
                    """.trimIndent(),
                ).param("at", timestamp)
                .param("digest", digest)
                .query(UUID::class.java)
                .optional()
        if (account.isEmpty) return false
        enqueueEvent(Accounts.uuidV7(at), account.get(), timestamp, AccountEventType.ACTIVATED)
        return true
    }

    private fun enqueueEvent(
        id: UUID,
        account: UUID,
        at: OffsetDateTime,
        type: AccountEventType,
    ) {
        jdbc
            .sql("insert into activation_outbox (id, account_id, occurred_at, event_type) values (:id, :account, :at, :type)")
            .param("id", id)
            .param("account", account)
            .param("at", at)
            .param("type", type.name)
            .update()
    }
}
