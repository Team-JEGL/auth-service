package com.github.teamjegl.auth.account

import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.stereotype.Repository
import org.springframework.transaction.annotation.Transactional
import java.time.Instant
import java.time.ZoneOffset
import java.util.UUID

@Repository
class JdbcAccounts(
    private val jdbc: JdbcClient,
) : AccountStore {
    override fun register(
        id: UUID,
        email: String,
        passwordHash: String,
        digest: String,
        expires: Instant,
    ): Boolean =
        jdbc
            .sql(
                """
                insert into accounts (id, email, password_hash, verification_digest, verification_expires)
                values (:id, :email, :password, :digest, :expires)
                on conflict (email) do update set password_hash = excluded.password_hash,
                    verification_digest = excluded.verification_digest, verification_expires = excluded.verification_expires,
                    failures = 0, locked_until = null
                where accounts.activated_at is null and accounts.verification_expires <= current_timestamp
                """.trimIndent(),
            ).param("id", id)
            .param("email", email)
            .param("password", passwordHash)
            .param("digest", digest)
            .param("expires", expires.atOffset(ZoneOffset.UTC))
            .update() == 1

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
                    update accounts set activated_at = :at, verification_digest = null, verification_expires = null
                    where verification_digest = :digest and verification_expires > :at and activated_at is null
                    returning id
                    """.trimIndent(),
                ).param("at", timestamp)
                .param("digest", digest)
                .query(UUID::class.java)
                .optional()
        if (account.isEmpty) return false
        jdbc
            .sql("insert into activation_outbox (id, account_id, activated_at) values (:id, :account, :at)")
            .param("id", Accounts.uuidV7(at))
            .param("account", account.get())
            .param("at", timestamp)
            .update()
        return true
    }
}
