package com.github.teamjegl.auth.oauth

import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.core.OAuth2ErrorCodes
import org.springframework.stereotype.Component
import org.springframework.transaction.support.TransactionTemplate
import java.time.Instant
import java.time.OffsetDateTime
import java.time.ZoneOffset
import java.util.UUID

data class LoginSession(
    val sessionId: UUID,
    val current: Boolean,
    val clientId: String,
    val createdAt: Instant,
    val lastActiveAt: Instant,
)

internal data class SessionCursor(
    val time: Instant,
    val id: UUID,
)

@Component
class LoginSessions(
    private val jdbc: JdbcClient,
    private val transaction: TransactionTemplate,
) {
    internal fun list(
        owner: String,
        current: String,
        cursor: SessionCursor?,
        fetch: Int,
    ): List<LoginSession> {
        val after = if (cursor == null) "" else "and ($ACTIVITY_SQL, session_id) < (:time, :cursor)"
        val query =
            jdbc
                .sql(
                    """
                    select id, session_id, registered_client_id, authorization_code_issued_at, $ACTIVITY_SQL as activity
                    from oauth2_authorization
                    where $ACTIVE_SESSION_SQL $after
                    order by activity desc, session_id desc
                    limit :fetch
                    """.trimIndent(),
                ).param("owner", owner)
                .param("fetch", fetch)
        if (cursor != null) query.param("time", cursor.time.atOffset(ZoneOffset.UTC)).param("cursor", cursor.id)
        return query
            .query { row, _ ->
                val sid = row.getObject("session_id", UUID::class.java)
                LoginSession(
                    sid,
                    current == sid.toString() || current == row.getString("id"),
                    row.getString("registered_client_id"),
                    row.getObject("authorization_code_issued_at", OffsetDateTime::class.java).toInstant(),
                    row.getObject("activity", OffsetDateTime::class.java).toInstant(),
                )
            }.list()
    }

    internal fun revoke(
        owner: String,
        sessionId: UUID?,
    ): Boolean =
        transaction.execute {
            val account = UUID.fromString(owner)
            jdbc
                .sql("select id from account where id = :id for update")
                .param("id", account)
                .query(UUID::class.java)
                .optional()
            if (sessionId == null) {
                jdbc
                    .sql("update op_login set revoked = true where account_id = :account and not revoked")
                    .param("account", account)
                    .update()
                jdbc
                    .sql("update oauth2_authorization set session_revoked = true where principal_name = :owner and not session_revoked")
                    .param("owner", owner)
                    .update()
                true
            } else {
                revokeOne(owner, sessionId)
            }
        } == true

    private fun revokeOne(
        owner: String,
        sessionId: UUID,
    ): Boolean {
        val login =
            jdbc
                .sql("select op_login_id from oauth2_authorization where $ACTIVE_SESSION_SQL and session_id = :session")
                .param("owner", owner)
                .param("session", sessionId)
                .query { row, _ -> row.getObject("op_login_id", UUID::class.java) }
                .optional()
                .orElse(null)
        if (login != null) {
            jdbc
                .sql("select id from op_login where id = :id for update")
                .param("id", login)
                .query(UUID::class.java)
                .single()
        }
        val revoked =
            jdbc
                .sql("update oauth2_authorization set session_revoked = true where $ACTIVE_SESSION_SQL and session_id = :session")
                .param("owner", owner)
                .param("session", sessionId)
                .update() > 0
        if (revoked && login != null) {
            jdbc
                .sql("update op_login set revoked = true where id = :login")
                .param("login", login)
                .update()
            jdbc
                .sql(
                    """
                    update oauth2_authorization set session_revoked = true
                    where op_login_id = :login and access_token_issued_at is null and not session_revoked
                    """.trimIndent(),
                ).param("login", login)
                .update()
        }
        return revoked
    }

    internal fun idFor(authorizationId: String): UUID =
        jdbc
            .sql("select session_id from oauth2_authorization where id = :id and not session_revoked")
            .param("id", authorizationId)
            .query(UUID::class.java)
            .optional()
            .orElseThrow { OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT) }

    private companion object {
        const val ACTIVITY_SQL = "greatest(access_token_issued_at, refresh_token_issued_at)"
        const val ACTIVE_SESSION_SQL =
            "principal_name = :owner and session_id is not null and not session_revoked " +
                "and refresh_token_expires_at > current_timestamp " +
                "and (cast(refresh_token_metadata as jsonb) ->> 'metadata.token.invalidated') is distinct from 'true'"
    }
}
