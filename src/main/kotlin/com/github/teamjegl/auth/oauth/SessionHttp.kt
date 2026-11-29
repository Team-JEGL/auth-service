package com.github.teamjegl.auth.oauth

import com.github.teamjegl.auth.account.requestTraceId
import jakarta.servlet.http.HttpServletRequest
import org.springframework.http.HttpStatus
import org.springframework.http.ProblemDetail
import org.springframework.security.core.annotation.AuthenticationPrincipal
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.web.bind.annotation.DeleteMapping
import org.springframework.web.bind.annotation.ExceptionHandler
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.ResponseStatus
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException
import java.net.URI
import java.time.Instant
import java.util.Base64
import java.util.UUID

@RestController
@RequestMapping("/api/v1/sessions")
class SessionHttp(
    private val sessions: LoginSessions,
) {
    @GetMapping
    fun list(
        @AuthenticationPrincipal token: Jwt,
        @RequestParam(required = false) cursor: String?,
        @RequestParam(defaultValue = "20") limit: Int,
    ): SessionPage {
        require(limit in 1..100)
        val rows =
            sessions.list(
                requireNotNull(token.subject),
                requireNotNull(token.getClaimAsString("sid")),
                cursor?.let(::decodeCursor),
                limit + 1,
            )
        val items = rows.take(limit)
        val next =
            items.lastOrNull()?.takeIf { rows.size > limit }?.let {
                Base64.getUrlEncoder().withoutPadding().encodeToString("${it.lastActiveAt}/${it.sessionId}".toByteArray())
            }
        return SessionPage(items, next, next != null)
    }

    @DeleteMapping
    @ResponseStatus(HttpStatus.NO_CONTENT)
    fun revokeAll(
        @AuthenticationPrincipal token: Jwt,
    ) {
        sessions.revoke(requireNotNull(token.subject), null)
    }

    @DeleteMapping("/{sessionId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    fun revokeOne(
        @AuthenticationPrincipal token: Jwt,
        @PathVariable sessionId: String,
    ) {
        val id = runCatching { parseSessionId(sessionId) }.getOrNull() ?: throw SessionNotFound()
        if (!sessions.revoke(requireNotNull(token.subject), id)) throw SessionNotFound()
    }

    @ExceptionHandler(
        InvalidCursor::class,
        IllegalArgumentException::class,
        MethodArgumentTypeMismatchException::class,
        SessionNotFound::class,
    )
    fun problem(
        error: Exception,
        request: HttpServletRequest,
    ): ProblemDetail {
        val status = if (error is SessionNotFound) HttpStatus.NOT_FOUND else HttpStatus.BAD_REQUEST
        val code =
            when (error) {
                is SessionNotFound -> "RESOURCE_NOT_FOUND"
                is InvalidCursor -> "PAGINATION_CURSOR_INVALID"
                else -> "VALIDATION_FAILED"
            }
        return ProblemDetail.forStatus(status).apply {
            type = URI.create("urn:team-jegl:problem:" + code.lowercase().replace('_', '-'))
            instance = URI.create(request.requestURI)
            setProperty("code", code)
            setProperty("traceId", requestTraceId(request))
        }
    }

    private fun decodeCursor(value: String): SessionCursor =
        runCatching {
            require(value.length <= MAX_CURSOR_LENGTH)
            val (time, id) =
                String(Base64.getUrlDecoder().decode(value), Charsets.UTF_8).split("/", limit = 2).also {
                    require(it.size == 2)
                }
            SessionCursor(Instant.parse(time), parseSessionId(id))
        }.getOrElse { throw InvalidCursor() }

    private class InvalidCursor : RuntimeException()

    private class SessionNotFound : RuntimeException()

    private companion object {
        const val MAX_CURSOR_LENGTH = 512
    }
}

private const val UUID_VERSION_7 = 7

private fun parseSessionId(value: String): UUID =
    UUID.fromString(value).also { require(it.version() == UUID_VERSION_7 && it.variant() == 2 && it.toString() == value) }

data class SessionPage(
    val items: List<LoginSession>,
    val nextCursor: String?,
    val hasNext: Boolean,
)
