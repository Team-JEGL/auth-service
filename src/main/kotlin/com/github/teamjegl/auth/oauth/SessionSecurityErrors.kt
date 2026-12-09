package com.github.teamjegl.auth.oauth

import com.github.teamjegl.auth.account.requestTraceId
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.security.access.AccessDeniedException
import org.springframework.security.core.AuthenticationException
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.security.oauth2.server.resource.web.BearerTokenAuthenticationEntryPoint
import org.springframework.security.oauth2.server.resource.web.access.BearerTokenAccessDeniedHandler
import org.springframework.security.web.AuthenticationEntryPoint
import org.springframework.security.web.access.AccessDeniedHandler
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher
import org.springframework.stereotype.Component
import tools.jackson.databind.json.JsonMapper

@Component
class SessionSecurityErrors(
    private val json: JsonMapper,
) : AuthenticationEntryPoint,
    AccessDeniedHandler {
    private val bearerEntryPoint = BearerTokenAuthenticationEntryPoint()
    private val bearerDeniedHandler = BearerTokenAccessDeniedHandler()
    private val matchers =
        PathPatternRequestMatcher.withDefaults().let {
            listOf(it.matcher("/api/v1/sessions"), it.matcher("/api/v1/sessions/{sessionId}"))
        }

    override fun commence(
        request: HttpServletRequest,
        response: HttpServletResponse,
        exception: AuthenticationException,
    ) {
        val safeException =
            if (isSessionRequest(request) && (exception as? OAuth2AuthenticationException)?.error?.errorCode == "invalid_token") {
                InvalidBearerTokenException("The access token is invalid")
            } else {
                exception
            }
        bearerEntryPoint.commence(request, response, safeException)
        write(request, response, HttpStatus.UNAUTHORIZED, "AUTH_UNAUTHENTICATED")
    }

    override fun handle(
        request: HttpServletRequest,
        response: HttpServletResponse,
        exception: AccessDeniedException,
    ) {
        if (!isSessionRequest(request)) {
            bearerDeniedHandler.handle(request, response, exception)
            return
        }
        val token = (SecurityContextHolder.getContext().authentication as? JwtAuthenticationToken)?.token
        when {
            token != null && !token.hasSessionAudience() -> {
                commence(request, response, InvalidBearerTokenException("The access token is invalid"))
            }

            token != null && !token.hasSessionScope() -> {
                response.status = HttpStatus.FORBIDDEN.value()
                response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"insufficient_scope\", scope=\"$SESSION_SCOPE\"")
                write(request, response, HttpStatus.FORBIDDEN, "AUTH_INSUFFICIENT_SCOPE")
            }

            else -> {
                response.status = HttpStatus.FORBIDDEN.value()
                response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer")
                write(request, response, HttpStatus.FORBIDDEN, "AUTH_FORBIDDEN")
            }
        }
    }

    private fun write(
        request: HttpServletRequest,
        response: HttpServletResponse,
        status: HttpStatus,
        code: String,
    ) {
        if (!isSessionRequest(request)) return
        response.contentType = MediaType.APPLICATION_PROBLEM_JSON_VALUE
        json.writeValue(
            response.outputStream,
            mapOf(
                "type" to "urn:team-jegl:problem:" + code.lowercase().replace('_', '-'),
                "title" to status.reasonPhrase,
                "status" to status.value(),
                "instance" to request.requestURI,
                "code" to code,
                "traceId" to requestTraceId(request),
            ),
        )
    }

    private fun isSessionRequest(request: HttpServletRequest): Boolean = matchers.any { it.matches(request) }
}

private const val SESSION_SCOPE = "auth.session:manage"

internal fun Jwt?.canManageSessions(sessions: LoginSessions): Boolean {
    this ?: return false
    if (!hasSessionAudience() || !hasSessionScope() || !isSessionUser()) return false
    if (!sessions.isActive(requireNotNull(subject), requireNotNull(getClaimAsString("sid")))) {
        throw InvalidBearerTokenException("The session is inactive")
    }
    return true
}

private fun Jwt.hasSessionAudience(): Boolean = "auth-service" in audience.orEmpty()

private fun Jwt.isSessionUser(): Boolean =
    !subject.isNullOrBlank() && subject != getClaimAsString("client_id") && hasClaim("roles") &&
        !getClaimAsString("sid").isNullOrBlank()

private fun Jwt.hasSessionScope(): Boolean = SESSION_SCOPE in getClaimAsString("scope").orEmpty().split(' ')
