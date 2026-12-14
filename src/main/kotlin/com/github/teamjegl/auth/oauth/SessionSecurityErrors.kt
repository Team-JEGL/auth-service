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
    private val sessionMatchers =
        PathPatternRequestMatcher.withDefaults().let {
            listOf(it.matcher("/api/v1/sessions"), it.matcher("/api/v1/sessions/{sessionId}"))
        }
    private val aiAccountMatchers =
        PathPatternRequestMatcher.withDefaults().let {
            listOf(it.matcher("/api/v1/internal/ai-accounts"), it.matcher("/api/v1/internal/ai-accounts/{accountId}"))
        }

    override fun commence(
        request: HttpServletRequest,
        response: HttpServletResponse,
        exception: AuthenticationException,
    ) {
        val safeException =
            if (requiredScope(request) != null && (exception as? OAuth2AuthenticationException)?.error?.errorCode == "invalid_token") {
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
        val scope = requiredScope(request)
        if (scope == null) {
            bearerDeniedHandler.handle(request, response, exception)
            return
        }
        val token = (SecurityContextHolder.getContext().authentication as? JwtAuthenticationToken)?.token
        when {
            token != null && !token.hasAuthServiceAudience() -> {
                commence(request, response, InvalidBearerTokenException("The access token is invalid"))
            }

            token != null && !token.hasScope(scope) -> {
                response.status = HttpStatus.FORBIDDEN.value()
                response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"insufficient_scope\", scope=\"$scope\"")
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
        if (requiredScope(request) == null) return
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

    private fun requiredScope(request: HttpServletRequest): String? =
        when {
            sessionMatchers.any { it.matches(request) } -> SESSION_SCOPE
            aiAccountMatchers.any { it.matches(request) } -> AI_ACCOUNT_PROVISION_SCOPE
            else -> null
        }
}

private const val SESSION_SCOPE = "auth.session:manage"
private const val AI_ACCOUNT_PROVISION_SCOPE = "auth.ai-account:provision"
private const val AI_AGENT_CLIENT_ID = "svc-ai-agent"

internal fun Jwt?.canManageSessions(sessions: LoginSessions): Boolean {
    this ?: return false
    if (!hasAuthServiceAudience() || !hasScope(SESSION_SCOPE) || !isSessionUser()) return false
    if (!sessions.isActive(requireNotNull(subject), requireNotNull(getClaimAsString("sid")))) {
        throw InvalidBearerTokenException("The session is inactive")
    }
    return true
}

internal fun Jwt?.canProvisionAiAccounts(): Boolean =
    this != null &&
        hasAuthServiceAudience() &&
        hasScope(AI_ACCOUNT_PROVISION_SCOPE) &&
        subject == AI_AGENT_CLIENT_ID &&
        getClaimAsString("client_id") == AI_AGENT_CLIENT_ID &&
        !hasClaim("roles") &&
        !hasClaim("sid")

private fun Jwt.hasAuthServiceAudience(): Boolean = "auth-service" in audience.orEmpty()

private fun Jwt.isSessionUser(): Boolean =
    !subject.isNullOrBlank() && subject != getClaimAsString("client_id") && hasClaim("roles") &&
        !getClaimAsString("sid").isNullOrBlank()

private fun Jwt.hasScope(scope: String): Boolean = scope in getClaimAsString("scope").orEmpty().split(' ')
