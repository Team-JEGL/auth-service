package com.github.teamjegl.auth.oauth

import com.github.teamjegl.auth.account.requestTraceId
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.security.access.AccessDeniedException
import org.springframework.security.core.AuthenticationException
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
        bearerEntryPoint.commence(request, response, exception)
        write(request, response, HttpStatus.UNAUTHORIZED, "AUTH_UNAUTHENTICATED")
    }

    override fun handle(
        request: HttpServletRequest,
        response: HttpServletResponse,
        exception: AccessDeniedException,
    ) {
        bearerDeniedHandler.handle(request, response, exception)
        write(request, response, HttpStatus.FORBIDDEN, "AUTH_FORBIDDEN")
    }

    private fun write(
        request: HttpServletRequest,
        response: HttpServletResponse,
        status: HttpStatus,
        code: String,
    ) {
        if (matchers.none { it.matches(request) }) return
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
}
