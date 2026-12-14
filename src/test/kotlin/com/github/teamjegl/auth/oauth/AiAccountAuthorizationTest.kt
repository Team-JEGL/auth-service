package com.github.teamjegl.auth.oauth

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.security.access.AccessDeniedException
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import tools.jackson.databind.json.JsonMapper
import java.time.Instant

/** Unit tests for `/api/v1/internal/ai-accounts` authorization and ProblemDetail error responses. */
class AiAccountAuthorizationTest {
    private val json = JsonMapper.builder().build()
    private val errors = SessionSecurityErrors(json)

    @AfterEach
    fun clearSecurityContext() {
        SecurityContextHolder.clearContext()
    }

    @Test
    fun `canProvisionAiAccounts allows a valid svc-ai-agent service token`() {
        val singleScope = aiAccountJwt()
        assertThat(singleScope.canProvisionAiAccounts()).isTrue()

        val multiScope =
            aiAccountJwt(
                audience = listOf("ai-gateway", "auth-service"),
                scope = "ai.inference:invoke auth.ai-account:provision",
            )
        assertThat(multiScope.canProvisionAiAccounts()).isTrue()
    }

    @Test
    fun `canProvisionAiAccounts rejects missing token, wrong audience, missing scope, user tokens, and other service clients`() {
        assertThat((null as Jwt?).canProvisionAiAccounts()).isFalse()
        assertThat(aiAccountJwt(audience = listOf("ai-gateway")).canProvisionAiAccounts()).isFalse()
        assertThat(aiAccountJwt(scope = "ai.inference:invoke").canProvisionAiAccounts()).isFalse()
        assertThat(aiAccountJwt(scope = null).canProvisionAiAccounts()).isFalse()
        assertThat(
            aiAccountJwt(
                subject = "0194e1a0-0000-7000-8000-000000000001",
                clientId = "web-bff",
            ) {
                claim("roles", listOf("ADMIN"))
                claim("sid", "0194e1a0-0000-7000-8000-000000000002")
            }.canProvisionAiAccounts(),
        ).isFalse()
        assertThat(aiAccountJwt { claim("roles", listOf("USER")) }.canProvisionAiAccounts()).isFalse()
        assertThat(aiAccountJwt { claim("sid", "0194e1a0-0000-7000-8000-000000000002") }.canProvisionAiAccounts()).isFalse()
        assertThat(
            aiAccountJwt(subject = "svc-ai-gateway", clientId = "svc-ai-gateway").canProvisionAiAccounts(),
        ).isFalse()
        assertThat(aiAccountJwt(subject = "svc-ai-gateway", clientId = "svc-ai-agent").canProvisionAiAccounts()).isFalse()
        assertThat(aiAccountJwt(subject = "svc-ai-agent", clientId = "svc-ai-gateway").canProvisionAiAccounts()).isFalse()
    }

    @Test
    fun `missing token on ai-accounts endpoints returns 401 AUTH_UNAUTHENTICATED ProblemDetail`() {
        val traceId = "0123456789abcdef0123456789abcdef"
        for ((method, path) in AI_ACCOUNT_ENDPOINTS) {
            val request = MockHttpServletRequest(method, path).apply { addHeader("traceparent", "00-$traceId-0123456789abcdef-01") }
            val response = MockHttpServletResponse()

            errors.commence(request, response, AuthenticationCredentialsNotFoundException("Not authenticated"))

            assertProblem(response, HttpStatus.UNAUTHORIZED, "AUTH_UNAUTHENTICATED", path, traceId)
            assertThat(response.getHeader(HttpHeaders.WWW_AUTHENTICATE))
                .startsWith("Bearer")
                .doesNotContain("error=")
        }
    }

    @Test
    fun `invalid token on ai-accounts endpoints returns 401 AUTH_UNAUTHENTICATED without leaking internal detail`() {
        val request = MockHttpServletRequest("POST", PROVISION_PATH)
        val response = MockHttpServletResponse()

        errors.commence(request, response, InvalidBearerTokenException("Signed JWT rejected: signature mismatch"))

        assertProblem(response, HttpStatus.UNAUTHORIZED, "AUTH_UNAUTHENTICATED", PROVISION_PATH)
        assertThat(response.getHeader(HttpHeaders.WWW_AUTHENTICATE))
            .contains("error=\"invalid_token\"")
            .contains("The access token is invalid")
            .doesNotContain("signature mismatch")
    }

    @Test
    fun `wrong audience on ai-accounts endpoints returns 401 AUTH_UNAUTHENTICATED`() {
        for ((method, path) in AI_ACCOUNT_ENDPOINTS) {
            setToken(aiAccountJwt(audience = listOf("ai-gateway")))
            val request = MockHttpServletRequest(method, path)
            val response = MockHttpServletResponse()

            errors.handle(request, response, AccessDeniedException("Denied"))

            assertProblem(response, HttpStatus.UNAUTHORIZED, "AUTH_UNAUTHENTICATED", path)
            assertThat(response.getHeader(HttpHeaders.WWW_AUTHENTICATE))
                .contains("error=\"invalid_token\"")
                .doesNotContain("audience")
        }
    }

    @Test
    fun `missing provision scope on ai-accounts endpoints returns 403 AUTH_INSUFFICIENT_SCOPE with WWW-Authenticate`() {
        for ((method, path) in AI_ACCOUNT_ENDPOINTS) {
            setToken(aiAccountJwt(scope = "ai.inference:invoke"))
            val request = MockHttpServletRequest(method, path)
            val response = MockHttpServletResponse()

            errors.handle(request, response, AccessDeniedException("Denied"))

            assertProblem(response, HttpStatus.FORBIDDEN, "AUTH_INSUFFICIENT_SCOPE", path)
            assertThat(response.getHeader(HttpHeaders.WWW_AUTHENTICATE))
                .isEqualTo("Bearer error=\"insufficient_scope\", scope=\"auth.ai-account:provision\"")
        }
    }

    @Test
    fun `user token even with provision scope returns 403 AUTH_FORBIDDEN`() {
        for ((method, path) in AI_ACCOUNT_ENDPOINTS) {
            setToken(
                aiAccountJwt(
                    subject = "0194e1a0-0000-7000-8000-000000000001",
                    clientId = "web-bff",
                ) {
                    claim("roles", listOf("ADMIN"))
                    claim("sid", "0194e1a0-0000-7000-8000-000000000002")
                },
            )
            val request = MockHttpServletRequest(method, path)
            val response = MockHttpServletResponse()

            errors.handle(request, response, AccessDeniedException("Denied"))

            assertProblem(response, HttpStatus.FORBIDDEN, "AUTH_FORBIDDEN", path)
            assertThat(response.getHeader(HttpHeaders.WWW_AUTHENTICATE)).isEqualTo("Bearer")
        }
    }

    @Test
    fun `wrong service client even with provision scope returns 403 AUTH_FORBIDDEN`() {
        for ((method, path) in AI_ACCOUNT_ENDPOINTS) {
            setToken(aiAccountJwt(subject = "svc-ai-gateway", clientId = "svc-ai-gateway"))
            val request = MockHttpServletRequest(method, path)
            val response = MockHttpServletResponse()

            errors.handle(request, response, AccessDeniedException("Denied"))

            assertProblem(response, HttpStatus.FORBIDDEN, "AUTH_FORBIDDEN", path)
            assertThat(response.getHeader(HttpHeaders.WWW_AUTHENTICATE)).isEqualTo("Bearer")
        }
    }

    @Test
    fun `existing sessions and non-problem API paths keep their existing behavior`() {
        setToken(aiAccountJwt(scope = "auth.account:read"))
        val sessionRequest = MockHttpServletRequest("GET", "/api/v1/sessions")
        val sessionResponse = MockHttpServletResponse()
        errors.handle(sessionRequest, sessionResponse, AccessDeniedException("Denied"))

        assertProblem(sessionResponse, HttpStatus.FORBIDDEN, "AUTH_INSUFFICIENT_SCOPE", "/api/v1/sessions")
        assertThat(sessionResponse.getHeader(HttpHeaders.WWW_AUTHENTICATE))
            .isEqualTo("Bearer error=\"insufficient_scope\", scope=\"auth.session:manage\"")

        val accountsRequest = MockHttpServletRequest("POST", "/api/v1/accounts")
        val accountsResponse = MockHttpServletResponse()
        errors.handle(accountsRequest, accountsResponse, AccessDeniedException("Denied"))

        assertThat(accountsResponse.status).isEqualTo(HttpStatus.FORBIDDEN.value())
        assertThat(accountsResponse.contentAsString).isEmpty()
    }

    private fun setToken(jwt: Jwt) {
        SecurityContextHolder.getContext().authentication = JwtAuthenticationToken(jwt)
    }

    private fun assertProblem(
        response: MockHttpServletResponse,
        status: HttpStatus,
        code: String,
        instance: String,
        expectedTraceId: String? = null,
    ) {
        assertThat(response.status).isEqualTo(status.value())
        assertThat(response.contentType).startsWith(MediaType.APPLICATION_PROBLEM_JSON_VALUE)
        val body = json.readTree(response.contentAsString)
        assertThat(body.get("type").asString()).isEqualTo("urn:team-jegl:problem:" + code.lowercase().replace('_', '-'))
        assertThat(body.get("title").asString()).isEqualTo(status.reasonPhrase)
        assertThat(body.get("status").asInt()).isEqualTo(status.value())
        assertThat(body.get("instance").asString()).isEqualTo(instance)
        assertThat(body.get("code").asString()).isEqualTo(code)
        val traceId = body.get("traceId").asString()
        assertThat(traceId).isNotBlank()
        if (expectedTraceId != null) {
            assertThat(traceId).isEqualTo(expectedTraceId)
        }
    }

    private fun aiAccountJwt(
        audience: List<String> = listOf("auth-service"),
        scope: String? = "auth.ai-account:provision",
        subject: String = "svc-ai-agent",
        clientId: String = "svc-ai-agent",
        customize: Jwt.Builder.() -> Unit = {},
    ): Jwt =
        Jwt
            .withTokenValue("test-token")
            .header("alg", "RS256")
            .issuedAt(Instant.parse("2026-12-14T00:00:00Z"))
            .expiresAt(Instant.parse("2026-12-14T00:15:00Z"))
            .subject(subject)
            .audience(audience)
            .claim("client_id", clientId)
            .apply {
                if (scope != null) claim("scope", scope)
                customize()
            }.build()

    private companion object {
        const val PROVISION_PATH = "/api/v1/internal/ai-accounts"
        const val ACCOUNT_PATH = "/api/v1/internal/ai-accounts/0194e1a0-0000-7000-8000-000000000099"
        val AI_ACCOUNT_ENDPOINTS = listOf("POST" to PROVISION_PATH, "GET" to ACCOUNT_PATH)
    }
}
