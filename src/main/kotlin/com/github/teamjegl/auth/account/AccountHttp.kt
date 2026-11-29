package com.github.teamjegl.auth.account

import jakarta.servlet.http.HttpServletRequest
import jakarta.validation.Valid
import jakarta.validation.constraints.Email
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size
import org.slf4j.LoggerFactory
import org.slf4j.MDC
import org.springframework.http.HttpStatus
import org.springframework.http.ProblemDetail
import org.springframework.web.bind.MethodArgumentNotValidException
import org.springframework.web.bind.annotation.ExceptionHandler
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.ResponseStatus
import org.springframework.web.bind.annotation.RestController
import java.net.URI
import java.util.UUID

@RestController
class AccountHttp(
    private val accounts: Accounts,
) {
    @PostMapping("/api/v1/accounts")
    @ResponseStatus(HttpStatus.ACCEPTED)
    fun register(
        @Valid @RequestBody request: Registration,
    ): Map<String, String> {
        accounts.register(request.email, request.password)
        return mapOf("status" to "VERIFICATION_PENDING")
    }

    @PostMapping("/api/v1/email-verifications")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    fun verify(
        @Valid @RequestBody request: Verification,
    ) {
        if (!accounts.verify(request.token)) throw InvalidVerification()
    }

    @ExceptionHandler(InvalidVerification::class, MethodArgumentNotValidException::class, IllegalArgumentException::class)
    fun badRequest(
        error: Exception,
        request: HttpServletRequest,
    ): ProblemDetail {
        val code = if (error is InvalidVerification) "AUTH_VERIFICATION_TOKEN_INVALID" else "VALIDATION_FAILED"
        val traceId = traceId(request)
        logger
            .atDebug()
            .addKeyValue("traceId", traceId)
            .addKeyValue("code", code)
            .log("Account request rejected")
        return ProblemDetail.forStatus(HttpStatus.BAD_REQUEST).apply {
            type = URI.create("urn:team-jegl:problem:" + code.lowercase().replace('_', '-'))
            instance = URI.create(request.requestURI)
            setProperty("code", code)
            setProperty("traceId", traceId)
        }
    }

    class Registration(
        @field:NotBlank @field:Email @field:Size(max = 254) val email: String,
        @field:NotBlank @field:Size(max = 128) val password: String,
    )

    class Verification(
        @field:NotBlank @field:Size(max = 128) val token: String,
    )

    class InvalidVerification : RuntimeException()

    private fun traceId(request: HttpServletRequest): String {
        val incoming = traceparent.matchEntire(request.getHeader("traceparent").orEmpty())
        return MDC.get("traceId")?.takeIf(::validTraceId)
            ?: incoming?.groupValues?.get(1)?.takeIf(::validTraceId)
            ?: UUID.randomUUID().toString().replace("-", "")
    }

    private fun validTraceId(value: String): Boolean = traceIdPattern.matches(value) && value.any { it != '0' }

    private companion object {
        val logger = LoggerFactory.getLogger(AccountHttp::class.java)
        val traceIdPattern = Regex("[0-9a-f]{32}")
        val traceparent = Regex("00-([0-9a-f]{32})-(?!0{16}-)[0-9a-f]{16}-[0-9a-f]{2}")
    }
}
