package com.github.teamjegl.auth.account

import jakarta.servlet.http.HttpServletRequest
import jakarta.validation.Valid
import jakarta.validation.constraints.Email
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size
import org.springframework.http.HttpStatus
import org.springframework.http.ProblemDetail
import org.springframework.transaction.support.TransactionTemplate
import org.springframework.web.bind.MethodArgumentNotValidException
import org.springframework.web.bind.annotation.ExceptionHandler
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.ResponseStatus
import org.springframework.web.bind.annotation.RestController
import java.net.URI

@RestController
class AccountHttp(
    private val accounts: Accounts,
    private val transaction: TransactionTemplate,
) {
    @PostMapping("/api/v1/accounts")
    @ResponseStatus(HttpStatus.ACCEPTED)
    fun register(
        @Valid @RequestBody request: Registration,
    ): Map<String, String> {
        transaction.executeWithoutResult { accounts.register(request.email, request.password) }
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
        return ProblemDetail.forStatus(HttpStatus.BAD_REQUEST).apply {
            type = URI.create("urn:team-jegl:problem:" + code.lowercase().replace('_', '-'))
            instance = URI.create(request.requestURI)
            setProperty("code", code)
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
}
