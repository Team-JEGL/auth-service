package com.github.teamjegl.auth.account

import jakarta.servlet.http.HttpServletRequest
import jakarta.validation.Valid
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Pattern
import jakarta.validation.constraints.Size
import org.slf4j.LoggerFactory
import org.springframework.http.HttpStatus
import org.springframework.http.ProblemDetail
import org.springframework.http.ResponseEntity
import org.springframework.http.converter.HttpMessageNotReadableException
import org.springframework.web.bind.MethodArgumentNotValidException
import org.springframework.web.bind.annotation.ExceptionHandler
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException
import java.net.URI
import java.time.Instant
import java.util.UUID

@RestController
@RequestMapping("/api/v1/internal/ai-accounts")
class AiAccountHttp(
    private val accounts: Accounts,
) {
    @PostMapping
    fun provision(
        @Valid @RequestBody request: ProvisionAiAccount,
    ): ResponseEntity<AiAccountResponse> {
        val provisioned = accounts.provisionAiAccount(request.provisioningKey)
        val status = if (provisioned.created) HttpStatus.CREATED else HttpStatus.OK
        return ResponseEntity.status(status).body(AiAccountResponse.from(provisioned.account))
    }

    @GetMapping("/{accountId}")
    fun find(
        @PathVariable accountId: String,
    ): AiAccountResponse {
        val id = parseUuid(accountId)
        val account = accounts.findAiAccount(id) ?: throw AiAccountNotFound()
        return AiAccountResponse.from(account)
    }

    @ExceptionHandler(
        AiAccountNotFound::class,
        MethodArgumentNotValidException::class,
        HttpMessageNotReadableException::class,
        MethodArgumentTypeMismatchException::class,
        IllegalArgumentException::class,
    )
    fun problem(
        error: Exception,
        request: HttpServletRequest,
    ): ProblemDetail {
        val status = if (error is AiAccountNotFound) HttpStatus.NOT_FOUND else HttpStatus.BAD_REQUEST
        val code = if (error is AiAccountNotFound) "AUTH_ACCOUNT_NOT_FOUND" else "VALIDATION_FAILED"
        val traceId = requestTraceId(request)
        logger
            .atDebug()
            .addKeyValue("traceId", traceId)
            .addKeyValue("code", code)
            .log("AI account request rejected")
        return ProblemDetail.forStatus(status).apply {
            type = URI.create("urn:team-jegl:problem:" + code.lowercase().replace('_', '-'))
            instance = URI.create(request.requestURI)
            setProperty("code", code)
            setProperty("traceId", traceId)
        }
    }

    private fun parseUuid(value: String): UUID = UUID.fromString(value).also { require(it.toString().equals(value, ignoreCase = true)) }

    class ProvisionAiAccount(
        @field:NotBlank
        @field:Size(max = 128)
        @field:Pattern(regexp = "^[A-Za-z0-9._:@/-]+$")
        val provisioningKey: String,
    )

    data class AiAccountResponse(
        val accountId: UUID,
        val accountType: AccountType,
        val provisioningKey: String,
        val status: String = "ACTIVE",
        val createdAt: Instant,
        val activatedAt: Instant,
    ) {
        companion object {
            fun from(account: AiAccount): AiAccountResponse =
                AiAccountResponse(
                    accountId = account.id,
                    accountType = account.accountType,
                    provisioningKey = account.provisioningKey,
                    createdAt = account.createdAt,
                    activatedAt = account.activatedAt,
                )
        }
    }

    private class AiAccountNotFound : RuntimeException()

    private companion object {
        val logger = LoggerFactory.getLogger(AiAccountHttp::class.java)
    }
}
