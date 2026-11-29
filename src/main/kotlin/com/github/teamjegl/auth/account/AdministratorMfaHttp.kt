package com.github.teamjegl.auth.account

import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.http.HttpStatus
import org.springframework.security.core.Authentication
import org.springframework.security.core.AuthenticationException
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.web.DefaultRedirectStrategy
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler
import org.springframework.security.web.context.HttpSessionSecurityContextRepository
import org.springframework.security.web.csrf.CsrfToken
import org.springframework.security.web.savedrequest.HttpSessionRequestCache
import org.springframework.stereotype.Controller
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.util.HtmlUtils

@Controller
internal class AdministratorMfaHttp(
    private val mfa: AdministratorMfa,
) {
    private val contextRepository = HttpSessionSecurityContextRepository()
    private val success = SavedRequestAwareAuthenticationSuccessHandler()
    private val failure = SimpleUrlAuthenticationFailureHandler("/login?error")
    private val redirect = DefaultRedirectStrategy()
    private val requestCache = HttpSessionRequestCache()

    fun passwordSucceeded(
        request: HttpServletRequest,
        response: HttpServletResponse,
        authentication: Authentication,
    ) {
        request.getSession(false)?.removeAttribute(CHALLENGE)
        success.onAuthenticationSuccess(request, response, authentication)
    }

    fun passwordFailed(
        request: HttpServletRequest,
        response: HttpServletResponse,
        exception: AuthenticationException,
    ) {
        request.getSession(false)?.removeAttribute(CHALLENGE)
        if (exception is AdministratorMfaRequired) {
            val session = request.getSession(true)
            request.changeSessionId()
            contextRepository.saveContext(SecurityContextHolder.createEmptyContext(), request, response)
            session.setAttribute(CHALLENGE, exception.challenge)
            redirect.sendRedirect(request, response, PATH)
        } else {
            failure.onAuthenticationFailure(request, response, exception)
        }
    }

    @GetMapping(PATH)
    fun page(
        request: HttpServletRequest,
        response: HttpServletResponse,
    ) {
        showChallenge(request, response, HttpStatus.OK)
    }

    @PostMapping(PATH)
    fun submit(
        request: HttpServletRequest,
        response: HttpServletResponse,
    ) {
        val challenge = challenge(request)
        val action =
            when (request.getParameter("action")) {
                "verify" -> MfaAction.VERIFY
                "recover" -> MfaAction.RECOVER
                else -> null
            }
        when {
            challenge == null -> redirect.sendRedirect(request, response, "/login")
            !mfa.configured -> render(response, HttpStatus.SERVICE_UNAVAILABLE, "<p>Verification is unavailable.</p>")
            action == null -> showChallenge(request, response, HttpStatus.BAD_REQUEST)
            else -> complete(request, response, mfa.submit(challenge, action, request.getParameter("code").orEmpty()))
        }
    }

    private fun complete(
        request: HttpServletRequest,
        response: HttpServletResponse,
        result: MfaResult,
    ) {
        when (result) {
            MfaResult.Expired -> {
                redirect.sendRedirect(request, response, "/login")
            }

            MfaResult.Invalid -> {
                showChallenge(request, response, HttpStatus.UNAUTHORIZED)
            }

            MfaResult.Locked -> {
                showChallenge(request, response, HttpStatus.TOO_MANY_REQUESTS)
            }

            is MfaResult.Recovered -> {
                request.changeSessionId()
                request.getSession(false).setAttribute(CHALLENGE, result.challenge)
                redirect.sendRedirect(request, response, PATH)
            }

            is MfaResult.Verified -> {
                signIn(request, response, result)
            }
        }
    }

    private fun signIn(
        request: HttpServletRequest,
        response: HttpServletResponse,
        verified: MfaResult.Verified,
    ) {
        request.getSession(false).removeAttribute(CHALLENGE)
        request.changeSessionId()
        val context = SecurityContextHolder.createEmptyContext().apply { authentication = verified.authentication }
        SecurityContextHolder.setContext(context)
        contextRepository.saveContext(context, request, response)
        if (verified.recoveryCodes.isEmpty()) {
            success.onAuthenticationSuccess(request, response, verified.authentication)
        } else {
            val codes = verified.recoveryCodes.joinToString("") { "<li>$it</li>" }
            val target = requestCache.getRequest(request, response)?.redirectUrl ?: request.contextPath.ifEmpty { "/" }
            render(
                response,
                HttpStatus.OK,
                "<p>Save these one-time recovery codes offline.</p><ul>$codes</ul>" +
                    "<p><a href=\"${HtmlUtils.htmlEscape(target)}\">Continue</a></p>",
            )
        }
    }

    private fun showChallenge(
        request: HttpServletRequest,
        response: HttpServletResponse,
        status: HttpStatus,
    ) {
        val challenge = challenge(request)
        when {
            challenge == null -> {
                redirect.sendRedirect(request, response, "/login")
            }

            !mfa.configured -> {
                render(response, HttpStatus.SERVICE_UNAVAILABLE, "<p>Verification is unavailable.</p>")
            }

            else -> {
                val enrollment = mfa.enrollment(challenge)
                if (enrollment == null) {
                    redirect.sendRedirect(request, response, "/login")
                } else {
                    render(response, status, challengeBody(request, status, enrollment))
                }
            }
        }
    }

    private fun challengeBody(
        request: HttpServletRequest,
        status: HttpStatus,
        enrollment: AdministratorMfa.Enrollment,
    ): String =
        buildString {
            when (status) {
                HttpStatus.UNAUTHORIZED -> append("<p>Verification failed.</p>")
                HttpStatus.TOO_MANY_REQUESTS -> append("<p>Too many attempts. Try again later.</p>")
                else -> Unit
            }
            if (enrollment.seed != null) {
                append("<p>Add this key to your authenticator as a time-based, six-digit account.</p><code>${enrollment.seed}</code>")
            }
            if (enrollment.recoveryRequired) {
                append("<p>Authenticator verification is locked. A recovery code is required.</p>")
            } else {
                append(form(request, "verify", "Authenticator code"))
            }
            if (enrollment.canRecover) append(form(request, "recover", "Recovery code"))
        }

    private fun form(
        request: HttpServletRequest,
        action: String,
        label: String,
    ): String {
        val csrf = request.getAttribute(CsrfToken::class.java.name) as CsrfToken
        val path = HtmlUtils.htmlEscape(request.contextPath + PATH)
        return """
            <form method="post" action="$path">
            <input type="hidden" name="${HtmlUtils.htmlEscape(csrf.parameterName)}" value="${HtmlUtils.htmlEscape(csrf.token)}">
            <input type="hidden" name="action" value="$action">
            <label>$label <input name="code" type="password" autocomplete="one-time-code" required></label>
            <button type="submit">Continue</button>
            </form>
            """.trimIndent()
    }

    private fun challenge(request: HttpServletRequest): MfaChallenge? = request.getSession(false)?.getAttribute(CHALLENGE) as? MfaChallenge

    companion object {
        private const val CHALLENGE = "ADMINISTRATOR_MFA_CHALLENGE"
        private const val PATH = "/login/mfa"
    }
}

private fun render(
    response: HttpServletResponse,
    status: HttpStatus,
    content: String,
) {
    response.status = status.value()
    response.contentType = "text/html;charset=UTF-8"
    response.setHeader("Cache-Control", "no-store")
    response.setHeader("Referrer-Policy", "no-referrer")
    response.writer.write(
        """<!doctype html><html lang="en"><meta charset="UTF-8"><title>Administrator verification</title>""" +
            "$content</html>",
    )
}
