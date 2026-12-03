package com.github.teamjegl.auth.oauth

import com.github.teamjegl.auth.account.LoginDetails
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.security.authentication.AuthenticationProvider
import org.springframework.security.core.Authentication
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.core.OAuth2ErrorCodes
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationToken
import org.springframework.security.oauth2.server.authorization.oidc.web.authentication.OidcLogoutAuthenticationSuccessHandler
import org.springframework.stereotype.Component

@Component
class OidcSessionLogout(
    private val sessions: LoginSessions,
) {
    private val successHandler = OidcLogoutAuthenticationSuccessHandler()

    internal fun wrap(delegate: AuthenticationProvider): AuthenticationProvider =
        object : AuthenticationProvider by delegate {
            override fun authenticate(authentication: Authentication): Authentication? {
                val request = authentication as OidcLogoutAuthenticationToken
                if (!request.isPrincipalAuthenticated) return delegate.authenticate(request)
                val hint = sessions.findLogoutSession(request.idTokenHint)
                if (hint == null || !hint.hasStableIdTokenSid) {
                    return delegate.authenticate(request)
                }

                val browser = request.principal as Authentication
                // New ID tokens carry the persistent grant sid. Bind the browser through the stored OP login
                // instead of asking Spring to compare that sid with a hash of the servlet session ID.
                if (!hint.belongsTo(browser)) {
                    throw OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_TOKEN)
                }
                return delegate.authenticate(
                    OidcLogoutAuthenticationToken(
                        request.idTokenHint,
                        browser,
                        null,
                        request.clientId,
                        request.postLogoutRedirectUri,
                        request.state,
                    ),
                )
            }
        }

    internal fun complete(
        request: HttpServletRequest,
        response: HttpServletResponse,
        authentication: Authentication,
    ) {
        val logout = authentication as OidcLogoutAuthenticationToken
        if (logout.isPrincipalAuthenticated) {
            val browser = logout.principal as Authentication
            logout.idToken
                ?.tokenValue
                ?.let(sessions::findLogoutSession)
                ?.takeIf { it.belongsTo(browser) }
                ?.let { sessions.revoke(it.owner, it.sid) }
        }
        successHandler.onAuthenticationSuccess(request, response, authentication)
    }

    private fun LogoutSession.belongsTo(browser: Authentication): Boolean =
        owner == browser.name && opLogin != null && opLogin == LoginDetails.opLoginId(browser.details)
}
