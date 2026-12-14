package com.github.teamjegl.auth.oauth

import com.github.teamjegl.auth.account.LoginDetails
import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher
import org.springframework.web.filter.OncePerRequestFilter

internal class OpLoginFilter(
    authorizationEndpoint: String,
    private val jdbc: JdbcClient,
) : OncePerRequestFilter() {
    private val authorize = PathPatternRequestMatcher.withDefaults().matcher(authorizationEndpoint)
    private val logout = SecurityContextLogoutHandler()

    override fun shouldNotFilter(request: HttpServletRequest): Boolean = !authorize.matches(request)

    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        chain: FilterChain,
    ) {
        val authentication = SecurityContextHolder.getContext().authentication
        if (authentication is UsernamePasswordAuthenticationToken && authentication.isAuthenticated) {
            val id = LoginDetails.opLoginId(authentication.details)
            val active =
                id != null &&
                    jdbc
                        .sql(
                            """
                            select not login.revoked and account.account_type = 'HUMAN' and account.administrator = :mfa
                            from op_login login join account on account.id = login.account_id
                            where login.id = :id and account.id = :account
                            """.trimIndent(),
                        ).param("mfa", LoginDetails.completedMfa(authentication.details))
                        .param("account", java.util.UUID.fromString(authentication.name))
                        .param("id", id)
                        .query(Boolean::class.javaObjectType)
                        .optional()
                        .orElse(false)
            if (!active) logout.logout(request, response, authentication)
        }
        chain.doFilter(request, response)
    }
}
