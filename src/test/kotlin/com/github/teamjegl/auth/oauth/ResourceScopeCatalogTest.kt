package com.github.teamjegl.auth.oauth

import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatIllegalArgumentException
import org.junit.jupiter.api.Test
import java.net.URI
import java.nio.file.Path

/** Registration rules for the social-service and content-service scopes (E1 scopes.yaml). */
class ResourceScopeCatalogTest {
    @Test
    fun `the BFF can be registered for the delegated social and content scopes`() {
        val registered = register(bff(userScopes = setOf("openid") + DELEGATED)).findByClientId("web-bff")
        assertThat(requireNotNull(registered).scopes).containsAll(DELEGATED)
    }

    @Test
    fun `a client registered without them does not hold the delegated scopes`() {
        val registered = register(bff(userScopes = setOf("openid", "user.profile:read"))).findByClientId("web-bff")
        assertThat(requireNotNull(registered).scopes).doesNotContainAnyElementsOf(DELEGATED)
    }

    @Test
    fun `delegated social and content scopes cannot be registered as service scopes`() {
        for (scope in DELEGATED) {
            assertThatIllegalArgumentException().isThrownBy { register(bff(serviceScopes = setOf(scope))) }
            assertThatIllegalArgumentException().isThrownBy { register(service("svc-auth-service", setOf(scope))) }
            assertThatIllegalArgumentException().isThrownBy { register(service("svc-notification-service", setOf(scope))) }
        }
    }

    @Test
    fun `held social and content scopes cannot be registered for any client`() {
        for (scope in HELD) {
            assertThatIllegalArgumentException().isThrownBy { register(bff(userScopes = setOf("openid", scope))) }
            assertThatIllegalArgumentException().isThrownBy { register(bff(serviceScopes = setOf(scope))) }
            assertThatIllegalArgumentException().isThrownBy { register(service("svc-auth-service", setOf(scope))) }
        }
    }

    @Test
    fun `the BFF can be registered for the administrator content scopes as delegated scopes`() {
        val registered = register(bff(userScopes = setOf("openid", "user.profile:read") + ADMIN)).findByClientId("web-bff")
        assertThat(requireNotNull(registered).scopes).containsAll(ADMIN)
    }

    @Test
    fun `administrator scopes cannot be registered as service scopes or for clients without a user flow`() {
        for (scope in ADMIN) {
            assertThatIllegalArgumentException().isThrownBy { register(bff(serviceScopes = setOf(scope))) }
            assertThatIllegalArgumentException().isThrownBy { register(service("svc-auth-service", setOf(scope))) }
            assertThatIllegalArgumentException().isThrownBy {
                register(service("svc-auth-service", setOf("notification.email:send")).copy(userScopes = setOf(scope)))
            }
        }
    }

    private fun register(vararg clients: OAuthPolicy.Client) =
        OAuthConfiguration(OAuthPolicy(URI.create("https://auth.example.test"), Path.of("unused.jwk"), clients.toList()))
            .registeredClients()

    private fun bff(
        userScopes: Set<String> = setOf("openid", "user.profile:read"),
        serviceScopes: Set<String> = emptySet(),
    ) = OAuthPolicy.Client(
        id = "web-bff",
        jwksUri = URI.create("https://bff.example.test/jwks"),
        redirectUri = URI.create("https://bff.example.test/oauth/callback"),
        userScopes = userScopes,
        serviceScopes = serviceScopes,
    )

    private fun service(
        id: String,
        serviceScopes: Set<String>,
    ) = OAuthPolicy.Client(
        id = id,
        jwksUri = URI.create("https://$id.example.test/jwks"),
        redirectUri = null,
        serviceScopes = serviceScopes,
    )

    private companion object {
        val DELEGATED =
            setOf("social.relationship:read", "social.relationship:write", "content.catalog:read", "content.catalog:write")

        /** E1 `kind: admin` scopes, issued only to ADMIN users who completed MFA (D-B16). */
        val ADMIN = setOf("content.review:manage", "content.category:manage")

        /** Defined in the E1 contract but awaiting a decision; see the pull request's "결정 필요" section. */
        val HELD = setOf("social.group:read", "social.group:write", "social.membership:read", "challenge:manage", "badge:manage")
    }
}
