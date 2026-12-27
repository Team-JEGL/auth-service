package com.github.teamjegl.auth.oauth

import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatIllegalArgumentException
import org.junit.jupiter.api.Test
import org.springframework.security.oauth2.core.AuthorizationGrantType
import java.net.URI
import java.nio.file.Path

/** Registration rules for delegated, administrator (D-B16 & D-V41-28), and service scopes. */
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
            assertThatIllegalArgumentException().isThrownBy { register(service("svc-ai-agent", setOf(scope))) }
            assertThatIllegalArgumentException().isThrownBy { register(service("svc-ai-gateway", setOf(scope))) }
            assertThatIllegalArgumentException().isThrownBy { register(service("svc-challenge", setOf(scope))) }
        }
    }

    @Test
    fun `badge award read is a delegated scope targeting reward-service`() {
        val registered = register(bff(userScopes = setOf("openid", "badge.award:read"))).findByClientId("web-bff")
        assertThat(requireNotNull(registered).scopes).contains("badge.award:read")
        assertThat(OAuthConfiguration.userAudiences["badge.award:read"]).isEqualTo("reward-service")
        assertThat(OAuthConfiguration.userAudiences.values).doesNotContain("badge-service")

        assertThatIllegalArgumentException().isThrownBy { register(bff(serviceScopes = setOf("badge.award:read"))) }
        assertThatIllegalArgumentException().isThrownBy { register(service("svc-auth-service", setOf("badge.award:read"))) }
        assertThatIllegalArgumentException().isThrownBy { register(service("svc-notification-service", setOf("badge.award:read"))) }
        assertThatIllegalArgumentException().isThrownBy { register(service("svc-ai-agent", setOf("badge.award:read"))) }
        assertThatIllegalArgumentException().isThrownBy { register(service("svc-ai-gateway", setOf("badge.award:read"))) }
        assertThatIllegalArgumentException().isThrownBy { register(service("svc-challenge", setOf("badge.award:read"))) }
        assertThatIllegalArgumentException().isThrownBy {
            register(service("svc-auth-service", setOf("notification.email:send")).copy(userScopes = setOf("badge.award:read")))
        }
    }

    @Test
    fun `held social scopes cannot be registered for any client`() {
        for (scope in HELD) {
            assertThatIllegalArgumentException().isThrownBy { register(bff(userScopes = setOf("openid", scope))) }
            assertThatIllegalArgumentException().isThrownBy { register(bff(serviceScopes = setOf(scope))) }
            assertThatIllegalArgumentException().isThrownBy { register(service("svc-auth-service", setOf(scope))) }
            assertThatIllegalArgumentException().isThrownBy { register(service("svc-ai-agent", setOf(scope))) }
            assertThatIllegalArgumentException().isThrownBy { register(service("svc-ai-gateway", setOf(scope))) }
            assertThatIllegalArgumentException().isThrownBy { register(service("svc-challenge", setOf(scope))) }
        }
    }

    @Test
    fun `the BFF can be registered for the D-B16 and AI administrator scopes as delegated scopes`() {
        val registered = register(bff(userScopes = setOf("openid", "user.profile:read") + ADMIN)).findByClientId("web-bff")
        assertThat(requireNotNull(registered).scopes).containsAll(ADMIN)
        assertThat(AdministratorScopes.audiences).containsExactlyInAnyOrderEntriesOf(
            mapOf(
                "content.review:manage" to "content-service",
                "content.category:manage" to "content-service",
                "challenge:manage" to "challenge-service",
                "badge:manage" to "reward-service",
                "ai.agent:admin" to "ai-agent-service",
                "ai.kill-switch:approve" to "ai-agent-service",
                "ai.kill-switch:release" to "ai-agent-service",
                "community.space:admin" to "community-service",
            ),
        )
    }

    @Test
    fun `administrator scopes cannot be registered as service scopes or for clients without a user flow`() {
        for (scope in ADMIN) {
            assertThatIllegalArgumentException().isThrownBy { register(bff(serviceScopes = setOf(scope))) }
            assertThatIllegalArgumentException().isThrownBy { register(service("svc-auth-service", setOf(scope))) }
            assertThatIllegalArgumentException().isThrownBy { register(service("svc-ai-agent", setOf(scope))) }
            assertThatIllegalArgumentException().isThrownBy { register(service("svc-ai-gateway", setOf(scope))) }
            assertThatIllegalArgumentException().isThrownBy {
                register(service("svc-auth-service", setOf("notification.email:send")).copy(userScopes = setOf(scope)))
            }
            assertThatIllegalArgumentException().isThrownBy {
                register(service("svc-ai-agent", AI_AGENT_SCOPES).copy(userScopes = setOf(scope)))
            }
            assertThatIllegalArgumentException().isThrownBy {
                register(service("svc-ai-gateway", AI_GATEWAY_SCOPES).copy(userScopes = setOf(scope)))
            }
        }
    }

    @Test
    fun `svc-ai-agent is registered only with its least-privilege service scopes`() {
        val registered = requireNotNull(register(service("svc-ai-agent", AI_AGENT_SCOPES)).findByClientId("svc-ai-agent"))
        assertThat(registered.scopes).containsExactlyInAnyOrderElementsOf(AI_AGENT_SCOPES)
        assertThat(registered.authorizationGrantTypes).containsExactly(AuthorizationGrantType.CLIENT_CREDENTIALS)
        assertThat(registered.redirectUris).isEmpty()

        val forbiddenScopes =
            setOf(
                "ai.task:read",
                "auth.account:register",
                "notification.email:send",
                "auth.account.contact:read",
                "user.ai-profile:read",
            )
        for (forbidden in forbiddenScopes) {
            assertThatIllegalArgumentException().isThrownBy {
                register(service("svc-ai-agent", AI_AGENT_SCOPES + forbidden))
            }
        }
        assertThatIllegalArgumentException().isThrownBy {
            register(service("svc-ai-agent", AI_AGENT_SCOPES).copy(redirectUri = URI.create("https://ai.example.test/callback")))
        }
        for (userScope in setOf("openid", "user.profile:read", "auth.session:manage")) {
            assertThatIllegalArgumentException().isThrownBy {
                register(service("svc-ai-agent", AI_AGENT_SCOPES).copy(userScopes = setOf(userScope)))
            }
        }
    }

    @Test
    fun `svc-ai-gateway is registered only with its least-privilege service scope`() {
        val registered = requireNotNull(register(service("svc-ai-gateway", AI_GATEWAY_SCOPES)).findByClientId("svc-ai-gateway"))
        assertThat(registered.scopes).containsExactlyInAnyOrderElementsOf(AI_GATEWAY_SCOPES)
        assertThat(registered.authorizationGrantTypes).containsExactly(AuthorizationGrantType.CLIENT_CREDENTIALS)
        assertThat(registered.redirectUris).isEmpty()

        for (forbidden in AI_AGENT_SCOPES + setOf("auth.account:register", "notification.email:send", "auth.account.contact:read")) {
            assertThatIllegalArgumentException().isThrownBy {
                register(service("svc-ai-gateway", AI_GATEWAY_SCOPES + forbidden))
            }
        }
        assertThatIllegalArgumentException().isThrownBy {
            register(service("svc-ai-gateway", AI_GATEWAY_SCOPES).copy(redirectUri = URI.create("https://gw.example.test/callback")))
        }
        for (userScope in setOf("openid", "user.profile:read", "auth.session:manage")) {
            assertThatIllegalArgumentException().isThrownBy {
                register(service("svc-ai-gateway", AI_GATEWAY_SCOPES).copy(userScopes = setOf(userScope)))
            }
        }
    }

    @Test
    fun `other clients cannot register AI service scopes`() {
        for (scope in AI_AGENT_SCOPES + AI_GATEWAY_SCOPES) {
            assertThatIllegalArgumentException().isThrownBy { register(bff(userScopes = setOf("openid", "user.profile:read", scope))) }
            assertThatIllegalArgumentException().isThrownBy { register(bff(serviceScopes = setOf(scope))) }
            assertThatIllegalArgumentException().isThrownBy { register(service("svc-auth-service", setOf(scope))) }
            assertThatIllegalArgumentException().isThrownBy { register(service("svc-notification-service", setOf(scope))) }
        }
    }

    @Test
    fun `internal relationship scope registration is limited to approved service clients`() {
        val scope = "social.relationship.internal:read"
        for (id in listOf("svc-content", "svc-activity", "svc-user", "svc-community")) {
            val registered = requireNotNull(register(service(id, setOf(scope))).findByClientId(id))
            assertThat(registered.scopes).containsExactly(scope)
            assertThat(registered.authorizationGrantTypes).containsExactly(AuthorizationGrantType.CLIENT_CREDENTIALS)
        }
        assertThatIllegalArgumentException().isThrownBy { register(bff(userScopes = setOf(scope))) }
        assertThatIllegalArgumentException().isThrownBy { register(bff(serviceScopes = setOf(scope))) }
        for (id in listOf("svc-auth-service", "svc-notification-service", "svc-ai-agent", "svc-ai-gateway", "svc-challenge", "project-b")) {
            assertThatIllegalArgumentException().isThrownBy { register(service(id, setOf(scope))) }
        }
    }

    @Test
    fun `svc-challenge is registered only with reward badge verify scope and client credentials`() {
        val registered = requireNotNull(register(service("svc-challenge", setOf(BADGE_VERIFY_SCOPE))).findByClientId("svc-challenge"))
        assertThat(registered.scopes).containsExactly(BADGE_VERIFY_SCOPE)
        assertThat(registered.authorizationGrantTypes).containsExactly(AuthorizationGrantType.CLIENT_CREDENTIALS)
        assertThat(registered.redirectUris).isEmpty()

        val forbiddenScopes =
            setOf(
                "reward.point:debit",
                "badge:manage",
                "badge.award:read",
                "challenge:manage",
                "social.relationship.internal:read",
                "auth.account:register",
                "notification.email:send",
                "auth.account.contact:read",
                "auth.ai-account:provision",
                "ai.task:read",
            )
        for (forbidden in forbiddenScopes) {
            assertThatIllegalArgumentException().isThrownBy {
                register(service("svc-challenge", setOf(BADGE_VERIFY_SCOPE, forbidden)))
            }
        }
        assertThatIllegalArgumentException().isThrownBy {
            register(
                service("svc-challenge", setOf(BADGE_VERIFY_SCOPE))
                    .copy(redirectUri = URI.create("https://challenge.example.test/callback")),
            )
        }
        for (userScope in setOf("openid", "user.profile:read", "badge.award:read", "challenge.participation:read", BADGE_VERIFY_SCOPE)) {
            assertThatIllegalArgumentException().isThrownBy {
                register(service("svc-challenge", setOf(BADGE_VERIFY_SCOPE)).copy(userScopes = setOf(userScope)))
            }
        }
    }

    @Test
    fun `other clients cannot register reward badge verify scope`() {
        assertThatIllegalArgumentException().isThrownBy {
            register(bff(userScopes = setOf("openid", "user.profile:read", BADGE_VERIFY_SCOPE)))
        }
        assertThatIllegalArgumentException().isThrownBy { register(bff(serviceScopes = setOf(BADGE_VERIFY_SCOPE))) }
        val otherClients =
            listOf(
                "svc-auth-service",
                "svc-notification-service",
                "svc-ai-agent",
                "svc-ai-gateway",
                "svc-content",
                "svc-activity",
                "svc-user",
                "svc-community",
                "project-b",
            )
        for (id in otherClients) {
            assertThatIllegalArgumentException().isThrownBy { register(service(id, setOf(BADGE_VERIFY_SCOPE))) }
        }
    }

    @Test
    fun `activity scopes require explicit BFF user scope configuration`() {
        val scopes = setOf("activity.record:read", "activity.record:write")
        val existing = requireNotNull(register(bff(serviceScopes = setOf("auth.account:register"))).findByClientId("web-bff"))
        assertThat(existing.scopes).containsExactlyInAnyOrder("openid", "user.profile:read", "auth.account:register")
        for (scope in scopes) {
            assertThatIllegalArgumentException().isThrownBy { register(bff(serviceScopes = setOf(scope))) }
            assertThatIllegalArgumentException().isThrownBy {
                register(bff(userScopes = setOf(scope)).copy(id = "project-b"))
            }
            assertThatIllegalArgumentException().isThrownBy { register(service("svc-activity", setOf(scope))) }
        }
    }

    @Test
    fun `info-desk user scopes are delegated only to web-bff for ai-agent-service`() {
        val registered = register(bff(userScopes = setOf("openid") + INFO_DESK_SCOPES)).findByClientId("web-bff")
        assertThat(requireNotNull(registered).scopes).containsAll(INFO_DESK_SCOPES)
        for (scope in INFO_DESK_SCOPES) {
            assertThat(OAuthConfiguration.userAudiences[scope]).isEqualTo("ai-agent-service")
        }

        val omitted = register(bff(userScopes = setOf("openid", "user.profile:read"))).findByClientId("web-bff")
        assertThat(requireNotNull(omitted).scopes).doesNotContainAnyElementsOf(INFO_DESK_SCOPES)

        for (scope in INFO_DESK_SCOPES) {
            assertThatIllegalArgumentException().isThrownBy { register(bff(serviceScopes = setOf(scope))) }
            assertThatIllegalArgumentException().isThrownBy {
                register(bff(userScopes = setOf("openid", scope)).copy(id = "project-b"))
            }
            for (clientId in ALL_SERVICE_CLIENTS) {
                assertThatIllegalArgumentException().isThrownBy { register(service(clientId, setOf(scope))) }
                assertThatIllegalArgumentException().isThrownBy {
                    register(service(clientId, emptySet()).copy(userScopes = setOf(scope)))
                }
            }
        }
    }

    @Test
    fun `public profile and privacy user scopes are delegated only to web-bff for user-service`() {
        val registered = register(bff(userScopes = setOf("openid") + USER_PRIVACY_AND_PUBLIC_SCOPES)).findByClientId("web-bff")
        assertThat(requireNotNull(registered).scopes).containsAll(USER_PRIVACY_AND_PUBLIC_SCOPES)
        for (scope in USER_PRIVACY_AND_PUBLIC_SCOPES) {
            assertThat(OAuthConfiguration.userAudiences[scope]).isEqualTo("user-service")
        }

        val omitted = register(bff(userScopes = setOf("openid", "user.profile:read"))).findByClientId("web-bff")
        assertThat(requireNotNull(omitted).scopes).doesNotContainAnyElementsOf(USER_PRIVACY_AND_PUBLIC_SCOPES)

        for (scope in USER_PRIVACY_AND_PUBLIC_SCOPES) {
            assertThatIllegalArgumentException().isThrownBy { register(bff(serviceScopes = setOf(scope))) }
            assertThatIllegalArgumentException().isThrownBy {
                register(bff(userScopes = setOf("openid", scope)).copy(id = "project-b"))
            }
            for (clientId in ALL_SERVICE_CLIENTS) {
                assertThatIllegalArgumentException().isThrownBy { register(service(clientId, setOf(scope))) }
                assertThatIllegalArgumentException().isThrownBy {
                    register(service(clientId, emptySet()).copy(userScopes = setOf(scope)))
                }
            }
        }
    }

    @Test
    fun `community space user scopes are delegated only to web-bff for community-service`() {
        val registered = register(bff(userScopes = setOf("openid") + COMMUNITY_USER_SCOPES)).findByClientId("web-bff")
        assertThat(requireNotNull(registered).scopes).containsExactlyInAnyOrderElementsOf(setOf("openid") + COMMUNITY_USER_SCOPES)
        val omitted = register(bff(userScopes = setOf("openid", "user.profile:read"))).findByClientId("web-bff")
        assertThat(requireNotNull(omitted).scopes).doesNotContainAnyElementsOf(COMMUNITY_USER_SCOPES)

        for (scope in COMMUNITY_USER_SCOPES) {
            assertThat(OAuthConfiguration.userAudiences[scope]).isEqualTo("community-service")
            assertThatIllegalArgumentException().isThrownBy {
                register(bff(userScopes = setOf("openid", scope)).copy(id = "project-b"))
            }
        }
        for (scope in COMMUNITY_USER_SCOPES + "community.space:admin") {
            assertThatIllegalArgumentException().isThrownBy { register(bff(serviceScopes = setOf(scope))) }
            for (clientId in ALL_SERVICE_CLIENTS) {
                assertThatIllegalArgumentException().isThrownBy { register(service(clientId, setOf(scope))) }
                assertThatIllegalArgumentException().isThrownBy {
                    register(service(clientId, emptySet()).copy(userScopes = setOf(scope)))
                }
            }
        }
    }

    @Test
    fun `community access check is defined for community-service but no client can register it`() {
        val scope = "community.access:check"
        assertThat(OAuthConfiguration.unassignedServiceScopes)
            .containsExactlyInAnyOrderEntriesOf(mapOf(scope to "community-service"))
        assertThat(OAuthConfiguration.userAudiences).doesNotContainKey(scope)
        assertThat(AdministratorScopes.audiences).doesNotContainKey(scope)

        assertThatIllegalArgumentException().isThrownBy { register(bff(userScopes = setOf("openid", "community.space:read", scope))) }
        assertThatIllegalArgumentException().isThrownBy { register(bff(serviceScopes = setOf("auth.account:register", scope))) }
        for (clientId in ALL_SERVICE_CLIENTS + "project-b") {
            assertThatIllegalArgumentException().isThrownBy { register(service(clientId, setOf(scope))) }
            assertThatIllegalArgumentException().isThrownBy {
                register(service(clientId, emptySet()).copy(userScopes = setOf(scope)))
            }
        }
        assertThatIllegalArgumentException().isThrownBy {
            register(service("svc-community", setOf("social.relationship.internal:read", scope)))
        }
    }

    @Test
    fun `unregistered Wave 2 and Wave 3 scopes cannot be registered for any client`() {
        val unregistered =
            setOf(
                "reward.point:debit",
                "asset.wallet:issue",
                "asset.wallet:debit",
                "asset.wallet:read",
                "community.membership:read",
                "community.opening:system",
                "ai.info-desk:admin",
            )
        for (scope in unregistered) {
            assertThatIllegalArgumentException().isThrownBy { register(bff(userScopes = setOf("openid", scope))) }
            assertThatIllegalArgumentException().isThrownBy { register(bff(serviceScopes = setOf(scope))) }
            for (clientId in ALL_SERVICE_CLIENTS) {
                assertThatIllegalArgumentException().isThrownBy { register(service(clientId, setOf(scope))) }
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

        /** Administrator scopes (D-B16 & D-V41-28), issued only to ADMIN users who completed MFA. */
        val ADMIN =
            setOf(
                "content.review:manage",
                "content.category:manage",
                "challenge:manage",
                "badge:manage",
                "ai.agent:admin",
                "ai.kill-switch:approve",
                "ai.kill-switch:release",
                "community.space:admin",
            )

        /** Defined in the E1 contract but awaiting a decision; social.group:* and social.membership:read stay held. */
        val HELD = setOf("social.group:read", "social.group:write", "social.membership:read")

        val AI_AGENT_SCOPES = setOf("auth.ai-account:provision", "ai.inference:invoke", "user.ai-profile:write")
        val AI_GATEWAY_SCOPES = setOf("ai.task:read")
        val INFO_DESK_SCOPES = setOf("ai.info-desk:read", "ai.info-desk.handoff:write")
        val USER_PRIVACY_AND_PUBLIC_SCOPES = setOf("user.profile.public:read", "user.privacy:read", "user.privacy:write")
        val COMMUNITY_USER_SCOPES = setOf("community.space:read", "community.space:write")
        val ALL_SERVICE_CLIENTS =
            listOf(
                "svc-auth-service",
                "svc-notification-service",
                "svc-ai-agent",
                "svc-ai-gateway",
                "svc-content",
                "svc-activity",
                "svc-user",
                "svc-community",
                "svc-challenge",
            )
        const val BADGE_VERIFY_SCOPE = "reward.badge:verify"
    }
}
