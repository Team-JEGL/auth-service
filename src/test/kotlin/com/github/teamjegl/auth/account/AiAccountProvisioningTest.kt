package com.github.teamjegl.auth.account

import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatIllegalArgumentException
import org.junit.jupiter.api.Test
import org.springframework.http.MediaType
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.UUID

class AiAccountProvisioningTest {
    private val fixedNow = Instant.parse("2026-12-14T04:00:00Z")

    @Test
    fun `account type capabilities distinguish human and AI agent accounts`() {
        assertThat(AccountType.HUMAN.allowsInteractiveLogin).isTrue()
        assertThat(AccountType.HUMAN.allowsPasswordReset).isTrue()
        assertThat(AccountType.HUMAN.allowsSocialLogin).isTrue()

        assertThat(AccountType.AI_AGENT.allowsInteractiveLogin).isFalse()
        assertThat(AccountType.AI_AGENT.allowsPasswordReset).isFalse()
        assertThat(AccountType.AI_AGENT.allowsSocialLogin).isFalse()
    }

    @Test
    fun `provisioning creates an active AI account with UUIDv7 and replays idempotently`() {
        val store = InMemoryAiAccountStore()
        val accounts = accounts(store)

        val first = accounts.provisionAiAccount("agent:team-jegl/planner_v1.0@prod-1")
        val second = accounts.provisionAiAccount("agent:team-jegl/planner_v1.0@prod-1")

        assertThat(first.created).isTrue()
        assertThat(first.account.id.version()).isEqualTo(7)
        assertThat(first.account.id.variant()).isEqualTo(2)
        assertThat(first.account.accountType).isEqualTo(AccountType.AI_AGENT)
        assertThat(first.account.provisioningKey).isEqualTo("agent:team-jegl/planner_v1.0@prod-1")
        assertThat(first.account.createdAt).isEqualTo(fixedNow)
        assertThat(first.account.activatedAt).isEqualTo(fixedNow)

        assertThat(second.created).isFalse()
        assertThat(second.account).isEqualTo(first.account)
        assertThat(accounts.findAiAccount(first.account.id)).isEqualTo(first.account)
        assertThat(accounts.findAiAccount(UUID.randomUUID())).isNull()
    }

    @Test
    fun `provisioning rejects invalid provisioning keys`() {
        val accounts = accounts(InMemoryAiAccountStore())

        assertThatIllegalArgumentException().isThrownBy { accounts.provisionAiAccount("") }
        assertThatIllegalArgumentException().isThrownBy { accounts.provisionAiAccount("   ") }
        assertThatIllegalArgumentException().isThrownBy { accounts.provisionAiAccount("agent with spaces") }
        assertThatIllegalArgumentException().isThrownBy { accounts.provisionAiAccount("agent\$invalid") }
        assertThatIllegalArgumentException().isThrownBy { accounts.provisionAiAccount("a".repeat(129)) }

        val maxLength = accounts.provisionAiAccount("a".repeat(128))
        assertThat(maxLength.created).isTrue()
    }

    @Test
    fun `HTTP provision returns 201 on creation and 200 on idempotent replay`() {
        val store = InMemoryAiAccountStore()
        val mockMvc = mockMvc(store)
        val body = """{"provisioningKey":"svc-ai-agent:runner-01"}"""

        val created =
            mockMvc
                .perform(
                    post("/api/v1/internal/ai-accounts")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body),
                ).andExpect(status().isCreated)
                .andExpect(jsonPath("$.accountType").value("AI_AGENT"))
                .andExpect(jsonPath("$.provisioningKey").value("svc-ai-agent:runner-01"))
                .andExpect(jsonPath("$.status").value("ACTIVE"))
                .andExpect(jsonPath("$.createdAt").value(fixedNow.toString()))
                .andExpect(jsonPath("$.activatedAt").value(fixedNow.toString()))
                .andReturn()

        val accountId = store.findByKey("svc-ai-agent:runner-01")!!.id.toString()
        assertThat(created.response.contentAsString).contains(accountId)

        mockMvc
            .perform(
                post("/api/v1/internal/ai-accounts")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(body),
            ).andExpect(status().isOk)
            .andExpect(jsonPath("$.accountId").value(accountId))
            .andExpect(jsonPath("$.accountType").value("AI_AGENT"))
            .andExpect(jsonPath("$.provisioningKey").value("svc-ai-agent:runner-01"))
            .andExpect(jsonPath("$.status").value("ACTIVE"))
    }

    @Test
    fun `HTTP lookup returns 200 for AI account, 404 when missing or human, and 400 for invalid UUID`() {
        val store = InMemoryAiAccountStore()
        val accounts = accounts(store)
        val mockMvc = MockMvcBuilders.standaloneSetup(AiAccountHttp(accounts)).build()
        val provisioned = accounts.provisionAiAccount("agent/lookup-01")
        val missingId = UUID.randomUUID()
        val traceId = "4bf92f3577b34da6a3ce929d0e0e4736"

        mockMvc
            .perform(get("/api/v1/internal/ai-accounts/${provisioned.account.id}"))
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.accountId").value(provisioned.account.id.toString()))
            .andExpect(jsonPath("$.accountType").value("AI_AGENT"))
            .andExpect(jsonPath("$.provisioningKey").value("agent/lookup-01"))
            .andExpect(jsonPath("$.status").value("ACTIVE"))
            .andExpect(jsonPath("$.createdAt").value(fixedNow.toString()))
            .andExpect(jsonPath("$.activatedAt").value(fixedNow.toString()))

        mockMvc
            .perform(
                get("/api/v1/internal/ai-accounts/$missingId")
                    .header("traceparent", "00-$traceId-00f067aa0ba902b7-01"),
            ).andExpect(status().isNotFound)
            .andExpect(jsonPath("$.type").value("urn:team-jegl:problem:auth-account-not-found"))
            .andExpect(jsonPath("$.instance").value("/api/v1/internal/ai-accounts/$missingId"))
            .andExpect(jsonPath("$.code").value("AUTH_ACCOUNT_NOT_FOUND"))
            .andExpect(jsonPath("$.traceId").value(traceId))

        mockMvc
            .perform(get("/api/v1/internal/ai-accounts/not-a-uuid"))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.type").value("urn:team-jegl:problem:validation-failed"))
            .andExpect(jsonPath("$.instance").value("/api/v1/internal/ai-accounts/not-a-uuid"))
            .andExpect(jsonPath("$.code").value("VALIDATION_FAILED"))
            .andExpect(jsonPath("$.traceId").isString)

        mockMvc
            .perform(get("/api/v1/internal/ai-accounts/1-2-3-4-5"))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.type").value("urn:team-jegl:problem:validation-failed"))
            .andExpect(jsonPath("$.code").value("VALIDATION_FAILED"))
    }

    @Test
    fun `HTTP provision maps validation and JSON errors to 400 VALIDATION_FAILED`() {
        val mockMvc = mockMvc(InMemoryAiAccountStore())
        val invalidPayloads =
            listOf(
                """{"provisioningKey":""}""",
                """{"provisioningKey":"   "}""",
                """{"provisioningKey":"bad key!"}""",
                """{"provisioningKey":"${"x".repeat(129)}"}""",
                """{}""",
                """{malformed""",
            )

        for (payload in invalidPayloads) {
            mockMvc
                .perform(
                    post("/api/v1/internal/ai-accounts")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload),
                ).andExpect(status().isBadRequest)
                .andExpect(jsonPath("$.type").value("urn:team-jegl:problem:validation-failed"))
                .andExpect(jsonPath("$.instance").value("/api/v1/internal/ai-accounts"))
                .andExpect(jsonPath("$.code").value("VALIDATION_FAILED"))
                .andExpect(jsonPath("$.traceId").isString)
        }
    }

    private fun accounts(store: AccountStore): Accounts =
        Accounts(store, { it }, Clock.fixed(fixedNow, ZoneOffset.UTC), 12, Duration.ofMinutes(10))

    private fun mockMvc(store: AccountStore): MockMvc = MockMvcBuilders.standaloneSetup(AiAccountHttp(accounts(store))).build()

    private class InMemoryAiAccountStore : AccountStore {
        private val byKey = linkedMapOf<String, AiAccount>()
        private val byId = linkedMapOf<UUID, AiAccount>()

        override fun register(
            id: UUID,
            email: String,
            passwordHash: String,
            token: String,
            expires: Instant,
        ) = error("unexpected registration")

        override fun activate(
            digest: String,
            at: Instant,
        ): Boolean = error("unexpected activation")

        override fun provisionAiAccount(
            id: UUID,
            provisioningKey: String,
            at: Instant,
        ): ProvisionedAiAccount {
            val existing = byKey[provisioningKey]
            if (existing != null) return ProvisionedAiAccount(existing, created = false)
            val created = AiAccount(id, AccountType.AI_AGENT, provisioningKey, at, at)
            byKey[provisioningKey] = created
            byId[id] = created
            return ProvisionedAiAccount(created, created = true)
        }

        override fun findAiAccount(id: UUID): AiAccount? = byId[id]

        fun findByKey(key: String): AiAccount? = byKey[key]
    }
}
