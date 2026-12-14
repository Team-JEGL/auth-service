package com.github.teamjegl.auth.account

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.UUID

class AccountsTest {
    @Test
    fun `activation presents the digest and uses the current time`() {
        val now = Instant.parse("2026-11-29T00:00:00Z")
        var submittedDigest = ""
        val store =
            object : AccountStore {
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
                ): Boolean {
                    submittedDigest = digest
                    assertThat(at).isEqualTo(now)
                    return true
                }

                override fun provisionAiAccount(
                    id: UUID,
                    provisioningKey: String,
                    at: Instant,
                ): ProvisionedAiAccount = error("unexpected AI account provisioning")

                override fun findAiAccount(id: UUID): AiAccount? = error("unexpected AI account lookup")
            }
        val accounts =
            Accounts(store, { it }, Clock.fixed(now, ZoneOffset.UTC), 12, Duration.ofMinutes(10))

        assertThat(accounts.verify("token")).isTrue()
        assertThat(submittedDigest).matches("[0-9a-f]{64}").isNotEqualTo("token")
    }
}
