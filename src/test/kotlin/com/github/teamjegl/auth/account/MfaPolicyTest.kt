package com.github.teamjegl.auth.account

import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatIllegalArgumentException
import org.junit.jupiter.api.Test
import java.time.Duration

class MfaPolicyTest {
    @Test
    fun `default cooldown escalates and hard locked recovery failures always wait`() {
        val policy = MfaPolicy()
        assertThat(policy.cooldownAfterFailure(3, MfaAction.VERIFY)).isEqualTo(Duration.ofMinutes(1))
        assertThat(policy.cooldownAfterFailure(6, MfaAction.VERIFY)).isEqualTo(Duration.ofMinutes(2))
        assertThat(policy.cooldownAfterFailure(9, MfaAction.VERIFY)).isEqualTo(Duration.ofMinutes(4))
        assertThat(policy.cooldownAfterFailure(10, MfaAction.VERIFY)).isNull()
        assertThat(policy.cooldownAfterFailure(11, MfaAction.RECOVER)).isEqualTo(Duration.ofMinutes(8))
        assertThat(policy.cooldownAfterFailure(Int.MAX_VALUE, MfaAction.RECOVER)).isEqualTo(Duration.ofMinutes(8))
    }

    @Test
    fun `policy rejects weaker parameters and excessive backoff`() {
        assertThatIllegalArgumentException().isThrownBy { MfaPolicy(maximumFailures = 4) }
        assertThatIllegalArgumentException().isThrownBy { MfaPolicy(hardLockFailures = 11) }
        assertThatIllegalArgumentException().isThrownBy { MfaPolicy(lockDuration = Duration.ofSeconds(59)) }
        assertThatIllegalArgumentException().isThrownBy { MfaPolicy(backoffMultiplier = 1) }
        assertThatIllegalArgumentException().isThrownBy {
            MfaPolicy(maximumFailures = 1, lockDuration = Duration.ofHours(1))
        }
    }
}
