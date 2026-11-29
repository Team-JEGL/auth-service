package com.github.teamjegl.auth.account

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class TotpTest {
    @Test
    @Suppress("MagicNumber")
    fun `matches RFC 6238 SHA1 vector reduced to six digits only once`() {
        val secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        assertThat(Totp.match(secret, "287082", 59, null, 0)).isEqualTo(1L)
        assertThat(Totp.match(secret, "287082", 60, null, 1)).isEqualTo(1L)
        assertThat(Totp.match(secret, "287082", 60, 1L, 1)).isNull()
        assertThat(Totp.match(secret, "287082", 60, null, 0)).isNull()
        assertThat(Totp.match(secret, "287082", 30, 2L, 1)).isNull()
    }
}
