package com.github.teamjegl.auth.account

import java.security.SecureRandom
import java.util.Base64
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class VerificationCipher(
    encodedKey: String,
) {
    private val key =
        Base64.getDecoder().decode(encodedKey).let {
            require(it.size == KEY_BYTES) { "Verification outbox requires a 256-bit AES key" }
            SecretKeySpec(it, "AES")
        }
    private val random = SecureRandom()

    fun encrypt(
        id: UUID,
        token: String,
    ): ByteArray {
        val nonce = ByteArray(NONCE_BYTES).also(random::nextBytes)
        return nonce + cipher(Cipher.ENCRYPT_MODE, id, nonce).doFinal(token.toByteArray())
    }

    fun decrypt(
        id: UUID,
        encrypted: ByteArray,
    ): String {
        val nonce = encrypted.copyOfRange(0, NONCE_BYTES)
        return cipher(Cipher.DECRYPT_MODE, id, nonce)
            .doFinal(encrypted, NONCE_BYTES, encrypted.size - NONCE_BYTES)
            .decodeToString()
    }

    private fun cipher(
        mode: Int,
        id: UUID,
        nonce: ByteArray,
    ): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, key, GCMParameterSpec(TAG_BITS, nonce))
            updateAAD(id.toString().toByteArray())
        }

    private companion object {
        const val KEY_BYTES = 32
        const val NONCE_BYTES = 12
        const val TAG_BITS = 128
    }
}
