package com.github.teamjegl.auth.account

import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

internal object Totp {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    private const val KEY_BYTES = 20
    private const val RECOVERY_BYTES = 16
    private const val STEP_SECONDS = 30
    private const val MODULUS = 1_000_000
    private const val DIGITS = 6
    private const val GROUP_BITS = 5
    private const val OFFSET_MASK = 15
    private val random = SecureRandom()

    fun secret(): String =
        random
            .generateSeed(KEY_BYTES)
            .asBits()
            .chunked(GROUP_BITS)
            .map {
                ALPHABET[it.toInt(2)]
            }.joinToString("")

    fun recoveryCode(): String = Base64.getUrlEncoder().withoutPadding().encodeToString(random.generateSeed(RECOVERY_BYTES))

    fun match(
        secret: String,
        code: String,
        epochSeconds: Long,
        lastStep: Long?,
        pastSteps: Int,
    ): Long? {
        if (code.length != DIGITS || code.any { it !in '0'..'9' }) return null
        val key =
            secret
                .map { ALPHABET.indexOf(it).toString(2).padStart(GROUP_BITS, '0') }
                .joinToString("")
                .chunked(Byte.SIZE_BITS)
                .map { it.toInt(2).toByte() }
                .toByteArray()
        val mac = Mac.getInstance("HmacSHA1").apply { init(SecretKeySpec(key, algorithm)) }
        val step = epochSeconds / STEP_SECONDS
        return (step downTo maxOf(0, step - pastSteps)).firstOrNull {
            (lastStep == null || it > lastStep) && MessageDigest.isEqual(code.toByteArray(), codeAt(mac, it).toByteArray())
        }
    }

    private fun codeAt(
        mac: Mac,
        step: Long,
    ): String {
        val hash = mac.doFinal(ByteBuffer.allocate(Long.SIZE_BYTES).putLong(step).array())
        val offset = hash.last().toInt() and OFFSET_MASK
        val value = ByteBuffer.wrap(hash, offset, Int.SIZE_BYTES).int and Int.MAX_VALUE
        return (value % MODULUS).toString().padStart(DIGITS, '0')
    }

    private fun ByteArray.asBits(): String = joinToString("") { it.toUByte().toString(2).padStart(Byte.SIZE_BITS, '0') }
}
