package com.github.teamjegl.auth.account

import org.springframework.web.client.RestClient
import org.springframework.web.client.RestClientException
import java.net.URLEncoder

/*
 * Helpers for calls whose requests and responses carry secrets (client assertions, access tokens, verification links).
 *
 * Request bodies are written as pre-serialized bytes through a streaming body, which bypasses the message converters
 * and therefore DefaultRestClient's DEBUG "Writing [...]" body logging regardless of logger configuration.
 * Responses are consumed through exchange(), which skips the default status handlers: those copy response bodies
 * into exception messages and keep response headers on the exception.
 */

/** Sends [bytes] as the request body without passing it through message converters or their logging. */
internal fun RestClient.RequestBodySpec.opaqueBody(bytes: ByteArray): RestClient.RequestBodySpec = body { it.write(bytes) }

internal fun formBody(fields: Map<String, String>): ByteArray =
    fields.entries
        .joinToString("&") { (name, value) -> "${encode(name)}=${encode(value)}" }
        .toByteArray(Charsets.UTF_8)

private fun encode(value: String) = URLEncoder.encode(value, Charsets.UTF_8)

/**
 * Notification did not accept the mail. Carries only the HTTP status: never response headers, bodies or a cause,
 * so nothing Notification or a proxy returns can reach logs through this exception.
 */
class NotificationDeliveryException(
    val status: Int,
) : RestClientException("Notification did not accept the verification email: status $status") {
    val unauthorized get() = status == UNAUTHORIZED

    private companion object {
        const val UNAUTHORIZED = 401
    }
}
