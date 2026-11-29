package com.example.chabi.auth

import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull

/**
 * There is deliberately no client secret: anything shipped in an app can be
 * extracted from it. Plain HTTP is accepted only for this machine and for
 * 10.0.2.2, the Android emulator's name for the machine it runs on.
 */
class Configuration(url: String, val issuer: String, val clientId: String, val redirectUri: String) {
    val url: HttpUrl

    init {
        val parsed = url.toHttpUrlOrNull()
        require(
            parsed != null && parsed.username.isEmpty() && parsed.password.isEmpty() &&
                (parsed.isHttps || parsed.host in setOf("localhost", "127.0.0.1", "10.0.2.2")),
        ) { "CHABI_URL must use https (http is allowed for localhost and the emulator)" }
        require(clientId.isNotEmpty()) { "CHABI_CLIENT_ID is not set" }
        this.url = parsed
    }
}

/** Not a data class: its generated toString() would print the tokens. */
class Tokens(val accessToken: String, val refreshToken: String, val expiresAtMillis: Long)

data class Profile(
    val id: String,
    val email: String,
    val name: String?,
    val roles: List<String>,
    val permissions: List<String>,
)

/** An error answered by Chabi. [code] is stable; show messages based on it. */
class ChabiException(val status: Int, val code: String) : Exception("Chabi answered $status $code")

class SignedOutException : Exception("the session has ended")

/** The answer was malformed, or did not belong to this sign-in. */
class InvalidResponseException(message: String) : Exception(message)
