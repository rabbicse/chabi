package com.example.chabi.auth

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/**
 * A one-time secret for a single sign-in (RFC 7636). Only its SHA-256, the
 * challenge, is sent with the credentials; the verifier redeems the code.
 */
internal class Pkce(val verifier: String = randomString()) {
    val challenge: String = base64Url(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray()))
}

/** 32 bytes from a secure generator, base64url-encoded (43 characters). */
internal fun randomString(): String = base64Url(ByteArray(32).also { SecureRandom().nextBytes(it) })

private fun base64Url(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
