package com.example.chabi.auth

import java.util.concurrent.TimeUnit
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import okhttp3.FormBody
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody

/** The blocking calls [AuthSession] needs; an interface so tests can replace the network. */
interface AuthApi {
    fun register(name: String, email: String, password: String)
    fun signIn(email: String, password: String): Tokens
    fun refresh(refreshToken: String): Tokens
    fun profile(accessToken: String): Profile
    fun signOut(refreshToken: String)
}

class ChabiApi(private val config: Configuration) : AuthApi {
    private val http = OkHttpClient.Builder()
        // Resending a refresh request would replay a used token, which makes
        // Chabi revoke the session.
        .retryOnConnectionFailure(false)
        // Chabi never redirects. Following one could resend a password or a
        // token to another server.
        .followRedirects(false)
        .followSslRedirects(false)
        .callTimeout(15, TimeUnit.SECONDS)
        .build()

    override fun register(name: String, email: String, password: String) {
        val body = mutableMapOf("client_id" to config.clientId, "email" to email, "password" to password)
        if (name.isNotEmpty()) body["name"] = name
        send(json("/api/v1/auth/register", body))
    }

    /** The authorization code flow with PKCE, in two calls. */
    override fun signIn(email: String, password: String): Tokens {
        val pkce = Pkce()
        val state = randomString()
        val answer = send(
            json(
                "/api/v1/oauth/authorize",
                mapOf(
                    "client_id" to config.clientId,
                    "redirect_uri" to config.redirectUri,
                    "response_type" to "code",
                    "state" to state,
                    "code_challenge" to pkce.challenge,
                    "code_challenge_method" to "S256",
                    "email" to email,
                    "password" to password,
                ),
            ),
        )
        val code = parse(answer) {
            val data = it.getValue("data").jsonObject
            // state ties the answer to this request; iss (RFC 9207) names the server.
            if (data.text("state") != state || data.text("iss") != config.issuer) {
                throw InvalidResponseException("the answer did not match; check CHABI_ISSUER")
            }
            data.text("code")
        }
        return token(
            "grant_type" to "authorization_code",
            "code" to code,
            "redirect_uri" to config.redirectUri,
            "code_verifier" to pkce.verifier,
        )
    }

    override fun refresh(refreshToken: String): Tokens =
        token("grant_type" to "refresh_token", "refresh_token" to refreshToken)

    override fun profile(accessToken: String): Profile {
        val request = request("/api/v1/users/me").header("Authorization", "Bearer $accessToken").build()
        return parse(send(request)) {
            val data = it.getValue("data").jsonObject
            Profile(
                id = data.text("id"),
                email = data.text("email"),
                name = (data["name"] as? JsonPrimitive)?.contentOrNull,
                roles = data.list("roles"),
                permissions = data.list("permissions"),
            )
        }
    }

    override fun signOut(refreshToken: String) {
        send(json("/api/v1/auth/logout", mapOf("client_id" to config.clientId, "refresh_token" to refreshToken)))
    }

    private fun request(path: String) =
        Request.Builder().url(config.url.newBuilder().addPathSegments(path.removePrefix("/")).build())

    private fun json(path: String, body: Map<String, String>): Request {
        val text = JsonObject(body.mapValues { JsonPrimitive(it.value) }).toString()
        return request(path).post(text.toRequestBody("application/json".toMediaType())).build()
    }

    /** The token endpoint speaks standard OAuth 2.0: a form in, plain JSON out. */
    private fun token(vararg fields: Pair<String, String>): Tokens {
        val form = FormBody.Builder().add("client_id", config.clientId)
        fields.forEach { (name, value) -> form.add(name, value) }
        return parse(send(request("/api/v1/oauth/token").post(form.build()).build())) {
            Tokens(
                accessToken = it.text("access_token"),
                refreshToken = it.text("refresh_token"),
                expiresAtMillis = System.currentTimeMillis() + it.getValue("expires_in").jsonPrimitive.long * 1000,
            )
        }
    }

    private fun send(request: Request): String = http.newCall(request).execute().use { response ->
        val body = response.body.string()
        if (!response.isSuccessful) throw ChabiException(response.code, errorCode(body))
        body
    }

    private fun <T> parse(body: String, read: (JsonObject) -> T): T = try {
        read(Json.parseToJsonElement(body).jsonObject)
    } catch (_: IllegalArgumentException) { // includes SerializationException
        // The parser's own message can quote the response, which may hold tokens.
        throw InvalidResponseException("unexpected response")
    } catch (_: NoSuchElementException) {
        throw InvalidResponseException("unexpected response")
    }
}

private fun JsonObject.text(key: String): String {
    val value = getValue(key).jsonPrimitive
    require(value.isString) { "not a string" }
    return value.content
}

private fun JsonObject.list(key: String): List<String> =
    (this[key] as? JsonArray).orEmpty().map { it.jsonPrimitive.content }

/** Chabi's API answers {"error": {"code": …}}; the token endpoint {"error": "…"}. */
internal fun errorCode(body: String): String {
    val error = try {
        (Json.parseToJsonElement(body) as? JsonObject)?.get("error")
    } catch (_: IllegalArgumentException) {
        null
    }
    val code = if (error is JsonObject) error["code"] else error
    return (code as? JsonPrimitive)?.contentOrNull ?: "unexpected_response"
}
