package com.example.chabi.auth

import java.io.IOException
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable

private class MemoryStore(@Volatile var token: String? = null) : RefreshTokenStore {
    override fun load() = token
    override fun save(token: String) { this.token = token }
    override fun clear() { token = null }
}

private class FakeApi(
    val refreshError: Exception? = null,
    val signOutError: Exception? = null,
    val rejected: Set<String> = emptySet(),
) : AuthApi {
    val refreshes = CopyOnWriteArrayList<String>()
    val signedOut = CopyOnWriteArrayList<String>()
    val refreshStarted = CountDownLatch(1)

    private fun tokens(n: Int) = Tokens("access-$n", "refresh-$n", System.currentTimeMillis() + 900_000)

    override fun register(name: String, email: String, password: String) = Unit
    override fun signIn(email: String, password: String) = tokens(0)
    override fun refresh(refreshToken: String): Tokens {
        refreshes += refreshToken
        refreshStarted.countDown()
        Thread.sleep(50)
        refreshError?.let { throw it }
        return tokens(refreshes.size)
    }
    override fun profile(accessToken: String): Profile {
        if (accessToken in rejected) throw ChabiException(401, "invalid_token")
        return Profile(accessToken, "ada@example.com", null, emptyList(), emptyList())
    }
    override fun signOut(refreshToken: String) {
        signedOut += refreshToken
        signOutError?.let { throw it }
    }
}

class ProtocolTest {
    @Test fun `challenge matches RFC 7636`() = assertEquals(
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        Pkce("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk").challenge,
    )

    @Test fun `every sign-in gets a new verifier`() {
        assertEquals(43, Pkce().verifier.length)
        assertNotEquals(Pkce().verifier, Pkce().verifier)
    }

    @Test fun `both error shapes are read`() {
        assertEquals("account_locked", errorCode("""{"error":{"code":"account_locked"}}"""))
        assertEquals("invalid_grant", errorCode("""{"error":"invalid_grant"}"""))
        for (body in listOf("<html>", "", "[]", "{}")) assertEquals("unexpected_response", errorCode(body))
    }

    @Test fun `only https and local servers are accepted`() {
        fun config(url: String) = Configuration(url, "x", "x", "x")
        val refused = listOf(
            "http://id.example.com", "http://localhost.example.com", "http://127.0.0.1@evil.test", "ftp://localhost", "",
        )
        for (url in refused) assertFailsWith<IllegalArgumentException>(url) { config(url) }
        for (url in listOf("https://id.example.com", "http://localhost:8080", "http://10.0.2.2:8080")) config(url)
    }
}

class AuthSessionTest {
    @Test fun `concurrent callers share one refresh`() = runBlocking<Unit> {
        val api = FakeApi()
        val store = MemoryStore("stored")
        val session = AuthSession(api, store)
        val ids = List(10) { async(Dispatchers.Default) { session.profile().id } }.awaitAll().toSet()
        assertEquals(setOf("access-1"), ids)
        assertEquals(listOf("stored"), api.refreshes.toList())
        assertEquals("refresh-1", store.token)
    }

    @Test fun `a cancelled caller does not lose the new refresh token`() = runBlocking<Unit> {
        val api = FakeApi()
        val store = MemoryStore("stored")
        val session = AuthSession(api, store)
        val screen = launch(Dispatchers.Default) { session.profile() }
        api.refreshStarted.await()
        screen.cancelAndJoin()
        assertEquals("refresh-1", store.token)
        assertEquals("access-1", session.profile().id)
        assertEquals(listOf("stored"), api.refreshes.toList())
    }

    @Test fun `a rejected access token is refreshed once`() = runBlocking<Unit> {
        val api = FakeApi(rejected = setOf("access-0"))
        val session = AuthSession(api, MemoryStore())
        session.signIn("", "")
        assertEquals("access-1", session.profile().id)
        assertEquals(listOf("refresh-0"), api.refreshes.toList())
    }

    @Test fun `invalid_grant ends the session`() = runBlocking<Unit> {
        val store = MemoryStore("stored")
        val session = AuthSession(FakeApi(refreshError = ChabiException(400, "invalid_grant")), store)
        assertFailsWith<SignedOutException> { session.profile() }
        assertNull(store.token)
    }

    @Test fun `a network failure keeps the session`() = runBlocking<Unit> {
        val store = MemoryStore("stored")
        val session = AuthSession(FakeApi(refreshError = IOException("offline")), store)
        assertFailsWith<IOException> { session.profile() }
        assertEquals("stored", store.token)
    }

    @Test fun `sign-out clears the device even offline`() = runBlocking<Unit> {
        val store = MemoryStore("stored")
        val session = AuthSession(FakeApi(signOutError = IOException("offline")), store)
        assertFailsWith<IOException> { session.signOut() }
        assertNull(store.token)
        assertFailsWith<SignedOutException> { session.profile() }
    }

    @Test fun `sign-out during a refresh revokes the new token`() = runBlocking<Unit> {
        val api = FakeApi()
        val store = MemoryStore("stored")
        val session = AuthSession(api, store)
        val profile = async(Dispatchers.Default) { runCatching { session.profile() } }
        api.refreshStarted.await()
        session.signOut()
        profile.await()
        assertEquals(listOf("refresh-1"), api.signedOut.toList())
        assertNull(store.token)
    }
}

/**
 * Runs against a real Chabi prepared by examples/setup.sh:
 * set -a; . examples/.env; set +a; CHABI_LIVE_TEST=1 ./gradlew -p chabi-auth test
 */
@EnabledIfEnvironmentVariable(named = "CHABI_LIVE_TEST", matches = "1")
class LiveTest {
    @Test fun `sign up, sign in, refresh and sign out`() {
        val env = System.getenv()
        val api = ChabiApi(
            Configuration(
                env.getValue("CHABI_URL"), env.getValue("CHABI_ISSUER"),
                env.getValue("CHABI_PKCE_CLIENT_ID"), env.getValue("CHABI_PKCE_REDIRECT_URI"),
            ),
        )
        val email = "android-${UUID.randomUUID()}@example.com"
        val password = randomString()
        api.register("Ada", email, password)

        val wrong = assertFailsWith<ChabiException> { api.signIn(email, "wrong $password") }
        assertEquals(401 to "invalid_credentials", wrong.status to wrong.code)

        val first = api.signIn(email, password)
        val profile = api.profile(first.accessToken)
        assertEquals(email to "Ada", profile.email to profile.name)

        val second = api.refresh(first.refreshToken)
        assertNotEquals(first.refreshToken, second.refreshToken)
        api.signOut(second.refreshToken)
        val ended = assertFailsWith<ChabiException> { api.refresh(second.refreshToken) }
        assertEquals(400 to "invalid_grant", ended.status to ended.code)
    }
}
