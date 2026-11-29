package com.example.chabi.auth

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** Blocking storage for the refresh token. Access tokens stay in memory. */
interface RefreshTokenStore {
    fun load(): String?
    fun save(token: String)
    fun clear()
}

/**
 * Owns the tokens. Chabi's refresh tokens work once, and using one twice
 * revokes the whole session, so there must be exactly one [AuthSession] in the
 * app. The lock stops two refreshes from running at the same time.
 */
class AuthSession(
    private val api: AuthApi,
    private val store: RefreshTokenStore,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    private val lock = Mutex()
    private var tokens: Tokens? = null

    suspend fun register(name: String, email: String, password: String) =
        withContext(io) { api.register(name, email, password) }

    suspend fun signIn(email: String, password: String) = exclusive { keep(api.signIn(email, password)) }

    /** Whether there is a session to resume after the app was restarted. */
    suspend fun hasSession(): Boolean = exclusive { tokens != null || store.load() != null }

    suspend fun profile(): Profile {
        val token = exclusive { accessToken() }
        return try {
            withContext(io) { api.profile(token) }
        } catch (e: ChabiException) {
            if (e.status != 401) throw e
            // Refused before its expiry, for example after a key change. Try once more.
            val fresh = exclusive { accessToken(rejected = token) }
            withContext(io) { api.profile(fresh) }
        }
    }

    /**
     * Signs out on this device even when Chabi cannot be reached. In that case
     * the exception is thrown after the local tokens are gone.
     */
    suspend fun signOut() {
        // The lock lets a running refresh finish: its new token is the one to revoke.
        exclusive {
            val refreshToken = tokens?.refreshToken ?: store.load()
            tokens = null
            store.clear()
            if (refreshToken != null) api.signOut(refreshToken)
        }
    }

    /**
     * Not cancellable: if leaving a screen cancelled a refresh halfway, the
     * new refresh token would be lost and the old one already used.
     */
    private suspend fun <T> exclusive(block: () -> T): T =
        withContext(NonCancellable + io) { lock.withLock { block() } }

    /** A valid access token, refreshed if it expires within 30 seconds or was just rejected. */
    private fun accessToken(rejected: String? = null): String {
        tokens?.let {
            if (it.accessToken != rejected && it.expiresAtMillis - System.currentTimeMillis() > 30_000) {
                return it.accessToken
            }
        }
        val current = tokens?.refreshToken ?: store.load() ?: throw SignedOutException()
        val fresh = try {
            api.refresh(current)
        } catch (e: ChabiException) {
            // Any other error (such as no network) keeps the session.
            if (e.code != "invalid_grant") throw e
            // Expired, revoked or already used: the user has to sign in again.
            tokens = null
            store.clear()
            throw SignedOutException()
        }
        keep(fresh)
        return fresh.accessToken
    }

    private fun keep(fresh: Tokens) {
        // Memory first: if storage fails, this run still has the new token.
        tokens = fresh
        try {
            store.save(fresh.refreshToken)
        } catch (e: Exception) {
            // Never leave a used token behind; replaying it would look like theft.
            runCatching { store.clear() }
            throw e
        }
    }
}
