package com.example.chabi

import android.app.Application
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.chabi.auth.AuthSession
import com.example.chabi.auth.ChabiException
import com.example.chabi.auth.InvalidResponseException
import com.example.chabi.auth.Profile
import com.example.chabi.auth.SignedOutException
import java.io.IOException
import java.security.GeneralSecurityException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

enum class Screen { Loading, NotConfigured, SignedOut, SignedIn }

class AuthViewModel(app: Application) : AndroidViewModel(app) {
    var screen by mutableStateOf(Screen.Loading)
        private set
    var profile by mutableStateOf<Profile?>(null)
        private set
    var message by mutableStateOf<String?>(null)
        private set
    var busy by mutableStateOf(false)
        private set

    private val session = (app as ChabiApp).session

    init {
        session.onFailure {
            screen = Screen.NotConfigured
            message = it.message
        }
        perform {
            screen = Screen.SignedOut
            if (it.hasSession()) {
                screen = Screen.SignedIn
                profile = it.profile()
            }
        }
    }

    fun signIn(email: String, password: String) = perform { finishSignIn(it, email, password) }

    fun register(name: String, email: String, password: String) = perform {
        it.register(name, email, password)
        finishSignIn(it, email, password)
    }

    fun loadProfile() = perform { profile = it.profile() }

    fun signOut() = perform {
        try {
            it.signOut()
        } finally {
            profile = null
            screen = Screen.SignedOut
        }
    }

    fun clearMessage() {
        message = null
    }

    private suspend fun finishSignIn(session: AuthSession, email: String, password: String) {
        session.signIn(email, password)
        screen = Screen.SignedIn
        profile = session.profile()
    }

    private fun perform(action: suspend (AuthSession) -> Unit) {
        val session = session.getOrNull() ?: return
        if (busy) return
        busy = true
        message = null
        viewModelScope.launch {
            try {
                action(session)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (e is SignedOutException) {
                    profile = null
                    screen = Screen.SignedOut
                }
                message = describe(e)
            } finally {
                busy = false
            }
        }
    }

    /** Messages depend on stable error codes; server text is never shown. */
    private fun describe(e: Exception): String = when (e) {
        is ChabiException -> when (e.code) {
            "invalid_credentials" -> "Wrong email or password."
            "email_taken" -> "An account with this email already exists."
            "validation_failed" -> "Check the email address, and choose a longer, less common password."
            "account_locked" -> "Too many attempts. Try again later."
            "account_disabled" -> "This account is disabled."
            "email_not_verified" -> "Verify your email address, then sign in."
            "rate_limited" -> "Too many requests. Wait a moment and try again."
            else -> "Chabi refused the request (${e.code})."
        }
        is SignedOutException -> "Your session has ended. Sign in again."
        is InvalidResponseException -> "The sign-in response did not match. Check CHABI_ISSUER."
        is GeneralSecurityException -> "Could not use secure storage on this device."
        is IOException -> "Could not reach Chabi or save the session. Try again."
        else -> "Something went wrong. Try again."
    }
}
