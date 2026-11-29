package com.example.chabi

import android.app.Application
import com.example.chabi.auth.AuthSession
import com.example.chabi.auth.ChabiApi
import com.example.chabi.auth.Configuration

/** Holds the app's only [AuthSession]; a second one could replay a refresh token. */
class ChabiApp : Application() {
    /** Fails with IllegalArgumentException when chabi.properties is missing or wrong. */
    val session: Result<AuthSession> by lazy {
        runCatching {
            val config = Configuration(
                url = BuildConfig.CHABI_URL,
                issuer = BuildConfig.CHABI_ISSUER,
                clientId = BuildConfig.CHABI_CLIENT_ID,
                redirectUri = BuildConfig.CHABI_REDIRECT_URI,
            )
            AuthSession(ChabiApi(config), KeystoreTokenStore(this))
        }
    }
}
