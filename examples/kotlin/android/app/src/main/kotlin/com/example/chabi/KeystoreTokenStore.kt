package com.example.chabi

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import com.example.chabi.auth.RefreshTokenStore
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Stores the refresh token encrypted with AES-256-GCM. The key is created in
 * the Android Keystore and cannot be exported from it, so the stored value is
 * useless on any other device.
 */
class KeystoreTokenStore(context: Context) : RefreshTokenStore {
    private val prefs = context.getSharedPreferences("chabi-session", Context.MODE_PRIVATE)

    override fun load(): String? {
        val stored = prefs.getString(ENTRY, null) ?: return null
        return try {
            val bytes = Base64.decode(stored, Base64.NO_WRAP)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(TAG_BITS, bytes, 0, IV_BYTES))
            String(cipher.doFinal(bytes, IV_BYTES, bytes.size - IV_BYTES), Charsets.UTF_8)
        } catch (_: GeneralSecurityException) {
            unreadable()
        } catch (_: IllegalArgumentException) {
            unreadable()
        }
    }

    override fun save(token: String) {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key()) // the Keystore picks a new random IV each time
        val bytes = cipher.iv + cipher.doFinal(token.toByteArray(Charsets.UTF_8))
        // commit(), not apply(): the old token is already used, so the new one
        // must be on disk before anything else happens.
        val saved = prefs.edit().putString(ENTRY, Base64.encodeToString(bytes, Base64.NO_WRAP)).commit()
        if (!saved) throw IOException("could not store the session")
    }

    override fun clear() {
        if (!prefs.edit().remove(ENTRY).commit()) throw IOException("could not clear the session")
    }

    /** The key is gone or the value is damaged: the user has to sign in again. */
    private fun unreadable(): String? {
        clear()
        return null
    }

    private fun key(): SecretKey {
        val keyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }
        (keyStore.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER).run {
            init(spec)
            generateKey()
        }
    }

    private companion object {
        const val PROVIDER = "AndroidKeyStore"
        const val KEY_ALIAS = "chabi-refresh-token"
        const val ENTRY = "refresh-token"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_BYTES = 12
        const val TAG_BITS = 128
    }
}
