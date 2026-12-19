package de.localdns.app.data

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

data class ServerConfig(
    val serverUrl: String = "",
    val username: String = "admin",
    val password: String = "",
    val trustSelfSigned: Boolean = true,
    val dohUrl: String = ""
) {
    val isConfigured: Boolean
        get() = serverUrl.isNotBlank()
}

class ConfigStore(context: Context) {
    private val prefs: SharedPreferences = createEncryptedPrefs(context.applicationContext)

    fun load(): ServerConfig {
        return ServerConfig(
            serverUrl = prefs.getString(KEY_SERVER_URL, "")?.trim().orEmpty(),
            username = prefs.getString(KEY_USERNAME, "admin")?.trim().orEmpty().ifBlank { "admin" },
            password = prefs.getString(KEY_PASSWORD, "").orEmpty(),
            trustSelfSigned = prefs.getBoolean(KEY_TRUST_SELF_SIGNED, true),
            dohUrl = prefs.getString(KEY_DOH_URL, "")?.trim().orEmpty()
        )
    }

    fun save(cfg: ServerConfig) {
        prefs.edit()
            .putString(KEY_SERVER_URL, cfg.serverUrl.trim().trimEnd('/'))
            .putString(KEY_USERNAME, cfg.username.trim().ifBlank { "admin" })
            .putString(KEY_PASSWORD, cfg.password)
            .putBoolean(KEY_TRUST_SELF_SIGNED, cfg.trustSelfSigned)
            .putString(KEY_DOH_URL, cfg.dohUrl.trim())
            .apply()
    }

    companion object {
        private const val FILE_NAME = "localdns_secure_prefs"
        private const val KEY_SERVER_URL = "server_url"
        private const val KEY_USERNAME = "username"
        private const val KEY_PASSWORD = "password"
        private const val KEY_TRUST_SELF_SIGNED = "trust_self_signed"
        private const val KEY_DOH_URL = "doh_url"

        private fun createEncryptedPrefs(context: Context): SharedPreferences {
            return try {
                val masterKey = MasterKey.Builder(context)
                    .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                    .build()
                EncryptedSharedPreferences.create(
                    context,
                    FILE_NAME,
                    masterKey,
                    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
                )
            } catch (_: Exception) {
                // Fallback on devices with broken Keystore hardware implementation
                context.getSharedPreferences(FILE_NAME + "_fallback", Context.MODE_PRIVATE)
            }
        }
    }
}
