package de.localdns.app.data

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

data class ServerConfig(
    val serverUrl: String = "",
    val username: String = "admin",
    val password: String = "",
    val trustSelfSigned: Boolean = true,
    val dohUrl: String = "",
    val splitTunnelPackages: String = "",
    val homeWifiAutoPause: Boolean = false
) {
    val isConfigured: Boolean
        get() = serverUrl.isNotBlank()
}

data class ServerProfile(
    val id: String,
    val name: String,
    val config: ServerConfig
)

class ConfigStore(context: Context) {
    private val prefs: SharedPreferences = createEncryptedPrefs(context.applicationContext)

    fun load(): ServerConfig {
        val profiles = loadProfiles()
        val activeId = prefs.getString(KEY_ACTIVE_PROFILE_ID, "").orEmpty()
        val active = profiles.firstOrNull { it.id == activeId } ?: profiles.firstOrNull()
        if (active != null) return active.config
        return loadLegacySingle()
    }

    fun save(cfg: ServerConfig) {
        val clean = normalizeConfig(cfg)
        saveLegacySingle(clean)

        val profiles = loadProfiles().toMutableList()
        val activeId = activeProfileId()
        val idx = profiles.indexOfFirst { it.id == activeId }
        if (idx >= 0) {
            profiles[idx] = profiles[idx].copy(config = clean)
            persistProfiles(profiles, activeId)
        } else {
            val newId = if (activeId.isNotBlank()) activeId else UUID.randomUUID().toString()
            val name = profiles.firstOrNull()?.name ?: "Standard"
            profiles.add(ServerProfile(id = newId, name = name, config = clean))
            persistProfiles(profiles, newId)
        }
    }

    fun loadProfiles(): List<ServerProfile> {
        val raw = prefs.getString(KEY_PROFILES_JSON, "").orEmpty()
        if (raw.isNotBlank()) {
            val parsed = parseProfiles(raw)
            if (parsed.isNotEmpty()) return parsed
        }
        val legacy = loadLegacySingle()
        if (legacy.isConfigured) {
            val migrated = listOf(ServerProfile(id = DEFAULT_PROFILE_ID, name = "Standard", config = legacy))
            persistProfiles(migrated, DEFAULT_PROFILE_ID)
            return migrated
        }
        return emptyList()
    }

    fun activeProfileId(): String {
        val cur = prefs.getString(KEY_ACTIVE_PROFILE_ID, "").orEmpty()
        val profiles = loadProfiles()
        if (cur.isNotBlank() && profiles.any { it.id == cur }) return cur
        return profiles.firstOrNull()?.id ?: ""
    }

    fun selectProfile(id: String): ServerConfig {
        val profiles = loadProfiles()
        val target = profiles.firstOrNull { it.id == id } ?: return load()
        prefs.edit().putString(KEY_ACTIVE_PROFILE_ID, target.id).apply()
        saveLegacySingle(target.config)
        return target.config
    }

    fun upsertProfile(profile: ServerProfile): List<ServerProfile> {
        val cleanCfg = normalizeConfig(profile.config)
        val cleanId = profile.id.trim().ifBlank { UUID.randomUUID().toString() }
        val cleanName = profile.name.trim().ifBlank { cleanCfg.serverUrl.ifBlank { "Server" } }
        val cleanProfile = ServerProfile(id = cleanId, name = cleanName, config = cleanCfg)

        val profiles = loadProfiles().toMutableList()
        val idx = profiles.indexOfFirst { it.id == cleanId }
        if (idx >= 0) {
            profiles[idx] = cleanProfile
        } else {
            profiles.add(cleanProfile)
        }
        persistProfiles(profiles, cleanId)
        saveLegacySingle(cleanCfg)
        return profiles
    }

    fun deleteProfile(id: String): List<ServerProfile> {
        val profiles = loadProfiles().toMutableList()
        if (profiles.size <= 1) return profiles
        profiles.removeAll { it.id == id }
        val curActive = prefs.getString(KEY_ACTIVE_PROFILE_ID, "").orEmpty()
        val nextActive = if (profiles.any { it.id == curActive }) curActive else profiles.first().id
        persistProfiles(profiles, nextActive)
        profiles.firstOrNull { it.id == nextActive }?.let { saveLegacySingle(it.config) }
        return profiles
    }

    private fun normalizeConfig(cfg: ServerConfig): ServerConfig {
        return cfg.copy(
            serverUrl = cfg.serverUrl.trim().trimEnd('/'),
            username = cfg.username.trim().ifBlank { "admin" },
            dohUrl = cfg.dohUrl.trim(),
            splitTunnelPackages = cfg.splitTunnelPackages.trim()
        )
    }

    private fun loadLegacySingle(): ServerConfig {
        return ServerConfig(
            serverUrl = prefs.getString(KEY_SERVER_URL, "")?.trim().orEmpty(),
            username = prefs.getString(KEY_USERNAME, "admin")?.trim().orEmpty().ifBlank { "admin" },
            password = prefs.getString(KEY_PASSWORD, "").orEmpty(),
            trustSelfSigned = prefs.getBoolean(KEY_TRUST_SELF_SIGNED, true),
            dohUrl = prefs.getString(KEY_DOH_URL, "")?.trim().orEmpty(),
            splitTunnelPackages = prefs.getString(KEY_SPLIT_TUNNEL, "").orEmpty(),
            homeWifiAutoPause = prefs.getBoolean(KEY_HOME_WIFI_AUTO_PAUSE, false)
        )
    }

    private fun saveLegacySingle(cfg: ServerConfig) {
        prefs.edit()
            .putString(KEY_SERVER_URL, cfg.serverUrl)
            .putString(KEY_USERNAME, cfg.username)
            .putString(KEY_PASSWORD, cfg.password)
            .putBoolean(KEY_TRUST_SELF_SIGNED, cfg.trustSelfSigned)
            .putString(KEY_DOH_URL, cfg.dohUrl)
            .putString(KEY_SPLIT_TUNNEL, cfg.splitTunnelPackages)
            .putBoolean(KEY_HOME_WIFI_AUTO_PAUSE, cfg.homeWifiAutoPause)
            .apply()
    }

    private fun persistProfiles(profiles: List<ServerProfile>, activeId: String) {
        val arr = JSONArray()
        for (p in profiles) {
            val obj = JSONObject()
                .put("id", p.id)
                .put("name", p.name)
                .put("server_url", p.config.serverUrl)
                .put("username", p.config.username)
                .put("password", p.config.password)
                .put("trust_self_signed", p.config.trustSelfSigned)
                .put("doh_url", p.config.dohUrl)
                .put("split_tunnel_packages", p.config.splitTunnelPackages)
                .put("home_wifi_auto_pause", p.config.homeWifiAutoPause)
            arr.put(obj)
        }
        prefs.edit()
            .putString(KEY_PROFILES_JSON, arr.toString())
            .putString(KEY_ACTIVE_PROFILE_ID, activeId)
            .apply()
    }

    private fun parseProfiles(raw: String): List<ServerProfile> {
        return try {
            val arr = JSONArray(raw)
            val out = ArrayList<ServerProfile>(arr.length())
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val id = o.optString("id").ifBlank { UUID.randomUUID().toString() }
                val name = o.optString("name").ifBlank { "Server ${i + 1}" }
                out.add(
                    ServerProfile(
                        id = id,
                        name = name,
                        config = ServerConfig(
                            serverUrl = o.optString("server_url").trim().trimEnd('/'),
                            username = o.optString("username", "admin").trim().ifBlank { "admin" },
                            password = o.optString("password"),
                            trustSelfSigned = o.optBoolean("trust_self_signed", true),
                            dohUrl = o.optString("doh_url").trim(),
                            splitTunnelPackages = o.optString("split_tunnel_packages").trim(),
                            homeWifiAutoPause = o.optBoolean("home_wifi_auto_pause", false)
                        )
                    )
                )
            }
            out
        } catch (_: Exception) {
            emptyList()
        }
    }

    companion object {
        private const val FILE_NAME = "localdns_secure_prefs"
        private const val DEFAULT_PROFILE_ID = "default"
        private const val KEY_SERVER_URL = "server_url"
        private const val KEY_USERNAME = "username"
        private const val KEY_PASSWORD = "password"
        private const val KEY_TRUST_SELF_SIGNED = "trust_self_signed"
        private const val KEY_DOH_URL = "doh_url"
        private const val KEY_SPLIT_TUNNEL = "split_tunnel_packages"
        private const val KEY_HOME_WIFI_AUTO_PAUSE = "home_wifi_auto_pause"
        private const val KEY_PROFILES_JSON = "server_profiles_json"
        private const val KEY_ACTIVE_PROFILE_ID = "active_profile_id"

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
