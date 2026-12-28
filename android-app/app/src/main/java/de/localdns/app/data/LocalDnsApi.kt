package de.localdns.app.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.Cookie
import okhttp3.CookieJar
import okhttp3.HttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.io.IOException
import java.net.URLEncoder
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

class LocalDnsApi(private val config: ServerConfig) {
    private val jsonMedia = "application/json; charset=utf-8".toMediaType()
    private val cookieStore = ConcurrentHashMap<String, List<Cookie>>()
    private val client: OkHttpClient = buildHttpClient(config.trustSelfSigned, cookieStore)

    private fun baseUrl(): String {
        val raw = config.serverUrl.trim().trimEnd('/')
        if (raw.isBlank()) throw IOException("Keine Server-URL konfiguriert")
        return if (raw.startsWith("http://") || raw.startsWith("https://")) raw else "http://$raw"
    }

    private fun loginSync() {
        if (config.password.isBlank()) return
        val payload = JSONObject()
            .put("username", config.username.ifBlank { "admin" })
            .put("password", config.password)
            .toString()
        val req = Request.Builder()
            .url("${baseUrl()}/api/auth/login")
            .header("X-Requested-With", "LocalDNS")
            .post(payload.toRequestBody(jsonMedia))
            .build()
        client.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) {
                val msg = extractError(resp.body?.string()) ?: "Login fehlgeschlagen (HTTP ${resp.code})"
                throw IOException(msg)
            }
        }
    }

    private fun executeJson(
        method: String,
        path: String,
        body: JSONObject? = null,
        retryAuth: Boolean = true
    ): JSONObject {
        val builder = Request.Builder()
            .url("${baseUrl()}$path")
            .header("Accept", "application/json")
            .header("X-Requested-With", "LocalDNS")
        when (method) {
            "GET" -> builder.get()
            "POST" -> builder.post((body?.toString() ?: "{}").toRequestBody(jsonMedia))
            "PUT" -> builder.put((body?.toString() ?: "{}").toRequestBody(jsonMedia))
            "DELETE" -> builder.delete()
        }
        client.newCall(builder.build()).execute().use { resp ->
            val raw = resp.body?.string().orEmpty()
            if (resp.code == 401 && retryAuth && config.password.isNotBlank()) {
                loginSync()
                return executeJson(method, path, body, retryAuth = false)
            }
            if (!resp.isSuccessful) {
                throw IOException(extractError(raw) ?: "HTTP ${resp.code}")
            }
            return if (raw.isBlank()) JSONObject() else JSONObject(raw)
        }
    }

    suspend fun testConnection(): StatusSnapshot = withContext(Dispatchers.IO) {
        if (config.password.isNotBlank()) {
            loginSync()
        }
        parseStatus(executeJson("GET", "/api/status"))
    }

    suspend fun fetchStatus(): StatusSnapshot = withContext(Dispatchers.IO) {
        parseStatus(executeJson("GET", "/api/status"))
    }

    suspend fun pauseBlocking(durationSeconds: Int): StatusSnapshot = withContext(Dispatchers.IO) {
        executeJson("POST", "/api/blocking/pause", JSONObject().put("duration_seconds", durationSeconds))
        parseStatus(executeJson("GET", "/api/status"))
    }

    suspend fun fetchQueries(search: String = "", status: String = ""): List<QueryEntry> =
        withContext(Dispatchers.IO) {
            val sb = StringBuilder("/api/queries?limit=80")
            if (search.isNotBlank()) {
                sb.append("&q=").append(URLEncoder.encode(search.trim(), "UTF-8"))
            }
            if (status.isNotBlank() && status != "all") {
                sb.append("&status=").append(URLEncoder.encode(status, "UTF-8"))
            }
            val root = executeJson("GET", sb.toString())
            val arr = root.optJSONArray("entries") ?: return@withContext emptyList()
            val out = ArrayList<QueryEntry>(arr.length())
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                out.add(
                    QueryEntry(
                        id = o.optLong("id"),
                        timestamp = o.optString("timestamp"),
                        clientIp = o.optString("client_ip"),
                        clientName = o.optString("client_name"),
                        domain = o.optString("domain"),
                        queryType = o.optString("query_type", "A"),
                        status = o.optString("status"),
                        reason = o.optString("reason"),
                        cached = o.optBoolean("cached", false)
                    )
                )
            }
            out
        }

    suspend fun allowDomain(domain: String) = withContext(Dispatchers.IO) {
        executeJson("POST", "/api/whitelist", JSONObject().put("domain", domain))
    }

    suspend fun blockDomain(domain: String) = withContext(Dispatchers.IO) {
        executeJson("POST", "/api/blacklist", JSONObject().put("domain", domain))
    }

    suspend fun fetchDevices(): List<DeviceItem> = withContext(Dispatchers.IO) {
        val root = executeJson("GET", "/api/devices")
        val actObj = root.optJSONObject("client_activity")
        val byMac = LinkedHashMap<String, DeviceItem>()

        val regArr = root.optJSONArray("devices")
        if (regArr != null) {
            for (i in 0 until regArr.length()) {
                val d = regArr.optJSONObject(i) ?: continue
                val mac = d.optString("mac").lowercase()
                val ip = d.optString("last_ip")
                val act = actObj?.optString(mac).orEmpty().ifBlank { actObj?.optString(ip).orEmpty() }
                byMac[mac] = DeviceItem(
                    mac = mac,
                    name = d.optString("name").ifBlank { ip.ifBlank { mac } },
                    ip = ip,
                    vendor = "",
                    deviceHint = "",
                    randomMac = false,
                    registered = true,
                    lastActivity = act
                )
            }
        }

        val discArr = root.optJSONArray("discovered")
        if (discArr != null) {
            for (i in 0 until discArr.length()) {
                val c = discArr.optJSONObject(i) ?: continue
                val mac = c.optString("mac").lowercase()
                val ip = c.optString("ip")
                val key = mac.ifBlank { ip }
                val existing = byMac[key]
                val act = c.optString("last_dns_activity")
                    .ifBlank { existing?.lastActivity.orEmpty() }
                byMac[key] = DeviceItem(
                    mac = mac,
                    name = existing?.name?.ifBlank { null }
                        ?: c.optString("name").ifBlank { null }
                        ?: c.optString("hostname").ifBlank { null }
                        ?: ip.ifBlank { mac },
                    ip = ip.ifBlank { existing?.ip.orEmpty() },
                    vendor = c.optString("vendor"),
                    deviceHint = c.optString("device_hint"),
                    randomMac = c.optBoolean("random_mac", false),
                    registered = existing != null || c.optBoolean("registered", false),
                    lastActivity = act
                )
            }
        }

        byMac.values.sortedWith(compareBy<DeviceItem> { ipSortKey(it.ip) }.thenBy { it.name.lowercase() })
    }

    suspend fun createTempAllow(deviceMac: String, durationMinutes: Int = 15) =
        withContext(Dispatchers.IO) {
            val payload = JSONObject()
                .put("domain", "*")
                .put("device_mac", deviceMac)
                .put("duration_minutes", durationMinutes)
                .put("note", "LocalDNS Android App")
            executeJson("POST", "/api/temp-allows", payload)
        }

    suspend fun createTempAllowDomain(domain: String, durationMinutes: Int = 15) =
        withContext(Dispatchers.IO) {
            val payload = JSONObject()
                .put("domain", domain)
                .put("duration_minutes", durationMinutes)
                .put("note", "LocalDNS Android App")
            executeJson("POST", "/api/temp-allows", payload)
        }

    suspend fun fetchGroups(): List<GroupItem> = withContext(Dispatchers.IO) {
        val root = executeJson("GET", "/api/groups")
        parseGroups(root)
    }

    suspend fun pauseGroup(groupId: String, minutes: Int): List<GroupItem> = withContext(Dispatchers.IO) {
        val encoded = URLEncoder.encode(groupId, "UTF-8")
        val root = executeJson("POST", "/api/groups/$encoded/pause", JSONObject().put("minutes", minutes))
        parseGroups(root)
    }

    suspend fun setGroupFocus(groupId: String, minutes: Int): List<GroupItem> = withContext(Dispatchers.IO) {
        val encoded = URLEncoder.encode(groupId, "UTF-8")
        val root = executeJson("POST", "/api/groups/$encoded/focus", JSONObject().put("minutes", minutes))
        parseGroups(root)
    }

    suspend fun addBudgetBonus(groupId: String, budgetId: String, minutes: Int = 15): List<GroupItem> =
        withContext(Dispatchers.IO) {
            val gEnc = URLEncoder.encode(groupId, "UTF-8")
            val bEnc = URLEncoder.encode(budgetId, "UTF-8")
            val root = executeJson(
                "POST",
                "/api/groups/$gEnc/budgets/$bEnc/bonus",
                JSONObject().put("minutes", minutes)
            )
            parseGroups(root)
        }

    suspend fun resetBudget(groupId: String, budgetId: String): List<GroupItem> =
        withContext(Dispatchers.IO) {
            val gEnc = URLEncoder.encode(groupId, "UTF-8")
            val bEnc = URLEncoder.encode(budgetId, "UTF-8")
            val root = executeJson("POST", "/api/groups/$gEnc/budgets/$bEnc/reset", JSONObject())
            parseGroups(root)
        }

    private fun parseGroups(root: JSONObject): List<GroupItem> {
        val budgetsByGroup = HashMap<String, MutableList<GroupBudgetStatus>>()
        val bArr = root.optJSONArray("budget_status")
        if (bArr != null) {
            for (i in 0 until bArr.length()) {
                val b = bArr.optJSONObject(i) ?: continue
                val gid = b.optString("group_id")
                val list = budgetsByGroup.getOrPut(gid) { ArrayList() }
                list.add(
                    GroupBudgetStatus(
                        groupId = gid,
                        budgetId = b.optString("budget_id"),
                        name = b.optString("name"),
                        limitMinutes = b.optInt("limit_minutes", 0),
                        usedMinutes = b.optInt("used_minutes", 0),
                        remainingMinutes = b.optInt("remaining_minutes", 0),
                        bonusMinutes = b.optInt("bonus_minutes", 0),
                        percentUsed = b.optDouble("percent_used", 0.0).toFloat(),
                        exhausted = b.optBoolean("exhausted", false),
                        enabled = b.optBoolean("enabled", true)
                    )
                )
            }
        }
        val arr = root.optJSONArray("groups") ?: return emptyList()
        val out = ArrayList<GroupItem>(arr.length())
        for (i in 0 until arr.length()) {
            val g = arr.optJSONObject(i) ?: continue
            val gid = g.optString("id")
            out.add(
                GroupItem(
                    id = gid,
                    name = g.optString("name"),
                    bypassBlocklists = g.optBoolean("bypass_blocklists", false),
                    bypassUntil = g.optString("bypass_until"),
                    focusUntil = g.optString("focus_until"),
                    budgets = budgetsByGroup[gid] ?: emptyList()
                )
            )
        }
        return out
    }

    suspend fun fetchUptime(): List<UptimeItem> = withContext(Dispatchers.IO) {
        val root = executeJson("GET", "/api/uptime")
        val arr = root.optJSONArray("targets") ?: return@withContext emptyList()
        val out = ArrayList<UptimeItem>(arr.length())
        for (i in 0 until arr.length()) {
            val t = arr.optJSONObject(i) ?: continue
            out.add(
                UptimeItem(
                    id = t.optString("id"),
                    name = t.optString("name").ifBlank { t.optString("host") },
                    host = t.optString("host"),
                    port = t.optInt("port", 80),
                    mac = t.optString("mac"),
                    up = t.optBoolean("up", false),
                    checked = t.optBoolean("checked", false),
                    latencyMs = t.optLong("latency_ms", 0L),
                    uptimePct = t.optDouble("uptime_pct", 0.0)
                )
            )
        }
        out
    }

    suspend fun sendWoL(mac: String): String = withContext(Dispatchers.IO) {
        val root = executeJson("POST", "/api/uptime/wol", JSONObject().put("mac", mac.trim()))
        root.optString("message").ifBlank { "Wake-on-LAN Paket an $mac gesendet" }
    }

    suspend fun fetchClusterSummary(): ClusterSummary = withContext(Dispatchers.IO) {
        val root = executeJson("GET", "/api/cluster")
        val cfg = root.optJSONObject("config") ?: JSONObject()
        val st = root.optJSONObject("status") ?: JSONObject()
        val peers = cfg.optJSONArray("peers")
        val nodesArr = st.optJSONArray("nodes")
        val nodes = ArrayList<ClusterNodeItem>()
        if (nodesArr != null) {
            for (i in 0 until nodesArr.length()) {
                val n = nodesArr.optJSONObject(i) ?: continue
                nodes.add(
                    ClusterNodeItem(
                        nodeId = n.optString("node_id"),
                        nodeName = n.optString("node_name").ifBlank { n.optString("node_id") },
                        online = n.optBoolean("online", false),
                        inSync = n.optBoolean("in_sync", false),
                        version = n.optString("version"),
                        lastError = n.optString("last_error")
                    )
                )
            }
        }
        ClusterSummary(
            role = cfg.optString("role", "standalone"),
            version = st.optString("version"),
            peerCount = peers?.length() ?: 0,
            nodes = nodes
        )
    }

    private fun parseUpdaterSummary(root: JSONObject): UpdaterSummary {
        val st = root.optJSONObject("status") ?: JSONObject()
        return UpdaterSummary(
            enabled = st.optBoolean("enabled", false),
            autoInstall = st.optBoolean("auto_install", false),
            githubRepo = st.optString("github_repo"),
            currentVersion = st.optString("current_version"),
            latestVersion = st.optString("latest_version"),
            releaseUrl = st.optString("release_url"),
            releaseNotes = st.optString("release_notes"),
            publishedAt = st.optString("published_at"),
            updateAvailable = st.optBoolean("update_available", false),
            canSelfUpdate = st.optBoolean("can_self_update", false),
            arch = st.optString("arch"),
            debAssetName = st.optString("deb_asset_name"),
            hasSha256Sums = st.optBoolean("has_sha256sums", false),
            lastChecked = st.optString("last_checked"),
            lastError = st.optString("last_error"),
            installPending = st.optBoolean("install_pending", false),
            installPhase = st.optString("install_phase"),
            lastInstallAt = st.optString("last_install_at"),
            lastInstallMsg = st.optString("last_install_msg"),
            lastInstallErr = st.optString("last_install_err")
        )
    }

    suspend fun fetchUpdaterSummary(): UpdaterSummary = withContext(Dispatchers.IO) {
        parseUpdaterSummary(executeJson("GET", "/api/updater"))
    }

    suspend fun checkForUpdates(): UpdaterSummary = withContext(Dispatchers.IO) {
        parseUpdaterSummary(executeJson("POST", "/api/updater/check"))
    }

    suspend fun triggerServerUpdate(): UpdaterSummary = withContext(Dispatchers.IO) {
        val root = executeJson("POST", "/api/updater/install")
        parseUpdaterSummary(root)
    }

    suspend fun triggerClusterPeerUpdates(): List<ClusterUpdateResult> = withContext(Dispatchers.IO) {
        val root = executeJson("POST", "/api/cluster/update-peers")
        val arr = root.optJSONArray("results") ?: return@withContext emptyList()
        val out = ArrayList<ClusterUpdateResult>(arr.length())
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            out.add(
                ClusterUpdateResult(
                    nodeId = o.optString("peer_id").ifBlank { o.optString("node_id") },
                    nodeName = o.optString("peer_name").ifBlank { o.optString("node_name").ifBlank { o.optString("peer_id") } },
                    success = o.optBoolean("success", false),
                    message = o.optString("message"),
                    error = o.optString("error")
                )
            )
        }
        out
    }

    private fun parseStatus(root: JSONObject): StatusSnapshot {
        val stats = root.optJSONObject("stats") ?: JSONObject()
        val cache = root.optJSONObject("cache") ?: JSONObject()
        return StatusSnapshot(
            blockingEnabled = root.optBoolean("blocking_enabled", true),
            blockingActive = root.optBoolean("blocking_active", true),
            pauseRemainingSec = root.optInt("pause_remaining_sec", 0),
            blockedDomainsCount = root.optLong("blocked_domains", 0),
            totalQueries = stats.optLong("total_queries", 0),
            blockedQueries = stats.optLong("blocked_queries", 0),
            localQueries = stats.optLong("local_queries", 0),
            blockRatio = stats.optDouble("block_ratio", 0.0),
            cacheEnabled = cache.optBoolean("enabled", true),
            cacheEntries = cache.optInt("entries", 0),
            cacheHitRatio = cache.optDouble("hit_ratio", 0.0)
        )
    }

    private fun extractError(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        return try {
            JSONObject(raw).optString("error").takeIf { it.isNotBlank() }
        } catch (_: Exception) {
            null
        }
    }

    companion object {
        private fun ipSortKey(ip: String): String {
            val parts = ip.trim().split(".")
            if (parts.size == 4 && parts.all { it.toIntOrNull() in 0..255 }) {
                return parts.joinToString(".") { "%03d".format(it.toInt()) }
            }
            return "999.$ip"
        }

        fun buildHttpClient(
            trustSelfSigned: Boolean,
            cookieStore: ConcurrentHashMap<String, List<Cookie>>? = null
        ): OkHttpClient {
            val builder = OkHttpClient.Builder()
                .connectTimeout(8, TimeUnit.SECONDS)
                .readTimeout(12, TimeUnit.SECONDS)
                .writeTimeout(12, TimeUnit.SECONDS)

            if (cookieStore != null) {
                builder.cookieJar(object : CookieJar {
                    override fun saveFromResponse(url: HttpUrl, cookies: List<Cookie>) {
                        cookieStore[url.host] = cookies
                    }

                    override fun loadForRequest(url: HttpUrl): List<Cookie> {
                        return cookieStore[url.host].orEmpty()
                    }
                })
            }

            if (trustSelfSigned) {
                val trustAll = object : X509TrustManager {
                    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
                    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
                    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
                }
                val sslCtx = SSLContext.getInstance("TLS")
                sslCtx.init(null, arrayOf<TrustManager>(trustAll), SecureRandom())
                builder.sslSocketFactory(sslCtx.socketFactory, trustAll)
                builder.hostnameVerifier { _, _ -> true }
            }

            return builder.build()
        }
    }
}
