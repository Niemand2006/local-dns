package de.localdns.app.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import de.localdns.app.data.ClusterSummary
import de.localdns.app.data.ClusterUpdateResult
import de.localdns.app.data.ConfigStore
import de.localdns.app.data.DeviceItem
import de.localdns.app.data.GroupBudgetStatus
import de.localdns.app.data.GroupItem
import de.localdns.app.data.LocalDnsApi
import de.localdns.app.data.QueryEntry
import de.localdns.app.data.ServerConfig
import de.localdns.app.data.ServerProfile
import de.localdns.app.data.StatusSnapshot
import de.localdns.app.data.UpdaterSummary
import de.localdns.app.data.UptimeItem
import de.localdns.app.widget.LocalDnsWidgetProvider
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class UiState(
    val config: ServerConfig = ServerConfig(),
    val profiles: List<ServerProfile> = emptyList(),
    val activeProfileId: String = "",
    val status: StatusSnapshot = StatusSnapshot(),
    val queries: List<QueryEntry> = emptyList(),
    val querySearch: String = "",
    val queryFilter: String = "all",
    val devices: List<DeviceItem> = emptyList(),
    val groups: List<GroupItem> = emptyList(),
    val uptimeTargets: List<UptimeItem> = emptyList(),
    val cluster: ClusterSummary = ClusterSummary(),
    val updater: UpdaterSummary = UpdaterSummary(),
    val updaterChecking: Boolean = false,
    val updatePollActive: Boolean = false,
    val updateRestarting: Boolean = false,
    val clusterUpdating: Boolean = false,
    val clusterUpdatePhase: String = "",
    val clusterUpdateResults: List<ClusterUpdateResult> = emptyList(),
    val loading: Boolean = false,
    val message: String? = null,
    val error: String? = null
)

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val store = ConfigStore(application)
    private var api: LocalDnsApi = LocalDnsApi(store.load())
    private var updatePollJob: Job? = null

    private val _ui = MutableStateFlow(
        UiState(
            config = store.load(),
            profiles = store.loadProfiles(),
            activeProfileId = store.activeProfileId()
        )
    )
    val ui: StateFlow<UiState> = _ui

    init {
        if (_ui.value.config.isConfigured) {
            refreshDashboard()
        }
    }

    fun clearNotices() {
        _ui.update { it.copy(message = null, error = null) }
    }

    fun saveAndTestConfig(newCfg: ServerConfig) {
        val activeId = store.activeProfileId()
        val curName = store.loadProfiles().firstOrNull { it.id == activeId }?.name ?: "Standard"
        saveProfile(activeId.ifBlank { null }, curName, newCfg)
    }

    fun saveProfile(id: String?, name: String, newCfg: ServerConfig) {
        val profile = ServerProfile(
            id = id.orEmpty().trim(),
            name = name.trim().ifBlank { newCfg.serverUrl.ifBlank { "Server" } },
            config = newCfg
        )
        val updatedProfiles = store.upsertProfile(profile)
        val activeId = store.activeProfileId()
        val activeCfg = store.load()
        api = LocalDnsApi(activeCfg)
        _ui.update {
            it.copy(
                config = activeCfg,
                profiles = updatedProfiles,
                activeProfileId = activeId,
                loading = true,
                error = null,
                message = null
            )
        }
        viewModelScope.launch {
            try {
                val st = api.testConnection()
                val groups = runCatching { api.fetchGroups() }.getOrDefault(emptyList())
                val uptime = runCatching { api.fetchUptime() }.getOrDefault(emptyList())
                _ui.update {
                    it.copy(
                        status = st,
                        groups = groups,
                        uptimeTargets = uptime,
                        loading = false,
                        message = "Verbindung erfolgreich gespeichert!"
                    )
                }
                LocalDnsWidgetProvider.requestRefreshAll(getApplication())
            } catch (e: Exception) {
                _ui.update {
                    it.copy(
                        loading = false,
                        error = "Verbindung fehlgeschlagen: ${e.message}"
                    )
                }
            }
        }
    }

    fun selectProfile(profileId: String) {
        val selectedCfg = store.selectProfile(profileId)
        api = LocalDnsApi(selectedCfg)
        _ui.update {
            it.copy(
                config = selectedCfg,
                profiles = store.loadProfiles(),
                activeProfileId = store.activeProfileId(),
                queries = emptyList(),
                devices = emptyList(),
                groups = emptyList(),
                uptimeTargets = emptyList(),
                error = null,
                message = null
            )
        }
        if (selectedCfg.isConfigured) {
            refreshDashboard()
        }
    }

    fun deleteProfile(profileId: String) {
        val updated = store.deleteProfile(profileId)
        val activeCfg = store.load()
        api = LocalDnsApi(activeCfg)
        _ui.update {
            it.copy(
                config = activeCfg,
                profiles = updated,
                activeProfileId = store.activeProfileId(),
                message = "Profil entfernt"
            )
        }
        if (activeCfg.isConfigured) {
            refreshDashboard()
        }
    }

    fun refreshDashboard() {
        if (!_ui.value.config.isConfigured) return
        _ui.update { it.copy(loading = true, error = null) }
        viewModelScope.launch {
            try {
                val st = api.fetchStatus()
                val groups = runCatching { api.fetchGroups() }.getOrDefault(_ui.value.groups)
                val uptime = runCatching { api.fetchUptime() }.getOrDefault(_ui.value.uptimeTargets)
                val cluster = runCatching { api.fetchClusterSummary() }.getOrDefault(_ui.value.cluster)
                val updater = runCatching { api.fetchUpdaterSummary() }.getOrDefault(_ui.value.updater)
                _ui.update {
                    it.copy(
                        status = st,
                        groups = groups,
                        uptimeTargets = uptime,
                        cluster = cluster,
                        updater = updater,
                        loading = false
                    )
                }
                if (updater.installPending && updatePollJob?.isActive != true) {
                    startUpdatePolling(
                        targetVersion = updater.latestVersion,
                        previousVersion = updater.currentVersion
                    )
                }
                LocalDnsWidgetProvider.requestRefreshAll(getApplication())
            } catch (e: Exception) {
                _ui.update { it.copy(loading = false, error = e.message ?: "Server nicht erreichbar") }
            }
        }
    }

    fun setPause(durationSeconds: Int) {
        if (!_ui.value.config.isConfigured) return
        _ui.update { it.copy(loading = true, error = null) }
        viewModelScope.launch {
            try {
                val st = api.pauseBlocking(durationSeconds)
                val msg = if (durationSeconds > 0) {
                    "Blocker für ${durationSeconds / 60} Min. pausiert"
                } else {
                    "Blocker wieder aktiv"
                }
                _ui.update { it.copy(status = st, loading = false, message = msg) }
                LocalDnsWidgetProvider.requestRefreshAll(getApplication())
            } catch (e: Exception) {
                _ui.update { it.copy(loading = false, error = e.message) }
            }
        }
    }

    fun updateQueryFilter(search: String = _ui.value.querySearch, status: String = _ui.value.queryFilter) {
        _ui.update { it.copy(querySearch = search, queryFilter = status) }
        refreshQueries()
    }

    fun refreshQueries() {
        if (!_ui.value.config.isConfigured) return
        val cur = _ui.value
        _ui.update { it.copy(loading = true, error = null) }
        viewModelScope.launch {
            try {
                val list = api.fetchQueries(cur.querySearch, cur.queryFilter)
                _ui.update { it.copy(queries = list, loading = false) }
            } catch (e: Exception) {
                _ui.update { it.copy(loading = false, error = e.message) }
            }
        }
    }

    fun allowDomain(domain: String) {
        viewModelScope.launch {
            try {
                api.allowDomain(domain)
                _ui.update { it.copy(message = "$domain zur Whitelist hinzugefügt") }
                refreshQueries()
            } catch (e: Exception) {
                _ui.update { it.copy(error = e.message) }
            }
        }
    }

    fun blockDomain(domain: String) {
        viewModelScope.launch {
            try {
                api.blockDomain(domain)
                _ui.update { it.copy(message = "$domain zur Sperrliste hinzugefügt") }
                refreshQueries()
            } catch (e: Exception) {
                _ui.update { it.copy(error = e.message) }
            }
        }
    }

    fun refreshDevices() {
        if (!_ui.value.config.isConfigured) return
        _ui.update { it.copy(loading = true, error = null) }
        viewModelScope.launch {
            try {
                val list = api.fetchDevices()
                _ui.update { it.copy(devices = list, loading = false) }
            } catch (e: Exception) {
                _ui.update { it.copy(loading = false, error = e.message) }
            }
        }
    }

    fun tempAllowDevice(device: DeviceItem, minutes: Int = 15) {
        if (device.mac.isBlank()) {
            _ui.update { it.copy(error = "Gerät hat keine MAC-Adresse") }
            return
        }
        viewModelScope.launch {
            try {
                api.createTempAllow(device.mac, minutes)
                _ui.update { it.copy(message = "${device.name} für $minutes Min. freigegeben") }
            } catch (e: Exception) {
                _ui.update { it.copy(error = e.message) }
            }
        }
    }

    fun tempAllowDomain(domain: String, minutes: Int = 15) {
        viewModelScope.launch {
            try {
                api.createTempAllowDomain(domain, minutes)
                _ui.update { it.copy(message = "$domain für $minutes Min. freigegeben") }
                refreshQueries()
            } catch (e: Exception) {
                _ui.update { it.copy(error = e.message) }
            }
        }
    }

    fun pauseGroup(group: GroupItem, minutes: Int) {
        viewModelScope.launch {
            try {
                val updated = api.pauseGroup(group.id, minutes)
                val msg = if (minutes > 0) "${group.name} für $minutes Min. pausiert" else "${group.name} wieder aktiv"
                _ui.update { it.copy(groups = updated, message = msg) }
            } catch (e: Exception) {
                _ui.update { it.copy(error = e.message) }
            }
        }
    }

    fun toggleGroupFocus(group: GroupItem, minutes: Int) {
        viewModelScope.launch {
            try {
                val updated = api.setGroupFocus(group.id, minutes)
                val msg = if (minutes > 0) "Fokus-Modus für ${group.name} (2 Std.) aktiviert" else "Fokus-Modus für ${group.name} beendet"
                _ui.update { it.copy(groups = updated, message = msg) }
            } catch (e: Exception) {
                _ui.update { it.copy(error = e.message) }
            }
        }
    }

    fun grantBudgetBonus(group: GroupItem, budget: GroupBudgetStatus, minutes: Int = 15) {
        viewModelScope.launch {
            try {
                val updated = api.addBudgetBonus(group.id, budget.budgetId, minutes)
                _ui.update { it.copy(groups = updated, message = "+$minutes Min. Bonus für ${budget.name} (${group.name})") }
            } catch (e: Exception) {
                _ui.update { it.copy(error = e.message) }
            }
        }
    }

    fun resetBudget(group: GroupItem, budget: GroupBudgetStatus) {
        viewModelScope.launch {
            try {
                val updated = api.resetBudget(group.id, budget.budgetId)
                _ui.update { it.copy(groups = updated, message = "Zeitbudget ${budget.name} zurückgesetzt") }
            } catch (e: Exception) {
                _ui.update { it.copy(error = e.message) }
            }
        }
    }

    fun sendWoL(mac: String, label: String = mac) {
        if (mac.isBlank()) {
            _ui.update { it.copy(error = "Keine MAC-Adresse vorhanden") }
            return
        }
        viewModelScope.launch {
            try {
                val msg = api.sendWoL(mac)
                _ui.update { it.copy(message = if (label.isNotBlank() && label != mac) "WoL an $label gesendet" else msg) }
            } catch (e: Exception) {
                _ui.update { it.copy(error = "WoL fehlgeschlagen: ${e.message}") }
            }
        }
    }

    fun checkForUpdates() {
        if (!_ui.value.config.isConfigured || _ui.value.updaterChecking) return
        _ui.update { it.copy(updaterChecking = true, error = null) }
        viewModelScope.launch {
            try {
                val st = api.checkForUpdates()
                val msg = when {
                    st.updateAvailable -> "Update verfügbar: ${st.latestVersion}"
                    st.currentVersion.isNotBlank() -> "LocalDNS ist aktuell (${st.currentVersion})"
                    else -> "Update-Prüfung abgeschlossen"
                }
                _ui.update { it.copy(updater = st, updaterChecking = false, message = msg) }
            } catch (e: Exception) {
                val refreshed = runCatching { api.fetchUpdaterSummary() }.getOrNull()
                _ui.update {
                    it.copy(
                        updater = refreshed ?: it.updater,
                        updaterChecking = false,
                        error = "Update-Prüfung fehlgeschlagen: ${e.message}"
                    )
                }
            }
        }
    }

    fun triggerServerUpdate() {
        if (!_ui.value.config.isConfigured || _ui.value.updatePollActive || _ui.value.clusterUpdating) return
        val previousVersion = _ui.value.updater.currentVersion
        val targetVersion = _ui.value.updater.latestVersion
        _ui.update { it.copy(error = null, updateRestarting = false) }
        viewModelScope.launch {
            try {
                val st = api.triggerServerUpdate()
                _ui.update {
                    it.copy(
                        updater = st,
                        message = "Update auf ${targetVersion.ifBlank { "neue Version" }} wurde gestartet…"
                    )
                }
                startUpdatePolling(targetVersion = targetVersion, previousVersion = previousVersion)
            } catch (e: Exception) {
                _ui.update { it.copy(error = "Update konnte nicht gestartet werden: ${e.message}") }
            }
        }
    }

    private suspend fun awaitServerUpdateCompletion(
        targetVersion: String,
        previousVersion: String
    ): Pair<Boolean, String> {
        val maxAttempts = 40 // ~100 seconds
        var sawRestart = false
        for (attempt in 1..maxAttempts) {
            delay(2500L)
            val res = runCatching { api.fetchUpdaterSummary() }
            if (res.isFailure) {
                sawRestart = true
                _ui.update { it.copy(updateRestarting = true) }
                continue
            }
            val st = res.getOrThrow()
            _ui.update { it.copy(updater = st, updateRestarting = false) }

            val normCurrent = st.currentVersion.trim().removePrefix("v")
            val normPrev = previousVersion.trim().removePrefix("v")
            val normTarget = targetVersion.trim().removePrefix("v")
            val versionChanged = normCurrent.isNotBlank() && (
                (normTarget.isNotBlank() && normCurrent == normTarget) ||
                (normPrev.isNotBlank() && normCurrent != normPrev)
            )

            if (versionChanged) {
                return true to "Erfolgreich auf ${st.currentVersion} aktualisiert!"
            }

            if (!st.installPending) {
                when (st.installPhase) {
                    "rolled_back" -> {
                        return false to st.lastInstallErr.ifBlank { "Update fehlgeschlagen — automatischer Rollback ausgeführt." }
                    }
                    "error" -> {
                        return false to st.lastInstallErr.ifBlank { "Update fehlgeschlagen." }
                    }
                    "done" -> {
                        if (sawRestart || attempt >= 2) {
                            return true to st.lastInstallMsg.ifBlank { "Update abgeschlossen (${st.currentVersion})." }
                        }
                    }
                }
            }
        }
        return false to "Zeitüberschreitung beim Warten auf den Update-Abschluss. Bitte Status aktualisieren."
    }

    private fun startUpdatePolling(targetVersion: String, previousVersion: String) {
        updatePollJob?.cancel()
        _ui.update { it.copy(updatePollActive = true, updateRestarting = false) }
        updatePollJob = viewModelScope.launch {
            val (ok, msg) = awaitServerUpdateCompletion(targetVersion, previousVersion)
            _ui.update {
                if (ok) {
                    it.copy(updatePollActive = false, updateRestarting = false, message = msg)
                } else {
                    it.copy(updatePollActive = false, updateRestarting = false, error = msg)
                }
            }
            if (ok) {
                refreshDashboard()
            }
        }
    }

    fun triggerClusterPeerUpdates() {
        if (!_ui.value.config.isConfigured || _ui.value.clusterUpdating || _ui.value.updatePollActive) return

        updatePollJob?.cancel()
        _ui.update {
            it.copy(
                clusterUpdating = true,
                clusterUpdatePhase = "Prüfe Primary & verfügbare Updates…",
                clusterUpdateResults = emptyList(),
                error = null
            )
        }

        updatePollJob = viewModelScope.launch {
            var upd = _ui.value.updater
            if (upd.latestVersion.isBlank()) {
                val checked = runCatching { api.checkForUpdates() }.getOrNull()
                if (checked != null) {
                    upd = checked
                    _ui.update { it.copy(updater = checked) }
                }
            }
            val shouldUpdatePrimaryFirst = upd.updateAvailable &&
                upd.canSelfUpdate &&
                upd.hasSha256Sums &&
                upd.debAssetName.isNotBlank() &&
                !upd.installPending

            _ui.update {
                it.copy(
                    clusterUpdatePhase = if (shouldUpdatePrimaryFirst) "Schritt 1/2: Aktualisiere Primary…" else "Schritt 2/2: Aktualisiere Secondary-Nodes…"
                )
            }
            if (shouldUpdatePrimaryFirst) {
                val previousVersion = upd.currentVersion
                val targetVersion = upd.latestVersion
                _ui.update { it.copy(updatePollActive = true, updateRestarting = false) }
                try {
                    val st = api.triggerServerUpdate()
                    _ui.update {
                        it.copy(
                            updater = st,
                            message = "Cluster-Update 1/2: Primary auf ${targetVersion.ifBlank { "neue Version" }}…"
                        )
                    }
                } catch (e: Exception) {
                    _ui.update {
                        it.copy(
                            clusterUpdating = false,
                            clusterUpdatePhase = "",
                            updatePollActive = false,
                            updateRestarting = false,
                            error = "Primary-Update konnte nicht gestartet werden: ${e.message}"
                        )
                    }
                    return@launch
                }

                val (ok, msg) = awaitServerUpdateCompletion(targetVersion, previousVersion)
                _ui.update { it.copy(updatePollActive = false, updateRestarting = false) }
                if (!ok) {
                    _ui.update {
                        it.copy(
                            clusterUpdating = false,
                            clusterUpdatePhase = "",
                            error = "Primary-Update abgebrochen (Secondaries wurden nicht gestartet): $msg"
                        )
                    }
                    return@launch
                }

                _ui.update {
                    it.copy(
                        clusterUpdatePhase = "Schritt 2/2: Aktualisiere Secondary-Nodes…",
                        message = "$msg Starte jetzt Secondary-Nodes…"
                    )
                }
            }

            try {
                val results = api.triggerClusterPeerUpdates()
                val ok = results.count { it.success }
                val summary = if (results.isEmpty()) {
                    "Keine aktivierten Cluster-Peers"
                } else {
                    "Cluster-Update auf $ok/${results.size} Secondary-Node(s) angestoßen"
                }
                _ui.update {
                    it.copy(
                        clusterUpdating = false,
                        clusterUpdatePhase = "",
                        clusterUpdateResults = results,
                        message = summary
                    )
                }
                delay(4000L)
                refreshDashboard()
            } catch (e: Exception) {
                _ui.update {
                    it.copy(
                        clusterUpdating = false,
                        clusterUpdatePhase = "",
                        error = "Secondary-Updates fehlgeschlagen: ${e.message}"
                    )
                }
            }
        }
    }

    override fun onCleared() {
        updatePollJob?.cancel()
        super.onCleared()
    }
}
