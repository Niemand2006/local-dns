package de.localdns.app.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import de.localdns.app.data.ClusterSummary
import de.localdns.app.data.ConfigStore
import de.localdns.app.data.DeviceItem
import de.localdns.app.data.GroupItem
import de.localdns.app.data.LocalDnsApi
import de.localdns.app.data.QueryEntry
import de.localdns.app.data.ServerConfig
import de.localdns.app.data.StatusSnapshot
import de.localdns.app.data.UpdaterSummary
import de.localdns.app.widget.LocalDnsWidgetProvider
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class UiState(
    val config: ServerConfig = ServerConfig(),
    val status: StatusSnapshot = StatusSnapshot(),
    val queries: List<QueryEntry> = emptyList(),
    val querySearch: String = "",
    val queryFilter: String = "all",
    val devices: List<DeviceItem> = emptyList(),
    val groups: List<GroupItem> = emptyList(),
    val cluster: ClusterSummary = ClusterSummary(),
    val updater: UpdaterSummary = UpdaterSummary(),
    val loading: Boolean = false,
    val message: String? = null,
    val error: String? = null
)

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val store = ConfigStore(application)
    private var api: LocalDnsApi = LocalDnsApi(store.load())

    private val _ui = MutableStateFlow(UiState(config = store.load()))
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
        store.save(newCfg)
        api = LocalDnsApi(newCfg)
        _ui.update { it.copy(config = newCfg, loading = true, error = null, message = null) }
        viewModelScope.launch {
            try {
                val st = api.testConnection()
                _ui.update {
                    it.copy(
                        status = st,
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

    fun refreshDashboard() {
        if (!_ui.value.config.isConfigured) return
        _ui.update { it.copy(loading = true, error = null) }
        viewModelScope.launch {
            try {
                val st = api.fetchStatus()
                val groups = runCatching { api.fetchGroups() }.getOrDefault(_ui.value.groups)
                val cluster = runCatching { api.fetchClusterSummary() }.getOrDefault(_ui.value.cluster)
                val updater = runCatching { api.fetchUpdaterSummary() }.getOrDefault(_ui.value.updater)
                _ui.update {
                    it.copy(
                        status = st,
                        groups = groups,
                        cluster = cluster,
                        updater = updater,
                        loading = false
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

    fun triggerServerUpdate() {
        viewModelScope.launch {
            try {
                val msg = api.triggerServerUpdate()
                _ui.update { it.copy(message = msg) }
                refreshDashboard()
            } catch (e: Exception) {
                _ui.update { it.copy(error = e.message) }
            }
        }
    }

    fun triggerClusterPeerUpdates() {
        viewModelScope.launch {
            try {
                val msg = api.triggerClusterPeerUpdates()
                _ui.update { it.copy(message = msg) }
                refreshDashboard()
            } catch (e: Exception) {
                _ui.update { it.copy(error = e.message) }
            }
        }
    }
}
