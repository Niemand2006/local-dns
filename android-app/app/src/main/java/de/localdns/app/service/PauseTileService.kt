package de.localdns.app.service

import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import de.localdns.app.data.ConfigStore
import de.localdns.app.data.LocalDnsApi
import de.localdns.app.widget.LocalDnsWidgetProvider
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Android Quick-Settings-Tile:
 * Statusleiste herunterziehen -> 1-Tap schaltet LocalDNS 5 Minuten auf Pause oder sofort wieder aktiv.
 */
class PauseTileService : TileService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onStartListening() {
        super.onStartListening()
        refreshTileState()
    }

    override fun onClick() {
        super.onClick()
        val cfg = ConfigStore(this).load()
        if (!cfg.isConfigured) {
            updateTile(Tile.STATE_UNAVAILABLE, "Nicht eingerichtet")
            return
        }
        scope.launch {
            try {
                val api = LocalDnsApi(cfg)
                val cur = api.fetchStatus()
                val next = if (cur.blockingActive && cur.pauseRemainingSec <= 0) {
                    api.pauseBlocking(300) // 5 Minuten Pause
                } else {
                    api.pauseBlocking(0)   // Sofort fortsetzen
                }
                applyStatusToTile(next.blockingActive, next.pauseRemainingSec)
                LocalDnsWidgetProvider.requestRefreshAll(this@PauseTileService)
            } catch (_: Exception) {
                updateTile(Tile.STATE_INACTIVE, "Offline")
            }
        }
    }

    private fun refreshTileState() {
        val cfg = ConfigStore(this).load()
        if (!cfg.isConfigured) {
            updateTile(Tile.STATE_UNAVAILABLE, "Einrichten")
            return
        }
        scope.launch {
            try {
                val st = LocalDnsApi(cfg).fetchStatus()
                applyStatusToTile(st.blockingActive, st.pauseRemainingSec)
            } catch (_: Exception) {
                updateTile(Tile.STATE_INACTIVE, "Nicht erreichbar")
            }
        }
    }

    private fun applyStatusToTile(blockingActive: Boolean, pauseRemainingSec: Int) {
        if (blockingActive && pauseRemainingSec <= 0) {
            updateTile(Tile.STATE_ACTIVE, "Blocker aktiv")
        } else if (pauseRemainingSec > 0) {
            val mins = (pauseRemainingSec + 59) / 60
            updateTile(Tile.STATE_INACTIVE, "Pausiert (${mins}m)")
        } else {
            updateTile(Tile.STATE_INACTIVE, "Pausiert")
        }
    }

    private fun updateTile(state: Int, subtitle: String) {
        val tile = qsTile ?: return
        tile.state = state
        tile.label = "LocalDNS"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = subtitle
        }
        tile.updateTile()
    }

    override fun onDestroy() {
        super.onDestroy()
        scope.cancel()
    }
}
