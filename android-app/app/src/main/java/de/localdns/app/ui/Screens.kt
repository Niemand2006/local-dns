package de.localdns.app.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Devices
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Favorite
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.SystemUpdate
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import de.localdns.app.data.DeviceItem
import de.localdns.app.data.GroupBudgetStatus
import de.localdns.app.data.GroupItem
import de.localdns.app.data.QueryEntry
import de.localdns.app.data.ServerConfig
import de.localdns.app.data.ServerProfile
import de.localdns.app.data.UptimeItem
import de.localdns.app.service.LocalDnsVpnService
import java.text.NumberFormat
import java.text.SimpleDateFormat
import java.time.Instant
import java.util.Date
import java.util.Locale

private const val SUPPORT_PRO_URL = "https://github.com/sponsors/Niemand2006"

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LocalDnsApp(
    vm: MainViewModel,
    onToggleVpn: (Boolean) -> Unit
) {
    val ui by vm.ui.collectAsState()
    val vpnRunning by LocalDnsVpnService.isRunning.collectAsState()
    val vpnStatus by LocalDnsVpnService.status.collectAsState()

    var tab by remember { mutableIntStateOf(if (ui.config.isConfigured) 0 else 4) }
    val snackbar = remember { SnackbarHostState() }

    LaunchedEffect(ui.message, ui.error) {
        val text = ui.error ?: ui.message ?: return@LaunchedEffect
        snackbar.showSnackbar(text)
        vm.clearNotices()
    }

    LaunchedEffect(tab) {
        when (tab) {
            0 -> vm.refreshDashboard()
            1 -> vm.refreshQueries()
            2 -> vm.refreshDevices()
            3 -> vm.refreshDashboard()
        }
    }

    Scaffold(
        containerColor = BgDark,
        snackbarHost = { SnackbarHost(snackbar) },
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        when (tab) {
                            0 -> "LocalDNS Dashboard"
                            1 -> "Live Query-Log"
                            2 -> "Geräte"
                            3 -> "Updates"
                            else -> "Einstellungen"
                        },
                        fontWeight = FontWeight.Bold
                    )
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = SurfaceElevated,
                    titleContentColor = TextPrimary
                ),
                actions = {
                    if (tab < 4) {
                        IconButton(onClick = {
                            when (tab) {
                                0 -> vm.refreshDashboard()
                                1 -> vm.refreshQueries()
                                2 -> vm.refreshDevices()
                                3 -> vm.refreshDashboard()
                            }
                        }) {
                            Icon(Icons.Default.Refresh, contentDescription = "Aktualisieren", tint = AccentCyan)
                        }
                    }
                }
            )
        },
        bottomBar = {
            val context = LocalContext.current
            val uiPrefs = remember { context.getSharedPreferences("localdns_ui_prefs", Context.MODE_PRIVATE) }
            var showSupportBar by remember { mutableStateOf(!uiPrefs.getBoolean("support_bar_dismissed", false)) }

            Column {
                if (showSupportBar) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                val intent = Intent(Intent.ACTION_VIEW, Uri.parse(SUPPORT_PRO_URL))
                                runCatching { context.startActivity(intent) }
                            }
                            .padding(horizontal = 14.dp, vertical = 7.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(
                                Icons.Default.Favorite,
                                contentDescription = null,
                                tint = AccentCyan,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = "LocalDNS unterstützen / Pro ansehen",
                                color = TextPrimary,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Medium
                            )
                        }
                        Text(
                            text = "Öffnen",
                            color = AccentCyan,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.padding(horizontal = 6.dp)
                        )
                        IconButton(
                            onClick = {
                                showSupportBar = false
                                uiPrefs.edit().putBoolean("support_bar_dismissed", true).apply()
                            },
                            modifier = Modifier.size(28.dp)
                        ) {
                            Icon(
                                Icons.Default.Close,
                                contentDescription = "Ausblenden",
                                tint = TextPrimary.copy(alpha = 0.6f),
                                modifier = Modifier.size(16.dp)
                            )
                        }
                    }
                    HorizontalDivider(color = Color.White.copy(alpha = 0.08f))
                }
                NavigationBar(containerColor = SurfaceElevated) {
                NavigationBarItem(
                    selected = tab == 0,
                    onClick = { tab = 0 },
                    icon = { Icon(Icons.Default.Shield, contentDescription = null) },
                    label = { Text("Start") }
                )
                NavigationBarItem(
                    selected = tab == 1,
                    onClick = { tab = 1 },
                    icon = { Icon(Icons.Default.Dns, contentDescription = null) },
                    label = { Text("Queries") }
                )
                NavigationBarItem(
                    selected = tab == 2,
                    onClick = { tab = 2 },
                    icon = { Icon(Icons.Default.Devices, contentDescription = null) },
                    label = { Text("Geräte") }
                )
                NavigationBarItem(
                    selected = tab == 3,
                    onClick = { tab = 3 },
                    icon = {
                        BadgedBox(
                            badge = {
                                if (ui.updater.updateAvailable) {
                                    Badge(containerColor = EmeraldGreen)
                                }
                            }
                        ) {
                            Icon(Icons.Default.SystemUpdate, contentDescription = null)
                        }
                    },
                    label = { Text("Updates") }
                )
                NavigationBarItem(
                    selected = tab == 4,
                    onClick = { tab = 4 },
                    icon = { Icon(Icons.Default.Settings, contentDescription = null) },
                    label = { Text("Setup") }
                )
            }
            }
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
        ) {
            when (tab) {
                0 -> DashboardScreen(
                    ui = ui,
                    vpnRunning = vpnRunning,
                    vpnStatus = vpnStatus,
                    onPause = { vm.setPause(it) },
                    onPauseGroup = { g, m -> vm.pauseGroup(g, m) },
                    onFocusGroup = { g, m -> vm.toggleGroupFocus(g, m) },
                    onBudgetBonus = { g, b -> vm.grantBudgetBonus(g, b, 15) },
                    onBudgetReset = { g, b -> vm.resetBudget(g, b) },
                    onSelectProfile = { vm.selectProfile(it) },
                    onSendWoL = { mac, label -> vm.sendWoL(mac, label) },
                    onToggleVpn = onToggleVpn,
                    onOpenSetup = { tab = 4 }
                )
                1 -> QueriesScreen(
                    ui = ui,
                    onFilterChange = { q, s -> vm.updateQueryFilter(q, s) },
                    onAllow = { vm.allowDomain(it) },
                    onBlock = { vm.blockDomain(it) },
                    onTempAllow = { vm.tempAllowDomain(it, 15) }
                )
                2 -> DevicesScreen(
                    devices = ui.devices,
                    onTempAllow = { vm.tempAllowDevice(it, 15) },
                    onSendWoL = { vm.sendWoL(it.mac, it.name) }
                )
                3 -> UpdatesScreen(
                    ui = ui,
                    onCheckUpdates = { vm.checkForUpdates() },
                    onTriggerUpdate = { vm.triggerServerUpdate() },
                    onTriggerPeerUpdates = { vm.triggerClusterPeerUpdates() },
                    onOpenSetup = { tab = 4 }
                )
                else -> SettingsScreen(
                    profiles = ui.profiles,
                    activeProfileId = ui.activeProfileId,
                    current = ui.config,
                    loading = ui.loading,
                    onSelectProfile = { vm.selectProfile(it) },
                    onDeleteProfile = { vm.deleteProfile(it) },
                    onSaveProfile = { id, name, cfg -> vm.saveProfile(id, name, cfg) }
                )
            }
        }
    }
}

@Composable
private fun DashboardScreen(
    ui: UiState,
    vpnRunning: Boolean,
    vpnStatus: String,
    onPause: (Int) -> Unit,
    onPauseGroup: (GroupItem, Int) -> Unit,
    onFocusGroup: (GroupItem, Int) -> Unit,
    onBudgetBonus: (GroupItem, GroupBudgetStatus) -> Unit,
    onBudgetReset: (GroupItem, GroupBudgetStatus) -> Unit,
    onSelectProfile: (String) -> Unit,
    onSendWoL: (String, String) -> Unit,
    onToggleVpn: (Boolean) -> Unit,
    onOpenSetup: () -> Unit
) {
    val nf = remember { NumberFormat.getIntegerInstance(Locale.GERMANY) }
    val st = ui.status

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        if (!ui.config.isConfigured) {
            Card(colors = CardDefaults.cardColors(containerColor = CardDark)) {
                Column(Modifier.padding(16.dp)) {
                    Text("Noch kein LocalDNS-Server verbunden", fontWeight = FontWeight.Bold)
                    Spacer(Modifier.height(6.dp))
                    Text("Trage im Tab „Setup“ deine LocalDNS-Adresse (z. B. http://192.168.1.3:8080) ein.", color = TextMuted, fontSize = 13.sp)
                    Spacer(Modifier.height(10.dp))
                    Button(onClick = onOpenSetup) { Text("Jetzt verbinden") }
                }
            }
            return
        }

        // Multi-Server Quick Switcher (shown when 2+ profiles exist)
        if (ui.profiles.size > 1) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                ui.profiles.forEach { p ->
                    FilterChip(
                        selected = p.id == ui.activeProfileId,
                        onClick = { onSelectProfile(p.id) },
                        label = { Text(p.name, fontSize = 12.sp) }
                    )
                }
            }
        }

        // Blocking Status & Quick Pause
        Card(colors = CardDefaults.cardColors(containerColor = CardDark)) {
            Column(Modifier.padding(16.dp)) {
                val active = st.blockingActive && st.pauseRemainingSec <= 0
                Text(
                    text = if (active) "● Werbeblocker aktiv" else "⏸ Werbeblocker pausiert",
                    color = if (active) EmeraldGreen else AmberWarn,
                    fontWeight = FontWeight.Bold,
                    fontSize = 16.sp
                )
                if (st.pauseRemainingSec > 0) {
                    Text(
                        "Noch ${(st.pauseRemainingSec + 59) / 60} Min. pausiert",
                        color = TextMuted,
                        fontSize = 12.sp
                    )
                }
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    if (active) {
                        OutlinedButton(onClick = { onPause(300) }, modifier = Modifier.weight(1f)) { Text("5m") }
                        OutlinedButton(onClick = { onPause(900) }, modifier = Modifier.weight(1f)) { Text("15m") }
                        OutlinedButton(onClick = { onPause(1800) }, modifier = Modifier.weight(1f)) { Text("30m") }
                    } else {
                        Button(
                            onClick = { onPause(0) },
                            colors = ButtonDefaults.buttonColors(containerColor = EmeraldGreen),
                            modifier = Modifier.fillMaxWidth()
                        ) { Text("Sofort fortsetzen", color = BgDark, fontWeight = FontWeight.Bold) }
                    }
                }
            }
        }

        // KPI Grid 2x2
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp), modifier = Modifier.fillMaxWidth()) {
            KpiCard("Gesamtanfragen", nf.format(st.totalQueries), TextPrimary, Modifier.weight(1f))
            KpiCard(
                "Blockiert",
                nf.format(st.blockedQueries),
                RoseDanger,
                Modifier.weight(1f),
                sub = String.format(Locale.GERMANY, "%.1f%% Quote", st.blockRatio)
            )
        }
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp), modifier = Modifier.fillMaxWidth()) {
            KpiCard(
                "DNS-Cache",
                String.format(Locale.GERMANY, "%.1f%%", st.cacheHitRatio),
                AccentCyan,
                Modifier.weight(1f),
                sub = "${nf.format(st.cacheEntries)} Einträge"
            )
            KpiCard(
                "Lokale Antworten",
                nf.format(st.localQueries),
                LocalPurple,
                Modifier.weight(1f),
                sub = "${nf.format(st.blockedDomainsCount)} Sperrdomains"
            )
        }

        // Gruppen-Schnellsteuerung (inkl. Live-Restzeit-Countdown & Fokus-Modus)
        if (ui.groups.isNotEmpty()) {
            var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
            val hasTimedState = ui.groups.any { g ->
                val pMs = runCatching { Instant.parse(g.bypassUntil).toEpochMilli() }.getOrDefault(0L)
                val fMs = runCatching { Instant.parse(g.focusUntil).toEpochMilli() }.getOrDefault(0L)
                pMs > nowMs || fMs > nowMs
            }
            LaunchedEffect(hasTimedState, ui.groups) {
                while (hasTimedState) {
                    kotlinx.coroutines.delay(1000L)
                    nowMs = System.currentTimeMillis()
                }
            }
            Card(colors = CardDefaults.cardColors(containerColor = CardDark)) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Gruppen-Schnellsteuerung", fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    ui.groups.forEach { g ->
                        val bypassMs = remember(g.bypassUntil) {
                            runCatching { Instant.parse(g.bypassUntil).toEpochMilli() }.getOrDefault(0L)
                        }
                        val focusMs = remember(g.focusUntil) {
                            runCatching { Instant.parse(g.focusUntil).toEpochMilli() }.getOrDefault(0L)
                        }
                        val remMs = (bypassMs - nowMs).coerceAtLeast(0L)
                        val focusRemMs = (focusMs - nowMs).coerceAtLeast(0L)
                        val isTempPaused = !g.bypassBlocklists && remMs > 0L
                        val isFocusActive = focusRemMs > 0L
                        val sub = when {
                            g.bypassBlocklists -> "○ Dauerhaft frei"
                            isFocusActive -> {
                                val clock = SimpleDateFormat("HH:mm", Locale.GERMANY).format(Date(focusMs))
                                "🎯 Fokus aktiv · noch ${formatRemainingMMSS(focusRemMs)} (bis $clock)"
                            }
                            isTempPaused -> {
                                val clock = SimpleDateFormat("HH:mm", Locale.GERMANY).format(Date(bypassMs))
                                "⏸ Pausiert · noch ${formatRemainingMMSS(remMs)} (bis $clock)"
                            }
                            else -> "● Schutz aktiv"
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text(g.name, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                                Text(
                                    sub,
                                    color = when {
                                        isFocusActive -> LocalPurple
                                        g.bypassBlocklists || isTempPaused -> AmberWarn
                                        else -> EmeraldGreen
                                    },
                                    fontSize = 11.sp
                                )
                            }
                            if (!g.bypassBlocklists) {
                                if (isFocusActive) {
                                    TextButton(onClick = { onFocusGroup(g, 0) }) {
                                        Text("Fokus aus", color = LocalPurple, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                    }
                                } else {
                                    TextButton(onClick = { onFocusGroup(g, 120) }) {
                                        Text("Fokus 2h", color = LocalPurple, fontSize = 12.sp)
                                    }
                                }
                                if (isTempPaused) {
                                    TextButton(onClick = { onPauseGroup(g, 0) }) {
                                        Text("Weiter", color = EmeraldGreen, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                    }
                                } else {
                                    TextButton(onClick = { onPauseGroup(g, 15) }) {
                                        Text("15m", color = AccentCyan, fontSize = 12.sp)
                                    }
                                    TextButton(onClick = { onPauseGroup(g, 60) }) {
                                        Text("1h", color = AccentCyan, fontSize = 12.sp)
                                    }
                                }
                            }
                        }
                        g.budgets.filter { it.enabled }.forEach { b ->
                            val frac = (b.percentUsed / 100f).coerceIn(0f, 1f)
                            val bColor = when {
                                b.exhausted -> RoseDanger
                                b.percentUsed >= 75f -> AmberWarn
                                else -> AccentCyan
                            }
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(start = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Column(Modifier.weight(1f)) {
                                    Text(
                                        "${b.name} · ${b.usedMinutes}/${b.limitMinutes} Min." +
                                            if (b.exhausted) " (gesperrt)" else "",
                                        fontSize = 11.sp,
                                        color = bColor
                                    )
                                    LinearProgressIndicator(
                                        progress = { frac },
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .height(4.dp),
                                        color = bColor
                                    )
                                }
                                TextButton(onClick = { onBudgetBonus(g, b) }) {
                                    Text("+15m", color = AccentCyan, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                                }
                                if (b.exhausted) {
                                    TextButton(onClick = { onBudgetReset(g, b) }) {
                                        Text("Reset", color = EmeraldGreen, fontSize = 11.sp)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Uptime-Monitor & Wake-on-LAN card
        if (ui.uptimeTargets.isNotEmpty()) {
            Card(colors = CardDefaults.cardColors(containerColor = CardDark)) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Uptime-Monitor & Wake-on-LAN", fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    ui.uptimeTargets.forEach { t ->
                        val statusColor = when {
                            !t.checked -> TextMuted
                            t.up -> EmeraldGreen
                            else -> RoseDanger
                        }
                        val meta = buildList {
                            add("${t.host}:${t.port}")
                            if (t.checked) add("${t.latencyMs} ms")
                            if (t.uptimePct > 0.0) add(String.format(Locale.GERMANY, "%.1f%%", t.uptimePct))
                        }.joinToString(" · ")
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text(
                                    "${if (!t.checked) "○" else if (t.up) "●" else "●"} ${t.name}",
                                    color = statusColor,
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 13.sp
                                )
                                Text(meta, color = TextMuted, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                            }
                            if (t.mac.isNotBlank()) {
                                OutlinedButton(onClick = { onSendWoL(t.mac, t.name) }) {
                                    Text("WoL", fontSize = 11.sp)
                                }
                            }
                        }
                    }
                }
            }
        }

        // Optional DoH VPN Tunnel card
        Card(colors = CardDefaults.cardColors(containerColor = CardDark)) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(16.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(Modifier.weight(1f)) {
                    Text("DoH-Tunnel unterwegs (Port 443)", fontWeight = FontWeight.Bold)
                    Text(
                        if (ui.config.dohUrl.isBlank()) "DoH-URL im Setup eintragen" else vpnStatus,
                        color = if (vpnRunning) EmeraldGreen else TextMuted,
                        fontSize = 12.sp
                    )
                }
                Switch(
                    checked = vpnRunning,
                    enabled = ui.config.dohUrl.startsWith("https://"),
                    onCheckedChange = onToggleVpn
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun UpdatesScreen(
    ui: UiState,
    onCheckUpdates: () -> Unit,
    onTriggerUpdate: () -> Unit,
    onTriggerPeerUpdates: () -> Unit,
    onOpenSetup: () -> Unit
) {
    var showReleaseNotes by remember { mutableStateOf(false) }
    var showUpdateConfirm by remember { mutableStateOf(false) }
    var showClusterUpdateConfirm by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        if (!ui.config.isConfigured) {
            Card(colors = CardDefaults.cardColors(containerColor = CardDark)) {
                Column(Modifier.padding(16.dp)) {
                    Text("Noch kein LocalDNS-Server verbunden", fontWeight = FontWeight.Bold)
                    Spacer(Modifier.height(6.dp))
                    Text("Trage im Tab „Setup“ deine LocalDNS-Adresse ein, um Updates zu verwalten.", color = TextMuted, fontSize = 13.sp)
                    Spacer(Modifier.height(10.dp))
                    Button(onClick = onOpenSetup) { Text("Jetzt verbinden") }
                }
            }
            return
        }

        // Cluster-Status & Server-Updates (einzige zentrale Stelle in der App)
        val upd = ui.updater
        val isUpdating = upd.installPending || ui.updatePollActive || ui.updateRestarting
        val canInstallNow = upd.updateAvailable && upd.canSelfUpdate && upd.hasSha256Sums && upd.debAssetName.isNotBlank() && !isUpdating

        Card(colors = CardDefaults.cardColors(containerColor = CardDark)) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Text(
                        if (ui.cluster.role != "standalone") "Cluster & Updates" else "Server-Update",
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.sp,
                        modifier = Modifier.weight(1f)
                    )
                    if (upd.currentVersion.isNotBlank()) {
                        Text(upd.currentVersion, fontFamily = FontFamily.Monospace, color = TextMuted, fontSize = 11.sp)
                    }
                }

                if (ui.cluster.role == "primary") {
                    if (ui.cluster.nodes.isEmpty()) {
                        Text("Keine Secondary-Nodes verbunden.", color = TextMuted, fontSize = 12.sp)
                    } else {
                        ui.cluster.nodes.forEach { n ->
                            val mismatch = ui.cluster.version.isNotBlank() && n.version.isNotBlank() && n.version != ui.cluster.version
                            val stateText = when {
                                !n.online -> "Offline"
                                n.lastError.isNotBlank() -> "Fehler"
                                n.inSync -> "Synchron"
                                else -> "Ausstehend"
                            }
                            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                Text(n.nodeName, fontWeight = FontWeight.Medium, fontSize = 13.sp, modifier = Modifier.weight(1f))
                                Text(
                                    if (mismatch) "$stateText · v${n.version} ≠ v${ui.cluster.version}" else if (n.version.isNotBlank()) "$stateText · v${n.version}" else stateText,
                                    color = if (!n.online || n.lastError.isNotBlank() || mismatch) AmberWarn else EmeraldGreen,
                                    fontSize = 11.sp
                                )
                            }
                        }
                    }
                    if (ui.clusterUpdateResults.isNotEmpty()) {
                        HorizontalDivider(color = SurfaceElevated)
                        ui.clusterUpdateResults.forEach { r ->
                            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                Text(r.nodeName.ifBlank { r.nodeId }, fontSize = 12.sp, color = TextMuted, modifier = Modifier.weight(1f))
                                Text(
                                    if (r.success) r.message.ifBlank { "Gestartet" } else r.error.ifBlank { r.message.ifBlank { "Fehler" } },
                                    color = if (r.success) EmeraldGreen else RoseDanger,
                                    fontSize = 11.sp
                                )
                            }
                        }
                    }
                }

                // Active update progress
                if (isUpdating || ui.clusterUpdating) {
                    val phaseLabel = when {
                        ui.clusterUpdatePhase.isNotBlank() && ui.updateRestarting ->
                            "${ui.clusterUpdatePhase} (Server startet neu…)"
                        ui.clusterUpdatePhase.isNotBlank() && isUpdating ->
                            "${ui.clusterUpdatePhase} — ${updaterPhaseLabel(upd.installPhase)}"
                        ui.clusterUpdatePhase.isNotBlank() ->
                            ui.clusterUpdatePhase
                        ui.updateRestarting ->
                            "Server startet neu — warte auf Verbindung…"
                        else ->
                            updaterPhaseLabel(upd.installPhase)
                    }
                    val phaseProgress = if (isUpdating) updaterPhaseProgress(upd.installPhase) else null
                    Text(phaseLabel, color = AmberWarn, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                    if (ui.updateRestarting || phaseProgress == null) {
                        LinearProgressIndicator(
                            modifier = Modifier.fillMaxWidth(),
                            color = AccentCyan,
                            trackColor = SurfaceElevated
                        )
                    } else {
                        LinearProgressIndicator(
                            progress = { phaseProgress },
                            modifier = Modifier.fillMaxWidth(),
                            color = AccentCyan,
                            trackColor = SurfaceElevated
                        )
                    }
                } else if (upd.updateAvailable) {
                    val pubDate = formatShortIsoDate(upd.publishedAt)
                    Text(
                        buildString {
                            append("Neue Version verfügbar: ${upd.latestVersion}")
                            if (pubDate.isNotBlank()) append(" ($pubDate)")
                        },
                        color = EmeraldGreen,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    if (upd.debAssetName.isNotBlank()) {
                        val shaText = if (upd.hasSha256Sums) "SHA256-Prüfsumme vorhanden" else "Keine SHA256SUMS.txt"
                        Text(
                            "${upd.debAssetName} · $shaText",
                            color = if (upd.hasSha256Sums) TextMuted else AmberWarn,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                    if (!upd.canSelfUpdate) {
                        Text(
                            "Automatisches Selbst-Update ist auf diesem Host nicht verfügbar (kein systemd-Updater aktiv).",
                            color = AmberWarn,
                            fontSize = 11.sp
                        )
                    } else if (!upd.hasSha256Sums || upd.debAssetName.isBlank()) {
                        Text(
                            "Im Release fehlt das passende .deb-Paket (${upd.arch}) oder SHA256SUMS.txt.",
                            color = AmberWarn,
                            fontSize = 11.sp
                        )
                    }
                } else if (upd.lastChecked.isNotBlank() && upd.lastError.isBlank()) {
                    Text(
                        "Auf dem neuesten Stand · Geprüft ${formatShortIsoTime(upd.lastChecked)}",
                        color = TextMuted,
                        fontSize = 12.sp
                    )
                } else if (upd.lastError.isBlank() && upd.lastInstallErr.isBlank()) {
                    Text(
                        "Noch nicht nach Updates gesucht.",
                        color = TextMuted,
                        fontSize = 12.sp
                    )
                }

                // Errors / Rollback / Last install info
                if (upd.lastError.isNotBlank()) {
                    Text("Prüf-Fehler: ${upd.lastError}", color = RoseDanger, fontSize = 11.sp)
                }
                if (upd.lastInstallErr.isNotBlank() && !isUpdating) {
                    val prefix = if (upd.installPhase == "rolled_back") "Rollback: " else "Letzter Fehler: "
                    Text(prefix + upd.lastInstallErr, color = RoseDanger, fontSize = 11.sp)
                } else if (upd.lastInstallMsg.isNotBlank() && !isUpdating && !upd.updateAvailable) {
                    Text(upd.lastInstallMsg, color = EmeraldGreen, fontSize = 11.sp)
                }

                // Action buttons
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    if (canInstallNow) {
                        Button(
                            onClick = { showUpdateConfirm = true },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Update ${upd.latestVersion}", fontSize = 12.sp)
                        }
                    }
                    OutlinedButton(
                        onClick = onCheckUpdates,
                        enabled = !ui.updaterChecking && !isUpdating,
                        modifier = Modifier.weight(1f)
                    ) {
                        if (ui.updaterChecking) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(14.dp),
                                strokeWidth = 2.dp,
                                color = AccentCyan
                            )
                            Spacer(Modifier.width(6.dp))
                        }
                        Text(if (ui.updaterChecking) "Prüfe…" else "Prüfen", fontSize = 12.sp)
                    }
                }

                if ((upd.updateAvailable && upd.releaseNotes.isNotBlank()) || ui.cluster.role == "primary") {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        if (upd.updateAvailable && upd.releaseNotes.isNotBlank()) {
                            TextButton(
                                onClick = { showReleaseNotes = true },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("Release-Notes", color = AccentCyan, fontSize = 12.sp)
                            }
                        }
                        if (ui.cluster.role == "primary") {
                            OutlinedButton(
                                onClick = { showClusterUpdateConfirm = true },
                                enabled = !ui.clusterUpdating && !isUpdating,
                                modifier = Modifier.weight(1f)
                            ) {
                                if (ui.clusterUpdating) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(14.dp),
                                        strokeWidth = 2.dp,
                                        color = AccentCyan
                                    )
                                    Spacer(Modifier.width(6.dp))
                                }
                                Text(if (ui.clusterUpdating) "Läuft…" else "Cluster komplett updaten", fontSize = 12.sp)
                            }
                        }
                    }
                }
            }
        }

        if (showClusterUpdateConfirm) {
            AlertDialog(
                onDismissRequest = { showClusterUpdateConfirm = false },
                containerColor = SurfaceElevated,
                title = { Text("Cluster aktualisieren?") },
                text = {
                    Text(
                        if (canInstallNow) {
                            "Zuerst wird der Primary auf ${upd.latestVersion} aktualisiert (inkl. SHA256-Prüfung, Backup/Rollback & Neustart). Sobald er wieder erreichbar ist, werden automatisch alle aktivierten Secondary-Nodes nacheinander angestoßen."
                        } else {
                            "Der Primary ist bereits aktuell (oder unterstützt kein Selbst-Update). Es werden jetzt alle aktivierten Secondary-Nodes nacheinander aktualisiert."
                        },
                        fontSize = 13.sp,
                        color = TextMuted
                    )
                },
                confirmButton = {
                    Button(onClick = {
                        showClusterUpdateConfirm = false
                        onTriggerPeerUpdates()
                    }) { Text("Cluster updaten") }
                },
                dismissButton = {
                    TextButton(onClick = { showClusterUpdateConfirm = false }) { Text("Abbrechen") }
                }
            )
        }

        if (showUpdateConfirm) {
            AlertDialog(
                onDismissRequest = { showUpdateConfirm = false },
                containerColor = SurfaceElevated,
                title = { Text("Auf ${upd.latestVersion} aktualisieren?") },
                text = {
                    Text(
                        "LocalDNS lädt ${upd.debAssetName.ifBlank { "das Release-Paket" }} herunter, prüft die SHA256-Prüfsumme, sichert die aktuelle Binary für einen automatischen Rollback und startet den Dienst für wenige Sekunden neu.",
                        fontSize = 13.sp,
                        color = TextMuted
                    )
                },
                confirmButton = {
                    Button(onClick = {
                        showUpdateConfirm = false
                        onTriggerUpdate()
                    }) { Text("Jetzt installieren") }
                },
                dismissButton = {
                    TextButton(onClick = { showUpdateConfirm = false }) { Text("Abbrechen") }
                }
            )
        }

        if (showReleaseNotes) {
            ModalBottomSheet(
                onDismissRequest = { showReleaseNotes = false },
                containerColor = SurfaceElevated
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = 20.dp, vertical = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        "Release ${upd.latestVersion}",
                        fontWeight = FontWeight.Bold,
                        fontSize = 16.sp,
                        color = TextPrimary
                    )
                    val meta = listOfNotNull(
                        formatShortIsoDate(upd.publishedAt).takeIf { it.isNotBlank() }?.let { "Veröffentlicht: $it" },
                        upd.debAssetName.takeIf { it.isNotBlank() }
                    ).joinToString(" · ")
                    if (meta.isNotBlank()) {
                        Text(meta, color = TextMuted, fontSize = 12.sp)
                    }
                    HorizontalDivider(color = CardDark)
                    Text(
                        upd.releaseNotes.ifBlank { "Keine Release-Notes vorhanden." },
                        color = TextPrimary,
                        fontSize = 13.sp
                    )
                    Spacer(Modifier.height(8.dp))
                    if (canInstallNow) {
                        Button(
                            onClick = {
                                showReleaseNotes = false
                                showUpdateConfirm = true
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Update ${upd.latestVersion} installieren")
                        }
                    }
                    Spacer(Modifier.height(16.dp))
                }
            }
        }
    }
}

private fun updaterPhaseLabel(phase: String): String = when (phase) {
    "downloading_sums" -> "Lade SHA256SUMS.txt herunter…"
    "downloading_deb" -> "Lade Update-Paket herunter…"
    "verifying_sha256" -> "Prüfe SHA256-Prüfsumme…"
    "backing_up" -> "Sichere vorherige Binary für Rollback…"
    "installing" -> "Installiere Paket & starte Dienst neu…"
    "done" -> "Update abgeschlossen"
    "rolled_back" -> "Automatischer Rollback ausgeführt"
    "error" -> "Update fehlgeschlagen"
    else -> "Update wird vorbereitet…"
}

private fun updaterPhaseProgress(phase: String): Float? = when (phase) {
    "downloading_sums" -> 0.15f
    "downloading_deb" -> 0.45f
    "verifying_sha256" -> 0.68f
    "backing_up" -> 0.80f
    "installing" -> 0.92f
    "done" -> 1.0f
    else -> null
}

private fun formatRemainingMMSS(remMs: Long): String {
    val totalSec = ((remMs + 999L) / 1000L).coerceAtLeast(0L)
    val h = totalSec / 3600L
    val m = (totalSec % 3600L) / 60L
    val s = totalSec % 60L
    return if (h > 0L) "%d:%02d:%02d".format(h, m, s) else "%02d:%02d".format(m, s)
}

private fun formatShortIsoDate(raw: String): String {
    if (raw.isBlank()) return ""
    return runCatching {
        val ms = Instant.parse(raw).toEpochMilli()
        SimpleDateFormat("dd.MM.yyyy", Locale.GERMANY).format(Date(ms))
    }.getOrDefault("")
}

private fun formatShortIsoTime(raw: String): String {
    if (raw.isBlank()) return ""
    return runCatching {
        val ms = Instant.parse(raw).toEpochMilli()
        SimpleDateFormat("dd.MM. HH:mm", Locale.GERMANY).format(Date(ms))
    }.getOrDefault("")
}

@Composable
private fun KpiCard(title: String, value: String, color: Color, modifier: Modifier, sub: String = "") {
    Card(modifier = modifier, colors = CardDefaults.cardColors(containerColor = CardDark)) {
        Column(Modifier.padding(14.dp)) {
            Text(title, color = TextMuted, fontSize = 12.sp)
            Spacer(Modifier.height(4.dp))
            Text(value, color = color, fontSize = 22.sp, fontWeight = FontWeight.Bold)
            if (sub.isNotBlank()) {
                Text(sub, color = TextMuted, fontSize = 11.sp)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun QueriesScreen(
    ui: UiState,
    onFilterChange: (String, String) -> Unit,
    onAllow: (String) -> Unit,
    onBlock: (String) -> Unit,
    onTempAllow: (String) -> Unit
) {
    var search by remember { mutableStateOf(ui.querySearch) }
    var selected by remember { mutableStateOf<QueryEntry?>(null) }

    Column(Modifier.fillMaxSize().padding(horizontal = 12.dp, vertical = 8.dp)) {
        OutlinedTextField(
            value = search,
            onValueChange = {
                search = it
                onFilterChange(it, ui.queryFilter)
            },
            label = { Text("Domain oder Gerät suchen...") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf("all" to "Alle", "blocked" to "Blockiert", "allowed" to "Erlaubt").forEach { (key, label) ->
                FilterChip(
                    selected = ui.queryFilter == key,
                    onClick = { onFilterChange(search, key) },
                    label = { Text(label) }
                )
            }
        }
        Spacer(Modifier.height(8.dp))
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(ui.queries, key = { it.id }) { entry ->
                QueryRow(entry, onAllow, onBlock, onSelect = { selected = entry })
            }
        }
    }

    selected?.let { entry ->
        ModalBottomSheet(
            onDismissRequest = { selected = null },
            containerColor = SurfaceElevated
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(entry.domain, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 15.sp, color = TextPrimary)
                Text(
                    "${entry.clientName.ifBlank { entry.clientIp }} · ${entry.queryType} · ${entry.status}",
                    color = TextMuted,
                    fontSize = 12.sp
                )
                Button(
                    onClick = {
                        onAllow(entry.domain)
                        selected = null
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = EmeraldGreen),
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Domain erlauben (Whitelist)", color = BgDark, fontWeight = FontWeight.Bold) }
                OutlinedButton(
                    onClick = {
                        onTempAllow(entry.domain)
                        selected = null
                    },
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Für 15 Min. freigeben (Temp-Allow)") }
                Button(
                    onClick = {
                        onBlock(entry.domain)
                        selected = null
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = RoseDanger),
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Domain blockieren (Blacklist)", color = TextPrimary, fontWeight = FontWeight.Bold) }
                Spacer(Modifier.height(16.dp))
            }
        }
    }
}

@Composable
private fun QueryRow(
    entry: QueryEntry,
    onAllow: (String) -> Unit,
    onBlock: (String) -> Unit,
    onSelect: () -> Unit
) {
    val isBlocked = entry.status == "blocked"
    val statusColor = when (entry.status) {
        "blocked" -> RoseDanger
        "local" -> LocalPurple
        "error" -> AmberWarn
        else -> EmeraldGreen
    }
    Card(
        colors = CardDefaults.cardColors(containerColor = CardDark),
        modifier = Modifier.fillMaxWidth().clickable(onClick = onSelect)
    ) {
        Column(Modifier.fillMaxWidth().padding(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    entry.domain,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 13.sp,
                    modifier = Modifier.weight(1f)
                )
                Text(
                    if (entry.cached) "${entry.status} · Cache" else entry.status,
                    color = statusColor,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold
                )
            }
            Spacer(Modifier.height(4.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    "${entry.clientName.ifBlank { entry.clientIp }} · ${entry.queryType}",
                    color = TextMuted,
                    fontSize = 12.sp,
                    modifier = Modifier.weight(1f)
                )
                if (isBlocked) {
                    TextButton(onClick = { onAllow(entry.domain) }) {
                        Text("Freigeben", color = EmeraldGreen, fontSize = 12.sp)
                    }
                } else {
                    TextButton(onClick = { onBlock(entry.domain) }) {
                        Text("Sperren", color = RoseDanger, fontSize = 12.sp)
                    }
                }
            }
        }
    }
}

@Composable
private fun DevicesScreen(
    devices: List<DeviceItem>,
    onTempAllow: (DeviceItem) -> Unit,
    onSendWoL: (DeviceItem) -> Unit
) {
    if (devices.isEmpty()) {
        Column(Modifier.fillMaxSize().padding(24.dp), verticalArrangement = Arrangement.Center, horizontalAlignment = Alignment.CenterHorizontally) {
            Text("Keine Geräte geladen.", color = TextMuted)
        }
        return
    }
    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        items(devices, key = { it.mac.ifBlank { it.ip } }) { d ->
            Card(colors = CardDefaults.cardColors(containerColor = CardDark)) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(d.name, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                        Text(
                            listOfNotNull(
                                d.ip.takeIf { it.isNotBlank() },
                                d.mac.takeIf { it.isNotBlank() }
                            ).joinToString(" · "),
                            fontFamily = FontFamily.Monospace,
                            color = TextMuted,
                            fontSize = 11.sp
                        )
                        val meta = buildList {
                            if (d.randomMac) add("Zufalls-MAC") else if (d.vendor.isNotBlank()) add(d.vendor)
                            if (d.deviceHint.isNotBlank()) add("DNS: ${d.deviceHint}")
                        }.joinToString(" · ")
                        if (meta.isNotBlank()) {
                            Text(meta, color = AccentCyan, fontSize = 11.sp)
                        }
                    }
                    if (d.mac.isNotBlank()) {
                        Spacer(Modifier.width(6.dp))
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp), horizontalAlignment = Alignment.End) {
                            OutlinedButton(onClick = { onTempAllow(d) }) {
                                Text("⏱ 15m", fontSize = 11.sp)
                            }
                            OutlinedButton(onClick = { onSendWoL(d) }) {
                                Text("WoL", fontSize = 11.sp)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingsScreen(
    profiles: List<ServerProfile>,
    activeProfileId: String,
    current: ServerConfig,
    loading: Boolean,
    onSelectProfile: (String) -> Unit,
    onDeleteProfile: (String) -> Unit,
    onSaveProfile: (String?, String, ServerConfig) -> Unit
) {
    val activeProfile = profiles.firstOrNull { it.id == activeProfileId }
    var editingId by remember(activeProfileId, activeProfile) { mutableStateOf<String?>(activeProfile?.id) }
    var profileName by remember(activeProfileId, activeProfile) { mutableStateOf(activeProfile?.name ?: "Standard") }
    var url by remember(current, activeProfileId) { mutableStateOf(current.serverUrl) }
    var user by remember(current, activeProfileId) { mutableStateOf(current.username) }
    var pass by remember(current, activeProfileId) { mutableStateOf(current.password) }
    var trustSelfSigned by remember(current, activeProfileId) { mutableStateOf(current.trustSelfSigned) }
    var dohUrl by remember(current, activeProfileId) { mutableStateOf(current.dohUrl) }
    var homeWifiAutoPause by remember(current, activeProfileId) { mutableStateOf(current.homeWifiAutoPause) }
    var splitTunnelPackages by remember(current, activeProfileId) { mutableStateOf(current.splitTunnelPackages) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("Server-Profile", fontWeight = FontWeight.Bold, fontSize = 16.sp)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            profiles.forEach { p ->
                FilterChip(
                    selected = editingId == p.id,
                    onClick = { onSelectProfile(p.id) },
                    label = { Text(p.name, fontSize = 12.sp) }
                )
            }
            OutlinedButton(
                onClick = {
                    editingId = null
                    profileName = "Server ${profiles.size + 1}"
                    url = ""
                    user = "admin"
                    pass = ""
                    trustSelfSigned = true
                    dohUrl = ""
                    homeWifiAutoPause = false
                    splitTunnelPackages = ""
                }
            ) {
                Text("+ Neu", fontSize = 12.sp)
            }
        }
        if (profiles.size > 1 && editingId != null) {
            TextButton(onClick = { editingId?.let(onDeleteProfile) }) {
                Text("Aktives Profil löschen", color = RoseDanger, fontSize = 12.sp)
            }
        }

        Text("LocalDNS Server-Verbindung", fontWeight = FontWeight.Bold, fontSize = 15.sp)
        OutlinedTextField(
            value = profileName,
            onValueChange = { profileName = it },
            label = { Text("Profilname (z. B. Zuhause / Zweitstandort)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        OutlinedTextField(
            value = url,
            onValueChange = { url = it },
            label = { Text("Server-URL (z. B. http://192.168.1.3:8080)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        OutlinedTextField(
            value = user,
            onValueChange = { user = it },
            label = { Text("Benutzername (Standard: admin)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        OutlinedTextField(
            value = pass,
            onValueChange = { pass = it },
            label = { Text("Admin-Passwort (leer falls Auth aus)") },
            visualTransformation = PasswordVisualTransformation(),
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
            Text("Selbstsigniertes LAN-Zertifikat akzeptieren", modifier = Modifier.weight(1f), fontSize = 13.sp)
            Switch(checked = trustSelfSigned, onCheckedChange = { trustSelfSigned = it })
        }

        Spacer(Modifier.height(6.dp))
        Text("Optional: DoH-Tunnel unterwegs (Port 443)", fontWeight = FontWeight.Bold, fontSize = 15.sp)
        OutlinedTextField(
            value = dohUrl,
            onValueChange = { dohUrl = it },
            label = { Text("DoH-URL (https://dns.../dns-query/TOKEN)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
            Text("Im Heim-WLAN automatisch pausieren", modifier = Modifier.weight(1f), fontSize = 13.sp)
            Switch(checked = homeWifiAutoPause, onCheckedChange = { homeWifiAutoPause = it })
        }
        OutlinedTextField(
            value = splitTunnelPackages,
            onValueChange = { splitTunnelPackages = it },
            label = { Text("App-Ausnahmen / Split-Tunneling (Paketnamen, kommagetrennt)") },
            placeholder = { Text("z. B. de.sparkasse.android, com.ing.diba") },
            minLines = 2,
            modifier = Modifier.fillMaxWidth()
        )
        Text(
            "Zugangsdaten werden verschlüsselt im Android Keystore gespeichert.",
            color = TextMuted,
            fontSize = 12.sp
        )
        Button(
            onClick = {
                onSaveProfile(
                    editingId,
                    profileName.trim().ifBlank { "Standard" },
                    ServerConfig(
                        serverUrl = url.trim(),
                        username = user.trim(),
                        password = pass,
                        trustSelfSigned = trustSelfSigned,
                        dohUrl = dohUrl.trim(),
                        splitTunnelPackages = splitTunnelPackages.trim(),
                        homeWifiAutoPause = homeWifiAutoPause
                    )
                )
            },
            enabled = !loading && url.isNotBlank(),
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(if (loading) "Teste Verbindung..." else "Profil speichern & testen")
        }
    }
}
