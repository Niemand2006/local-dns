package de.localdns.app.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Devices
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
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
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import de.localdns.app.data.DeviceItem
import de.localdns.app.data.GroupItem
import de.localdns.app.data.QueryEntry
import de.localdns.app.data.ServerConfig
import de.localdns.app.service.LocalDnsVpnService
import java.text.NumberFormat
import java.text.SimpleDateFormat
import java.time.Instant
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LocalDnsApp(
    vm: MainViewModel,
    onToggleVpn: (Boolean) -> Unit
) {
    val ui by vm.ui.collectAsState()
    val vpnRunning by LocalDnsVpnService.isRunning.collectAsState()
    val vpnStatus by LocalDnsVpnService.status.collectAsState()

    var tab by remember { mutableIntStateOf(if (ui.config.isConfigured) 0 else 3) }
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
                    if (tab < 3) {
                        IconButton(onClick = {
                            when (tab) {
                                0 -> vm.refreshDashboard()
                                1 -> vm.refreshQueries()
                                2 -> vm.refreshDevices()
                            }
                        }) {
                            Icon(Icons.Default.Refresh, contentDescription = "Aktualisieren", tint = AccentCyan)
                        }
                    }
                }
            )
        },
        bottomBar = {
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
                    icon = { Icon(Icons.Default.Settings, contentDescription = null) },
                    label = { Text("Setup") }
                )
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
                    onTriggerUpdate = { vm.triggerServerUpdate() },
                    onTriggerPeerUpdates = { vm.triggerClusterPeerUpdates() },
                    onToggleVpn = onToggleVpn,
                    onOpenSetup = { tab = 3 }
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
                    onTempAllow = { vm.tempAllowDevice(it, 15) }
                )
                else -> SettingsScreen(
                    current = ui.config,
                    loading = ui.loading,
                    onSave = { vm.saveAndTestConfig(it) }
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
    onTriggerUpdate: () -> Unit,
    onTriggerPeerUpdates: () -> Unit,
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

        // Gruppen-Schnellsteuerung (Punkt 1)
        if (ui.groups.isNotEmpty()) {
            Card(colors = CardDefaults.cardColors(containerColor = CardDark)) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Gruppen-Schnellsteuerung", fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    ui.groups.forEach { g ->
                        val bypassMs = remember(g.bypassUntil) {
                            runCatching { Instant.parse(g.bypassUntil).toEpochMilli() }.getOrDefault(0L)
                        }
                        val isTempPaused = bypassMs > System.currentTimeMillis()
                        val sub = when {
                            g.bypassBlocklists -> "Dauerhaft frei"
                            isTempPaused -> "Frei bis ${SimpleDateFormat("HH:mm", Locale.GERMANY).format(Date(bypassMs))}"
                            else -> "Aktiv"
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text(g.name, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                                Text(
                                    sub,
                                    color = if (g.bypassBlocklists || isTempPaused) AmberWarn else EmeraldGreen,
                                    fontSize = 11.sp
                                )
                            }
                            if (!g.bypassBlocklists) {
                                if (isTempPaused) {
                                    TextButton(onClick = { onPauseGroup(g, 0) }) {
                                        Text("Aktivieren", color = EmeraldGreen, fontSize = 12.sp)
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
                    }
                }
            }
        }

        // Cluster-Status & 1-Klick-Update (Punkt 2)
        if (ui.cluster.role != "standalone" || ui.updater.updateAvailable || ui.updater.installPending) {
            Card(colors = CardDefaults.cardColors(containerColor = CardDark)) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                        Text("Cluster & Updates", fontWeight = FontWeight.Bold, fontSize = 14.sp, modifier = Modifier.weight(1f))
                        if (ui.updater.currentVersion.isNotBlank()) {
                            Text(ui.updater.currentVersion, fontFamily = FontFamily.Monospace, color = TextMuted, fontSize = 11.sp)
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
                    }
                    if (ui.updater.installPending) {
                        Text("Update läuft (${ui.updater.installPhase.ifBlank { "bitte warten" }})…", color = AmberWarn, fontSize = 12.sp)
                    } else if (ui.updater.updateAvailable) {
                        Text("Neue Version verfügbar: ${ui.updater.latestVersion}", color = EmeraldGreen, fontSize = 12.sp)
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        if (ui.updater.updateAvailable && ui.updater.canSelfUpdate && !ui.updater.installPending) {
                            Button(onClick = onTriggerUpdate, modifier = Modifier.weight(1f)) {
                                Text("Update ${ui.updater.latestVersion}", fontSize = 12.sp)
                            }
                        }
                        if (ui.cluster.role == "primary" && ui.cluster.peerCount > 0) {
                            OutlinedButton(onClick = onTriggerPeerUpdates, modifier = Modifier.weight(1f)) {
                                Text("Cluster updaten", fontSize = 12.sp)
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
private fun DevicesScreen(devices: List<DeviceItem>, onTempAllow: (DeviceItem) -> Unit) {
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
                        Spacer(Modifier.width(8.dp))
                        OutlinedButton(onClick = { onTempAllow(d) }) {
                            Text("⏱ 15m", fontSize = 12.sp)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingsScreen(current: ServerConfig, loading: Boolean, onSave: (ServerConfig) -> Unit) {
    var url by remember(current) { mutableStateOf(current.serverUrl) }
    var user by remember(current) { mutableStateOf(current.username) }
    var pass by remember(current) { mutableStateOf(current.password) }
    var trustSelfSigned by remember(current) { mutableStateOf(current.trustSelfSigned) }
    var dohUrl by remember(current) { mutableStateOf(current.dohUrl) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("LocalDNS Server-Verbindung", fontWeight = FontWeight.Bold, fontSize = 16.sp)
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
        Text(
            "Zugangsdaten werden verschlüsselt im Android Keystore gespeichert.",
            color = TextMuted,
            fontSize = 12.sp
        )
        Button(
            onClick = {
                onSave(
                    ServerConfig(
                        serverUrl = url.trim(),
                        username = user.trim(),
                        password = pass,
                        trustSelfSigned = trustSelfSigned,
                        dohUrl = dohUrl.trim()
                    )
                )
            },
            enabled = !loading && url.isNotBlank(),
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(if (loading) "Teste Verbindung..." else "Speichern & Verbindung testen")
        }
    }
}
