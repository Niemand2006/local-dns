package de.localdns.app.data

data class StatusSnapshot(
    val blockingEnabled: Boolean = true,
    val blockingActive: Boolean = true,
    val pauseRemainingSec: Int = 0,
    val blockedDomainsCount: Long = 0,
    val totalQueries: Long = 0,
    val blockedQueries: Long = 0,
    val localQueries: Long = 0,
    val blockRatio: Double = 0.0,
    val cacheEnabled: Boolean = true,
    val cacheEntries: Int = 0,
    val cacheHitRatio: Double = 0.0
)

data class QueryEntry(
    val id: Long,
    val timestamp: String,
    val clientIp: String,
    val clientName: String,
    val domain: String,
    val queryType: String,
    val status: String,
    val reason: String,
    val cached: Boolean
)

data class DeviceItem(
    val mac: String,
    val name: String,
    val ip: String,
    val vendor: String,
    val deviceHint: String,
    val randomMac: Boolean,
    val registered: Boolean,
    val lastActivity: String
)

data class GroupItem(
    val id: String,
    val name: String,
    val bypassBlocklists: Boolean = false,
    val bypassUntil: String = ""
)

data class ClusterNodeItem(
    val nodeId: String,
    val nodeName: String,
    val online: Boolean,
    val inSync: Boolean,
    val version: String,
    val lastError: String
)

data class ClusterSummary(
    val role: String = "standalone",
    val version: String = "",
    val peerCount: Int = 0,
    val nodes: List<ClusterNodeItem> = emptyList()
)

data class UpdaterSummary(
    val currentVersion: String = "",
    val latestVersion: String = "",
    val updateAvailable: Boolean = false,
    val canSelfUpdate: Boolean = false,
    val installPending: Boolean = false,
    val installPhase: String = "",
    val lastInstallErr: String = ""
)
