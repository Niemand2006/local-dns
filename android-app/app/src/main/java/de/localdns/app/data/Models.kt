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

data class GroupBudgetStatus(
    val groupId: String,
    val budgetId: String,
    val name: String,
    val limitMinutes: Int = 0,
    val usedMinutes: Int = 0,
    val remainingMinutes: Int = 0,
    val bonusMinutes: Int = 0,
    val percentUsed: Float = 0f,
    val exhausted: Boolean = false,
    val enabled: Boolean = true
)

data class GroupItem(
    val id: String,
    val name: String,
    val bypassBlocklists: Boolean = false,
    val bypassUntil: String = "",
    val focusUntil: String = "",
    val budgets: List<GroupBudgetStatus> = emptyList()
)

data class UptimeItem(
    val id: String,
    val name: String,
    val host: String,
    val port: Int,
    val mac: String = "",
    val up: Boolean = false,
    val checked: Boolean = false,
    val latencyMs: Long = 0,
    val uptimePct: Double = 0.0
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
    val enabled: Boolean = false,
    val autoInstall: Boolean = false,
    val githubRepo: String = "",
    val currentVersion: String = "",
    val latestVersion: String = "",
    val releaseUrl: String = "",
    val releaseNotes: String = "",
    val publishedAt: String = "",
    val updateAvailable: Boolean = false,
    val canSelfUpdate: Boolean = false,
    val arch: String = "",
    val debAssetName: String = "",
    val hasSha256Sums: Boolean = false,
    val lastChecked: String = "",
    val lastError: String = "",
    val installPending: Boolean = false,
    val installPhase: String = "",
    val lastInstallAt: String = "",
    val lastInstallMsg: String = "",
    val lastInstallErr: String = ""
)

data class ClusterUpdateResult(
    val nodeId: String,
    val nodeName: String,
    val success: Boolean,
    val message: String = "",
    val error: String = ""
)
