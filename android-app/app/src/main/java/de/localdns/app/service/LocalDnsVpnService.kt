package de.localdns.app.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import de.localdns.app.MainActivity
import de.localdns.app.R
import de.localdns.app.data.ConfigStore
import de.localdns.app.data.LocalDnsApi
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.nio.ByteBuffer

/**
 * Lightweight local DNS-only VPN tunnel forwarding UDP/53 queries over HTTPS (RFC 8484 DoH on port 443)
 * to the user's LocalDNS instance — ideal in hotel/corporate Wi-Fi networks that block DoT port 853.
 */
class LocalDnsVpnService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunFd: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopTunnel()
            return START_NOT_STICKY
        }
        startTunnel()
        return START_STICKY
    }

    private fun startTunnel() {
        val cfg = ConfigStore(this).load()
        val dohUrl = cfg.dohUrl.trim()
        if (!dohUrl.startsWith("https://")) {
            _status.value = "DoH-URL muss mit https:// beginnen"
            stopSelf()
            return
        }

        ensureNotificationChannel()
        startForeground(NOTIF_ID, buildNotification(dohUrl))

        if (cfg.homeWifiAutoPause) {
            scope.launch {
                if (isOnHomeLanWifi(cfg.serverUrl)) {
                    _isRunning.value = false
                    _status.value = "Im Heim-WLAN automatisch pausiert"
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                    return@launch
                }
                establishTunnel(cfg, dohUrl)
            }
            return
        }
        establishTunnel(cfg, dohUrl)
    }

    private fun isOnHomeLanWifi(serverUrl: String): Boolean {
        val raw = serverUrl.trim()
        if (raw.isBlank()) return false
        val cm = getSystemService(ConnectivityManager::class.java) ?: return false
        val net = cm.activeNetwork ?: return false
        val caps = cm.getNetworkCapabilities(net) ?: return false
        if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return false

        return try {
            val normalized = if (raw.startsWith("http://") || raw.startsWith("https://")) raw else "http://$raw"
            val uri = URI(normalized)
            val host = uri.host ?: return false
            val port = if (uri.port > 0) uri.port else if (uri.scheme == "https") 443 else 80
            val addr = InetAddress.getByName(host)
            if (addr !is Inet4Address || !addr.isSiteLocalAddress) return false
            Socket().use { sock ->
                sock.connect(InetSocketAddress(addr, port), 600)
                true
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun establishTunnel(cfg: de.localdns.app.data.ServerConfig, dohUrl: String) {
        try {
            val builder = Builder()
                .setSession("LocalDNS DoH Tunnel")
                .addAddress(VPN_CLIENT_IP, 32)
                .addDnsServer(VPN_DNS_IP)
                .addRoute(VPN_DNS_IP, 32)
                .setMtu(1500)

            // Exclude ourselves so our own HTTPS DoH requests bypass the TUN interface cleanly.
            runCatching { builder.addDisallowedApplication(packageName) }

            // User-configured Split-Tunneling exclusions (comma/semicolon/newline/whitespace separated package names).
            cfg.splitTunnelPackages
                .split(Regex("[,;\\s]+"))
                .map { it.trim() }
                .filter { it.isNotBlank() && it != packageName }
                .forEach { pkg -> runCatching { builder.addDisallowedApplication(pkg) } }

            tunFd?.close()
            tunFd = builder.establish() ?: run {
                _status.value = "VPN-Schnittstelle konnte nicht erstellt werden"
                stopSelf()
                return
            }

            _isRunning.value = true
            _status.value = "Aktiv (DoH über Port 443)"
            val fd = tunFd!!
            val httpClient = LocalDnsApi.buildHttpClient(cfg.trustSelfSigned)
            val dnsMedia = "application/dns-message".toMediaType()
            val outStream = FileOutputStream(fd.fileDescriptor)
            val writeLock = Any()

            scope.launch {
                val input = FileInputStream(fd.fileDescriptor)
                val packet = ByteArray(4096)
                while (_isRunning.value) {
                    val len = try {
                        input.read(packet)
                    } catch (_: Exception) {
                        break
                    }
                    if (len <= 0) continue

                    val copy = packet.copyOf(len)
                    val parsed = parseIPv4UdpDns(copy) ?: continue

                    scope.launch {
                        try {
                            val req = Request.Builder()
                                .url(dohUrl)
                                .header("Accept", "application/dns-message")
                                .post(parsed.dnsPayload.toRequestBody(dnsMedia))
                                .build()
                            httpClient.newCall(req).execute().use { resp ->
                                val replyBytes = resp.body?.bytes()
                                if (resp.isSuccessful && replyBytes != null && replyBytes.isNotEmpty()) {
                                    val ipReply = buildIPv4UdpReply(parsed, replyBytes)
                                    synchronized(writeLock) {
                                        outStream.write(ipReply)
                                    }
                                }
                            }
                        } catch (_: Exception) {
                            // Drop failed single query; client retries automatically.
                        }
                    }
                }
            }
        } catch (e: Exception) {
            _status.value = "Fehler: ${e.message}"
            stopTunnel()
        }
    }

    private fun stopTunnel() {
        _isRunning.value = false
        _status.value = "Aus"
        runCatching { tunFd?.close() }
        tunFd = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        stopTunnel()
        super.onRevoke()
    }

    override fun onDestroy() {
        _isRunning.value = false
        runCatching { tunFd?.close() }
        scope.cancel()
        super.onDestroy()
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val ch = NotificationChannel(
                CHANNEL_ID,
                "LocalDNS DoH-Tunnel",
                NotificationManager.IMPORTANCE_LOW
            )
            nm.createNotificationChannel(ch)
        }
    }

    private fun buildNotification(dohUrl: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, LocalDnsVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE
        )
        val host = dohUrl.removePrefix("https://").substringBefore("/")
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_shield_tile)
            .setContentTitle("LocalDNS DoH aktiv")
            .setContentText("Verschlüsseltes DNS über $host (Port 443)")
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(0, "Stoppen", stopIntent)
            .build()
    }

    private data class ParsedUdpDns(
        val srcIp: ByteArray,
        val dstIp: ByteArray,
        val srcPort: Int,
        val dstPort: Int,
        val dnsPayload: ByteArray
    )

    private fun parseIPv4UdpDns(pkt: ByteArray): ParsedUdpDns? {
        if (pkt.size < 28) return null
        val version = (pkt[0].toInt() ushr 4) and 0x0F
        if (version != 4) return null
        val ihl = (pkt[0].toInt() and 0x0F) * 4
        if (ihl < 20 || pkt.size < ihl + 8) return null
        val protocol = pkt[9].toInt() and 0xFF
        if (protocol != 17) return null // UDP only

        val srcPort = ((pkt[ihl].toInt() and 0xFF) shl 8) or (pkt[ihl + 1].toInt() and 0xFF)
        val dstPort = ((pkt[ihl + 2].toInt() and 0xFF) shl 8) or (pkt[ihl + 3].toInt() and 0xFF)
        if (dstPort != 53) return null

        val udpLen = ((pkt[ihl + 4].toInt() and 0xFF) shl 8) or (pkt[ihl + 5].toInt() and 0xFF)
        val payloadLen = udpLen - 8
        if (payloadLen <= 0 || ihl + 8 + payloadLen > pkt.size) return null

        return ParsedUdpDns(
            srcIp = pkt.copyOfRange(12, 16),
            dstIp = pkt.copyOfRange(16, 20),
            srcPort = srcPort,
            dstPort = dstPort,
            dnsPayload = pkt.copyOfRange(ihl + 8, ihl + 8 + payloadLen)
        )
    }

    private fun buildIPv4UdpReply(req: ParsedUdpDns, dnsReply: ByteArray): ByteArray {
        val totalLen = 20 + 8 + dnsReply.size
        val buf = ByteBuffer.allocate(totalLen)
        // IPv4 Header (20 bytes)
        buf.put(0x45.toByte()) // Version 4, IHL 5
        buf.put(0x00.toByte())
        buf.putShort(totalLen.toShort())
        buf.putShort(0)        // Identification
        buf.putShort(0x4000.toShort()) // Don't Fragment
        buf.put(64.toByte())   // TTL
        buf.put(17.toByte())   // UDP
        buf.putShort(0)        // Checksum placeholder
        buf.put(req.dstIp)     // Swap src/dst IP
        buf.put(req.srcIp)

        // UDP Header (8 bytes)
        buf.putShort(req.dstPort.toShort()) // Swap src/dst port
        buf.putShort(req.srcPort.toShort())
        buf.putShort((8 + dnsReply.size).toShort())
        buf.putShort(0) // Optional IPv4 UDP checksum = 0
        buf.put(dnsReply)

        val arr = buf.array()
        // Compute IPv4 header checksum
        var sum = 0
        for (i in 0 until 20 step 2) {
            sum += ((arr[i].toInt() and 0xFF) shl 8) or (arr[i + 1].toInt() and 0xFF)
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        val checksum = sum.inv() and 0xFFFF
        arr[10] = ((checksum ushr 8) and 0xFF).toByte()
        arr[11] = (checksum and 0xFF).toByte()
        return arr
    }

    companion object {
        const val ACTION_START = "de.localdns.app.ACTION_VPN_START"
        const val ACTION_STOP = "de.localdns.app.ACTION_VPN_STOP"
        private const val VPN_CLIENT_IP = "10.253.0.1"
        private const val VPN_DNS_IP = "10.253.0.2"
        private const val CHANNEL_ID = "localdns_doh_vpn"
        private const val NOTIF_ID = 4201

        private val _isRunning = MutableStateFlow(false)
        val isRunning: StateFlow<Boolean> = _isRunning

        private val _status = MutableStateFlow("Aus")
        val status: StateFlow<String> = _status
    }
}
