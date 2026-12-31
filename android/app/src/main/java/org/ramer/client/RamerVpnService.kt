package org.ramer.client

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.system.Os
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import org.json.JSONObject
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * RamerVpnService
 * Non-root Android VpnService with Telegram-only DNS split-tunneling,
 * crash-proof Foreground Service transitions, strict FD lifecycle control,
 * and serialized native Go core teardown.
 */
class RamerVpnService : VpnService() {
    companion object {
        const val ACTION_CONNECT = "org.ramer.action.CONNECT"
        const val ACTION_DISCONNECT = "org.ramer.action.DISCONNECT"
        const val ACTION_NOTIF_DISCONNECT = "org.ramer.action.NOTIF_DISCONNECT"
        const val ACTION_STATE_CHANGED = "org.ramer.action.STATE_CHANGED"
        const val EXTRA_PROFILE_JSON = "profile_json"
        const val EXTRA_CONNECTED = "connected"
        const val EXTRA_STATE = "state" // "connecting" | "connected" | "failed" | "disconnected"
        const val EXTRA_ERROR = "error"
        const val EXTRA_NOTICE = "notice"
        private const val CHANNEL_ID = "ramer_vpn_channel"
        private const val NOTIF_ID = 1
        private const val KEY_CONNECTED_SINCE_MS = "connected_since_epoch_ms"
        const val KEY_NO_DATA_WATCHDOG_ENABLED = "opt_no_data_watchdog_enabled"

        @Volatile
        private var nativeExecutor = Executors.newSingleThreadExecutor()
        private val nativeLifecycleLock = Any()
        private val shutdownLock = Any()

        @Volatile
        private var nativeOpInFlightSinceMs: Long = 0L

        @Volatile
        private var nativeCoreStarted: Boolean = false

        private fun getReadyNativeExecutor(forceRecoverIfStuckMs: Long = 0L): java.util.concurrent.ExecutorService {
            val startedAt = nativeOpInFlightSinceMs
            val now = System.currentTimeMillis()
            if (forceRecoverIfStuckMs > 0L && startedAt > 0L && (now - startedAt) >= forceRecoverIfStuckMs) {
                fastInterruptNativeTunnelAsync()
                nativeOpInFlightSinceMs = 0L
                nativeCoreStarted = false
                nativeExecutor = Executors.newSingleThreadExecutor { r ->
                    Thread(r, "ramvpn-native-recovered").apply { isDaemon = true }
                }
            }
            return nativeExecutor
        }

        @Volatile
        private var activeInstance: RamerVpnService? = null

        @Volatile
        var isServiceRunning: Boolean = false

        @Volatile
        var pendingStartRequest: Boolean = false

        @Volatile
        var cancelledBeforeStart: Boolean = false

        @Volatile
        var currentConnectionState: String = "disconnected"

        @Volatile
        var connectedSinceEpochMs: Long = 0L

        fun getConnectedSinceEpochMs(context: Context): Long {
            val mem = connectedSinceEpochMs
            if (mem > 0L) return mem
            if (!isServiceRunning) return 0L
            return try {
                val saved = RamerSecurePrefs.open(context)
                    .getLong(KEY_CONNECTED_SINCE_MS, 0L)
                if (saved > 0L) connectedSinceEpochMs = saved
                saved
            } catch (_: Throwable) {
                0L
            }
        }

        private fun persistConnectedSinceMs(context: Context, epochMs: Long) {
            connectedSinceEpochMs = epochMs
            try {
                RamerSecurePrefs.open(context)
                    .edit()
                    .putLong(KEY_CONNECTED_SINCE_MS, epochMs)
                    .apply()
            } catch (_: Throwable) {
            }
        }

        private fun fastInterruptNativeTunnelAsync() {
            Thread({
                try {
                    TorProcessManager.stopTor()
                } catch (_: Throwable) {
                }
                try {
                    RamerNative.stopTunnel()
                } catch (_: Throwable) {
                }
            }, "ramvpn-fast-stop").apply {
                isDaemon = true
                start()
            }
        }

        fun requestDisconnectFromUi(context: Context) {
            cancelledBeforeStart = true
            val wasPending = pendingStartRequest
            pendingStartRequest = false
            val inst = activeInstance
            if (inst != null) {
                // Delegate atomically to active service instance and interrupt native TUN immediately
                inst.triggerUiDisconnect()
                return
            }
            isServiceRunning = false
            currentConnectionState = "disconnected"
            persistConnectedSinceMs(context, 0L)
            fastInterruptNativeTunnelAsync()
            try {
                getReadyNativeExecutor(forceRecoverIfStuckMs = 4500L).execute {
                    synchronized(nativeLifecycleLock) {
                        nativeCoreStarted = false
                        try {
                            RamerNative.stopTunnel()
                        } catch (_: Throwable) {
                        }
                    }
                }
            } catch (_: Throwable) {
            }
            // Do not stopService() while ContextCompat.startForegroundService() is pending;
            // let onStartCommand promote to foreground first and exit via cancelledBeforeStart.
            if (!wasPending) {
                try {
                    context.stopService(Intent(context, RamerVpnService::class.java))
                } catch (_: Throwable) {
                }
            }
        }

        fun syncConnectedNotificationFromUi(countryCode: String, bytesUp: Long, bytesDown: Long) {
            val inst = activeInstance ?: return
            inst.syncConnectedFromUi(countryCode, bytesUp, bytesDown)
        }
    }

    @Volatile
    private var sessionToken: Long = 0L

    @Volatile
    private var foregroundPromoted: Boolean = false

    @Volatile
    private var serviceDestroyed: Boolean = false

    @Volatile
    private var latestStartId: Int = 0

    @Volatile
    private var lastCompletedSessionToken: Long = -1L

    @Volatile
    private var watchdogThread: Thread? = null

    @Volatile
    private var lastNotifConnected: Boolean = false

    @Volatile
    private var lastNotifCountry: String = ""

    @Volatile
    private var lastNotifBytesDown: Long = -1L

    @Volatile
    private var lastNotifBytesUp: Long = -1L

    @Volatile
    private var lastNotifPushMs: Long = 0L

    @Volatile
    private var lastModeLabel: String = "Aether رایگان"

    @Volatile
    private var lastStartIntent: Intent? = null

    private val DNS_TUNNEL_MODES = setOf(
        "blackout-dns", "dns", "soar", "soar_ssh", "dnstt", "dnstt_ssh",
        "vaydns", "vaydns_ssh", "sayedns", "sayedns_ssh", "noizdns", "noizdns_ssh", "doh"
    )

    private val EXTRA_AUTO_RESTART = "org.ramer.client.EXTRA_AUTO_RESTART"
    private val EXTRA_STALL_RESTART_COUNT = "org.ramer.client.EXTRA_STALL_RESTART_COUNT"
    private val MAX_CONSECUTIVE_STALL_RESTARTS = 5

    private val pendingPfdLock = Any()

    @Volatile
    private var pendingEstablishedPfd: ParcelFileDescriptor? = null

    private var notifReceiverRegistered: Boolean = false

    private val networkCallbackLock = Any()

    @Volatile
    private var underlyingNetworkCallback: ConnectivityManager.NetworkCallback? = null

    private val notifDisconnectReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == ACTION_NOTIF_DISCONNECT && !serviceDestroyed) {
                cancelledBeforeStart = false
                shutdownTunnelAndService(null, "disconnected")
            }
        }
    }

    private val mainHandler = Handler(Looper.getMainLooper())

    private fun registerUnderlyingNetworkCallback() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        unregisterUnderlyingNetworkCallback()
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                if (!serviceDestroyed && isServiceRunning) {
                    try {
                        setUnderlyingNetworks(arrayOf(network))
                    } catch (_: Throwable) {
                    }
                }
            }

            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                if (!serviceDestroyed && isServiceRunning &&
                    networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                ) {
                    try {
                        setUnderlyingNetworks(arrayOf(network))
                    } catch (_: Throwable) {
                    }
                }
            }

            override fun onLost(network: Network) {
                if (!serviceDestroyed && isServiceRunning) {
                    try {
                        val active = cm.activeNetwork
                        if (active != null && active != network) {
                            val caps = cm.getNetworkCapabilities(active)
                            if (caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                                setUnderlyingNetworks(arrayOf(active))
                                return
                            }
                        }
                        setUnderlyingNetworks(null)
                    } catch (_: Throwable) {
                    }
                }
            }
        }
        synchronized(networkCallbackLock) {
            try {
                cm.registerNetworkCallback(request, cb)
                underlyingNetworkCallback = cb
            } catch (_: Throwable) {
                underlyingNetworkCallback = null
            }
        }
    }

    private fun unregisterUnderlyingNetworkCallback() {
        val cb = synchronized(networkCallbackLock) {
            val existing = underlyingNetworkCallback
            underlyingNetworkCallback = null
            existing
        } ?: return
        try {
            getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
        } catch (_: Throwable) {
        }
    }

    fun triggerUiDisconnect() {
        cancelledBeforeStart = false
        closePendingPfdSafely()
        fastInterruptNativeTunnelAsync()
        shutdownTunnelAndService(null, "disconnected")
    }

    fun syncConnectedFromUi(countryCode: String, bytesUp: Long, bytesDown: Long) {
        val tok = sessionToken
        if (tok == 0L || serviceDestroyed || !isServiceRunning || currentConnectionState == "connected") {
            return
        }
        if (connectedSinceEpochMs <= 0L) {
            persistConnectedSinceMs(this, System.currentTimeMillis())
        }
        currentConnectionState = "connected"
        val syncLang = AppI18n.loadLang(this)
        val countryLabel = RamerConfigEngine.countryDisplayLabel(countryCode.trim())
        updateLiveNotification(
            expectedToken = tok,
            title = AppI18n.notifConnectedTitle(syncLang, lastModeLabel),
            subtitle = AppI18n.chipConnected(syncLang, false),
            isConnected = true,
            countryText = countryLabel,
            bytesDown = bytesDown.coerceAtLeast(0L),
            bytesUp = bytesUp.coerceAtLeast(0L),
            force = true
        )
    }

    override fun onCreate() {
        super.onCreate()
        serviceDestroyed = false
        activeInstance = this
        try {
            ContextCompat.registerReceiver(
                this,
                notifDisconnectReceiver,
                IntentFilter(ACTION_NOTIF_DISCONNECT),
                ContextCompat.RECEIVER_NOT_EXPORTED
            )
            notifReceiverRegistered = true
        } catch (_: Throwable) {
        }
        ensureXrayGeoAssetsAsync()
    }

    private fun ensureXrayGeoAssetsAsync() {
        val dir = File(noBackupFilesDir, "xray").apply { mkdirs() }
        try {
            Os.setenv("XRAY_LOCATION_ASSET", dir.absolutePath, true)
        } catch (_: Throwable) {
        }
        Thread({
            for (name in listOf("geoip.dat", "geosite.dat")) {
                val dest = File(dir, name)
                if (dest.exists() && dest.length() > 50_000L) continue
                try {
                    assets.open("xray/$name").use { inp ->
                        val tmp = File(dir, "$name.tmp")
                        tmp.outputStream().use { out -> inp.copyTo(out) }
                        if (tmp.length() > 50_000L) {
                            if (dest.exists()) dest.delete()
                            tmp.renameTo(dest)
                        } else {
                            tmp.delete()
                        }
                    }
                } catch (_: Throwable) {
                    // Asset may be absent in minimal local builds; Xray still runs without geo files.
                }
            }
        }, "ramer-xray-geo").apply {
            isDaemon = true
            start()
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        activeInstance = this
        serviceDestroyed = false
        latestStartId = startId
        pendingStartRequest = false
        if (intent?.action == ACTION_DISCONNECT) {
            cancelledBeforeStart = false
            lastStartIntent = null
            if (!foregroundPromoted && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                promoteToForegroundSafely("RAM VPN", AppI18n.notifDisconnecting(AppI18n.loadLang(this)))
            }
            shutdownTunnelAndService(null, "disconnected")
            return START_NOT_STICKY
        }

        val isAutoRestart = intent?.getBooleanExtra(EXTRA_AUTO_RESTART, false) == true
        val initialStallRestarts = if (isAutoRestart) {
            intent?.getIntExtra(EXTRA_STALL_RESTART_COUNT, 0)?.coerceAtLeast(0) ?: 0
        } else {
            0
        }
        val profileJson = intent?.getStringExtra(EXTRA_PROFILE_JSON)
            ?: """{"mode":"aether","regime":"auto","endpoint":"","connect_timeout_sec":300,"fragment_size":5,"max_qps_per_resolver":8,"domestic_suffixes":[".ir"],"enforce_e2e_encryption":true}"""
        if (intent != null && intent.hasExtra(EXTRA_PROFILE_JSON)) {
            lastStartIntent = Intent(intent).apply {
                removeExtra(EXTRA_AUTO_RESTART)
                removeExtra(EXTRA_STALL_RESTART_COUNT)
            }
        }

        var tunnelMode = "aether"
        var tunnelRegime = "auto"
        var connectionMode = "vpn"
        var isProxyMode = false
        var localSocksAddr = "127.0.0.1:10808"
        var localHttpAddr = "127.0.0.1:10809"
        var psiphonViaAether = true
        var torViaAether = true
        var torTunnelType = "auto"
        var torSocksPort = 19050
        var torControlPort = 19051
        var torExitCountry = ""
        var torBridges = ""
        var ikev2ViaAether = false
        var killSwitch = true
        var customDnsEnabled = false
        var customDnsRaw = ""
        var aiUnlockEnabled = false
        var bypassIran = true
        var splitTunnelMode = "all"
        val splitTunnelPackages = LinkedHashSet<String>()
        var modeLabel = "Aether رایگان"
        var timeoutSec = 300
        try {
            val obj = JSONObject(profileJson)
            timeoutSec = obj.optInt("connect_timeout_sec", 300).coerceIn(15, 360)
            tunnelMode = obj.optString("mode", "aether")
            tunnelRegime = obj.optString("regime", "auto")
            connectionMode = obj.optString("connection_mode", "vpn")
            isProxyMode = connectionMode.equals("proxy", ignoreCase = true)
            localSocksAddr = obj.optString("local_socks_addr", "127.0.0.1:10808")
            localHttpAddr = obj.optString("local_http_addr", "127.0.0.1:10809")
            psiphonViaAether = obj.optBoolean("psiphon_via_aether", true)
            torViaAether = obj.optBoolean("tor_via_aether", true)
            torTunnelType = obj.optString("tor_tunnel_type", "auto").trim().lowercase(java.util.Locale.US).ifEmpty { "auto" }
            torSocksPort = obj.optInt("tor_socks_port", 19050).coerceIn(1024, 65535)
            torControlPort = obj.optInt("tor_control_port", 19051).coerceIn(1024, 65535)
            torExitCountry = obj.optString("tor_exit_country", "").trim()
            torBridges = obj.optString("tor_bridges", "")
            ikev2ViaAether = obj.optBoolean("ikev2_via_aether", false)
            killSwitch = obj.optBoolean("kill_switch", true)
            customDnsEnabled = obj.optBoolean("custom_dns_enabled", false)
            customDnsRaw = obj.optString("custom_dns", "").trim()
            aiUnlockEnabled = obj.optBoolean("ai_unlock_enabled", false)
            val domArr = obj.optJSONArray("domestic_suffixes")
            bypassIran = obj.optBoolean("bypass_iran", domArr == null || domArr.length() > 0)
            splitTunnelMode = obj.optString("split_tunnel_mode", "all").lowercase(java.util.Locale.US)
            if (splitTunnelMode !in listOf("all", "include", "exclude")) {
                splitTunnelMode = "all"
            }
            val pkgArr = obj.optJSONArray("split_tunnel_packages")
            if (pkgArr != null) {
                for (i in 0 until pkgArr.length()) {
                    val pkg = pkgArr.optString(i, "").trim()
                    if (pkg.isNotEmpty() && pkg != packageName) {
                        splitTunnelPackages.add(pkg)
                    }
                }
            }
            val modeLang = AppI18n.loadLang(this)
            modeLabel = AppI18n.vpnModeLabel(
                lang = modeLang,
                tunnelMode = tunnelMode,
                tunnelRegime = tunnelRegime,
                psiphonViaAether = psiphonViaAether,
                torViaAether = torViaAether,
                ikev2ViaAether = ikev2ViaAether
            )
            if (isProxyMode) {
                modeLabel = "$modeLabel · Proxy ($localSocksAddr / $localHttpAddr)"
            }
        } catch (_: Throwable) {
        }

        persistConnectedSinceMs(this, 0L)
        val myToken = System.nanoTime()
        sessionToken = myToken
        lastCompletedSessionToken = -1L
        lastModeLabel = modeLabel
        lastNotifConnected = false
        lastNotifCountry = ""
        lastNotifBytesDown = -1L
        lastNotifBytesUp = -1L
        lastNotifPushMs = 0L
        watchdogThread?.interrupt()
        watchdogThread = null

        // Guarantee foreground promotion IMMEDIATELY before any return path (open padlock = connecting)
        val initLang = AppI18n.loadLang(this)
        promoteToForegroundSafely(
            title = modeLabel,
            subtitle = AppI18n.notifConnecting(initLang),
            isConnected = false
        )

        if (cancelledBeforeStart) {
            cancelledBeforeStart = false
            shutdownTunnelAndService(null, "disconnected")
            return START_NOT_STICKY
        }

        closePendingPfdSafely()
        if (!isProxyMode) {
            val tunMtu = when {
                tunnelMode in listOf("xray", "vless", "vmess", "trojan", "ss", "anytls", "snell", "wireguard", "amneziawg", "socks", "http") -> 1400
                (tunnelMode == "aether" || tunnelMode == "warp") && tunnelRegime == "mci" -> 1120
                (tunnelMode == "aether" || tunnelMode == "warp") && tunnelRegime in listOf("auto", "masque", "extreme", "severe", "blackout") -> 1200
                tunnelMode == "psiphon" && (psiphonViaAether || tunnelRegime in listOf("severe", "blackout")) -> 1200
                tunnelMode in listOf("tor", "onion", "tor-aether") -> if (torViaAether) 1180 else 1280
                tunnelMode in listOf("firefox", "ff", "fpn", "firefox-vpn") -> 1400
                (tunnelMode == "ikev2" || tunnelMode == "relay" || tunnelMode == "ikev2-eap") && ikev2ViaAether -> 1140
                tunnelMode == "ikev2" || tunnelMode == "relay" || tunnelMode == "ikev2-eap" -> 1260
                tunnelMode in DNS_TUNNEL_MODES -> 1320
                else -> 1280
            }

            // Android VpnService forbids combining addAllowedApplication and addDisallowedApplication!
            val iranianSet = if (bypassIran) collectInstalledIranianPackages() else emptySet()
            val effectiveIncluded = if (splitTunnelMode == "include") {
                splitTunnelPackages.filter { pkg ->
                    pkg != packageName && (!bypassIran || pkg !in iranianSet) && isPackageInstalled(pkg)
                }
            } else {
                emptyList()
            }

            fun parseRawDnsIps(raw: String): List<String> {
                val ipv4Regex = Regex("^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$")
                val out = LinkedHashSet<String>()
                raw.split(Regex("[,;\\s]+")).forEach { token ->
                    var t = token.trim()
                    if (t.isEmpty() || t.startsWith("https://", ignoreCase = true) || t.startsWith("http://", ignoreCase = true)) {
                        return@forEach
                    }
                    t = t.removePrefix("tcp://").removePrefix("udp://").removePrefix("TCP://").removePrefix("UDP://")
                    if (t.startsWith("[") && t.contains("]")) {
                        t = t.substringAfter("[").substringBefore("]")
                    } else if (t.count { it == ':' } == 1 && !t.startsWith(":")) {
                        t = t.substringBeforeLast(":")
                    }
                    if (ipv4Regex.matches(t) || (t.count { it == ':' } >= 2 && !t.contains(":::") && t.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' || it == ':' })) {
                        out.add(t)
                    }
                }
                return out.toList()
            }

            fun configureTunBuilder(ipv6PrefixLen: Int, useBlocking: Boolean): Builder? {
                val parsedCustomDnsIps = if (customDnsEnabled) parseRawDnsIps(customDnsRaw) else emptyList()
                val customIpv6Dns = parsedCustomDnsIps.filter { it.contains(":") }
                val effectiveDnsIps = if (parsedCustomDnsIps.isNotEmpty()) {
                    parsedCustomDnsIps
                } else {
                    listOf("1.1.1.1", "8.8.8.8")
                }

                val b = Builder()
                    .setSession("RAM VPN")
                    .setMtu(tunMtu)
                    .addAddress("172.19.0.1", 30)
                    .addRoute("0.0.0.0", 0)
                effectiveDnsIps.forEach { dnsIp ->
                    try {
                        b.addDnsServer(dnsIp)
                    } catch (_: Throwable) {
                    }
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    try {
                        b.setMetered(false)
                    } catch (_: Throwable) {
                    }
                }

                var ipv6AndBlockingConfigured = true
                if (ipv6PrefixLen > 0) {
                    try {
                        if (ipv6PrefixLen == 128) {
                            b.addAddress("fdfe:dcba:9876::1", 128)
                        } else {
                            b.addAddress("fdfe:dcba:9876::1", ipv6PrefixLen)
                        }
                        if (!aiUnlockEnabled && customIpv6Dns.isEmpty()) {
                            b.addDnsServer("2606:4700:4700::1111")
                        }
                        b.addRoute("::", 0)
                    } catch (_: Throwable) {
                        ipv6AndBlockingConfigured = false
                    }
                }

                if (killSwitch && useBlocking) {
                    try {
                        b.setBlocking(true)
                    } catch (_: Throwable) {
                        ipv6AndBlockingConfigured = false
                    }
                    if (!ipv6AndBlockingConfigured) {
                        return null
                    }
                }

                if (splitTunnelMode == "include" && effectiveIncluded.isNotEmpty()) {
                    effectiveIncluded.forEach { pkg ->
                        try {
                            b.addAllowedApplication(pkg)
                        } catch (_: Throwable) {
                        }
                    }
                } else {
                    try {
                        b.addDisallowedApplication(packageName)
                    } catch (_: Throwable) {
                    }
                    if (splitTunnelMode == "exclude") {
                        splitTunnelPackages.forEach { pkg ->
                            if (pkg != packageName && isPackageInstalled(pkg)) {
                                try {
                                    b.addDisallowedApplication(pkg)
                                } catch (_: Throwable) {
                                }
                            }
                        }
                    }
                    if (bypassIran) {
                        iranianSet.forEach { pkg ->
                            try {
                                b.addDisallowedApplication(pkg)
                            } catch (_: Throwable) {
                            }
                        }
                    }
                }
                return b
            }

            // Try strict dual-stack IPv6 (/128 -> /64) with blocking first; fall back to IPv4-only if ROM/kernel rejects IPv6 TUN setup.
            val establishPlans = listOf(
                Pair(128, killSwitch),
                Pair(64, killSwitch),
                Pair(0, killSwitch)
            )
            var established: ParcelFileDescriptor? = null
            var lastEstablishError: String? = null
            for ((v6Prefix, blockMode) in establishPlans) {
                val candBuilder = configureTunBuilder(v6Prefix, blockMode) ?: continue
                try {
                    val res = candBuilder.establish()
                    if (res != null) {
                        established = res
                        break
                    }
                } catch (t: Throwable) {
                    lastEstablishError = t.message?.trim()?.takeIf { it.isNotEmpty() } ?: t::class.java.simpleName
                }
            }
            if (established == null) {
                val errLang = AppI18n.loadLang(this)
                val hint = if (!lastEstablishError.isNullOrEmpty()) {
                    AppI18n.vpnErrText(errLang, "tun_fail_detail", lastEstablishError)
                } else {
                    AppI18n.vpnErrText(errLang, "tun_fail")
                }
                shutdownTunnelAndService(hint, "failed")
                return START_NOT_STICKY
            }
            synchronized(pendingPfdLock) {
                pendingEstablishedPfd = established
            }
            registerUnderlyingNetworkCallback()
        } else {
            unregisterUnderlyingNetworkCallback()
        }

        isServiceRunning = true
        currentConnectionState = "connecting"
        notifyStateChanged(connected = true, state = "connecting", errorMsg = null)

        val startFinished = AtomicBoolean(false)
        try {
            // If a prior native Go call stalled > 6s, replace the executor and fast-interrupt so Connect never wedges forever.
            getReadyNativeExecutor(forceRecoverIfStuckMs = 6000L).execute {
                var err = ""
                nativeOpInFlightSinceMs = System.currentTimeMillis()
                try {
                    val useDirectLock = (sessionToken == myToken)
                    if (useDirectLock) {
                        synchronized(nativeLifecycleLock) {
                            if (sessionToken != myToken) {
                                closePendingPfdSafely()
                                return@synchronized
                            }
                            stopActiveCoreLocked()
                            if (sessionToken != myToken) {
                                closePendingPfdSafely()
                                return@synchronized
                            }
                            val tunFd = if (isProxyMode) {
                                closePendingPfdSafely()
                                -1
                            } else {
                                val fd = detachPendingPfdSafely()
                                if (fd <= 0) {
                                    err = AppI18n.vpnErrText(AppI18n.loadLang(this@RamerVpnService), "tun_fail")
                                    return@synchronized
                                }
                                fd
                            }
                            nativeCoreStarted = true
                            err = RamerNative.startTunnel(tunFd, profileJson)
                            if (err.isNotEmpty()) {
                                nativeCoreStarted = false
                            }
                        }
                    }
                    if (err.isNotEmpty() && sessionToken == myToken) {
                        shutdownTunnelAndService(err, "failed")
                    }
                } catch (t: Throwable) {
                    nativeCoreStarted = false
                    closePendingPfdSafely()
                    if (sessionToken == myToken) {
                        val fallbackErr = AppI18n.vpnErrText(AppI18n.loadLang(this@RamerVpnService), "core_unexpected")
                        shutdownTunnelAndService(t.message ?: fallbackErr, "failed")
                    }
                } finally {
                    nativeOpInFlightSinceMs = 0L
                    startFinished.set(true)
                }
            }
        } catch (_: Throwable) {
            nativeOpInFlightSinceMs = 0L
            startFinished.set(true)
            closePendingPfdSafely()
            shutdownTunnelAndService(AppI18n.vpnErrText(AppI18n.loadLang(this), "core_launch_fail"), "failed")
            return START_NOT_STICKY
        }

        // Watchdog thread: waits cleanly for StartTunnel() initialization before treating "idle" as stopped,
        // then drives Connecting -> Connected notification transition & BigTextStyle stats.
        val wt = Thread({
            val startWaitMs = System.currentTimeMillis()
            val deadlineMs = startWaitMs + (timeoutSec + 4) * 1000L
            var hasConnected = false
            var hasSeenNonIdleState = false
            var torSpawned = false
            var torSpawnedAtMs = 0L
            var lastBytesDown = -1L
            var lastBytesUp = -1L
            var pendingDemandSinceMs = 0L
            var consecutiveStallRestarts = initialStallRestarts
            val isTorSession = tunnelMode in listOf("tor", "onion", "tor-aether")
            // Universal 15-second stall watchdog: fires ONLY when user sends outgoing data with no incoming reply.
            val noDataRestartMs = 15_000L

            while (sessionToken == myToken && isServiceRunning && !serviceDestroyed && !Thread.currentThread().isInterrupted) {
                try {
                    if (sessionToken != myToken || !isServiceRunning || serviceDestroyed) break
                    val raw = RamerNative.getStatsJson()
                    if (sessionToken != myToken || !isServiceRunning || serviceDestroyed) break
                    val obj = JSONObject(raw)
                    val state = obj.optString("connect_state", "connecting")
                    val lastErr = obj.optString("last_error", "")
                    val countryCode = obj.optString("country_code", "").trim()
                    val countryLabel = RamerConfigEngine.countryDisplayLabel(countryCode)
                    val bytesDown = obj.optLong("bytes_down", 0L).coerceAtLeast(0L)
                    val bytesUp = obj.optLong("bytes_up", 0L).coerceAtLeast(0L)
                    val torUpstreamSocks = obj.optString("tor_upstream_socks", "").trim()
                    val nowMs = System.currentTimeMillis()

                    if (isTorSession && !torSpawned && torUpstreamSocks.isNotEmpty() && state == "connecting") {
                        torSpawned = true
                        torSpawnedAtMs = nowMs
                        val upstreamArg = if (torUpstreamSocks.equals("direct", ignoreCase = true)) null else torUpstreamSocks
                        Thread({
                            val ok = TorProcessManager.startTor(
                                context = applicationContext,
                                socksPort = torSocksPort,
                                controlPort = torControlPort,
                                upstreamSocksProxy = upstreamArg,
                                exitCountry = torExitCountry,
                                rawBridges = torBridges,
                                tunnelType = torTunnelType
                            )
                            if (!ok && sessionToken == myToken && isServiceRunning && !serviceDestroyed) {
                                shutdownTunnelAndService(
                                    TorProcessManager.lastError.ifEmpty { AppI18n.vpnErrText(AppI18n.loadLang(this@RamerVpnService), "tor_start_fail") },
                                    "failed"
                                )
                            }
                        }, "ramer-tor-launch").apply {
                            isDaemon = true
                            start()
                        }
                    } else if (isTorSession && torSpawned && state == "connecting") {
                        if (!TorProcessManager.isRunning() && (nowMs - torSpawnedAtMs) > 3500L && sessionToken == myToken) {
                            val torErr = TorProcessManager.lastError.ifEmpty {
                                TorProcessManager.lastBootstrapLine.ifEmpty {
                                    AppI18n.vpnErrText(AppI18n.loadLang(this@RamerVpnService), "tor_stopped")
                                }
                            }
                            shutdownTunnelAndService(torErr, "failed")
                            break
                        }
                        val pct = TorProcessManager.lastBootstrapProgress
                        if (pct in 0..100 && sessionToken == myToken) {
                            val torLang = AppI18n.loadLang(this@RamerVpnService)
                            updateLiveNotification(
                                expectedToken = myToken,
                                title = AppI18n.notifConnectingTitle(torLang, modeLabel),
                                subtitle = AppI18n.notifTorBootstrap(torLang, pct),
                                isConnected = false,
                                countryText = countryLabel,
                                bytesDown = bytesDown,
                                bytesUp = bytesUp,
                                force = false
                            )
                        }
                    }

                    if (state == "idle") {
                        // Never exit prematurely at t=0 while nativeExecutor is still running stopActiveCoreLocked/StartTunnel!
                        if (hasSeenNonIdleState || (startFinished.get() && (nowMs - startWaitMs > 1500L))) {
                            break
                        }
                        if (!hasSeenNonIdleState && (nowMs - startWaitMs > 18_000L) && sessionToken == myToken) {
                            // Unstick any wedged Go start/stop call so subsequent connects always start clean.
                            getReadyNativeExecutor(forceRecoverIfStuckMs = 1L)
                            shutdownTunnelAndService(
                                AppI18n.vpnErrText(AppI18n.loadLang(this@RamerVpnService), "core_timeout"),
                                "failed"
                            )
                            break
                        }
                        try {
                            Thread.sleep(150L)
                        } catch (_: InterruptedException) {
                            break
                        }
                        continue
                    }
                    hasSeenNonIdleState = true

                    if (state == "failed" && sessionToken == myToken) {
                        val msg = lastErr.ifEmpty { AppI18n.vpnErrText(AppI18n.loadLang(this@RamerVpnService), "connect_failed") }
                        shutdownTunnelAndService(msg, "failed")
                        break
                    }

                    if (!hasConnected) {
                        if (state == "connected" && sessionToken == myToken) {
                            hasConnected = true
                            lastBytesDown = bytesDown
                            lastBytesUp = bytesUp
                            pendingDemandSinceMs = 0L
                            if (connectedSinceEpochMs <= 0L) {
                                persistConnectedSinceMs(this@RamerVpnService, System.currentTimeMillis())
                            }
                            currentConnectionState = "connected"
                            val connLang = AppI18n.loadLang(this@RamerVpnService)
                            updateLiveNotification(
                                expectedToken = myToken,
                                title = AppI18n.notifConnectedTitle(connLang, modeLabel),
                                subtitle = AppI18n.chipConnected(connLang, isProxyMode),
                                isConnected = true,
                                countryText = countryLabel,
                                bytesDown = bytesDown,
                                bytesUp = bytesUp,
                                force = true
                            )
                            notifyStateChanged(connected = true, state = "connected", errorMsg = null)
                        } else if (nowMs >= deadlineMs && sessionToken == myToken) {
                            shutdownTunnelAndService(
                                AppI18n.vpnErrText(AppI18n.loadLang(this@RamerVpnService), "connect_timeout"),
                                "failed"
                            )
                            break
                        }
                    } else if (sessionToken == myToken && isServiceRunning && !serviceDestroyed) {
                        val watchdogEnabled = try {
                            RamerSecurePrefs.open(this@RamerVpnService)
                                .getBoolean(KEY_NO_DATA_WATCHDOG_ENABLED, true)
                        } catch (_: Throwable) {
                            true
                        }
                        if (bytesDown > lastBytesDown) {
                            lastBytesDown = bytesDown
                            if (bytesUp > lastBytesUp) {
                                lastBytesUp = bytesUp
                            }
                            pendingDemandSinceMs = 0L
                            consecutiveStallRestarts = 0
                        } else if (bytesUp > lastBytesUp) {
                            lastBytesUp = bytesUp
                            // Only start counting stall time once real outgoing demand occurs without RX reply.
                            if (pendingDemandSinceMs == 0L) {
                                pendingDemandSinceMs = nowMs
                            }
                        }
                        if (watchdogEnabled &&
                            pendingDemandSinceMs > 0L &&
                            (nowMs - pendingDemandSinceMs) >= noDataRestartMs &&
                            consecutiveStallRestarts < MAX_CONSECUTIVE_STALL_RESTARTS
                        ) {
                            val savedIntent = lastStartIntent
                            if (savedIntent != null && !cancelledBeforeStart) {
                                val nextAttempt = consecutiveStallRestarts + 1
                                val restartLang = AppI18n.loadLang(this@RamerVpnService)
                                val restartTitle = AppI18n.noDataRestartTitle(restartLang, modeLabel)
                                val restartMsg = AppI18n.noDataRestartBody(restartLang)
                                pendingDemandSinceMs = 0L
                                updateLiveNotification(
                                    expectedToken = myToken,
                                    title = restartTitle,
                                    subtitle = restartMsg,
                                    isConnected = false,
                                    countryText = countryLabel,
                                    bytesDown = bytesDown,
                                    bytesUp = bytesUp,
                                    force = true
                                )
                                notifyStateChanged(
                                    connected = false,
                                    state = "connecting",
                                    errorMsg = null,
                                    noticeMsg = restartMsg
                                )
                                val restartIntent = Intent(savedIntent).apply {
                                    putExtra(EXTRA_AUTO_RESTART, true)
                                    putExtra(EXTRA_STALL_RESTART_COUNT, nextAttempt)
                                }
                                mainHandler.post {
                                    if (sessionToken == myToken && isServiceRunning && !serviceDestroyed && !cancelledBeforeStart) {
                                        try {
                                            onStartCommand(restartIntent, 0, latestStartId)
                                        } catch (_: Throwable) {
                                        }
                                    }
                                }
                                break
                            }
                        }
                        val liveLang = AppI18n.loadLang(this@RamerVpnService)
                        updateLiveNotification(
                            expectedToken = myToken,
                            title = AppI18n.notifConnectedTitle(liveLang, modeLabel),
                            subtitle = AppI18n.chipConnected(liveLang, isProxyMode),
                            isConnected = true,
                            countryText = countryLabel,
                            bytesDown = bytesDown,
                            bytesUp = bytesUp,
                            force = false
                        )
                    }
                } catch (_: Throwable) {
                    if (!hasConnected && System.currentTimeMillis() >= deadlineMs && sessionToken == myToken) {
                        shutdownTunnelAndService(
                            AppI18n.vpnErrText(AppI18n.loadLang(this@RamerVpnService), "connect_timeout"),
                            "failed"
                        )
                        break
                    }
                }
                try {
                    Thread.sleep(if (hasConnected) 1500L else 400L)
                } catch (_: InterruptedException) {
                    break
                }
            }
        }, "ramvpn-watchdog")
        watchdogThread = wt
        wt.start()

        return START_NOT_STICKY
    }

    private fun isPackageInstalled(pkg: String): Boolean {
        return try {
            val pm = packageManager
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(pkg, 0)
            }
            true
        } catch (_: Throwable) {
            false
        }
    }

    private fun collectInstalledIranianPackages(): Set<String> {
        val result = LinkedHashSet<String>()
        RamerConfigEngine.IRANIAN_ANDROID_PACKAGES.forEach { pkg ->
            if (isPackageInstalled(pkg)) result.add(pkg)
        }
        try {
            val apps = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                packageManager.getInstalledApplications(0)
            }
            apps.forEach { appInfo ->
                val pkg = appInfo.packageName ?: return@forEach
                if (pkg != packageName && RamerConfigEngine.isDynamicIranianPackageName(pkg)) {
                    result.add(pkg)
                }
            }
        } catch (_: Throwable) {
        }
        return result
    }

    override fun onRevoke() {
        cancelledBeforeStart = false
        closePendingPfdSafely()
        fastInterruptNativeTunnelAsync()
        shutdownTunnelAndService(null, "disconnected")
        super.onRevoke()
    }

    override fun onDestroy() {
        serviceDestroyed = true
        try {
            TorProcessManager.stopTor()
        } catch (_: Throwable) {
        }
        unregisterUnderlyingNetworkCallback()
        watchdogThread?.interrupt()
        watchdogThread = null
        mainHandler.removeCallbacksAndMessages(null)
        if (notifReceiverRegistered) {
            notifReceiverRegistered = false
            try {
                unregisterReceiver(notifDisconnectReceiver)
            } catch (_: Throwable) {
            }
        }
        val ownsActiveSession = (activeInstance === this && !pendingStartRequest)
        if (activeInstance === this) {
            activeInstance = null
        }
        if (ownsActiveSession) {
            closePendingPfdSafely()
            fastInterruptNativeTunnelAsync()
            sessionToken = 0L
            isServiceRunning = false
            foregroundPromoted = false
            currentConnectionState = "disconnected"
            persistConnectedSinceMs(this, 0L)
            try {
                getSystemService(NotificationManager::class.java)?.cancel(NOTIF_ID)
            } catch (_: Throwable) {
            }
            try {
                getReadyNativeExecutor(forceRecoverIfStuckMs = 4500L).execute {
                    synchronized(nativeLifecycleLock) {
                        if (!pendingStartRequest) {
                            stopActiveCoreLocked()
                        }
                    }
                }
            } catch (_: Throwable) {
            }
        }
        super.onDestroy()
    }

    private fun shutdownTunnelAndService(errorMsg: String?, finalState: String) {
        val targetStartId = latestStartId
        unregisterUnderlyingNetworkCallback()
        closePendingPfdSafely()
        fastInterruptNativeTunnelAsync()

        synchronized(shutdownLock) {
            val prevToken = sessionToken
            val prevState = currentConnectionState
            val wasRunning = isServiceRunning
            sessionToken = 0L
            lastCompletedSessionToken = prevToken
            lastStartIntent = null
            isServiceRunning = false
            currentConnectionState = finalState
            persistConnectedSinceMs(this@RamerVpnService, 0L)
            watchdogThread?.interrupt()
            watchdogThread = null
            if (prevToken != 0L || wasRunning || prevState != finalState || !errorMsg.isNullOrEmpty()) {
                notifyStateChanged(connected = false, state = finalState, errorMsg = errorMsg)
            }
        }

        val stopDoneLatch = CountDownLatch(1)
        val finished = AtomicBoolean(false)

        fun finishForegroundAndStopSelf() {
            if (!finished.compareAndSet(false, true)) return
            mainHandler.post {
                if (activeInstance === this@RamerVpnService && !serviceDestroyed && sessionToken == 0L && !pendingStartRequest) {
                    try {
                        ServiceCompat.stopForeground(this@RamerVpnService, ServiceCompat.STOP_FOREGROUND_REMOVE)
                    } catch (_: Throwable) {
                    }
                    try {
                        getSystemService(NotificationManager::class.java)?.cancel(NOTIF_ID)
                    } catch (_: Throwable) {
                    }
                    foregroundPromoted = false
                    try {
                        if (targetStartId > 0) {
                            stopSelfResult(targetStartId)
                        } else {
                            stopSelf()
                        }
                    } catch (_: Throwable) {
                    }
                }
            }
        }

        // Wait cleanly for native StopTunnel() completion (bounded by 4500ms) while TUN fd already dropped asynchronously
        Thread({
            try {
                stopDoneLatch.await(4500L, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
            }
            finishForegroundAndStopSelf()
        }, "ramvpn-stop-watchdog").apply {
            isDaemon = true
            start()
        }

        // Never block the Android Main Thread calling native Go StopTunnel(); serialize cleanly via shared executor
        try {
            getReadyNativeExecutor(forceRecoverIfStuckMs = 4500L).execute {
                try {
                    synchronized(nativeLifecycleLock) {
                        if (sessionToken == 0L) {
                            stopActiveCoreLocked()
                        }
                    }
                } finally {
                    stopDoneLatch.countDown()
                }
                finishForegroundAndStopSelf()
            }
        } catch (_: Throwable) {
            stopDoneLatch.countDown()
            finishForegroundAndStopSelf()
        }
    }

    private fun stopActiveCoreLocked() {
        nativeCoreStarted = false
        try {
            RamerNative.stopTunnel()
        } catch (_: Throwable) {
        }
    }

    private fun closePendingPfdSafely() {
        val pfd = synchronized(pendingPfdLock) {
            val cur = pendingEstablishedPfd
            pendingEstablishedPfd = null
            cur
        }
        if (pfd != null) {
            try {
                pfd.close()
            } catch (_: Throwable) {
            }
        }
    }

    private fun detachPendingPfdSafely(): Int {
        val pfd = synchronized(pendingPfdLock) {
            val cur = pendingEstablishedPfd
            pendingEstablishedPfd = null
            cur
        } ?: return -1
        return try {
            pfd.detachFd()
        } catch (_: Throwable) {
            try {
                pfd.close()
            } catch (_: Throwable) {
            }
            -1
        }
    }

    private fun notifyStateChanged(
        connected: Boolean,
        state: String,
        errorMsg: String?,
        noticeMsg: String? = null
    ) {
        try {
            val b = Intent(ACTION_STATE_CHANGED).apply {
                setPackage(packageName)
                putExtra(EXTRA_CONNECTED, connected)
                putExtra(EXTRA_STATE, state)
                if (!errorMsg.isNullOrEmpty()) {
                    putExtra(EXTRA_ERROR, errorMsg)
                }
                if (!noticeMsg.isNullOrEmpty()) {
                    putExtra(EXTRA_NOTICE, noticeMsg)
                }
            }
            sendBroadcast(b)
        } catch (_: Throwable) {
        }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            try {
                val nm = getSystemService(NotificationManager::class.java)
                val channel = NotificationChannel(CHANNEL_ID, "RAM VPN", NotificationManager.IMPORTANCE_LOW)
                nm?.createNotificationChannel(channel)
            } catch (_: Throwable) {
            }
        }
    }

    private fun formatNotifBytes(bytes: Long): String {
        if (bytes <= 0L) return "0 B"
        if (bytes < 1024L) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024.0) return String.format(java.util.Locale.US, "%.1f KB", kb)
        val mb = kb / 1024.0
        if (mb < 1024.0) return String.format(java.util.Locale.US, "%.1f MB", mb)
        return String.format(java.util.Locale.US, "%.2f GB", mb / 1024.0)
    }

    private fun buildVpnNotification(
        title: String,
        subtitle: String,
        isConnected: Boolean,
        countryText: String = "",
        bytesDown: Long = 0L,
        bytesUp: Long = 0L,
        onlyAlertOnce: Boolean = true
    ): android.app.Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val disconnectIntent = PendingIntent.getBroadcast(
            this,
            1,
            Intent(ACTION_NOTIF_DISCONNECT).setPackage(packageName),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val notifLang = AppI18n.loadLang(this)
        val lockSmallIcon = if (isConnected) R.drawable.ic_notif_lock_closed else R.drawable.ic_notif_lock_open
        val accentColor = if (isConnected) 0xFF10B981.toInt() else 0xFFF59E0B.toInt()
        val actionLabel = AppI18n.notifActionLabel(notifLang, isConnected)
        val serverName = countryText.ifEmpty { AppI18n.notifOptimalServer(notifLang) }
        val downStr = formatNotifBytes(bytesDown)
        val upStr = formatNotifBytes(bytesUp)
        val collapsedSubtitle = if (isConnected) {
            AppI18n.notifConnectedSubtitle(notifLang, serverName, downStr, upStr)
        } else {
            subtitle
        }

        val builder = NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(collapsedSubtitle)
            .setSmallIcon(lockSmallIcon)
            .setColor(accentColor)
            .setContentIntent(openIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, actionLabel, disconnectIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(onlyAlertOnce)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)

        val sinceMs = connectedSinceEpochMs
        if (isConnected && sinceMs > 0L) {
            builder.setShowWhen(true)
                .setWhen(sinceMs)
                .setUsesChronometer(true)
        } else {
            builder.setShowWhen(false)
                .setUsesChronometer(false)
        }

        if (isConnected) {
            builder.setSubText(AppI18n.notifConnectedSubText(notifLang))
            builder.setStyle(
                NotificationCompat.BigTextStyle()
                    .setBigContentTitle(title)
                    .bigText(AppI18n.notifBigText(notifLang, serverName, downStr, upStr))
            )
        }

        return builder.build()
    }

    private fun pushForegroundNotificationNow(notification: android.app.Notification) {
        val serviceType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        try {
            ServiceCompat.startForeground(this, NOTIF_ID, notification, serviceType)
            return
        } catch (_: Throwable) {
        }
        try {
            getSystemService(NotificationManager::class.java)?.notify(NOTIF_ID, notification)
        } catch (_: Throwable) {
        }
    }

    private fun updateLiveNotification(
        expectedToken: Long,
        title: String,
        subtitle: String,
        isConnected: Boolean,
        countryText: String = "",
        bytesDown: Long = 0L,
        bytesUp: Long = 0L,
        force: Boolean = false
    ) {
        if (!foregroundPromoted || serviceDestroyed || !isServiceRunning || sessionToken != expectedToken) return
        val nowMs = System.currentTimeMillis()
        val countryChanged = countryText != lastNotifCountry
        val stateChanged = isConnected != lastNotifConnected
        val bytesChanged = bytesDown != lastNotifBytesDown || bytesUp != lastNotifBytesUp
        if (!force && !stateChanged && !countryChanged && (!bytesChanged || nowMs - lastNotifPushMs < 3500L)) {
            return
        }
        lastNotifConnected = isConnected
        lastNotifCountry = countryText
        lastNotifBytesDown = bytesDown
        lastNotifBytesUp = bytesUp
        lastNotifPushMs = nowMs

        val shouldConfirmPastCooldown = stateChanged && isConnected
        val allowFreshRender = force || stateChanged

        mainHandler.post {
            if (!foregroundPromoted || serviceDestroyed || !isServiceRunning || sessionToken != expectedToken) return@post
            try {
                val notif = buildVpnNotification(
                    title = title,
                    subtitle = subtitle,
                    isConnected = isConnected,
                    countryText = countryText,
                    bytesDown = bytesDown,
                    bytesUp = bytesUp,
                    onlyAlertOnce = !allowFreshRender
                )
                if (allowFreshRender) {
                    pushForegroundNotificationNow(notif)
                } else {
                    getSystemService(NotificationManager::class.java)?.notify(NOTIF_ID, notif)
                }
            } catch (_: Throwable) {
            }
        }

        // HyperOS / Android 14+ silently drops rapid updates within ~500ms of initial startForeground;
        // re-push the closed-lock Connected notification at +650ms so status bar & shade always flip.
        if (shouldConfirmPastCooldown) {
            mainHandler.postDelayed({
                if (!foregroundPromoted || serviceDestroyed || !isServiceRunning || sessionToken != expectedToken) return@postDelayed
                try {
                    val confirmNotif = buildVpnNotification(
                        title = title,
                        subtitle = subtitle,
                        isConnected = true,
                        countryText = lastNotifCountry,
                        bytesDown = lastNotifBytesDown.coerceAtLeast(0L),
                        bytesUp = lastNotifBytesUp.coerceAtLeast(0L),
                        onlyAlertOnce = true
                    )
                    pushForegroundNotificationNow(confirmNotif)
                } catch (_: Throwable) {
                }
            }, 650L)
        }
    }

    private fun promoteToForegroundSafely(
        title: String,
        subtitle: String,
        isConnected: Boolean = false,
        countryText: String = "",
        bytesDown: Long = 0L,
        bytesUp: Long = 0L
    ) {
        if (serviceDestroyed) return
        ensureNotificationChannel()
        val serviceType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }

        try {
            val notification = buildVpnNotification(title, subtitle, isConnected, countryText, bytesDown, bytesUp)
            ServiceCompat.startForeground(this, NOTIF_ID, notification, serviceType)
            foregroundPromoted = true
            return
        } catch (_: Throwable) {
        }

        // Guaranteed bare fallback so Android 12+ never throws ForegroundServiceDidNotStartInTimeException
        try {
            val fallbackIcon = if (isConnected) R.drawable.ic_notif_lock_closed else R.drawable.ic_notif_lock_open
            val fallback = NotificationCompat.Builder(this, CHANNEL_ID)
                .setContentTitle(title)
                .setContentText(subtitle)
                .setSmallIcon(fallbackIcon)
                .setOnlyAlertOnce(true)
                .setOngoing(true)
                .setShowWhen(false)
                .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
                .build()
            startForeground(NOTIF_ID, fallback)
            foregroundPromoted = true
        } catch (_: Throwable) {
        }
    }
}
