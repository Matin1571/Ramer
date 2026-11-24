package org.ramer.client

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import org.json.JSONObject
import java.util.Locale
import java.util.concurrent.Executors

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
        const val ACTION_STATE_CHANGED = "org.ramer.action.STATE_CHANGED"
        const val EXTRA_PROFILE_JSON = "profile_json"
        const val EXTRA_CONNECTED = "connected"
        const val EXTRA_STATE = "state" // "connecting" | "connected" | "failed" | "disconnected"
        const val EXTRA_ERROR = "error"
        private const val CHANNEL_ID = "ramer_vpn_channel"
        private const val NOTIF_ID = 1

        private val nativeExecutor = Executors.newSingleThreadExecutor()
        private val nativeLifecycleLock = Any()
        private val shutdownLock = Any()

        @Volatile
        private var nativeCoreStarted: Boolean = false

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

        fun requestDisconnectFromUi(context: Context) {
            cancelledBeforeStart = true
            val wasPending = pendingStartRequest
            pendingStartRequest = false
            isServiceRunning = false
            currentConnectionState = "disconnected"
            val inst = activeInstance
            if (inst != null) {
                inst.triggerUiDisconnect()
                return
            }
            try {
                nativeExecutor.execute {
                    synchronized(nativeLifecycleLock) {
                        if (nativeCoreStarted) {
                            nativeCoreStarted = false
                            try {
                                RamerNative.stopTunnel()
                            } catch (_: Throwable) {
                            }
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
    }

    @Volatile
    private var sessionToken: Long = 0L

    @Volatile
    private var foregroundPromoted: Boolean = false

    @Volatile
    private var lastCompletedSessionToken: Long = -1L

    private var cachedLargeIcon: Bitmap? = null
    private val mainHandler = Handler(Looper.getMainLooper())

    fun triggerUiDisconnect() {
        cancelledBeforeStart = false
        shutdownTunnelAndService(null, "disconnected")
    }

    override fun onCreate() {
        super.onCreate()
        activeInstance = this
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        activeInstance = this
        pendingStartRequest = false
        if (intent?.action == ACTION_DISCONNECT) {
            cancelledBeforeStart = false
            if (!foregroundPromoted && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                promoteToForegroundSafely("RAM VPN", "در حال قطع اتصال...")
            }
            shutdownTunnelAndService(null, "disconnected")
            return START_NOT_STICKY
        }

        val profileJson = intent?.getStringExtra(EXTRA_PROFILE_JSON)
            ?: """{"mode":"warp","regime":"mci","endpoint":"162.159.192.1:2408","connect_timeout_sec":120,"fragment_size":5,"max_qps_per_resolver":8,"domestic_suffixes":[".ir"],"enforce_e2e_encryption":true}"""

        var tunnelMode = "warp"
        var tunnelRegime = "mci"
        var modeLabel = "WARP رایگان"
        var timeoutSec = 120
        try {
            val obj = JSONObject(profileJson)
            timeoutSec = obj.optInt("connect_timeout_sec", 120).coerceIn(15, 180)
            tunnelMode = obj.optString("mode", "warp")
            tunnelRegime = obj.optString("regime", "mci")
            modeLabel = when (tunnelMode) {
                "xray", "vless", "vmess", "trojan", "ss", "wireguard", "socks", "http" -> "V2Ray / Xray"
                "psiphon" -> "Psiphon رایگان"
                "blackout-dns" -> "تونل DNS (فقط تلگرام)"
                else -> "WARP رایگان"
            }
        } catch (_: Throwable) {
        }

        val myToken = System.nanoTime()
        sessionToken = myToken
        lastCompletedSessionToken = -1L

        // Guarantee foreground promotion IMMEDIATELY before any return path (open padlock = connecting)
        promoteToForegroundSafely(
            title = "در حال اتصال ($modeLabel)...",
            subtitle = "در حال آماده‌سازی تونل امن...",
            isConnected = false,
            connectedAtMs = 0L
        )

        if (cancelledBeforeStart) {
            cancelledBeforeStart = false
            shutdownTunnelAndService(null, "disconnected")
            return START_NOT_STICKY
        }

        val tunMtu = when {
            tunnelMode == "warp" && tunnelRegime == "mci" -> 1120
            tunnelMode == "warp" && tunnelRegime in listOf("auto", "extreme", "severe", "blackout") -> 1200
            tunnelMode == "psiphon" && tunnelRegime in listOf("severe", "blackout") -> 1200
            else -> 1280
        }

        val builder = Builder()
            .setSession("RAM VPN")
            .setMtu(tunMtu)
            .addAddress("172.19.0.1", 30)
            .addDnsServer("1.1.1.1")
            .addDnsServer("8.8.8.8")
            .addRoute("0.0.0.0", 0)

        // Android VpnService forbids combining addAllowedApplication and addDisallowedApplication!
        if (tunnelMode == "blackout-dns") {
            val telegramPackages = findInstalledTelegramPackages()
            if (telegramPackages.isEmpty()) {
                shutdownTunnelAndService(
                    "هیچ نسخه تلگرامی روی گوشی نصب نیست؛ تونل DNS فقط مخصوص اپلیکیشن تلگرام است.",
                    "failed"
                )
                return START_NOT_STICKY
            }
            telegramPackages.forEach { pkg ->
                try {
                    builder.addAllowedApplication(pkg)
                } catch (_: Throwable) {
                }
            }
        } else {
            try {
                builder.addDisallowedApplication(packageName)
            } catch (_: Throwable) {
            }
        }

        val established = try {
            builder.establish()
        } catch (_: Throwable) {
            null
        }
        val tunFd = try {
            established?.detachFd() ?: -1
        } catch (_: Throwable) {
            try {
                established?.close()
            } catch (_: Throwable) {
            }
            -1
        }

        if (tunFd <= 0) {
            shutdownTunnelAndService("ایجاد رابط VPN در سیستم ناموفق بود.", "failed")
            return START_NOT_STICKY
        }

        isServiceRunning = true
        currentConnectionState = "connecting"
        notifyStateChanged(connected = true, state = "connecting", errorMsg = null)

        try {
            nativeExecutor.execute {
                var err = ""
                try {
                    synchronized(nativeLifecycleLock) {
                        if (sessionToken != myToken) {
                            closeDetachedFdSafely(tunFd)
                            return@synchronized
                        }
                        stopActiveCoreLocked()
                        if (sessionToken != myToken) {
                            closeDetachedFdSafely(tunFd)
                            return@synchronized
                        }
                        nativeCoreStarted = true
                        err = RamerNative.startTunnel(tunFd, profileJson)
                        if (err.isNotEmpty()) {
                            nativeCoreStarted = false
                        }
                    }
                    if (err.isNotEmpty() && sessionToken == myToken) {
                        shutdownTunnelAndService(err, "failed")
                    }
                } catch (t: Throwable) {
                    nativeCoreStarted = false
                    if (sessionToken == myToken) {
                        shutdownTunnelAndService(t.message ?: "خطای غیرمنتظره در هسته بومی", "failed")
                    }
                }
            }
        } catch (_: Throwable) {
            closeDetachedFdSafely(tunFd)
            shutdownTunnelAndService("اجرای هسته بومی با خطا مواجه شد.", "failed")
            return START_NOT_STICKY
        }

        // Watchdog thread: patient handshake timeout + open/closed padlock notification + live traffic telemetry
        Thread({
            val deadlineMs = System.currentTimeMillis() + (timeoutSec + 4) * 1000L
            var hasConnected = false
            var connectedAtMs = 0L
            var lastConnectingTransport = ""
            var lastNotifUpdateMs = 0L

            while (sessionToken == myToken && isServiceRunning) {
                try {
                    val raw = RamerNative.getStatsJson()
                    val obj = JSONObject(raw)
                    val state = obj.optString("connect_state", "connecting")
                    val lastErr = obj.optString("last_error", "")
                    val activeRoute = obj.optString("transport", "").trim()
                    val rxBytes = obj.optLong("bytes_rx", 0L)
                    val txBytes = obj.optLong("bytes_tx", 0L)
                    val nowMs = System.currentTimeMillis()

                    if (state == "failed" && sessionToken == myToken) {
                        val msg = lastErr.ifEmpty { "اتصال برقرار نشد؛ لطفاً تنظیمات یا سرور را بررسی کنید." }
                        shutdownTunnelAndService(msg, "failed")
                        break
                    }

                    if (!hasConnected) {
                        if (state == "connected" && sessionToken == myToken) {
                            hasConnected = true
                            connectedAtMs = nowMs
                            lastNotifUpdateMs = nowMs
                            currentConnectionState = "connected"
                            val connectedBody = if (activeRoute.isNotEmpty()) {
                                "$activeRoute · ↓ ${formatCompactBytes(rxBytes)} · ↑ ${formatCompactBytes(txBytes)}"
                            } else {
                                "تونل RAM VPN فعال و رمزنگاری‌شده است"
                            }
                            promoteToForegroundSafely(
                                title = "متصل و ایمن ($modeLabel)",
                                subtitle = connectedBody,
                                isConnected = true,
                                connectedAtMs = connectedAtMs
                            )
                            notifyStateChanged(connected = true, state = "connected", errorMsg = null)
                        } else {
                            if (activeRoute.isNotEmpty() && activeRoute != lastConnectingTransport && (nowMs - lastNotifUpdateMs >= 1400L)) {
                                lastConnectingTransport = activeRoute
                                lastNotifUpdateMs = nowMs
                                updateLiveNotification(
                                    title = "در حال اتصال ($modeLabel)...",
                                    subtitle = activeRoute,
                                    isConnected = false,
                                    connectedAtMs = 0L
                                )
                            }
                            if (nowMs >= deadlineMs && sessionToken == myToken) {
                                shutdownTunnelAndService(
                                    "اتصال در زمان مجاز برقرار نشد. لطفاً حالت شبکه را تغییر دهید یا از پروتکل دیگری استفاده کنید.",
                                    "failed"
                                )
                                break
                            }
                        }
                    } else if (nowMs - lastNotifUpdateMs >= 2200L && sessionToken == myToken) {
                        lastNotifUpdateMs = nowMs
                        val routePrefix = if (activeRoute.isNotEmpty()) "$activeRoute · " else ""
                        updateLiveNotification(
                            title = "متصل و ایمن ($modeLabel)",
                            subtitle = "${routePrefix}↓ ${formatCompactBytes(rxBytes)} · ↑ ${formatCompactBytes(txBytes)}",
                            isConnected = true,
                            connectedAtMs = connectedAtMs
                        )
                    }
                } catch (_: Throwable) {
                    if (!hasConnected && System.currentTimeMillis() >= deadlineMs && sessionToken == myToken) {
                        shutdownTunnelAndService(
                            "اتصال در زمان مجاز برقرار نشد. لطفاً حالت شبکه را تغییر دهید یا از پروتکل دیگری استفاده کنید.",
                            "failed"
                        )
                        break
                    }
                }
                try {
                    Thread.sleep(if (hasConnected) 2200L else 450L)
                } catch (_: InterruptedException) {
                    break
                }
            }
        }, "ramvpn-watchdog").start()

        return START_NOT_STICKY
    }

    private fun findInstalledTelegramPackages(): List<String> {
        val pm = packageManager
        return RamerConfigEngine.TELEGRAM_ANDROID_PACKAGES.filter { pkg ->
            try {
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
    }

    override fun onRevoke() {
        shutdownTunnelAndService(null, "disconnected")
        super.onRevoke()
    }

    override fun onDestroy() {
        if (activeInstance === this) {
            activeInstance = null
        }
        sessionToken = 0L
        isServiceRunning = false
        foregroundPromoted = false
        currentConnectionState = "disconnected"
        try {
            nativeExecutor.execute {
                synchronized(nativeLifecycleLock) {
                    stopActiveCoreLocked()
                }
            }
        } catch (_: Throwable) {
        }
        super.onDestroy()
    }

    private fun shutdownTunnelAndService(errorMsg: String?, finalState: String) {
        synchronized(shutdownLock) {
            val prevToken = sessionToken
            if (prevToken == 0L && lastCompletedSessionToken == 0L && finalState == currentConnectionState && !isServiceRunning) {
                return
            }
            sessionToken = 0L
            lastCompletedSessionToken = prevToken
            isServiceRunning = false
            currentConnectionState = finalState
            notifyStateChanged(connected = false, state = finalState, errorMsg = errorMsg)
        }

        fun finishForegroundAndStopSelf() {
            mainHandler.post {
                if (sessionToken == 0L && !pendingStartRequest) {
                    try {
                        ServiceCompat.stopForeground(this@RamerVpnService, ServiceCompat.STOP_FOREGROUND_REMOVE)
                    } catch (_: Throwable) {
                    }
                    foregroundPromoted = false
                    try {
                        stopSelf()
                    } catch (_: Throwable) {
                    }
                }
            }
        }

        // Daemon fallback ensures foreground removal & stopSelf complete even if nativeExecutor is momentarily busy
        Thread({
            try {
                Thread.sleep(1000)
            } catch (_: InterruptedException) {
            }
            finishForegroundAndStopSelf()
        }, "ramvpn-stop-watchdog").apply {
            setDaemon(true)
            start()
        }

        // Never block the Android Main Thread calling native Go StopTunnel(); serialize cleanly via shared executor
        try {
            nativeExecutor.execute {
                synchronized(nativeLifecycleLock) {
                    if (sessionToken == 0L) {
                        stopActiveCoreLocked()
                    }
                }
                finishForegroundAndStopSelf()
            }
        } catch (_: Throwable) {
            finishForegroundAndStopSelf()
        }
    }

    private fun stopActiveCoreLocked() {
        if (nativeCoreStarted) {
            nativeCoreStarted = false
            try {
                RamerNative.stopTunnel()
            } catch (_: Throwable) {
            }
        }
    }

    private fun closeDetachedFdSafely(fd: Int) {
        if (fd <= 0) return
        try {
            ParcelFileDescriptor.adoptFd(fd).close()
        } catch (_: Throwable) {
        }
    }

    private fun notifyStateChanged(connected: Boolean, state: String, errorMsg: String?) {
        try {
            val b = Intent(ACTION_STATE_CHANGED).apply {
                setPackage(packageName)
                putExtra(EXTRA_CONNECTED, connected)
                putExtra(EXTRA_STATE, state)
                if (!errorMsg.isNullOrEmpty()) {
                    putExtra(EXTRA_ERROR, errorMsg)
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

    private fun formatCompactBytes(bytes: Long): String {
        val safe = bytes.coerceAtLeast(0L)
        return when {
            safe < 1024L -> "$safe B"
            safe < 1024L * 1024L -> String.format(Locale.US, "%.1f KB", safe / 1024.0)
            safe < 1024L * 1024L * 1024L -> String.format(Locale.US, "%.2f MB", safe / (1024.0 * 1024.0))
            else -> String.format(Locale.US, "%.2f GB", safe / (1024.0 * 1024.0 * 1024.0))
        }
    }

    private fun buildVpnNotification(
        title: String,
        subtitle: String,
        isConnected: Boolean,
        connectedAtMs: Long
    ): android.app.Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val disconnectIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, RamerVpnService::class.java).setAction(ACTION_DISCONNECT),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        if (cachedLargeIcon == null) {
            cachedLargeIcon = try {
                val opts = BitmapFactory.Options().apply { inSampleSize = 2 }
                BitmapFactory.decodeResource(resources, R.drawable.ic_brand_logo, opts)
            } catch (_: Throwable) {
                null
            }
        }

        val lockSmallIcon = if (isConnected) R.drawable.ic_notif_lock_closed else R.drawable.ic_notif_lock_open
        val accentColor = if (isConnected) 0xFF10B981.toInt() else 0xFFF59E0B.toInt()
        val actionLabel = if (isConnected) "قطع اتصال" else "لغو"

        val builder = NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(subtitle)
            .setSubText(if (isConnected) "RAM VPN · متصل و ایمن" else "RAM VPN · در حال اتصال")
            .setSmallIcon(lockSmallIcon)
            .setColor(accentColor)
            .setContentIntent(openIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, actionLabel, disconnectIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)

        if (isConnected && connectedAtMs > 0L) {
            builder.setWhen(connectedAtMs)
            builder.setShowWhen(true)
            builder.setUsesChronometer(true)
        } else {
            builder.setShowWhen(false)
        }

        cachedLargeIcon?.let { builder.setLargeIcon(it) }
        return builder.build()
    }

    private fun updateLiveNotification(
        title: String,
        subtitle: String,
        isConnected: Boolean,
        connectedAtMs: Long
    ) {
        if (!foregroundPromoted) return
        try {
            val nm = getSystemService(NotificationManager::class.java) ?: return
            nm.notify(NOTIF_ID, buildVpnNotification(title, subtitle, isConnected, connectedAtMs))
        } catch (_: Throwable) {
        }
    }

    private fun promoteToForegroundSafely(
        title: String,
        subtitle: String,
        isConnected: Boolean = false,
        connectedAtMs: Long = 0L
    ) {
        ensureNotificationChannel()
        val serviceType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }

        try {
            val notification = buildVpnNotification(title, subtitle, isConnected, connectedAtMs)
            ServiceCompat.startForeground(this, NOTIF_ID, notification, serviceType)
            foregroundPromoted = true
            return
        } catch (_: Throwable) {
        }

        // Guaranteed bare fallback so Android 12+ never throws ForegroundServiceDidNotStartInTimeException
        try {
            val fallback = NotificationCompat.Builder(this, CHANNEL_ID)
                .setContentTitle(title)
                .setContentText(subtitle)
                .setSmallIcon(R.drawable.ic_notif_lock_open)
                .setOnlyAlertOnce(true)
                .setOngoing(true)
                .build()
            startForeground(NOTIF_ID, fallback)
            foregroundPromoted = true
        } catch (_: Throwable) {
        }
    }
}
