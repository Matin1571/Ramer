package org.ramer.client

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat

/**
 * RamerVpnService
 * Non-root Android VpnService bridging ParcelFileDescriptor to Go tun2socks + TLS Fragment + DoH core via JNI.
 */
class RamerVpnService : VpnService() {
    companion object {
        const val ACTION_CONNECT = "org.ramer.action.CONNECT"
        const val ACTION_DISCONNECT = "org.ramer.action.DISCONNECT"
        const val EXTRA_PROFILE_JSON = "profile_json"
        private const val CHANNEL_ID = "ramer_vpn_channel"
    }

    private var vpnInterface: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_DISCONNECT) {
            try {
                RamerNative.stopTunnel()
            } catch (_: Throwable) {
            }
            vpnInterface?.close()
            vpnInterface = null
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }

        startForegroundNotification()
        val profileJson = intent?.getStringExtra(EXTRA_PROFILE_JSON)
            ?: """{"mode":"tls-fragment","regime":"blackout","fragment_size":6,"max_qps_per_resolver":8,"domestic_suffixes":[".ir"],"enforce_e2e_encryption":true}"""

        try {
            RamerNative.stopTunnel()
        } catch (_: Throwable) {
        }
        vpnInterface?.close()
        vpnInterface = null

        val builder = Builder()
            .setSession("Ramer")
            .setMtu(1280)
            .addAddress("172.19.0.1", 30)
            .addDnsServer("1.1.1.1")
            .addDisallowedApplication(packageName)
            .addRoute("0.0.0.0", 0)

        vpnInterface = builder.establish()
        val dupFd = vpnInterface?.let { ParcelFileDescriptor.dup(it.fileDescriptor).detachFd() } ?: -1
        if (dupFd > 0) {
            Thread({
                try {
                    RamerNative.startTunnel(dupFd, profileJson)
                } catch (_: Throwable) {
                }
            }, "ramer-tun-core").start()
        }
        return START_STICKY
    }

    private fun startForegroundNotification() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(CHANNEL_ID, "Ramer VPN", NotificationManager.IMPORTANCE_LOW)
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
        val notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("Ramer متصل است")
            .setContentText("تونل ایمن با تقطیع TLS و DoH فعال است")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .build()
        val serviceType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(this, 1, notification, serviceType)
    }

    override fun onDestroy() {
        try {
            RamerNative.stopTunnel()
        } catch (_: Throwable) {
        }
        vpnInterface?.close()
        vpnInterface = null
        super.onDestroy()
    }
}
