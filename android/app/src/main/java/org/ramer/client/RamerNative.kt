package org.ramer.client

object RamerNative {
    init {
        System.loadLibrary("ramercore")
    }

    external fun startTunnel(tunFd: Int, profileJson: String): String
    external fun stopTunnel()
    external fun getStatsJson(): String
    external fun version(): String
}
