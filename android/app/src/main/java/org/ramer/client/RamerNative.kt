package org.ramer.client

object RamerNative {
    init {
        System.loadLibrary("ramercore")
    }

    @JvmStatic
    external fun startTunnel(tunFd: Int, profileJson: String): String

    @JvmStatic
    external fun stopTunnel()

    @JvmStatic
    external fun getStatsJson(): String

    @JvmStatic
    external fun registerWarp(): String

    @JvmStatic
    external fun scanWarpEndpoints(privKey: String, peerPubKey: String, deepScan: Boolean = false): String

    @JvmStatic
    external fun scanWarpEndpointsWithMode(
        privKey: String,
        peerPubKey: String,
        deepScan: Boolean = false,
        ipMode: String = "all"
    ): String

    @JvmStatic
    external fun scanPsiphonCdn(cdnProvider: String, cdnSni: String, deepScan: Boolean = false): String

    @JvmStatic
    external fun testProxyDelay(profileJson: String): String

    @JvmStatic
    external fun measureLivePing(): String

    @JvmStatic
    external fun fetchExitIpInfoJson(): String

    @JvmStatic
    external fun scanDnsResolvers(profileJson: String): String

    @JvmStatic
    external fun getDnsScanProgress(): String

    @JvmStatic
    external fun stopDnsScan()

    @JvmStatic
    external fun pingDnsConfig(profileJson: String): String

    @JvmStatic
    external fun firefoxLoginWithEmail(reqJson: String): String

    @JvmStatic
    external fun firefoxExchangeOAuthCode(reqJson: String): String

    @JvmStatic
    external fun firefoxDeriveAuthPW(reqJson: String): String

    @JvmStatic
    external fun version(): String
}
