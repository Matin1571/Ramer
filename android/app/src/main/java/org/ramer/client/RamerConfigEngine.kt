package org.ramer.client

import android.net.Uri
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URL
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Locale
import java.util.UUID
import java.util.zip.Inflater
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlin.math.ceil
import kotlin.math.floor
import kotlin.math.max
import kotlin.math.roundToInt

data class CleanEndpoint(
    val ip: String,
    val port: Int,
    val family: String,
    val label: String
)

data class EndpointScanResult(
    val endpoint: CleanEndpoint,
    val latencyMs: Int,
    val reachable: Boolean
)

data class WarpCredentials(
    val deviceId: String,
    val privateKey: String,
    val publicKey: String,
    val ipv4: String,
    val ipv6: String,
    val peerPublicKey: String,
    val reserved: List<Int>,
    val registrationMode: String,
    val statusNote: String
)

data class ParsedProxy(
    val scheme: String,
    val tag: String,
    val host: String,
    val port: Int,
    val idOrPassword: String,
    val sni: String,
    val network: String,
    val security: String,
    val path: String,
    val wsHost: String = "",
    val fp: String = "",
    val alpn: String = "",
    val flow: String = "",
    val pbk: String = "",
    val sid: String = "",
    val spx: String = "",
    val serviceName: String = "",
    val authority: String = "",
    val extra: String = "",
    val seed: String = "",
    val ech: String = "",
    val mtu: Int = 1280,
    val reserved: String = "",
    val localIp: String = "",
    val mode: String = "",
    val headerType: String = "",
    val allowInsecure: Boolean = false,
    val aid: Int = 0,
    val method: String? = null,
    val peerPublicKey: String = "",
    val rawXrayJson: String? = null,
    val encryption: String = "none",
    val finalMask: String = "",
    val dialMode: String = "",
    val browserDialer: Boolean = false,
    val targetStrategy: String = "AsIs",
    val pcs: String = "",
    val vcn: String = "",
    val curve: String = "",
    val echForceQuery: String = "",
    val pqv: String = "",
    val presharedKey: String = "",
    val wgDns: String = "1.1.1.1,8.8.8.8",
    val awgJc: Int = 0,
    val awgJmin: Int = 0,
    val awgJmax: Int = 0,
    val awgS1: Int = 0,
    val awgS2: Int = 0,
    val awgH1: Long = 1L,
    val awgH2: Long = 2L,
    val awgH3: Long = 3L,
    val awgH4: Long = 4L,
    val awgI1: String = "",
    val awgI2: String = "",
    val awgI3: String = "",
    val awgI4: String = "",
    val awgI5: String = "",
    val socksVersion: String = "socks5",
    val rawConfigText: String = "",
    val awgH1Range: String = "",
    val awgH2Range: String = "",
    val awgH3Range: String = "",
    val awgH4Range: String = "",
    val snellVersion: Int = 4,
    val snellObfs: String = "",
    val snellObfsHost: String = "",
    val snellObfsUri: String = "",
    val snellUserKey: String = "",
    val ssPlugin: String = "",
    val ssUot: Boolean = false
)

data class SafetyGuardrailsState(
    val domesticSplitTunnel: Boolean = true,
    val batterySafeQpsCap: Int = 10,
    val enforceE2eEncryption: Boolean = true,
    val nonRootVpnService: Boolean = true,
    val killSwitch: Boolean = true,
    val adBlocker: Boolean = false,
    val antiAmplification: Boolean = true,
    val dnsLeakProtection: Boolean = true
)

data class SafetyCheckItem(
    val title: String,
    val detail: String,
    val status: String
)

data class SafetyAuditSummary(
    val passedCount: Int,
    val totalChecks: Int,
    val riskLevel: String,
    val batteryImpactLabel: String,
    val checks: List<SafetyCheckItem>
)

data class V2raySubscriptionData(
    val id: String,
    val title: String,
    val url: String,
    val uploadBytes: Long,
    val downloadBytes: Long,
    val totalBytes: Long,
    val expireUnixSec: Long,
    val updateIntervalHours: Int,
    val updatedAtMs: Long,
    val uris: List<String>,
    val customTitle: Boolean = false
)

data class V2raySubscriptionMetrics(
    val usedBytes: Long,
    val remainingBytes: Long?,
    val totalBytes: Long?,
    val usagePercent: Int?,
    val hasVolumeLimit: Boolean,
    val hasExpiry: Boolean,
    val remainingSeconds: Long?,
    val status: String, // "active" | "warning" | "depleted" | "expired" | "unlimited"
    val statusLabel: String,
    val volumeSummaryLabel: String,
    val remainingVolumeLabel: String,
    val expiryLabel: String
)

data class FreeV2rayRepo(
    val id: String,
    val title: String,
    val subtitle: String,
    val url: String
)

data class ParsedIkev2Uri(
    val name: String,
    val host: String,
    val port: Int,
    val serverIdentity: String,
    val user: String,
    val pass: String,
    val autoCa: Boolean
)

data class DnsTunnelProfile(
    val id: String,
    val name: String,
    val engine: String = "soar", // "soar" | "soar_ssh" | "vaydns" | "vaydns_ssh" | "dnstt" | "dnstt_ssh" | "sayedns" | "sayedns_ssh" | "doh"
    val domain: String = "",
    val pubKey: String = "",
    val dohUrl: String = "https://1.1.1.1/dns-query",
    val transport: String = "udp", // "udp" | "doh" | "dot"
    val resolvers: List<String> = emptyList(),
    val tcpMode: String = "auto", // "auto" | "on" | "only" | "off"
    val discoveryEnabled: Boolean = true,
    val discoveryCountry: String = "IR", // "IR" | "RU" | "CN" | "GLOBAL"
    val discoveryList: String = "soar", // "soar" | "app" | "custom"
    val discoveryCustom: String = "",
    val resolverMode: String = "roundrobin", // "roundrobin" | "fanout"
    val rrSpreadCount: Int = 0,
    val dnsttCompat: Boolean = false,
    val recordType: String = "", // "" | "TXT" | "AAAA" | "CNAME" | "A" | "MX" | "NS" | "SRV" | "NULL" | "CAA"
    val dnsPayloadSize: Int = 0,
    val maxQnameLen: Int = 0,
    val maxNumLabels: Int = 0,
    val clientIdSize: Int = 0,
    val rps: Int = 0,
    val idleTimeoutSec: Int = 0,
    val keepaliveSec: Int = 0,
    val udpTimeoutMs: Int = 0,
    val maxAnswer: Int = 0,
    val safeQname: Int = 0,
    val socksUser: String = "",
    val socksPass: String = "",
    val sshEnabled: Boolean = false,
    val sshHost: String = "127.0.0.1",
    val sshPort: Int = 22,
    val sshUser: String = "",
    val sshPass: String = "",
    val sshAuthType: String = "password",
    val sshPrivKey: String = "",
    val sshPassphrase: String = "",
    val rawUri: String = "",
    val activeResolvers: List<String> = emptyList(),
    val maxSelectedResolvers: Int = 4,
    val qpsPerResolver: Int = 4
)

object RamerConfigEngine {
    val IRANIAN_ANDROID_PACKAGES = listOf(
        "ir.eitaa.messenger",
        "ir.nasim",
        "app.rbmain.a",
        "ir.rubika.app",
        "ir.rubx.bapp",
        "ir.medu.shad",
        "net.igap.messenger",
        "mobi.mmdt.ottplus",
        "cab.snapp.passenger",
        "cab.snapp.driver",
        "com.zoodfood.android",
        "com.iranian.snappbox",
        "com.snapp.pay",
        "ir.tapsi.passenger",
        "ir.tapsi.driver",
        "org.rajman.neshan.traffic.tehran.navigator",
        "ir.balad",
        "ir.divar",
        "com.sheypoor.mobile",
        "com.digikala",
        "ir.torob",
        "ir.basalam.app",
        "ir.alibaba.app",
        "com.mrbilit",
        "com.aparat",
        "com.telewebion",
        "com.filimo",
        "com.namava",
        "com.farsitel.bazaar",
        "ir.mservices.myket",
        "ir.mci.ecareapp",
        "com.myirancell",
        "ir.rightel.myrightel",
        "com.blubank.app",
        "ir.blubank.app",
        "com.bmi.bam",
        "ir.bmi.bam",
        "ir.mellatbank.mobilebank",
        "com.mellat.mobile",
        "ir.tejaratbank.mobile",
        "ir.bsi.mobile",
        "ir.bsi.hamrahbank",
        "ir.banksepah.mobile",
        "ir.bpi.mobilebank",
        "com.samanpr.mobilebank",
        "ir.refahbank.mobile",
        "ir.parsian.mobilebank",
        "ir.bki.mobile",
        "ir.bank_maskan.mobile",
        "com.tosan.mobilebank.shahr",
        "ir.postbank.mobile",
        "ir.enbank.mobile",
        "ir.sina.mobilebank",
        "ir.daybank.mobile",
        "ir.karafarinbank.mobile",
        "ir.dotin.wepod",
        "ir.asanpardakht.android",
        "com.fardapay.asanpardakht",
        "com.fcp.up",
        "ir.sep.app724",
        "com.saderat.mobilebank",
        "com.sadadpsp.eva",
        "com.bpm.mobilebank",
        "com.sib.mobile",
        "com.citybank.mobilebank",
        "com.keshavarzi.mobilebank",
        "ir.resalat.mobilebank",
        "ir.ayandehbank.mobilebank",
        "ir.bankmellat.bm",
        "ir.bankmelli.bmi",
        "ir.tejarat.mobilebank",
        "ir.parsian.parsianman",
        "ir.fanap.pod",
        "com.behsazan.mellat",
        "com.fidibo.android",
        "com.taaghche",
        "com.sibapp",
        "ir.takhfifan",
        "ir.torob.app",
        "com.jabama.android",
        "com.okala",
        "ir.snappfood.vendor",
        "taxi.maxim",
        "ir.alopeyk.app",
        "com.digikala.digipay"
    )

    fun isDynamicIranianPackageName(pkg: String): Boolean {
        val p = pkg.trim().lowercase(Locale.US)
        if (p.isEmpty()) return false
        if (p == "org.ramer.client") return false
        if (p in TELEGRAM_ANDROID_PACKAGES || p.contains("telegram") || p.contains("telegraph") || p.contains("vidogram") || p.contains("telegeram")) {
            return false
        }
        if (p.contains("v2ray") || p.contains("xray") || p.contains("shadowsocks") || p.contains("strongswan") || p.contains("psiphon") || p.contains("warp")) {
            return false
        }
        if (p.startsWith("ir.")) return true
        val vendorPrefixes = listOf(
            "cab.snapp.", "com.snapp.", "com.zoodfood.", "com.iranian.",
            "com.digikala", "com.mydigipay", "com.aparat", "com.telewebion",
            "com.filimo", "com.namava", "com.farsitel.bazaar", "com.myirancell",
            "com.blubank", "com.bmi.", "com.mellat", "com.samanpr", "com.tosan.",
            "com.sadadpsp", "com.behsazan", "com.fcp.up", "com.fardapay",
            "com.sheypoor", "com.mrbilit", "com.saderat", "com.bpm.",
            "com.keshavarzi", "com.citybank", "com.okala", "com.fidibo",
            "com.taaghche", "com.jabama", "app.rbmain.", "net.igap.",
            "mobi.mmdt.ottplus", "org.rajman.neshan", "taxi.maxim"
        )
        return vendorPrefixes.any { p.startsWith(it) } || p in IRANIAN_ANDROID_PACKAGES
    }

    val IRANIAN_DIRECT_DOMAINS = listOf(
        ".ir",
        ".shaparak.ir",
        ".gov.ir",
        "aparat.com",
        "digikala.com",
        "digistyle.com",
        "digipay.ir",
        "mydigipay.com",
        "divar.ir",
        "snapp.ir",
        "snapp.market",
        "tapsi.ir",
        "torob.com",
        "emalls.ir",
        "telewebion.com",
        "filimo.com",
        "namava.ir",
        "filmnet.ir",
        "rubika.ir",
        "eitaa.com",
        "bale.ai",
        "gap.im",
        "igap.net",
        "neshan.org",
        "zarinpal.com",
        "zibal.ir",
        "idpay.ir",
        "pay.ir",
        "behpardakht.com",
        "samanpr.com",
        "blubank.com",
        "fardapay.com",
        "arvancloud.com",
        "varzesh3.com",
        "tarafdari.com",
        "tamasha.com",
        "sheypoor.com",
        "basalam.com",
        "alibaba.ir",
        "mrbilit.com",
        "flytoday.ir",
        "yasdl.com",
        "downloadha.com",
        "par30games.net",
        "zoomit.ir",
        "digiato.com"
    )

    // Curated Iranian RIPE/MCI/Irancell/TCI/Shatel/Asiatech/Arvan/IPM prefixes (strictly excludes Telegram DCs & Cloudflare)
    val IRANIAN_DIRECT_CIDRS = listOf(
        "2.176.0.0/12",
        "5.22.0.0/16",
        "5.52.0.0/14",
        "5.74.0.0/15",
        "5.112.0.0/12",
        "5.144.0.0/15",
        "5.160.0.0/16",
        "5.200.0.0/14",
        "31.2.128.0/17",
        "31.14.80.0/20",
        "31.24.200.0/21",
        "31.47.32.0/19",
        "31.56.0.0/14",
        "37.98.0.0/16",
        "37.137.0.0/16",
        "37.156.0.0/14",
        "37.255.0.0/16",
        "46.100.0.0/16",
        "46.209.0.0/16",
        "46.224.0.0/14",
        "78.38.0.0/15",
        "79.127.0.0/16",
        "79.132.192.0/18",
        "79.175.128.0/17",
        "80.191.0.0/16",
        "81.12.0.0/16",
        "85.15.0.0/16",
        "85.133.128.0/17",
        "85.185.0.0/16",
        "87.107.0.0/16",
        "89.165.0.0/16",
        "91.92.184.0/21",
        "91.98.0.0/15",
        "91.251.0.0/16",
        "94.182.0.0/15",
        "95.38.0.0/16",
        "95.80.128.0/17",
        "109.122.192.0/18",
        "109.162.128.0/17",
        "151.232.0.0/13",
        "178.131.0.0/16",
        "185.4.28.0/22",
        "185.10.72.0/22",
        "185.55.224.0/22",
        "185.79.156.0/22",
        "185.81.96.0/22",
        "185.94.96.0/22",
        "185.105.100.0/22",
        "185.110.188.0/22",
        "185.120.220.0/22",
        "185.143.232.0/22",
        "185.166.104.0/22",
        "185.206.92.0/22",
        "185.211.88.0/22",
        "185.231.180.0/22",
        "194.225.0.0/16",
        "213.233.160.0/19",
        "217.218.0.0/15"
    )

    val FREE_V2RAY_REPOS = listOf(
        FreeV2rayRepo(
            id = "homayoun",
            title = "Homayoun (همایون · پیشنهادی)",
            subtitle = "مخزن پیشنهادی · تا ۲۵ سرور سالم و پایدار گیت‌هاب از HomayounConfigs",
            url = "https://raw.githubusercontent.com/HnCgs/HomayounConfigs/main/configs.txt"
        ),
        FreeV2rayRepo(
            id = "anonymous",
            title = "انونیموس (Anonymous · پیشنهادی)",
            subtitle = "مخزن پیشنهادی · تجمیع چندمنبعی پرسرعت تا ۲۵ سرور پایدار (4n0nymou3)",
            url = "https://raw.githubusercontent.com/4n0nymou3/multi-proxy-config-fetcher/refs/heads/main/configs/proxy_configs.txt"
        ),
        FreeV2rayRepo(
            id = "ebrasha-public",
            title = "EbraSha (لیست عمومی اصلی)",
            subtitle = "مجموعه جامع کانفیگ‌های رایگان تا ۲۵ سرور پایدار (All_Configs_Sub)",
            url = "https://raw.githubusercontent.com/barry-far/V2ray-config/main/All_Configs_Sub.txt"
        ),
        FreeV2rayRepo(
            id = "mahsanet",
            title = "مهسانت (MahsaFreeConfig)",
            subtitle = "اشتراک بهینه‌شده ویژه اپراتورهای ایران تا ۲۵ سرور پایدار",
            url = "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/refs/heads/main/mtn/sub_1.txt"
        ),
        FreeV2rayRepo(
            id = "ircf",
            title = "Ircf",
            subtitle = "مجموعه کامل کانفیگ‌های رایگان تا ۲۵ سرور پایدار (SoliSpirit / all_configs)",
            url = "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/refs/heads/main/all_configs.txt"
        ),
        FreeV2rayRepo(
            id = "0xradikal-top100",
            title = "0xRadikal (۱۰۰ کانفیگ برتر)",
            subtitle = "تا ۲۵ سرور برگزیده و پایدار از ۱۰۰ کانفیگ برتر 0xRadikal / Free-v2ray-Configs",
            url = "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt"
        ),
        FreeV2rayRepo(
            id = "0xradikal-all",
            title = "0xRadikal (کل کانفیگ‌ها / Base64)",
            subtitle = "کشف و ذخیره تا ۲۵ سرور پایدار از مخزن کامل Base64 / Free-v2ray-Configs",
            url = "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/all/configs_base64.txt"
        ),
        FreeV2rayRepo(
            id = "barry-far",
            title = "باری‌فار (Barry-Far)",
            subtitle = "کانفیگ‌های پرسرعت و متنوع تا ۲۵ سرور پایدار گیت‌هاب (Sub1)",
            url = "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub1.txt"
        )
    )

    val CLEAN_WARP_ENDPOINTS = listOf(
        CleanEndpoint("162.159.199.186", 443, "MASQUE", "Clean MASQUE Gateway 199.186"),
        CleanEndpoint("162.159.198.183", 443, "MASQUE", "Clean MASQUE Gateway 198.183"),
        CleanEndpoint("162.159.198.206", 443, "MASQUE", "Clean MASQUE Gateway 198.206"),
        CleanEndpoint("162.159.198.2", 443, "MASQUE", "Cloudflare MASQUE Seed 198.2"),
        CleanEndpoint("162.159.199.2", 443, "MASQUE", "Cloudflare MASQUE Seed 199.2"),
        CleanEndpoint("162.159.198.226", 443, "MASQUE", "Clean MASQUE Gateway 198.226"),
        CleanEndpoint("162.159.199.87", 443, "MASQUE", "Clean MASQUE Gateway 199.87"),
        CleanEndpoint("162.159.198.111", 443, "MASQUE", "Clean Edge 198.111 (H2/H3)"),
        CleanEndpoint("162.159.199.161", 443, "MASQUE", "Clean Edge 199.161 (H2/H3)"),
        CleanEndpoint("188.114.97.3", 443, "MASQUE", "Anycast Clean MASQUE 443"),
        CleanEndpoint("162.159.192.1", 443, "MASQUE", "Cloudflare Core MASQUE 443"),
        CleanEndpoint("162.159.193.1", 443, "MASQUE", "Cloudflare Core 193.1:443"),
        CleanEndpoint("162.159.195.1", 443, "MASQUE", "Cloudflare Core 195.1:443"),
        CleanEndpoint("162.159.196.1", 443, "MASQUE", "Cloudflare Core 196.1:443"),
        CleanEndpoint("162.159.197.2", 443, "MASQUE", "Cloudflare Core 197.2:443"),
        CleanEndpoint("188.114.96.3", 443, "MASQUE", "Anycast Clean 96.3:443"),
        CleanEndpoint("188.114.98.1", 443, "MASQUE", "Anycast Clean 98.1:443"),
        CleanEndpoint("188.114.99.5", 443, "MASQUE", "Anycast Clean 99.5:443"),
        CleanEndpoint("104.28.214.161", 443, "MASQUE", "Cloudflare Anycast 214.161:443"),
        CleanEndpoint("162.159.135.42", 443, "MASQUE", "Cloudflare Edge 135.42:443"),
        CleanEndpoint("162.159.136.42", 443, "MASQUE", "Cloudflare Edge 136.42:443"),
        CleanEndpoint("162.159.199.186", 8443, "MASQUE", "Clean MASQUE 199.186:8443"),
        CleanEndpoint("162.159.198.183", 8443, "MASQUE", "Clean MASQUE 198.183:8443"),
        CleanEndpoint("162.159.198.206", 4443, "MASQUE", "Clean MASQUE 198.206:4443"),
        CleanEndpoint("162.159.198.2", 8095, "MASQUE", "Cloudflare MASQUE 198.2:8095"),
        CleanEndpoint("162.159.198.198", 854, "Aether-UDP", "Clean Edge 198.198 Port 854"),
        CleanEndpoint("162.159.199.13", 500, "Aether-UDP", "Clean Edge 199.13 Port 500"),
        CleanEndpoint("162.159.198.193", 500, "Aether-UDP", "Clean Edge 198.193 Port 500"),
        CleanEndpoint("162.159.199.161", 894, "Aether-UDP", "Clean Edge 199.161 Port 894"),
        CleanEndpoint("162.159.198.193", 4500, "Aether-UDP", "Clean Edge 198.193 Port 4500"),
        CleanEndpoint("162.159.199.46", 500, "Aether-UDP", "Clean Edge 199.46 Port 500"),
        CleanEndpoint("162.159.198.198", 1701, "Aether-UDP", "Clean Edge 198.198 Port 1701"),
        CleanEndpoint("162.159.199.192", 880, "Aether-UDP", "Clean Edge 199.192 Port 880"),
        CleanEndpoint("162.159.199.13", 4500, "Aether-UDP", "Clean Edge 199.13 Port 4500"),
        CleanEndpoint("162.159.199.46", 4500, "Aether-UDP", "Clean Edge 199.46 Port 4500"),
        CleanEndpoint("162.159.192.1", 2408, "Aether-UDP", "Cloudflare Aether Primary 2408"),
        CleanEndpoint("188.114.97.3", 894, "Aether-UDP", "Anycast Clean Pool Port 894"),
        CleanEndpoint("162.159.193.1", 500, "Aether-UDP", "Cloudflare Edge Port 500"),
        CleanEndpoint("162.159.195.1", 4500, "Aether-UDP", "Cloudflare NAT-T Port 4500"),
        CleanEndpoint("188.114.96.12", 1701, "Aether-UDP", "Anycast Bypass Port 1701"),
        CleanEndpoint("162.159.192.8", 859, "Aether-UDP", "Cloudflare Clean Port 859"),
        CleanEndpoint("188.114.98.224", 908, "Aether-UDP", "Anycast EU Clean Port 908"),
        CleanEndpoint("162.159.195.15", 2408, "Aether-UDP", "Cloudflare Pool 2408"),
        CleanEndpoint("188.114.96.191", 880, "Aether-UDP", "Anycast Clean Port 880"),
        CleanEndpoint("188.114.99.5", 1018, "Aether-UDP", "Anycast Clean Port 1018"),
        CleanEndpoint("162.159.193.5", 878, "Aether-UDP", "Cloudflare Clean Port 878"),
        CleanEndpoint("188.114.97.14", 4177, "Aether-UDP", "Anycast Clean Port 4177"),
        CleanEndpoint("162.159.196.1", 2408, "Aether-UDP", "Cloudflare Edge 196.1:2408"),
        CleanEndpoint("162.159.197.1", 500, "Aether-UDP", "Cloudflare Edge 197.1:500"),
        CleanEndpoint("188.114.96.1", 2408, "Aether-UDP", "Anycast 96.1:2408"),
        CleanEndpoint("188.114.99.1", 894, "Aether-UDP", "Anycast 99.1:894"),
        CleanEndpoint("8.6.112.1", 2408, "Aether-UDP", "Cloudflare Alt 8.6.112.1:2408")
    )

    val DEEP_WARP_ENDPOINTS = listOf(
        CleanEndpoint("162.159.199.188", 443, "MASQUE", "Clean MASQUE Gateway 199.188"),
        CleanEndpoint("162.159.199.187", 443, "MASQUE", "Clean MASQUE Gateway 199.187"),
        CleanEndpoint("162.159.198.125", 443, "MASQUE", "Clean MASQUE Gateway 198.125"),
        CleanEndpoint("162.159.198.72", 443, "MASQUE", "Clean MASQUE Gateway 198.72"),
        CleanEndpoint("162.159.199.117", 443, "MASQUE", "Clean MASQUE Gateway 199.117"),
        CleanEndpoint("162.159.199.48", 443, "MASQUE", "Clean MASQUE Gateway 199.48"),
        CleanEndpoint("162.159.194.1", 443, "MASQUE", "Cloudflare Deep 194.1:443"),
        CleanEndpoint("162.159.137.42", 443, "MASQUE", "Cloudflare Edge 137.42:443"),
        CleanEndpoint("162.159.138.42", 443, "MASQUE", "Cloudflare Edge 138.42:443"),
        CleanEndpoint("162.159.204.2", 443, "MASQUE", "Cloudflare Edge 204.2:443"),
        CleanEndpoint("104.28.212.161", 443, "MASQUE", "Cloudflare Anycast 212.161:443"),
        CleanEndpoint("104.28.215.161", 443, "MASQUE", "Cloudflare Anycast 215.161:443"),
        CleanEndpoint("162.159.199.13", 864, "Aether-UDP", "Clean Edge 199.13 Port 864"),
        CleanEndpoint("162.159.192.2", 500, "Aether-UDP", "Cloudflare Deep Pool 500"),
        CleanEndpoint("162.159.192.10", 4500, "Aether-UDP", "Cloudflare Deep Pool 4500"),
        CleanEndpoint("162.159.193.10", 854, "Aether-UDP", "Cloudflare Deep Pool 854"),
        CleanEndpoint("162.159.195.2", 859, "Aether-UDP", "Cloudflare Deep Pool 859"),
        CleanEndpoint("162.159.196.8", 894, "Aether-UDP", "Cloudflare Deep 196.8:894"),
        CleanEndpoint("162.159.197.9", 500, "Aether-UDP", "Cloudflare Deep 197.9:500"),
        CleanEndpoint("162.159.198.1", 2408, "Aether-UDP", "Cloudflare Deep Edge 2408"),
        CleanEndpoint("162.159.198.2", 894, "Aether-UDP", "Cloudflare Deep Edge 894"),
        CleanEndpoint("188.114.96.3", 864, "Aether-UDP", "Anycast Deep EU 864"),
        CleanEndpoint("188.114.96.66", 939, "Aether-UDP", "Anycast Deep EU 939"),
        CleanEndpoint("188.114.97.7", 942, "Aether-UDP", "Anycast Deep EU 942"),
        CleanEndpoint("188.114.97.99", 987, "Aether-UDP", "Anycast Deep EU 987"),
        CleanEndpoint("188.114.98.5", 1074, "Aether-UDP", "Anycast Deep Pool 1074"),
        CleanEndpoint("188.114.99.22", 2408, "Aether-UDP", "Anycast Deep Pool 2408"),
        CleanEndpoint("8.6.112.2", 500, "Aether-UDP", "Cloudflare Alt 8.6.112.2:500"),
        CleanEndpoint("8.6.112.3", 4500, "Aether-UDP", "Cloudflare Alt 8.6.112.3:4500")
    )

    val CLEAN_WARP_IPV6_ENDPOINTS = listOf(
        CleanEndpoint("[2606:4700:d0::a29f:c6b7]", 443, "MASQUE", "IPv6 MASQUE Anycast c6b7:443"),
        CleanEndpoint("[2606:4700:d0::a29f:c001]", 443, "MASQUE", "IPv6 MASQUE Anycast c001:443"),
        CleanEndpoint("[2606:4700:d1::a29f:c001]", 443, "MASQUE", "IPv6 MASQUE Anycast d1:443"),
        CleanEndpoint("[2606:4700:d0::a29f:c101]", 443, "MASQUE", "IPv6 MASQUE Anycast c101:443"),
        CleanEndpoint("[2606:4700:103::1]", 443, "MASQUE", "IPv6 Edge MASQUE 103::1:443"),
        CleanEndpoint("[2606:4700:103::2]", 443, "MASQUE", "IPv6 Edge MASQUE 103::2:443"),
        CleanEndpoint("[2606:4700:103::3]", 443, "MASQUE", "IPv6 Edge MASQUE 103::3:443"),
        CleanEndpoint("[2606:4700:d0::a29f:c6b7]", 8443, "MASQUE", "IPv6 MASQUE Port 8443"),
        CleanEndpoint("[2606:4700:d0::a29f:c7b7]", 443, "MASQUE", "IPv6 MASQUE Anycast c7b7:443"),
        CleanEndpoint("[2606:4700:d0::a29f:c772]", 443, "MASQUE", "IPv6 MASQUE Anycast c772:443"),
        CleanEndpoint("[2606:4700:d0::a29f:c601]", 443, "MASQUE", "IPv6 MASQUE Anycast c601:443"),
        CleanEndpoint("[2606:4700:d0::a29f:c6ce]", 443, "MASQUE", "IPv6 MASQUE Anycast c6ce:443"),
        CleanEndpoint("[2606:4700:d0::a29f:c001]", 2408, "Aether-UDP", "IPv6 Aether UDP 2408"),
        CleanEndpoint("[2606:4700:d0::a29f:c101]", 500, "Aether-UDP", "IPv6 Aether UDP 500"),
        CleanEndpoint("[2606:4700:d1::a29f:c001]", 4500, "Aether-UDP", "IPv6 Aether UDP 4500"),
        CleanEndpoint("[2606:4700:d0::a29f:c6b7]", 894, "Aether-UDP", "IPv6 Aether UDP 894"),
        CleanEndpoint("[2606:4700:d0::a29f:c301]", 2408, "Aether-UDP", "IPv6 Aether UDP c301:2408"),
        CleanEndpoint("[2606:4700:d1::a29f:c601]", 1701, "Aether-UDP", "IPv6 Aether UDP c601:1701")
    )

    fun splitHostPortSafe(raw: String): Pair<String, Int?> {
        val ep = raw.trim()
        if (ep.isEmpty()) return "" to null
        if (ep.startsWith("[")) {
            val closeIdx = ep.indexOf(']')
            if (closeIdx > 1) {
                val innerRaw = ep.substring(1, closeIdx).trim()
                val innerNoPath = innerRaw.substringBefore('/').trim()
                val rem = ep.substring(closeIdx + 1).trim().substringBefore('/').trim()
                val outerPort = if (rem.startsWith(":")) rem.substring(1).toIntOrNull()?.takeIf { it in 1..65535 } else null
                val innerFirstColon = innerNoPath.indexOf(':')
                val innerLastColon = innerNoPath.lastIndexOf(':')
                if (innerLastColon > 0 && innerFirstColon == innerLastColon) {
                    val innerHost = innerNoPath.substring(0, innerLastColon).trim()
                    val innerPort = innerNoPath.substring(innerLastColon + 1).trim().toIntOrNull()?.takeIf { it in 1..65535 }
                    if (innerHost.isNotEmpty() && innerPort != null) {
                        return innerHost to innerPort
                    }
                }
                return "[$innerNoPath]" to outerPort
            }
        }
        val noPath = ep.substringBefore('/').trim()
        val firstColon = noPath.indexOf(':')
        val lastColon = noPath.lastIndexOf(':')
        if (lastColon > 0 && firstColon == lastColon) {
            val host = noPath.substring(0, lastColon).trim()
            val port = noPath.substring(lastColon + 1).trim().toIntOrNull()?.takeIf { it in 1..65535 }
            return host to port
        }
        if (firstColon != lastColon && firstColon >= 0) {
            return "[$noPath]" to null
        }
        return noPath to null
    }

    fun formatEndpoint(host: String, port: Int?): String {
        val cleanHost = host.trim()
        if (cleanHost.isEmpty()) return ""
        val bracketedHost = if (cleanHost.contains(":") && !cleanHost.startsWith("[")) {
            "[${cleanHost.removeSuffix("]")}]"
        } else {
            cleanHost
        }
        return if (port != null && port in 1..65535) "$bracketedHost:$port" else bracketedHost
    }

    fun formatAetherCustomEndpoint(host: String, port: Int?): String {
        val cleanHost = host.trim()
        val validPort = port?.takeIf { it in 1..65535 }
        if (cleanHost.isEmpty()) {
            return if (validPort != null) ":$validPort" else ""
        }
        return formatEndpoint(cleanHost, validPort)
    }

    val AETHER_PROTOCOLS = listOf(
        "auto" to "خودکار هوشمند (MASQUE H2 + WireGuard)",
        "masque" to "MASQUE",
        "wireguard" to "WireGuard",
        "warp-in-masque" to "WARP-in-MASQUE (Gool)",
        "warp-in-warp" to "WARP-in-WARP (Gool تو در تو)",
        "masque-in-masque" to "MASQUE-in-MASQUE"
    )

    val AETHER_TRANSPORTS = listOf(
        "auto" to "خودکار سریع (HTTP/2 TCP + UDP/QUIC همزمان)",
        "h2" to "HTTP/2 (TCP Anti-DPI)",
        "h3" to "HTTP/3 (QUIC Decoy UDP)"
    )

    val AETHER_H3_OPENERS = listOf(
        "auto" to "خودکار (STUN تماس + QUIC v2 + Mimicry)",
        "stun" to "فقط STUN (رفع قطع UDP بعد از ۱۵ پکت)",
        "quic-v2" to "فقط QUIC v2 Bait",
        "off" to "خاموش (بدون بسته پیش‌افتتاح)"
    )

    val AETHER_NAT64_COUNTRIES = listOf(
        "off" to "خاموش (مسیر پیش‌فرض بدون NAT64)",
        "auto" to "خودکار (انتخاب هوشمند کشور NAT64)",
        "NL" to "هلند (NL) — NAT64",
        "GB" to "انگلیس (GB) — NAT64",
        "FI" to "فنلاند (FI) — NAT64",
        "US" to "آمریکا (US) — NAT64",
        "DE" to "آلمان (DE) — NAT64"
    )

    val AETHER_HANDSHAKE_VIA_OPTIONS = listOf(
        "off" to "خاموش (هندشیک مستقیم H3)",
        "DE" to "آلمان (DE) — نیازمند پروکسی UDP",
        "NL" to "هلند (NL) — نیازمند پروکسی UDP",
        "GB" to "انگلیس (GB) — نیازمند پروکسی UDP",
        "FR" to "فرانسه (FR) — نیازمند پروکسی UDP",
        "US" to "آمریکا (US) — نیازمند پروکسی UDP",
        "FI" to "فنلاند (FI) — نیازمند پروکسی UDP"
    )

    val V2RAY_FINGERPRINTS = listOf(
        "chrome" to "chrome (پیشنهادی)",
        "firefox" to "firefox",
        "safari" to "safari",
        "ios" to "ios",
        "android" to "android",
        "edge" to "edge",
        "360" to "360",
        "qq" to "qq",
        "random" to "random",
        "randomized" to "randomized",
        "unsafe" to "unsafe",
        "" to "خالی (پیش‌فرض Go/Xray)"
    )

    val V2RAY_NETWORKS = listOf(
        "tcp" to "tcp (RAW)",
        "xhttp" to "xhttp (SplitHTTP)",
        "ws" to "ws (WebSocket)",
        "grpc" to "grpc",
        "httpupgrade" to "httpupgrade",
        "kcp" to "kcp (mKCP)",
        "quic" to "quic",
        "h2" to "h2 (HTTP/2)"
    )

    val V2RAY_SECURITIES = listOf(
        "none" to "none (بدون TLS)",
        "tls" to "tls",
        "reality" to "reality"
    )

    val V2RAY_ENCRYPTIONS = listOf(
        "none" to "none",
        "auto" to "auto (VMess)",
        "zero" to "zero (VMess)",
        "aes-128-gcm" to "aes-128-gcm",
        "chacha20-poly1305" to "chacha20-poly1305"
    )

    val V2RAY_FLOWS = listOf(
        "" to "خالی (بدون Flow)",
        "xtls-rprx-vision" to "xtls-rprx-vision",
        "xtls-rprx-vision-udp443" to "xtls-rprx-vision-udp443"
    )

    val V2RAY_XHTTP_MODES = listOf(
        "auto" to "auto (پیشنهادی)",
        "packet-up" to "packet-up",
        "stream-up" to "stream-up",
        "stream-one" to "stream-one"
    )

    val V2RAY_ALPNS = listOf(
        "" to "خالی (پیش‌فرض)",
        "h3" to "h3",
        "h2" to "h2",
        "http/1.1" to "http/1.1",
        "h2,http/1.1" to "h2,http/1.1",
        "h3,h2,http/1.1" to "h3,h2,http/1.1",
        "h3,h2" to "h3,h2"
    )

    val V2RAY_TARGET_STRATEGIES = listOf(
        "AsIs" to "AsIs (پیش‌فرض)",
        "IPIfNonMatch" to "IPIfNonMatch",
        "IPOnDemand" to "IPOnDemand"
    )

    val V2RAY_ECH_FORCE_QUERIES = listOf(
        "" to "خالی (پیش‌فرض)",
        "none" to "none",
        "half" to "half",
        "full" to "full"
    )

    val V2RAY_DIAL_MODES = listOf(
        "" to "خالی (پیش‌فرض)",
        "direct" to "direct",
        "proxy" to "proxy"
    )

    val V2RAY_CURVES = listOf(
        "" to "خالی (پیش‌فرض)",
        "X25519MLKEM768:X25519" to "X25519MLKEM768:X25519 (PQ)",
        "X25519" to "X25519",
        "P-256" to "P-256",
        "P-384" to "P-384"
    )

    val V2RAY_SS_METHODS = listOf(
        "2022-blake3-aes-128-gcm" to "2022-blake3-aes-128-gcm (SS-2022)",
        "2022-blake3-aes-256-gcm" to "2022-blake3-aes-256-gcm (SS-2022)",
        "2022-blake3-chacha20-poly1305" to "2022-blake3-chacha20-poly1305 (SS-2022)",
        "aes-256-gcm" to "aes-256-gcm (پیشنهادی)",
        "aes-128-gcm" to "aes-128-gcm",
        "chacha20-ietf-poly1305" to "chacha20-ietf-poly1305",
        "xchacha20-ietf-poly1305" to "xchacha20-ietf-poly1305",
        "none" to "none",
        "plain" to "plain",
        "aes-128-cfb" to "aes-128-cfb",
        "aes-256-cfb" to "aes-256-cfb",
        "rc4-md5" to "rc4-md5",
        "chacha20-ietf" to "chacha20-ietf"
    )

    val V2RAY_HEADER_TYPES = listOf(
        "none" to "none (بدون Header)",
        "http" to "http",
        "srtp" to "srtp",
        "utp" to "utp",
        "wechat-video" to "wechat-video",
        "dtls" to "dtls",
        "wireguard" to "wireguard",
        "dns" to "dns"
    )

    val V2RAY_SNELL_VERSIONS = listOf(
        "5" to "نسخه ۵ (پیشنهادی)",
        "4" to "نسخه ۴",
        "3" to "نسخه ۳",
        "2" to "نسخه ۲",
        "1" to "نسخه ۱"
    )

    val V2RAY_SNELL_OBFS = listOf(
        "" to "بدون Obfs (خالی)",
        "tls" to "tls",
        "http" to "http"
    )

    val DEFAULT_DOMESTIC_RESOLVERS = listOf(
        "178.22.122.100",
        "185.51.200.2",
        "10.202.10.202",
        "1.1.1.1"
    )

    val EXTENDED_OFFLINE_RESOLVERS = listOf(
        "178.22.122.100", "185.51.200.2", "10.202.10.202", "10.202.10.102",
        "10.202.10.10", "10.202.10.11", "78.157.42.100", "78.157.42.101",
        "185.55.226.26", "185.55.225.25", "194.36.174.161", "172.29.0.100",
        "172.29.2.100", "5.202.100.100", "5.202.100.101", "217.218.155.155",
        "217.218.127.127", "195.46.39.39", "195.46.39.40", "85.15.1.14",
        "85.15.1.15", "91.99.101.1", "91.99.102.1", "185.97.117.187",
        "185.97.117.188", "5.200.200.200", "5.200.200.100", "31.24.234.100",
        "37.156.29.50", "185.141.171.100", "185.113.59.253", "217.219.88.2",
        "92.242.195.2", "2.188.21.132", "2.189.44.44", "80.191.40.41",
        "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9",
        "149.112.112.112", "94.140.14.14", "94.140.15.15", "208.67.222.222",
        "208.67.220.220", "76.76.2.0", "76.76.10.0", "185.228.168.9",
        "185.228.169.9", "194.242.2.2", "194.242.2.3", "45.90.28.0",
        "45.90.30.0", "95.85.95.85", "4.2.2.1", "4.2.2.2", "4.2.2.4",
        "77.88.8.8", "77.88.8.1", "84.200.69.80", "84.200.70.40",
        "199.85.126.10", "156.154.70.1", "156.154.71.1", "64.6.64.6",
        "64.6.65.6", "80.80.80.80", "80.80.81.81", "216.146.35.35",
        "37.235.1.174", "91.239.100.100", "89.233.43.71", "74.82.42.42",
        "109.69.8.51", "185.121.177.177", "42.120.21.30", "168.95.1.1",
        "162.159.36.1", "162.159.46.1", "108.162.192.1", "172.64.32.1"
    )

    private fun normalizePersianDigits(raw: String): String {
        val sb = StringBuilder(raw.length)
        for (ch in raw) {
            when (ch) {
                in '\u06F0'..'\u06F9' -> sb.append(('0'.code + (ch.code - 0x06F0)).toChar())
                in '\u0660'..'\u0669' -> sb.append(('0'.code + (ch.code - 0x0660)).toChar())
                else -> sb.append(ch)
            }
        }
        return sb.toString()
    }

    fun parseResolverImportText(raw: String, maxTotal: Int = 512): List<String> {
        val clean = normalizePersianDigits(raw.trim().trimStart('\uFEFF'))
        if (clean.isEmpty()) return emptyList()
        val out = LinkedHashSet<String>()
        val tokenRegex = Regex("""(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2}|:\d{1,5})?)""")
        for (m in tokenRegex.findAll(clean)) {
            if (out.size >= maxTotal) break
            val token = m.groupValues[1].trim()
            val octetsPart = token.substringBefore('/').substringBefore(':')
            val octets = octetsPart.split('.')
            if (octets.size != 4) continue
            val nums = octets.mapNotNull { it.toIntOrNull()?.takeIf { v -> v in 0..255 } }
            if (nums.size != 4) continue
            if (token.contains('/')) {
                val prefix = token.substringAfter('/').toIntOrNull() ?: continue
                if (prefix !in 16..32) continue
                if (prefix >= 27) {
                    val baseIp = (nums[0].toLong() shl 24) or (nums[1].toLong() shl 16) or
                        (nums[2].toLong() shl 8) or nums[3].toLong()
                    val hostBits = 32 - prefix
                    val count = 1 shl hostBits
                    val mask = if (prefix == 0) 0L else (-1L shl hostBits) and 0xFFFFFFFFL
                    val net = baseIp and mask
                    for (offset in 0 until count) {
                        if (prefix < 31 && (offset == 0 || offset == count - 1)) continue
                        val ipVal = net + offset
                        val ipStr = "${(ipVal ushr 24) and 255}.${(ipVal ushr 16) and 255}.${(ipVal ushr 8) and 255}.${ipVal and 255}"
                        out.add(ipStr)
                        if (out.size >= maxTotal) break
                    }
                } else {
                    out.add(token)
                }
            } else if (token.contains(':')) {
                val port = token.substringAfter(':').toIntOrNull() ?: continue
                if (port !in 1..65535) continue
                out.add(if (port == 53) octetsPart else "$octetsPart:$port")
            } else {
                out.add(octetsPart)
            }
        }
        return out.toList()
    }

    val TELEGRAM_ANDROID_PACKAGES = listOf(
        "org.telegram.messenger",
        "org.telegram.messenger.web",
        "org.telegram.plus",
        "org.thunderdog.challegram",
        "ir.ilmili.telegraph",
        "com.xplus.messenger",
        "org.vidogram.messenger",
        "org.telegram.BifToGram",
        "telegeram.messenger"
    )

    val AETHER_SCAN_MODES = listOf(
        "turbo" to "Turbo",
        "balanced" to "Balanced",
        "thorough" to "Thorough",
        "verified" to "Verified",
        "ironclad" to "Ironclad"
    )

    val PSIPHON_TURBO_PROFILES = listOf(
        "auto" to "توربو خودکار (۵ تونل + چرخش لبه + ضدافت هوشمند)",
        "all-hybrid" to "هیبرید کامل (TLS + CDN + Shadowsocks + QUIC)",
        "multi-cdn" to "چند-CDN همزمان (Fastly + Akamai + Cloudflare)",
        "quic-tls" to "ترکیب پرسرعت TLS-OSSH + QUIC + Shadowsocks",
        "stealth-hybrid" to "Shadowsocks + TLS + Meek (ضدسانسور پایدار)",
        "meek-stealth" to "Meek چندلبه ضدتراتل اپراتور"
    )

    val PSIPHON_DIRECT_PROTOS = listOf(
        "auto" to "خودکار مستقیم (TLS-OSSH + Shadowsocks + Meek)",
        "tls-ossh" to "TLS-OSSH مستقیم (استتار HTTPS بدون CDN)",
        "ossh" to "OSSH مستقیم (کم‌تاخیر و سبک)",
        "session-ticket" to "Meek Session-Ticket (استتار TLS مدرن)",
        "shadowsocks" to "Shadowsocks-OSSH (رمزنگاری سبک)",
        "meek" to "Unfronted Meek (HTTP مستقیم)",
        "quic-obfs" to "QUIC-OSSH مستقیم (UDP ضدفیلتر)"
    )

    val PSIPHON_REGIONS = listOf(
        "auto" to "سریع‌ترین کشور (Auto · تست همه کشورها)",
        "de" to "آلمان (DE · Germany)",
        "nl" to "هلند (NL · Netherlands)",
        "gb" to "انگلیس (GB · United Kingdom)",
        "us" to "آمریکا (US · United States)",
        "fr" to "فرانسه (FR · France)",
        "ca" to "کانادا (CA · Canada)",
        "ch" to "سوئیس (CH · Switzerland)",
        "at" to "اتریش (AT · Austria)",
        "se" to "سوئد (SE · Sweden)",
        "no" to "نروژ (NO · Norway)",
        "fi" to "فنلاند (FI · Finland)",
        "dk" to "دانمارک (DK · Denmark)",
        "be" to "بلژیک (BE · Belgium)",
        "es" to "اسپانیا (ES · Spain)",
        "it" to "ایتالیا (IT · Italy)",
        "ie" to "ایرلند (IE · Ireland)",
        "pl" to "لهستان (PL · Poland)",
        "cz" to "جمهوری چک (CZ · Czechia)",
        "ro" to "رومانی (RO · Romania)",
        "rs" to "صربستان (RS · Serbia)",
        "lt" to "لیتوانی (LT · Lithuania)",
        "jp" to "ژاپن (JP · Japan)",
        "sg" to "سنگاپور (SG · Singapore)",
        "in" to "هند (IN · India)",
        "id" to "اندونزی (ID · Indonesia)",
        "au" to "استرالیا (AU · Australia)"
    )

    // Verified live against Tor Project Onionoo (running=true, flag=Exit):
    // 50 active exit relay countries — no Iran or countries without Tor exit relays.
    // Every country code here has a matching TossFace vector drawable (ic_flag_<code>.xml).
    val TOR_EXIT_COUNTRIES = listOf(
        "auto" to "خودکار (سریع‌ترین مسیر Tor)",
        "us" to "آمریکا (US · United States)",
        "nl" to "هلند (NL · Netherlands)",
        "de" to "آلمان (DE · Germany)",
        "se" to "سوئد (SE · Sweden)",
        "at" to "اتریش (AT · Austria)",
        "fr" to "فرانسه (FR · France)",
        "ro" to "رومانی (RO · Romania)",
        "ch" to "سوئیس (CH · Switzerland)",
        "no" to "نروژ (NO · Norway)",
        "pl" to "لهستان (PL · Poland)",
        "sg" to "سنگاپور (SG · Singapore)",
        "dk" to "دانمارک (DK · Denmark)",
        "fi" to "فنلاند (FI · Finland)",
        "it" to "ایتالیا (IT · Italy)",
        "hu" to "مجارستان (HU · Hungary)",
        "cz" to "جمهوری چک (CZ · Czechia)",
        "ua" to "اوکراین (UA · Ukraine)",
        "bg" to "بلغارستان (BG · Bulgaria)",
        "za" to "آفریقای جنوبی (ZA · South Africa)",
        "is" to "ایسلند (IS · Iceland)",
        "ba" to "بوسنی و هرزگوین (BA · Bosnia and Herzegovina)",
        "gb" to "انگلیس (GB · United Kingdom)",
        "hk" to "هنگ‌کنگ (HK · Hong Kong)",
        "id" to "اندونزی (ID · Indonesia)",
        "md" to "مولداوی (MD · Moldova)",
        "lt" to "لیتوانی (LT · Lithuania)",
        "my" to "مالزی (MY · Malaysia)",
        "ca" to "کانادا (CA · Canada)",
        "rs" to "صربستان (RS · Serbia)",
        "vn" to "ویتنام (VN · Vietnam)",
        "hr" to "کرواسی (HR · Croatia)",
        "tw" to "تایوان (TW · Taiwan)",
        "cl" to "شیلی (CL · Chile)",
        "ee" to "استونی (EE · Estonia)",
        "pe" to "پرو (PE · Peru)",
        "tr" to "ترکیه (TR · Turkey)",
        "vg" to "جزایر ویرجین بریتانیا (VG · British Virgin Islands)",
        "nz" to "نیوزیلند (NZ · New Zealand)",
        "sc" to "سیشل (SC · Seychelles)",
        "au" to "استرالیا (AU · Australia)",
        "es" to "اسپانیا (ES · Spain)",
        "cr" to "کاستاریکا (CR · Costa Rica)",
        "mx" to "مکزیک (MX · Mexico)",
        "kr" to "کره جنوبی (KR · South Korea)",
        "si" to "اسلوونی (SI · Slovenia)",
        "lu" to "لوکزامبورگ (LU · Luxembourg)",
        "az" to "آذربایجان (AZ · Azerbaijan)",
        "jp" to "ژاپن (JP · Japan)",
        "il" to "اسرائیل (IL · Israel)",
        "be" to "بلژیک (BE · Belgium)"
    )

    val TOR_TUNNEL_TYPES = listOf(
        "auto" to "خودکار (پیش‌فرض هوشمند)",
        "direct" to "مستقیم / پل استاندارد (Vanilla)",
        "webtunnel" to "WebTunnel (HTTPS · داخلی)",
        "obfs4" to "obfs4 Bridges (داخلی)"
    )

    const val FIREFOX_OAUTH_CLIENT_ID = "5882386c6d801776"
    const val FIREFOX_OAUTH_SCOPE = "profile https://identity.mozilla.com/apps/vpn"
    const val FIREFOX_OAUTH_REDIRECT_URI = "urn:ietf:wg:oauth:2.0:oob:oauth-redirect-webchannel"

    val FIREFOX_TRANSPORTS = listOf(
        "auto" to "خودکار (انتخاب هوشمند بهترین بین H3، H2 و H1)",
        "h3" to "HTTP/3 QUIC CONNECT (بسیار سریع، مبتنی بر UDP)",
        "h2" to "HTTP/2 CONNECT (سریع و پایدار)",
        "h1" to "HTTP/1.1 TLS CONNECT (سازگار با شبکه‌های محدود)"
    )

    const val FIREFOX_REMOTE_SETTINGS_URL =
        "https://firefox.settings.services.mozilla.com/v1/buckets/main/collections/vpn-serverlist/records"

    val FIREFOX_LOCATIONS = listOf(
        "auto" to "خودکار (نزدیک‌ترین لبه Fastly)",
        "de" to "آلمان (DE · Germany)",
        "nl" to "هلند (NL · Netherlands)",
        "gb" to "انگلیس (GB · United Kingdom)",
        "fr" to "فرانسه (FR · France)",
        "us" to "آمریکا (US · United States)",
        "ca" to "کانادا (CA · Canada)",
        "at" to "اتریش (AT · Austria)",
        "se" to "سوئد (SE · Sweden)",
        "fi" to "فنلاند (FI · Finland)",
        "no" to "نروژ (NO · Norway)",
        "dk" to "دانمارک (DK · Denmark)",
        "es" to "اسپانیا (ES · Spain)",
        "it" to "ایتالیا (IT · Italy)",
        "pt" to "پرتغال (PT · Portugal)",
        "ie" to "ایرلند (IE · Ireland)",
        "be" to "بلژیک (BE · Belgium)",
        "bg" to "بلغارستان (BG · Bulgaria)",
        "jp" to "ژاپن (JP · Japan)",
        "sg" to "سنگاپور (SG · Singapore)",
        "kr" to "کره جنوبی (KR · South Korea)",
        "au" to "استرالیا (AU · Australia)",
        "nz" to "نیوزیلند (NZ · New Zealand)",
        "br" to "برزیل (BR · Brazil)",
        "ar" to "آرژانتین (AR · Argentina)",
        "cl" to "شیلی (CL · Chile)",
        "co" to "کلمبیا (CO · Colombia)",
        "mx" to "مکزیک (MX · Mexico)",
        "pe" to "پرو (PE · Peru)",
        "ph" to "فیلیپین (PH · Philippines)",
        "th" to "تایلند (TH · Thailand)",
        "gh" to "غنا (GH · Ghana)",
        "za" to "آفریقای جنوبی (ZA · South Africa)"
    )

    val FIREFOX_LOCATION_HOSTS: Map<String, String> = mapOf(
        "auto" to "p.m1.fastly-masque.net",
        "ar" to "eze223.m1.fastly-masque.net",
        "at" to "vie63.m1.fastly-masque.net",
        "au" to "ysbk106.m1.fastly-masque.net",
        "be" to "bru148.m1.fastly-masque.net",
        "bg" to "sof151.m1.fastly-masque.net",
        "br" to "sbsp209.m1.fastly-masque.net",
        "ca" to "ca.m1.fastly-masque.net",
        "cl" to "scl222.m1.fastly-masque.net",
        "co" to "skbo234.m1.fastly-masque.net",
        "de" to "muc139.m1.fastly-masque.net",
        "dk" to "cph232.m1.fastly-masque.net",
        "es" to "leto235.m1.fastly-masque.net",
        "fi" to "hel141.m1.fastly-masque.net",
        "fr" to "lfpb115.m1.fastly-masque.net",
        "gb" to "eglc860.m1.fastly-masque.net",
        "gh" to "acc96.m1.fastly-masque.net",
        "ie" to "dub43.m1.fastly-masque.net",
        "it" to "lime121.m1.fastly-masque.net",
        "jp" to "rjtf770.m1.fastly-masque.net",
        "kr" to "icn145.m1.fastly-masque.net",
        "mx" to "mmqt107.m1.fastly-masque.net",
        "nl" to "ehrd229.m1.fastly-masque.net",
        "no" to "osl65.m1.fastly-masque.net",
        "nz" to "akl103.m1.fastly-masque.net",
        "pe" to "spjc128.m1.fastly-masque.net",
        "ph" to "mnl215.m1.fastly-masque.net",
        "pt" to "lis149.m1.fastly-masque.net",
        "se" to "essb127.m1.fastly-masque.net",
        "sg" to "wsat188.m1.fastly-masque.net",
        "th" to "bkk228.m1.fastly-masque.net",
        "us" to "us.m1.fastly-masque.net",
        "za" to "faor73.m1.fastly-masque.net"
    )

    fun buildFirefoxOAuthPkceUrl(): Pair<String, String> {
        val rng = SecureRandom()
        val vBytes = ByteArray(32).also { rng.nextBytes(it) }
        val verifier = Base64.encodeToString(vBytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        val digest = MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII))
        val challenge = Base64.encodeToString(digest, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        val sBytes = ByteArray(16).also { rng.nextBytes(it) }
        val state = Base64.encodeToString(sBytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        val enc = { s: String -> URLEncoder.encode(s, "UTF-8") }
        val authUrl = "https://accounts.firefox.com/authorization" +
            "?client_id=${enc(FIREFOX_OAUTH_CLIENT_ID)}" +
            "&scope=${enc(FIREFOX_OAUTH_SCOPE)}" +
            "&response_type=code" +
            "&access_type=offline" +
            "&action=email" +
            "&context=oauth_webchannel_v1" +
            "&code_challenge_method=S256" +
            "&code_challenge=${enc(challenge)}" +
            "&state=${enc(state)}"
        return authUrl to verifier
    }

    val PSIPHON_CDN_PROVIDERS = listOf(
        "auto" to "خودکار شیر و خورشید (همه CDNها + Fastly / Akamai / CloudFront)",
        "fastly-pypi" to "Fastly + pypi.org TLS Split (روش اصلی شیر و خورشید)",
        "fastly-http" to "Fastly HTTP بدون SNI (پورت ۸۰ ضد فیلتر)",
        "akamai" to "Akamai Clean Edge + SNI بومی (digikala.com)",
        "cloudfront" to "Amazon CloudFront + Edge تمیز",
        "cloudflare" to "Cloudflare / Fastly Combined",
        "azure" to "Microsoft Azure Front Door / CDN",
        "google" to "Google Cloud / Fonts Edge",
        "gcore" to "Gcore Anycast CDN",
        "bunny" to "BunnyCDN Clean Edge",
        "cdn77" to "CDN77 Anycast Edge",
        "edgio" to "Edgio / Edgecast CDN",
        "arvan" to "ArvanCloud Edge"
    )

    val PSIPHON_CDN_PROTOS = listOf(
        "auto" to "خودکار CDN (انتخاب خودکار بهترین پروتکل CDN)",
        "FRONTED-MEEK-OSSH" to "FRONTED-MEEK-OSSH (HTTPS TLS Fronting)",
        "FRONTED-MEEK-HTTP-OSSH" to "FRONTED-MEEK-HTTP-OSSH (HTTP Port 80 / No-SNI)",
        "FRONTED-MEEK-QUIC-OSSH" to "FRONTED-MEEK-QUIC-OSSH (QUIC UDP Fronting)",
        "FRONTED-MEEK-CDN-OSSH" to "FRONTED-MEEK-CDN-OSSH (ترکیبی Fronted CDN)"
    )

    fun defaultSniForPsiphonProvider(provider: String): String = when (provider.lowercase(Locale.US)) {
        "fastly-pypi", "fastly-http", "auto" -> "pypi.org"
        "fastly" -> "global.fastly.net"
        "akamai" -> "digikala.com"
        "cloudfront" -> "d1.cloudfront.net"
        "azure" -> "ajax.aspnetcdn.com"
        "google" -> "fonts.googleapis.com"
        "cloudflare" -> "cloudflare-dns.com"
        "gcore" -> "gcore.com"
        "bunny" -> "bunny.net"
        "cdn77" -> "cdn77.com"
        "edgio", "edgecast" -> "edgecastcdn.net"
        "arvan" -> "arvancloud.ir"
        else -> "pypi.org"
    }

    /**
     * Parses custom Psiphon CDN Fronting IPs/endpoints/CIDRs in flexible user formats:
     * spaces, commas, Arabic commas, semicolons, pipes, newlines, dot-runs ("..", "...", "....."),
     * Persian/Arabic digits, glued IPv4 tokens, [ipv6]:port, or CIDR ranges.
     */
    fun parsePsiphonEdgeIps(raw: String): List<String> {
        if (raw.isBlank()) return emptyList()
        val sb = StringBuilder(raw.length)
        for (ch in raw) {
            when {
                ch in '۰'..'۹' -> sb.append(('0' + (ch - '۰')))
                ch in '٠'..'٩' -> sb.append(('0' + (ch - '٠')))
                ch == '،' || ch == '、' || ch == '؛' || ch == '|' -> sb.append(' ')
                ch == '：' -> sb.append(':')
                ch == '٫' || ch == '۔' || ch == '。' -> sb.append('.')
                else -> sb.append(ch)
            }
        }
        val norm = sb.toString()
        val tokens = norm.split(Regex("[\\s,;]+|\\.{2,}"))
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        val out = ArrayList<String>(tokens.size)
        val seen = HashSet<String>(tokens.size * 2)
        fun add(ep: String) {
            if (ep.isNotEmpty() && seen.add(ep)) out.add(ep)
        }
        fun validPort(p: String): Boolean {
            val n = p.toIntOrNull() ?: return false
            return n in 1..65535
        }
        fun validIpv4(s: String): String? {
            val parts = s.split('.')
            if (parts.size != 4) return null
            val octs = IntArray(4)
            for (i in 0 until 4) {
                val p = parts[i]
                if (p.isEmpty() || p.length > 3) return null
                val v = p.toIntOrNull() ?: return null
                if (v < 0 || v > 255) return null
                octs[i] = v
            }
            return "${octs[0]}.${octs[1]}.${octs[2]}.${octs[3]}"
        }
        fun expandCidr(cidr: String, maxSamples: Int = 8): List<String> {
            val slash = cidr.indexOf('/')
            if (slash <= 0) return emptyList()
            val ipNorm = validIpv4(cidr.substring(0, slash)) ?: return emptyList()
            val bits = cidr.substring(slash + 1).toIntOrNull() ?: return emptyList()
            if (bits !in 0..32) return emptyList()
            if (bits == 32) return listOf("$ipNorm:443")
            val octs = ipNorm.split('.').map { it.toLong() }
            val rawBase = ((octs[0] shl 24) or (octs[1] shl 16) or (octs[2] shl 8) or octs[3]) and 0xFFFFFFFFL
            val mask = if (bits == 0) 0L else (0xFFFFFFFFL shl (32 - bits)) and 0xFFFFFFFFL
            var base = rawBase and mask
            var size = 1L shl (32 - bits).coerceAtMost(31)
            if (bits == 0) size = 0x100000000L
            if (size > 4L) {
                base = (base + 1L) and 0xFFFFFFFFL
                size -= 2L
            }
            val n = minOf(maxSamples.toLong(), maxOf(1L, size)).toInt()
            val res = ArrayList<String>(n)
            for (i in 0 until n) {
                val off = if (size > n) ((i.toLong() * 2654435761L + i.toLong() * 31L) % size + size) % size else i.toLong()
                val val32 = (base + off) and 0xFFFFFFFFL
                val a = (val32 shr 24) and 255L
                val b = (val32 shr 16) and 255L
                val c = (val32 shr 8) and 255L
                var d = val32 and 255L
                if (d == 0L) d = 1L else if (d == 255L) d = 254L
                res.add("$a.$b.$c.$d:443")
            }
            return res
        }
        val v6PortRe = Regex("^\\[([0-9a-fA-F:]+)]:(\\d{1,5})$")
        val v4PortRe = Regex("^(\\d{1,3}(?:\\.\\d{1,3}){3}):(\\d{1,5})$")
        val cidrRe = Regex("^(\\d{1,3}(?:\\.\\d{1,3}){3})/(\\d{1,2})$")
        val gluedRe = Regex("(\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})(?::(\\d{1,5})|/(\\d{1,2}))?")
        for (tok in tokens) {
            if (cidrRe.matches(tok)) {
                expandCidr(tok).forEach(::add)
                continue
            }
            val v6m = v6PortRe.matchEntire(tok)
            if (v6m != null && validPort(v6m.groupValues[2])) {
                add("[${v6m.groupValues[1].lowercase(Locale.US)}]:${v6m.groupValues[2]}")
                continue
            }
            if (tok.contains(':') && tok.count { it == ':' } >= 2 && tok.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' }) {
                add("[${tok.lowercase(Locale.US)}]:443")
                continue
            }
            val v4m = v4PortRe.matchEntire(tok)
            if (v4m != null) {
                val ipNorm = validIpv4(v4m.groupValues[1])
                if (ipNorm != null && validPort(v4m.groupValues[2])) {
                    add("$ipNorm:${v4m.groupValues[2]}")
                }
                continue
            }
            val bare = validIpv4(tok)
            if (bare != null) {
                add("$bare:443")
                continue
            }
            gluedRe.findAll(tok).forEach { m ->
                val ipNorm = validIpv4(m.groupValues[1]) ?: return@forEach
                val cidrBits = m.groupValues[3]
                if (cidrBits.isNotEmpty()) {
                    expandCidr("$ipNorm/$cidrBits").forEach(::add)
                } else {
                    val p = m.groupValues[2]
                    val port = if (p.isNotEmpty() && validPort(p)) p else "443"
                    add("$ipNorm:$port")
                }
            }
        }
        return out
    }

    const val SAMPLE_VLESS_URI =
        "vless://9f8c2a10-4b3e-4d91-a211-1234567890ab@188.114.97.3:443?security=tls&sni=edge.ramer-demo.org&type=ws&path=%2Fws#RAM-Edge"

    const val TELEGRAM_CHANNEL_URL = "https://t.me/RamAINews"
    const val X_CHANNEL_URL = "https://x.com/Ram_Newss"
    const val TRON_DONATE_ADDRESS = "TTZUsqLA9kb9iYNhSGEVnFdGYTvw6E9pSz"
    const val DEFAULT_PROXY_LISTEN_IP = "127.0.0.1"
    const val DEFAULT_PROXY_SOCKS_PORT = 10808
    const val DEFAULT_PROXY_HTTP_PORT = 10809

    val MASQUE_WHITELIST_SNIS = listOf(
        "chatgpt.com", "speedtest.net", "npmjs.com", "researchgate.net", "hcaptcha.com", "github.com",
        "chess.com", "cloudflareinsights.com", "grok.com", "elsevier.com", "qaraati.ir", "iranva.ir",
        "app.hubspot.com", "masterwow.ir", "ilovepdf.com", "tgju.org", "sciencedirect.com", "hyundai.com",
        "verizon.com", "scopus.com", "tandfonline.com", "yahoo.com", "samsung.com", "speed.cloudflare.com",
        "one.one.one.one", "cloudflare-ipfs.com", "workers.dev", "pages.dev", "r2.dev", "trycloudflare.com",
        "challenges.cloudflare.com", "cdnjs.cloudflare.com", "radar.cloudflare.com", "developers.cloudflare.com", "blog.cloudflare.com", "dash.cloudflare.com",
        "pages.cloudflare.com", "cloudflarestatus.com", "imagedelivery.net", "cf-ipfs.com", "cloudflare.net", "jsdelivr.net",
        "cdn.jsdelivr.net", "unpkg.com", "cdnjs.com", "esm.sh", "skypack.dev", "fastly.net",
        "akamai.com", "akamaized.net", "edgekey.net", "edgesuite.net", "gcore.com", "bunny.net",
        "bunnycdn.com", "keycdn.com", "stackpath.com", "fast.com", "nperf.com", "ookla.com",
        "speedsmart.net", "testmy.net", "openspeedtest.com", "librespeed.org", "measurementlab.net", "turnstile.com",
        "arkoselabs.com", "geetest.com", "friendlycaptcha.com", "mcaptcha.org", "datadome.co", "perimeterx.com",
        "imperva.com", "incapsula.com", "sucuri.net", "quad9.net", "nextdns.io", "controld.com",
        "adguard-dns.io", "cleanbrowsing.org", "openai.com", "platform.openai.com", "cdn.openai.com", "claude.ai",
        "anthropic.com", "perplexity.ai", "poe.com", "you.com", "huggingface.co", "replicate.com",
        "groq.com", "together.ai", "mistral.ai", "cohere.com", "stability.ai", "runwayml.com",
        "elevenlabs.io", "deepseek.com", "qwen.ai", "x.ai", "cursor.com", "replit.com",
        "vercel.com", "netlify.com", "render.com", "fly.io", "railway.app", "supabase.com",
        "appwrite.io", "neon.tech", "planetscale.com", "turso.tech", "upstash.com", "convex.dev",
        "deno.land", "deno.com", "jsr.io", "bun.sh", "val.town", "glitch.com",
        "codepen.io", "jsfiddle.net", "codesandbox.io", "stackblitz.com", "observablehq.com", "kaggle.com",
        "colab.research.google.com", "hubspot.com", "hsforms.com", "intercom.com", "zendesk.com", "freshdesk.com",
        "crisp.chat", "tawk.to", "drift.com", "smallpdf.com", "pdf24.org", "sejda.com",
        "pdfcandy.com", "docupub.com", "sodapdf.com", "foxit.com", "nitro.com", "pdfgear.com",
        "tinypng.com", "squoosh.app", "remove.bg", "photopea.com", "canva.com", "figma.com",
        "miro.com", "notion.so", "notion.site", "airtable.com", "coda.io", "clickup.com",
        "trello.com", "asana.com", "monday.com", "linear.app", "atlassian.com", "bitbucket.org",
        "gitlab.com", "gitea.com", "codeberg.org", "sourceforge.net", "launchpad.net", "savannah.gnu.org",
        "sr.ht", "fossies.org", "git-scm.com", "github.io", "pages.github.com", "raw.githubusercontent.com",
        "api.github.com", "gist.github.com", "githubstatus.com", "statuspage.io", "uptime.com", "uptimerobot.com",
        "betterstack.com", "sentry.io", "datadoghq.com", "newrelic.com", "dynatrace.com", "splunk.com",
        "elastic.co", "grafana.com", "prometheus.io", "postman.com", "insomnia.rest", "swagger.io",
        "openapi.org", "graphql.org", "apollographql.com", "prisma.io", "drizzle.team", "typeorm.io",
        "sequelize.org", "sqlalchemy.org", "hibernate.org", "djangoproject.com", "palletsprojects.com", "fastapi.tiangolo.com",
        "flask.palletsprojects.com", "rubyonrails.org", "laravel.com", "symfony.com", "spring.io", "quarkus.io",
        "micronaut.io", "vertx.io", "ktor.io", "phoenixframework.org", "elixir-lang.org", "erlang.org",
        "nestjs.com", "expressjs.com", "fastify.dev", "hono.dev", "trpc.io", "zod.dev",
        "tanstack.com", "redux.js.org", "zustand-demo.pmnd.rs", "mobx.js.org", "pinia.vuejs.org", "pypi.org",
        "files.pythonhosted.org", "crates.io", "static.crates.io", "rubygems.org", "packagist.org", "nuget.org",
        "pkg.go.dev", "proxy.golang.org", "sum.golang.org", "nodejs.org", "python.org", "rust-lang.org",
        "golang.org", "go.dev", "typescriptlang.org", "kotlinlang.org", "swift.org", "dart.dev",
        "flutter.dev", "react.dev", "vuejs.org", "angular.dev", "svelte.dev", "nextjs.org",
        "nuxt.com", "astro.build", "vitejs.dev", "webpack.js.org", "rollupjs.org", "esbuild.github.io",
        "parceljs.org", "turborepo.com", "nx.dev", "pnpm.io", "yarnpkg.com", "npmjs.org",
        "bower.io", "gradle.org", "maven.apache.org", "mvnrepository.com", "jitpack.io", "clojars.org",
        "hex.pm", "hackage.haskell.org", "haskell.org", "scala-lang.org", "ocaml.org", "opam.ocaml.org",
        "cpan.org", "metacpan.org", "ctan.org", "lua.org", "luarocks.org", "ziglang.org",
        "nim-lang.org", "crystal-lang.org", "dlang.org", "fortran-lang.org", "julialang.org", "r-project.org",
        "posit.co", "anaconda.com", "conda.io", "conda-forge.org", "jupyter.org", "tensorflow.org",
        "pytorch.org", "scikit-learn.org", "keras.io", "numpy.org", "pandas.pydata.org", "scipy.org",
        "matplotlib.org", "plotly.com", "bokeh.org", "streamlit.io", "gradio.app", "langchain.com",
        "llamaindex.ai", "pinecone.io", "weaviate.io", "qdrant.tech", "milvus.io", "trychroma.com",
        "tailwindcss.com", "getbootstrap.com", "jquery.com", "fontawesome.com", "lucide.dev", "iconify.design",
        "heroicons.com", "radix-ui.com", "ui.shadcn.com", "mui.com", "ant.design", "chakra-ui.com",
        "mantine.dev", "daisyui.com", "headlessui.com", "docker.com", "hub.docker.com", "ghcr.io",
        "quay.io", "kubernetes.io", "helm.sh", "terraform.io", "opentofu.org", "ansible.com",
        "vagrantup.com", "packer.io", "consul.io", "vaultproject.io", "nomadproject.io", "hashicorp.com",
        "pulumi.com", "crossplane.io", "argo-cd.readthedocs.io", "fluxcd.io", "istio.io", "linkerd.io",
        "cilium.io", "calicoproject.org", "rancher.com", "portainer.io", "openshift.com", "nixos.org",
        "nixos.wiki", "guix.gnu.org", "brew.sh", "chocolatey.org", "scoop.sh", "snapcraft.io",
        "flathub.org", "appimage.org", "ubuntu.com", "debian.org", "fedoraproject.org", "archlinux.org",
        "opensuse.org", "alpinelinux.org", "gentoo.org", "manjaro.org", "rockylinux.org", "almalinux.org",
        "kernel.org", "gnu.org", "fsf.org", "apache.org", "nginx.org", "haproxy.org",
        "caddyserver.com", "traefik.io", "envoyproxy.io", "openssl.org", "letsencrypt.org", "certbot.eff.org",
        "icann.org", "iana.org", "ietf.org", "w3.org", "unicode.org", "iso.org",
        "ieee.org", "acm.org", "stackoverflow.com", "stackexchange.com", "superuser.com", "serverfault.com",
        "askubuntu.com", "mathoverflow.net", "developer.mozilla.org", "developer.apple.com", "developer.android.com", "learn.microsoft.com",
        "dotnet.microsoft.com", "code.visualstudio.com", "jetbrains.com", "sublimetext.com", "neovim.io", "vim.org",
        "emacs.org", "eclipse.org", "redis.io", "valkey.io", "memcached.org", "mongodb.com",
        "postgresql.org", "mysql.com", "mariadb.org", "sqlite.org", "cockroachlabs.com", "yugabyte.com",
        "pingcap.com", "clickhouse.com", "duckdb.org", "scylladb.com", "neo4j.com", "influxdata.com",
        "timescale.com", "questdb.io", "victoriametrics.com", "minio.io", "ceph.io", "longhorn.io",
        "sonarqube.org", "sonarsource.com", "snyk.io", "codecov.io", "coveralls.io", "codacy.com",
        "codeclimate.com", "circleci.com", "buildkite.com", "cypress.io", "playwright.dev", "selenium.dev",
        "puppeteer.dev", "k6.io", "locust.io", "jmeter.apache.org", "gatling.io", "web.dev",
        "caniuse.com", "css-tricks.com", "smashingmagazine.com", "alistapart.com", "refactoring.guru", "martinfowler.com",
        "leetcode.com", "hackerrank.com", "codeforces.com", "atcoder.jp", "exercism.org", "freecodecamp.org",
        "w3schools.com", "geeksforgeeks.org", "tutorialspoint.com", "javatpoint.com", "baeldung.com", "realpython.com",
        "digitalocean.com", "linode.com", "vultr.com", "hetzner.com", "ovhcloud.com", "scaleway.com",
        "upcloud.com", "ionos.com", "contabo.com", "namecheap.com", "porkbun.com", "godaddy.com",
        "gandi.net", "hover.com", "dynadot.com", "whois.com", "dnschecker.org", "whatsmydns.net",
        "mxtoolbox.com", "ssllabs.com", "crt.sh", "bgp.he.net", "shodan.io", "censys.io",
        "ipinfo.io", "ipapi.co", "ipify.org", "ifconfig.me", "icanhazip.com", "browserleaks.com",
        "ipleak.net", "dnsleaktest.com", "springer.com", "link.springer.com", "nature.com", "science.org",
        "sciencemag.org", "pnas.org", "cell.com", "thelancet.com", "nejm.org", "jamanetwork.com",
        "bmj.com", "wiley.com", "onlinelibrary.wiley.com", "sagepub.com", "journals.sagepub.com", "oup.com",
        "academic.oup.com", "cambridge.org", "mitpress.mit.edu", "jstor.org", "proquest.com", "ebsco.com",
        "gale.com", "mdpi.com", "frontiersin.org", "plos.org", "journals.plos.org", "biomedcentral.com",
        "degruyter.com", "brill.com", "worldscientific.com", "iopscience.iop.org", "iop.org", "aps.org",
        "aip.org", "acs.org", "pubs.acs.org", "rsc.org", "pubs.rsc.org", "asme.org",
        "asce.org", "siam.org", "ams.org", "aaas.org", "royalsocietypublishing.org", "royalsociety.org",
        "arxiv.org", "biorxiv.org", "medrxiv.org", "ssrn.com", "zenodo.org", "figshare.com",
        "osf.io", "orcid.org", "crossref.org", "doi.org", "pubmed.ncbi.nlm.nih.gov", "ncbi.nlm.nih.gov",
        "nih.gov", "cdc.gov", "who.int", "unesco.org", "semanticscholar.org", "connectedpapers.com",
        "scholar.google.com", "webofscience.com", "clarivate.com", "openreview.net", "neurips.cc", "icml.cc",
        "iclr.cc", "cvpr.thecvf.com", "aclanthology.org", "dblp.org", "citeseerx.ist.psu.edu", "core.ac.uk",
        "doaj.org", "base-search.net", "scielo.org", "harvard.edu", "stanford.edu", "mit.edu",
        "berkeley.edu", "caltech.edu", "princeton.edu", "yale.edu", "columbia.edu", "cornell.edu",
        "upenn.edu", "uchicago.edu", "nyu.edu", "ucla.edu", "umich.edu", "utexas.edu",
        "washington.edu", "wisc.edu", "illinois.edu", "gatech.edu", "cmu.edu", "purdue.edu",
        "osu.edu", "psu.edu", "umd.edu", "unc.edu", "duke.edu", "jhu.edu",
        "northwestern.edu", "brown.edu", "dartmouth.edu", "rice.edu", "vanderbilt.edu", "emory.edu",
        "usc.edu", "ucsd.edu", "ucdavis.edu", "ucsb.edu", "uci.edu", "ucsc.edu",
        "umn.edu", "ufl.edu", "bu.edu", "tufts.edu", "northeastern.edu", "nyit.edu",
        "rit.edu", "rpi.edu", "wpi.edu", "vt.edu", "ncsu.edu", "tamu.edu",
        "ox.ac.uk", "cam.ac.uk", "imperial.ac.uk", "ucl.ac.uk", "ed.ac.uk", "kcl.ac.uk",
        "manchester.ac.uk", "lse.ac.uk", "warwick.ac.uk", "bristol.ac.uk", "glasgow.ac.uk", "birmingham.ac.uk",
        "leeds.ac.uk", "sheffield.ac.uk", "nottingham.ac.uk", "southampton.ac.uk", "ethz.ch", "epfl.ch",
        "unizh.ch", "unige.ch", "unibas.ch", "tum.de", "lmu.de", "rwth-aachen.de",
        "kit.edu", "uni-heidelberg.de", "hu-berlin.de", "fu-berlin.de", "tu-berlin.de", "tu-dresden.de",
        "uni-bonn.de", "uni-freiburg.de", "mpg.de", "cern.ch", "desy.de", "sorbonne-universite.fr",
        "polytechnique.fr", "ens.psl.eu", "universite-paris-saclay.fr", "cnrs.fr", "inria.fr", "kuleuven.be",
        "ugent.be", "tudelft.nl", "uva.nl", "uu.nl", "leidenuniv.nl", "tue.nl",
        "wur.nl", "rug.nl", "ku.dk", "dtu.dk", "kth.se", "chalmers.se",
        "lu.se", "uu.se", "uio.no", "ntnu.no", "aalto.fi", "helsinki.fi",
        "polimi.it", "unibo.it", "uniroma1.it", "upm.es", "upc.edu", "ub.edu",
        "tecnico.ulisboa.pt", "tcd.ie", "ucd.ie", "u-tokyo.ac.jp", "kyoto-u.ac.jp", "titech.ac.jp",
        "osaka-u.ac.jp", "tohoku.ac.jp", "nagoya-u.ac.jp", "kyushu-u.ac.jp", "keio.ac.jp", "waseda.jp",
        "snu.ac.kr", "kaist.ac.kr", "postech.ac.kr", "yonsei.ac.kr", "korea.ac.kr", "nus.edu.sg",
        "ntu.edu.sg", "smu.edu.sg", "hku.hk", "ust.hk", "cuhk.edu.hk", "tsinghua.edu.cn",
        "pku.edu.cn", "fudan.edu.cn", "sjtu.edu.cn", "zju.edu.cn", "ustc.edu.cn", "nju.edu.cn",
        "utoronto.ca", "ubc.ca", "mcgill.ca", "uwaterloo.ca", "ualberta.ca", "umontreal.ca",
        "mcmaster.ca", "queensu.ca", "unimelb.edu.au", "sydney.edu.au", "anu.edu.au", "unsw.edu.au",
        "uq.edu.au", "monash.edu", "uwa.edu.au", "adelaide.edu.au", "auckland.ac.nz", "otago.ac.nz",
        "metu.edu.tr", "itu.edu.tr", "boun.edu.tr", "bilkent.edu.tr", "kfupm.edu.sa", "kaust.edu.sa",
        "ku.ac.ae", "nyuad.nyu.edu", "technion.ac.il", "weizmann.ac.il", "iitb.ac.in", "iitd.ac.in",
        "iisc.ac.in", "usp.br", "unicamp.br", "unam.mx", "tec.mx", "uct.ac.za",
        "wits.ac.za", "aparat.com", "digikala.com", "divar.ir", "sheypoor.com", "snapp.ir",
        "snappfood.ir", "tapsi.ir", "torob.com", "emalls.ir", "basalam.com", "fidibo.com",
        "taaghche.com", "cafebazaar.ir", "myket.ir", "sibapp.ir", "sibche.com", "anardoni.com",
        "filimo.com", "namava.ir", "telewebion.com", "lenz.ir", "rubika.ir", "eitaa.com",
        "bale.ai", "soroushplus.ir", "gap.im", "igap.net", "virgool.io", "jobinja.ir",
        "jobvision.ir", "karboom.io", "ponisha.ir", "karlancer.com", "shaparak.ir", "bmi.ir",
        "bankmellat.ir", "tejaratbank.ir", "bsi.ir", "banksepah.ir", "bki.ir", "bank-maskan.ir",
        "sb24.ir", "parsian-bank.ir", "bpi.ir", "bankpasargad.com", "enbank.ir", "sinabank.ir",
        "postbank.ir", "tourismbank.ir", "izbank.ir", "rb24.ir", "day24.ir", "karafarinbank.ir",
        "hibank24.ir", "blubank.com", "wepod.ir", "blu.bank", "zarinpal.com", "idpay.ir",
        "zibal.ir", "payping.ir", "nextpay.org", "vandar.io", "jibit.ir", "sizpay.ir",
        "nobitex.ir", "wallex.ir", "ramzinex.com", "bitpin.ir", "abantether.com", "tetherland.com",
        "ompfinex.com", "faradars.org", "maktabkhooneh.org", "quera.org", "daneshjooyar.com", "roocket.ir",
        "sabzlearn.ir", "toplearn.com", "7learn.com", "ut.ac.ir", "sharif.edu", "sharif.ir",
        "aut.ac.ir", "iust.ac.ir", "sbu.ac.ir", "atu.ac.ir", "kntu.ac.ir", "modares.ac.ir",
        "tums.ac.ir", "sbmu.ac.ir", "iums.ac.ir", "um.ac.ir", "ui.ac.ir", "iut.ac.ir",
        "shirazu.ac.ir", "tabrizu.ac.ir", "iau.ac.ir", "pnu.ac.ir", "tvu.ac.ir", "uok.ac.ir",
        "guilan.ac.ir", "umz.ac.ir", "scu.ac.ir", "uk.ac.ir", "semnan.ac.ir", "qut.ac.ir",
        "yazd.ac.ir", "razi.ac.ir", "basu.ac.ir", "birjand.ac.ir", "du.ac.ir", "nit.ac.ir",
        "sut.ac.ir", "shahroodut.ac.ir", "znu.ac.ir", "kashanu.ac.ir", "buqa.ac.ir", "hsu.ac.ir",
        "usb.ac.ir", "irna.ir", "isna.ir", "tasnimnews.com", "farsnews.ir", "mehrnews.com",
        "yjc.ir", "khabaronline.ir", "tabnak.ir", "asriran.com", "entekhab.ir", "fararu.com",
        "varzesh3.com", "zoomit.ir", "digiato.com", "sakhtafzarmag.com", "gadgetnews.net", "soft98.ir",
        "yasdl.com", "downloadha.com", "p30download.ir", "sarzamindownload.com", "patoghu.com", "blogfa.com",
        "persianblog.ir", "ninisite.com", "beytoote.com", "namnak.com", "setare.com", "kojaro.com",
        "alibaba.ir", "flightio.com", "snapptrip.com", "jabama.com", "jajiga.com", "otaghak.com",
        "mrbilit.com", "safarmarket.com", "raja.ir", "iranair.com", "mahan.aero", "kishair.aero",
        "mci.ir", "irancell.ir", "rightel.ir", "shatel.ir", "asiatech.ir", "parsonline.com",
        "hiweb.ir", "mokhaberat.ir", "zi-tel.com", "mbn.ir", "pishgaman.net", "afranet.ir",
        "arvancloud.ir", "arvancloud.com", "parspack.com", "hostiran.net", "iranhost.com", "bertina.ir",
        "limoo.host", "mizbanfa.net", "time.ir", "bahesab.ir", "kitset.ir", "sid.ir",
        "magiran.com", "noormags.ir", "ensani.ir", "civilica.com", "elmnet.ir", "irandoc.ac.ir",
        "sanad.iau.ir", "sanjesh.org", "azmoon.org", "medu.ir", "shad.ir", "my.gov.ir",
        "adliran.ir", "tax.gov.ir", "epolice.ir", "ssaa.ir", "tamin.ir", "tsetmc.com",
        "codal.ir", "fipiran.com", "seo.ir", "cbi.ir", "sci.org.ir", "esam.ir",
        "technolife.ir", "kalatik.com", "meghdadit.com", "lioncomputer.com", "fafait.net", "banimode.com",
        "khanoumi.com", "modiseh.com", "okala.com", "digikala.ir", "snapp.market", "pinwork.ir",
        "achareh.co", "ostadkar.ir", "kilid.com", "shabesh.com", "bama.ir", "hamrah-mechanic.com",
        "khodro45.com", "ikco.ir", "saipacorp.com", "irankhodro.ir", "snappdoctor.ir", "doctoreto.com",
        "paziresh24.com", "nobat.ir", "darmankade.com", "tebna.ir", "irannovin.ir", "shecan.ir",
        "403.online", "radar.game", "begzar.ir", "electro.ir", "403.ir", "dns.ir",
        "nic.ir", "irnic.ir", "ito.gov.ir", "apple.com", "icloud.com", "microsoft.com",
        "office.com", "live.com", "outlook.com", "bing.com", "xbox.com", "google.com",
        "gstatic.com", "googleapis.com", "android.com", "chromebook.com", "withgoogle.com", "lg.com",
        "sony.com", "panasonic.com", "toshiba.com", "sharp.jp", "hitachi.com", "fujitsu.com",
        "nec.com", "asus.com", "acer.com", "lenovo.com", "dell.com", "hp.com",
        "hpe.com", "msi.com", "gigabyte.com", "asrock.com", "razer.com", "corsair.com",
        "logitech.com", "steelseries.com", "hyperx.com", "kingston.com", "crucial.com", "sandisk.com",
        "westerndigital.com", "seagate.com", "micron.com", "skhynix.com", "intel.com", "amd.com",
        "nvidia.com", "qualcomm.com", "mediatek.com", "arm.com", "broadcom.com", "marvell.com",
        "ti.com", "nxp.com", "st.com", "infineon.com", "analog.com", "microchip.com",
        "renesas.com", "onsemi.com", "nordicsemi.com", "espressif.com", "arduino.cc", "raspberrypi.com",
        "xiaomi.com", "mi.com", "oppo.com", "vivo.com", "oneplus.com", "realme.com",
        "huawei.com", "honor.com", "motorola.com", "nokia.com", "nothing.tech", "fairphone.com",
        "garmin.com", "fitbit.com", "canon.com", "nikon.com", "fujifilm.com", "olympus-global.com",
        "leica-camera.com", "gopro.com", "dji.com", "insta360.com", "bose.com", "sennheiser.com",
        "jbl.com", "harman.com", "sonos.com", "bang-olufsen.com", "audio-technica.com", "shure.com",
        "cisco.com", "juniper.net", "arista.com", "fortinet.com", "paloaltonetworks.com", "checkpoint.com",
        "ubiquiti.com", "ui.com", "mikrotik.com", "tp-link.com", "netgear.com", "dlink.com",
        "linksys.com", "synology.com", "qnap.com", "asustor.com", "philips.com", "siemens.com",
        "bosch.com", "ge.com", "honeywell.com", "schneider-electric.com", "abb.com", "eaton.com",
        "emerson.com", "rockwellautomation.com", "3m.com", "dow.com", "dupont.com", "basf.com",
        "bayer.com", "pfizer.com", "novartis.com", "roche.com", "merck.com", "sanofi.com",
        "astrazeneca.com", "gsk.com", "jnj.com", "abbott.com", "medtronic.com", "siemens-healthineers.com",
        "zeiss.com", "leica-microsystems.com", "thermofisher.com", "agilent.com", "waters.com", "shimadzu.com",
        "keysight.com", "tek.com", "rohde-schwarz.com", "ni.com", "fluke.com", "omron.com",
        "fanuc.com", "yaskawa.com", "mitsubishielectric.com", "kuka.com", "universal-robots.com", "bostondynamics.com",
        "asml.com", "tsmc.com", "umc.com", "globalfoundries.com", "smics.com", "appliedmaterials.com",
        "lamresearch.com", "kla.com", "synopsys.com", "cadence.com", "mentor.com", "ansys.com",
        "altair.com", "dassaultsystemes.com", "3ds.com", "ptc.com", "autodesk.com", "hexagon.com",
        "trimble.com", "bentley.com", "nemetschek.com", "digikey.com", "mouser.com", "newark.com",
        "rs-online.com", "farnell.com", "jlcpcb.com", "pcbway.com", "seeedstudio.com", "adafruit.com",
        "sparkfun.com", "pololu.com", "robotshop.com", "mcmaster.com", "grainger.com", "fastenal.com",
        "misumi-ec.com", "toyota.com", "honda.com", "nissanusa.com", "nissan-global.com", "mazda.com",
        "subaru.com", "suzuki.com", "mitsubishi-motors.com", "kia.com", "genesis.com", "ford.com",
        "chevrolet.com", "gm.com", "gmc.com", "cadillac.com", "buick.com", "chrysler.com",
        "dodge.com", "jeep.com", "ramtrucks.com", "tesla.com", "rivian.com", "lucidmotors.com",
        "polestar.com", "volvocars.com", "volkswagen.com", "vw.com", "audi.com", "bmw.com",
        "mercedes-benz.com", "porsche.com", "opel.com", "skoda-auto.com", "seat.com", "cupraofficial.com",
        "peugeot.com", "renault.com", "citroen.com", "fiat.com", "alfaromeo.com", "maserati.com",
        "ferrari.com", "lamborghini.com", "mclaren.com", "astonmartin.com", "rolls-roycemotorcars.com", "jaguar.com",
        "landrover.com", "yamaha-motor.com", "kawasaki.com", "ducati.com", "harley-davidson.com", "triumphmotorcycles.com",
        "ktm.com", "aprilia.com", "michelin.com", "bridgestone.com", "goodyear.com", "continental.com",
        "pirelli.com", "hankooktire.com", "yokohama-online.com", "toyo.com", "denso.com", "zf.com",
        "magna.com", "valeo.com", "borgwarner.com", "aptiv.com", "lear.com", "faurecia.com",
        "boeing.com", "airbus.com", "lockheedmartin.com", "northropgrumman.com", "spacex.com", "nasa.gov",
        "esa.int", "jaxa.jp", "dhl.com", "fedex.com", "ups.com", "usps.com",
        "royalmail.com", "dpd.com", "aramex.com", "maersk.com", "msc.com", "cma-cgm.com",
        "hapag-lloyd.com", "cat.com", "deere.com", "komatsu.com", "hitachicm.com", "volvoce.com",
        "liebherr.com", "scania.com", "volvotrucks.com", "daimlertruck.com", "man.eu", "iveco.com",
        "paccar.com", "cummins.com", "att.com", "t-mobile.com", "vodafone.com", "orange.com",
        "telefonica.com", "deutschetelekom.com", "telekom.com", "bt.com", "ee.co.uk", "o2.co.uk",
        "three.co.uk", "virginmedia.com", "comcast.com", "xfinity.com", "charter.com", "spectrum.com",
        "cox.com", "centurylink.com", "lumen.com", "frontier.com", "bell.ca", "rogers.com",
        "telus.com", "shaw.ca", "telstra.com.au", "optus.com.au", "docomo.ne.jp", "softbank.jp",
        "kddi.com", "au.com", "sktelecom.com", "kt.com", "chinamobileltd.com", "singtel.com",
        "starhub.com", "m1.com.sg", "ais.th", "truecorp.co.th", "telkomsel.com", "globe.com.ph",
        "airtel.in", "jio.com", "etisalat.ae", "du.ae", "ooredoo.com", "stc.com.sa",
        "zain.com", "turkcell.com.tr", "turktelekom.com.tr", "swisscom.ch", "sunrise.ch", "salt.ch",
        "kpn.com", "telenet.be", "bouyguestelecom.fr", "sfr.fr", "free.fr", "tim.it",
        "windtre.it", "fastweb.it", "movistar.es", "masmovil.es", "ericsson.com", "salesforce.com",
        "oracle.com", "sap.com", "ibm.com", "workday.com", "servicenow.com", "snowflake.com",
        "databricks.com", "twilio.com", "sendgrid.com", "mailchimp.com", "klaviyo.com", "convertkit.com",
        "activecampaign.com", "postmarkapp.com", "mailgun.com", "zoho.com", "box.com", "dropbox.com",
        "sync.com", "1password.com", "bitwarden.com", "dashlane.com", "lastpass.com", "okta.com",
        "auth0.com", "onelogin.com", "duo.com", "yubico.com", "pagerduty.com", "opsgenie.com",
        "pingdom.com", "gtmetrix.com", "webpagetest.org", "browserstack.com", "saucelabs.com", "typeform.com",
        "surveymonkey.com", "jotform.com", "tally.so", "calendly.com", "cal.com", "doodle.com",
        "loom.com", "whimsical.com", "lucidchart.com", "draw.io", "diagrams.net", "excalidraw.com",
        "obsidian.md", "evernote.com", "todoist.com", "ticktick.com", "any.do", "basecamp.com",
        "harvest.com", "toggl.com", "clockify.me", "zapier.com", "make.com", "ifttt.com",
        "n8n.io", "segment.com", "mixpanel.com", "amplitude.com", "posthog.com", "plausible.io",
        "fathom.com", "matomo.org", "hotjar.com", "clarity.microsoft.com", "fullstory.com", "adobe.com",
        "sketch.com", "zeplin.io", "lottiefiles.com", "rive.app", "unity.com", "unrealengine.com",
        "godotengine.org", "blender.org", "gimp.org", "krita.org", "inkscape.org", "audacityteam.org",
        "obsproject.com", "videolan.org", "kodi.tv", "handbrake.fr", "ffmpeg.org", "7-zip.org",
        "notepad-plus-plus.org", "mozilla.org", "firefox.com", "thunderbird.net", "visa.com", "mastercard.com",
        "americanexpress.com", "discover.com", "paypal.com", "stripe.com", "squareup.com", "adyen.com",
        "wise.com", "revolut.com", "monzo.com", "n26.com", "klarna.com", "affirm.com",
        "plaid.com", "tradingview.com", "investing.com", "morningstar.com", "nasdaq.com", "nyse.com",
        "londonstockexchange.com", "euronext.com", "jpmorganchase.com", "bankofamerica.com", "wellsfargo.com", "citigroup.com",
        "goldmansachs.com", "morganstanley.com", "blackrock.com", "vanguard.com", "fidelity.com", "schwab.com",
        "hsbc.com", "barclays.co.uk", "lloydsbank.com", "natwest.com", "ubs.com", "db.com",
        "bnpparibas.com", "ing.com", "santander.com", "bbva.com", "allianz.com", "axa.com",
        "zurich.com", "prudential.com", "metlife.com", "aig.com", "amazon.com", "ebay.com",
        "walmart.com", "target.com", "bestbuy.com", "costco.com", "homedepot.com", "lowes.com",
        "ikea.com", "wayfair.com", "etsy.com", "aliexpress.com", "alibaba.com", "asos.com",
        "zalando.com", "zara.com", "hm.com", "uniqlo.com", "nike.com", "adidas.com",
        "puma.com", "underarmour.com", "newbalance.com", "asics.com", "reebok.com", "lululemon.com",
        "patagonia.com", "thenorthface.com", "columbia.com", "levi.com", "gap.com", "macys.com",
        "nordstrom.com", "sephora.com", "tesco.com", "carrefour.com", "aldi.com", "lidl.com",
        "rakuten.co.jp", "mercadolibre.com", "booking.com", "airbnb.com", "expedia.com", "hotels.com",
        "agoda.com", "tripadvisor.com", "trivago.com", "kayak.com", "skyscanner.net", "marriott.com",
        "hilton.com", "hyatt.com", "ihg.com", "accor.com", "wyndhamhotels.com", "fourseasons.com",
        "delta.com", "united.com", "aa.com", "southwest.com", "lufthansa.com", "britishairways.com",
        "airfrance.com", "klm.com", "emirates.com", "qatarairways.com", "etihad.com", "turkishairlines.com",
        "singaporeair.com", "ana.co.jp", "jal.co.jp", "cathaypacific.com", "qantas.com", "ryanair.com",
        "easyjet.com", "uber.com", "starbucks.com", "mcdonalds.com", "kfc.com", "dominos.com",
        "britannica.com", "wikipedia.org", "wikimedia.org", "wiktionary.org", "wikidata.org", "wikisource.org",
        "archive.org", "gutenberg.org", "openlibrary.org", "worldcat.org", "loc.gov", "bl.uk",
        "bnf.fr", "europeana.eu", "dp.la", "coursera.org", "edx.org", "udemy.com",
        "khanacademy.org", "udacity.com", "pluralsight.com", "codecademy.com", "datacamp.com", "brilliant.org",
        "duolingo.com", "quizlet.com", "chegg.com", "overleaf.com", "mathworks.com", "wolframalpha.com",
        "wolfram.com", "desmos.com", "geogebra.org", "symbolab.com", "photomath.com", "mathway.com",
        "weather.com", "accuweather.com", "windy.com", "ventusky.com", "yr.no", "timeanddate.com",
        "worldometers.info", "flightradar24.com", "flightaware.com", "marinetraffic.com", "openstreetmap.org", "mapbox.com",
        "carto.com", "esri.com", "here.com", "tomtom.com", "strava.com", "komoot.com",
        "alltrails.com", "myfitnesspal.com", "webmd.com", "mayoclinic.org", "healthline.com", "clevelandclinic.org",
        "hopkinsmedicine.org", "medlineplus.gov", "un.org", "worldbank.org", "imf.org", "oecd.org",
        "weforum.org", "noaa.gov", "usgs.gov", "nist.gov", "usa.gov", "gov.uk",
        "europa.eu", "canada.ca", "australia.gov.au", "japan.go.jp", "gov.sg", "tradingeconomics.com",
        "statista.com", "ourworldindata.org", "gapminder.org", "numbeo.com", "xe.com", "oanda.com",
        "deepl.com", "translate.google.com", "grammarly.com", "quillbot.com", "linguee.com", "reverso.net",
        "wordreference.com", "merriam-webster.com", "dictionary.com", "oxfordlearnersdictionaries.com", "thesaurus.com", "fonts.google.com",
        "fonts.googleapis.com", "fonts.gstatic.com", "use.typekit.net", "typekit.com", "fontshare.com", "dafont.com",
        "fontsquirrel.com", "unsplash.com", "pexels.com", "pixabay.com", "freepik.com", "flaticon.com",
        "thenounproject.com", "svgrepo.com", "undraw.co", "behance.net", "dribbble.com", "awwwards.com",
        "producthunt.com", "news.ycombinator.com", "ycombinator.com", "crunchbase.com", "angel.co", "wellfound.com",
        "glassdoor.com", "indeed.com", "monster.com", "fiverr.com", "upwork.com", "toptal.com",
        "freelancer.com", "lichess.org", "chess24.com", "formula1.com", "motogp.com", "fifa.com",
        "uefa.com", "olympics.com", "nba.com", "nfl.com", "mlb.com", "nhl.com",
        "espn.com", "transfermarkt.com", "sofascore.com", "flashscore.com", "livescore.com", "gsmarena.com",
        "notebookcheck.net", "rtings.com", "ifixit.com", "tomshardware.com", "anandtech.com", "pcmag.com",
        "techradar.com", "tomsguide.com", "cnet.com", "zdnet.com", "howtogeek.com", "makeuseof.com",
        "hackaday.com", "instructables.com", "thingiverse.com", "printables.com", "makerworld.com", "newegg.com",
        "microcenter.com", "bhphotovideo.com", "adorama.com", "thomann.de", "discogs.com", "last.fm",
        "musescore.com", "allmusic.com", "imdb.com", "letterboxd.com", "goodreads.com", "themoviedb.org",
        "thetvdb.com", "shopify.com", "woocommerce.com", "magento.com", "prestashop.com", "opencart.com",
        "bigcommerce.com", "wix.com", "squarespace.com", "webflow.com", "framer.com", "carrd.co",
        "ghost.org", "wordpress.org", "wordpress.com", "substack.com", "medium.com", "dev.to",
        "hashnode.com", "readthedocs.io", "readthedocs.org", "gitbook.com", "mintlify.com", "docusaurus.io",
        "mkdocs.org", "sphinx-doc.org", "doxygen.nl", "javadoc.io", "typedoc.org", "rustdoc.org",
        "pkg.dev", "docs.rs", "docs.python.org", "docs.github.com", "docs.docker.com", "docs.oracle.com",
        "docs.aws.amazon.com", "cloud.google.com", "azure.microsoft.com", "aws.amazon.com", "dns.google", "dns.quad9.net",
        "doh.opendns.com", "whois.icann.org", "rdap.org", "arin.net", "ripe.net", "apnic.net",
        "lacnic.net", "afrinic.net", "peeringdb.com", "pch.net", "root-servers.org", "verisign.com",
        "pir.org", "sentry-cdn.com", "algolia.com", "algolianet.com", "meilisearch.com", "typesense.org",
        "opensearch.org", "grafana.net", "kibana.org", "fluentd.org", "fluentbit.io", "logstash.net",
        "jaegertracing.io", "opentelemetry.io", "zipkin.io", "keycloak.org", "dexidp.io", "ory.sh",
        "supertokens.com", "clerk.com", "stytch.com", "descope.com", "workos.com", "frontegg.com",
        "fusionauth.io", "launchdarkly.com", "split.io", "flagsmith.com", "unleash.io", "statsig.com",
        "growthbook.io", "configcat.com", "appconfig.io", "retool.com", "appsmith.com", "tooljet.com",
        "budibase.com", "nocodb.com", "baserow.io", "directus.io", "strapi.io", "sanity.io",
        "contentful.com", "prismic.io", "storyblok.com", "hygraph.com", "datocms.com", "payloadcms.com",
        "medusajs.com", "saleor.io", "vendure.io", "bagisto.com", "sylius.com", "spreecommerce.org",
        "shopware.com", "vtiger.com", "odoo.com", "erpnext.com", "frappe.io", "metabase.com",
        "superset.apache.org", "redash.io", "lightdash.com", "looker.com", "tableau.com", "powerbi.microsoft.com",
        "qlik.com", "domo.com", "sisense.com", "thoughtspot.com", "hex.tech", "deepnote.com",
        "observable.com", "prefect.io", "airflow.apache.org", "dagster.io", "luigi.readthedocs.io", "temporal.io",
        "cadenceworkflow.io", "ray.io", "dask.org", "spark.apache.org", "flink.apache.org", "kafka.apache.org",
        "rabbitmq.com", "nats.io", "zeromq.org", "nanomsg.org", "grpc.io", "protobuf.dev",
        "thrift.apache.org", "avro.apache.org", "parquet.apache.org", "arrow.apache.org", "iceberg.apache.org", "delta.io",
        "hudi.apache.org", "trino.io", "prestodb.io", "starrocks.io", "doris.apache.org", "pinot.apache.org",
        "druid.apache.org", "greenplum.org", "timescaledb.com", "citusdata.com", "vitess.io", "tidb.io",
        "ydb.tech", "tarantool.io", "foundationdb.org", "etcd.io", "zookeeper.apache.org", "rocksdb.org",
        "leveldb.org", "lmdb.tech", "badgerdb.io", "bbolt.io", "pebble.io", "tikv.org",
        "caddy.community", "konghq.com", "tyk.io", "krakend.io", "apisix.apache.org", "traefik.com",
        "haproxy.com", "varnish-cache.org", "squid-cache.org", "ats.apache.org", "trafficserver.apache.org", "coredns.io",
        "unbound.net", "bind9.net", "powerdns.com", "knot-dns.cz", "openssh.com", "dropbear.nl",
        "putty.org", "winscp.net", "filezilla-project.org", "cyberduck.io", "rclone.org", "restic.net",
        "borgbackup.org", "duplicati.com", "syncthing.net", "nextcloud.com", "owncloud.com", "seafile.com",
        "immich.app", "photoprism.app", "jellyfin.org", "plex.tv", "emby.media", "navidrome.org",
        "home-assistant.io", "openhab.org", "domoticz.com", "esphome.io", "tasmota.github.io", "zigbee2mqtt.io",
        "mosquitto.org", "emqx.io", "hivemq.com", "vernemq.com", "nodered.org", "grafana.org",
        "zabbix.com", "nagios.org", "icinga.com", "librenms.org", "observium.org", "netdata.cloud",
        "checkmk.com", "prtg.paessler.com", "solarwinds.com", "manageengine.com", "teamviewer.com", "anydesk.com",
        "rustdesk.com", "parsec.app", "moonlight-stream.org", "nomachine.com", "realvnc.com", "tightvnc.com",
        "tigervnc.org", "xrdp.org", "virtualbox.org", "vmware.com", "proxmox.com", "xcp-ng.org",
        "qemu.org", "kvm-project.org", "libvirt.org", "lxc.linuxcontainers.org", "canonical.com", "redhat.com",
        "suse.com", "oraclelinux.com", "freebsd.org", "openbsd.org", "netbsd.org", "dragonflybsd.org",
        "truenas.com", "unraid.net", "openmediavault.org", "opnsense.org", "pfsense.org", "openwrt.org",
        "vyos.io", "frrouting.org", "bird.network.cz", "gobgp.org", "exabgp.org", "netboxlabs.com",
        "nautobot.com", "ipfabric.io", "nmap.org", "wireshark.org", "tcpdump.org", "zeek.org",
        "suricata.io", "snort.org", "wazuh.com", "ossec.net", "falco.org", "trivy.dev",
        "aquasec.com", "anchore.com", "clair.io", "crowdstrike.com", "sentinelone.com", "sophos.com",
        "eset.com", "kaspersky.com", "bitdefender.com", "malwarebytes.com", "avast.com", "avg.com",
        "clamav.net", "virustotal.com", "hybrid-analysis.com", "any.run", "urlscan.io", "phishtank.org",
        "spamhaus.org", "abuseipdb.com", "greynoise.io", "recordedfuture.com", "rapid7.com", "tenable.com",
        "qualys.com", "nessus.org", "metasploit.com", "kali.org", "parrotsec.org", "tails.net",
        "whonix.org", "qubes-os.org", "grapheneos.org", "calyxos.org", "lineageos.org", "f-droid.org"
    )

    fun allowedRegimesForProtocol(proto: String): List<String> = when (proto) {
        "aether", "warp" -> listOf("auto", "normal", "severe", "blackout")
        "psiphon" -> listOf("auto", "hyper", "normal", "severe", "blackout")
        "dns" -> listOf("direct")
        "tor" -> listOf("auto")
        "firefox" -> listOf("auto")
        "relay", "ikev2", "ikev2-eap" -> listOf("auto", "flow-rotate", "standard", "normal", "severe", "blackout")
        else -> listOf("auto", "standard", "normal", "severe", "blackout")
    }

    fun normalizeRegimeForProtocol(proto: String, currentRegime: String): String {
        val normalized = if (currentRegime == "anti-throttle" && (proto == "relay" || proto == "ikev2" || proto == "ikev2-eap")) {
            "flow-rotate"
        } else {
            currentRegime
        }
        val allowed = allowedRegimesForProtocol(proto)
        if (normalized in allowed) return normalized
        return when (proto) {
            "aether", "warp" -> "auto"
            "psiphon" -> if (normalized == "standard") "hyper" else "auto"
            "tor", "firefox" -> "auto"
            "dns" -> "direct"
            else -> "auto"
        }
    }

    fun regimeTitle(regime: String): String = when (regime) {
        "direct" -> "مستقیم (Direct · اتصال مستقیم بدون واسطه)"
        "auto" -> "خودکار هوشمند (انتخاب بهترین شبکه)"
        "flow-rotate", "anti-throttle" -> "چرخشی ضدتراتل IKEv2"
        "hyper" -> "هایپر پرسرعت و پایدار (Hyper-Flow)"
        "standard" -> "عادی / مستقیم (بدون دستکاری)"
        "normal" -> "فیلترینگ عادی DPI"
        "severe" -> "اختلال شدید (چرخش پورت + Fragment)"
        else -> "اختلال ۱۸ و ۱۹ دی (Multi-DNS + Chaos)"
    }

    fun regimeTitleForProtocol(proto: String, regime: String): String {
        if (proto == "dns") {
            return "مستقیم (Direct · بدون وابستگی به شبکه‌های دیگر)"
        }
        if (regime == "auto") {
            return when (proto) {
                "v2ray" -> "خودکار V2Ray (انتخاب هوشمند مسیر شبکه)"
                "relay", "ikev2", "ikev2-eap" -> "خودکار IKEv2 (انتخاب هوشمند مسیر شبکه)"
                "psiphon" -> "خودکار هوشمند Psiphon (Auto)"
                "tor" -> "خودکار هوشمند Tor (رایگان)"
                "firefox" -> "خودکار هوشمند Firefox VPN (Fastly)"
                else -> "خودکار هوشمند Aether (MASQUE / WireGuard)"
            }
        }
        if ((regime == "flow-rotate" || regime == "anti-throttle") && (proto == "relay" || proto == "ikev2" || proto == "ikev2-eap")) {
            return "چرخشی ضدتراتل IKEv2"
        }
        return regimeTitle(regime)
    }

    fun protocolTitle(proto: String): String = when (proto) {
        "v2ray" -> "کانفیگ V2Ray / Xray"
        "psiphon" -> "Psiphon رایگان"
        "tor" -> "Tor رایگان"
        "firefox" -> "Firefox رایگان"
        "relay" -> "IKEv2 (EAP)"
        "dns" -> "تونل کامل DNS (ضدقطعی)"
        else -> "Aether رایگان"
    }

    const val IRAN_CUSTOM_FLAG_SVG_URL =
        "https://flagofiran.com/files/flag-of-iran-emoji-toss-face.svg"

    fun flagDrawableName(rawCode: String): String {
        val norm = rawCode.trim().lowercase(Locale.US)
        if (norm == "auto") return "ic_flag_globe"
        val iso = if (norm == "uk") "gb" else norm
        if (iso.length != 2 || iso[0] !in 'a'..'z' || iso[1] !in 'a'..'z') return "ic_flag_globe"
        return "ic_flag_$iso"
    }

    fun countryFlagEmoji(rawCode: String): String {
        val code = rawCode.trim().uppercase(Locale.US)
        if (code.length != 2 || code[0] !in 'A'..'Z' || code[1] !in 'A'..'Z') return ""
        val first = Character.toChars(0x1F1E6 + (code[0].code - 'A'.code))
        val second = Character.toChars(0x1F1E6 + (code[1].code - 'A'.code))
        return String(first) + String(second)
    }

    fun countryPersianName(rawCode: String): String = when (rawCode.trim().uppercase(Locale.US)) {
        "DE" -> "آلمان"
        "NL" -> "هلند"
        "GB", "UK" -> "انگلیس"
        "US" -> "آمریکا"
        "FR" -> "فرانسه"
        "CA" -> "کانادا"
        "CH" -> "سوئیس"
        "AT" -> "اتریش"
        "SE" -> "سوئد"
        "NO" -> "نروژ"
        "FI" -> "فنلاند"
        "DK" -> "دانمارک"
        "BE" -> "بلژیک"
        "ES" -> "اسپانیا"
        "IT" -> "ایتالیا"
        "IE" -> "ایرلند"
        "PL" -> "لهستان"
        "CZ" -> "جمهوری چک"
        "RO" -> "رومانی"
        "RS" -> "صربستان"
        "LT" -> "لیتوانی"
        "JP" -> "ژاپن"
        "SG" -> "سنگاپور"
        "IN" -> "هند"
        "ID" -> "اندونزی"
        "AU" -> "استرالیا"
        "TR" -> "ترکیه"
        "AE" -> "امارات"
        "HK" -> "هنگ‌کنگ"
        "KR" -> "کره جنوبی"
        "BG" -> "بلغارستان"
        "HU" -> "مجارستان"
        "LV" -> "لتونی"
        "EE" -> "استونی"
        "PT" -> "پرتغال"
        "UA" -> "اوکراین"
        "IR" -> "ایران"
        else -> {
            val code = rawCode.trim().uppercase(Locale.US)
            val entry = TOR_EXIT_COUNTRIES.firstOrNull { it.first.equals(code, ignoreCase = true) }?.second
            if (!entry.isNullOrEmpty()) entry.substringBefore(" (").trim() else code
        }
    }

    fun countryLocalizedName(rawCode: String, lang: String): String {
        val code = rawCode.trim().uppercase(Locale.US)
        if (code.isEmpty()) return ""
        val normLang = AppI18n.normalizeLang(lang)
        if (normLang == AppI18n.LANG_FA) {
            return countryPersianName(code)
        }
        val isoCode = if (code == "UK") "GB" else code
        if (isoCode.length == 2) {
            val targetLocale = when (normLang) {
                AppI18n.LANG_RU -> Locale("ru")
                AppI18n.LANG_ZH -> Locale.SIMPLIFIED_CHINESE
                else -> Locale.ENGLISH
            }
            val display = try {
                Locale("", isoCode).getDisplayCountry(targetLocale).trim()
            } catch (_: Throwable) {
                ""
            }
            if (display.isNotEmpty() && !display.equals(isoCode, ignoreCase = true)) {
                return display
            }
        }
        return code
    }

    fun countryDisplayLabel(rawCode: String): String {
        val code = rawCode.trim().uppercase(Locale.US)
        if (code.length != 2) return ""
        val flag = countryFlagEmoji(code)
        val name = countryPersianName(code)
        return "$flag $name".trim()
    }

    fun isAnycastCdnIp(ip: String): Boolean {
        val parts = ip.trim().split('.')
        if (parts.size != 4) return false
        val a = parts[0].toIntOrNull() ?: return false
        val b = parts[1].toIntOrNull() ?: return false
        return (a == 104 && b in 16..31) ||
            (a == 172 && b in 64..71) ||
            (a == 162 && (b == 158 || b == 159)) ||
            (a == 188 && b == 114) ||
            (a == 141 && b == 101) ||
            (a == 108 && b == 162) ||
            (a == 198 && b == 41) ||
            (a == 197 && b == 234) ||
            (a == 190 && b == 93) ||
            (a == 103 && (b == 21 || b == 22 || b == 31))
    }

    fun extractFlagEmojiFromText(rawText: String): String {
        var i = 0
        while (i < rawText.length) {
            val cp1 = rawText.codePointAt(i)
            val c1 = Character.charCount(cp1)
            if (cp1 in 0x1F1E6..0x1F1FF && i + c1 < rawText.length) {
                val cp2 = rawText.codePointAt(i + c1)
                val c2 = Character.charCount(cp2)
                if (cp2 in 0x1F1E6..0x1F1FF) {
                    return rawText.substring(i, i + c1 + c2)
                }
            }
            i += c1
        }
        return ""
    }

    fun stripFlagEmojis(rawText: String): String {
        val sb = StringBuilder(rawText.length)
        var i = 0
        while (i < rawText.length) {
            val cp1 = rawText.codePointAt(i)
            val c1 = Character.charCount(cp1)
            if (cp1 in 0x1F1E6..0x1F1FF && i + c1 < rawText.length) {
                val cp2 = rawText.codePointAt(i + c1)
                val c2 = Character.charCount(cp2)
                if (cp2 in 0x1F1E6..0x1F1FF) {
                    i += c1 + c2
                    continue
                }
            }
            sb.appendCodePoint(cp1)
            i += c1
        }
        return sb.toString().replace(Regex("\\s{2,}"), " ").trim()
    }

    fun extractCountryCodeFromUriOrTag(rawUri: String, tag: String = "", host: String = ""): String {
        val fragment = rawUri.substringAfter('#', "")
        val combined = "$tag $fragment"
        // 1. Regional indicator flag emoji pairs (e.g. 🇩🇪 -> DE)
        val flagEmoji = extractFlagEmojiFromText(combined)
        if (flagEmoji.isNotEmpty()) {
            val cp1 = flagEmoji.codePointAt(0)
            val cp2 = flagEmoji.codePointAt(Character.charCount(cp1))
            val ch1 = ('A'.code + (cp1 - 0x1F1E6)).toChar()
            val ch2 = ('A'.code + (cp2 - 0x1F1E6)).toChar()
            return "$ch1$ch2"
        }
        val lower = "$tag $fragment $host".lowercase(Locale.US)
        val keywordMap = listOf(
            "germany" to "DE", "frankfurt" to "DE", "berlin" to "DE", "munich" to "DE", "nuremberg" to "DE", "falkenstein" to "DE", "hetzner" to "DE", "آلمان" to "DE", "المان" to "DE",
            "netherlands" to "NL", "holland" to "NL", "amsterdam" to "NL", "rotterdam" to "NL", "هلند" to "NL",
            "united states" to "US", "america" to "US", "newyork" to "US", "new york" to "US", "losangeles" to "US", "los angeles" to "US", "dallas" to "US", "ashburn" to "US", "miami" to "US", "chicago" to "US", "seattle" to "US", "آمریکا" to "US", "امریکا" to "US", "usa" to "US",
            "turkey" to "TR", "turkiye" to "TR", "istanbul" to "TR", "ankara" to "TR", "izmir" to "TR", "ترکیه" to "TR",
            "united kingdom" to "GB", "london" to "GB", "england" to "GB", "britain" to "GB", "manchester" to "GB", "انگلیس" to "GB", "انگلستان" to "GB",
            "france" to "FR", "paris" to "FR", "marseille" to "FR", "فرانسه" to "FR",
            "canada" to "CA", "toronto" to "CA", "montreal" to "CA", "vancouver" to "CA", "کانادا" to "CA",
            "finland" to "FI", "helsinki" to "FI", "فنلاند" to "FI",
            "switzerland" to "CH", "zurich" to "CH", "geneva" to "CH", "سوئیس" to "CH",
            "sweden" to "SE", "stockholm" to "SE", "سوئد" to "SE",
            "austria" to "AT", "vienna" to "AT", "اتریش" to "AT",
            "poland" to "PL", "warsaw" to "PL", "لهستان" to "PL",
            "singapore" to "SG", "سنگاپور" to "SG",
            "japan" to "JP", "tokyo" to "JP", "osaka" to "JP", "ژاپن" to "JP",
            "emirates" to "AE", "dubai" to "AE", "امارات" to "AE", "دبی" to "AE",
            "romania" to "RO", "bucharest" to "RO", "رومانی" to "RO",
            "spain" to "ES", "madrid" to "ES", "barcelona" to "ES", "اسپانیا" to "ES",
            "italy" to "IT", "milan" to "IT", "rome" to "IT", "ایتالیا" to "IT",
            "india" to "IN", "mumbai" to "IN", "هند" to "IN",
            "australia" to "AU", "sydney" to "AU", "melbourne" to "AU", "استرالیا" to "AU",
            "hongkong" to "HK", "hong kong" to "HK", "هنگ‌کنگ" to "HK", "هنگ کنگ" to "HK",
            "korea" to "KR", "seoul" to "KR", "کره" to "KR",
            "ukraine" to "UA", "kyiv" to "UA", "اوکراین" to "UA",
            "bulgaria" to "BG", "sofia" to "BG", "بلغارستان" to "BG",
            "hungary" to "HU", "budapest" to "HU", "مجارستان" to "HU",
            "ireland" to "IE", "dublin" to "IE", "ایرلند" to "IE",
            "belgium" to "BE", "brussels" to "BE", "بلژیک" to "BE",
            "norway" to "NO", "oslo" to "NO", "نروژ" to "NO",
            "denmark" to "DK", "copenhagen" to "DK", "دانمارک" to "DK",
            "czech" to "CZ", "prague" to "CZ", "چک" to "CZ",
            "estonia" to "EE", "tallinn" to "EE", "استونی" to "EE",
            "lithuania" to "LT", "vilnius" to "LT", "لیتوانی" to "LT",
            "latvia" to "LV", "riga" to "LV", "لتونی" to "LV",
            "luxembourg" to "LU", "لوکزامبورگ" to "LU",
            "portugal" to "PT", "lisbon" to "PT", "پرتغال" to "PT",
            "russia" to "RU", "moscow" to "RU", "روسیه" to "RU",
            "greece" to "GR", "athens" to "GR", "یونان" to "GR",
            "serbia" to "RS", "belgrade" to "RS", "صربستان" to "RS",
            "croatia" to "HR", "zagreb" to "HR", "کرواسی" to "HR",
            "slovenia" to "SI", "اسلوونی" to "SI",
            "slovakia" to "SK", "اسلواکی" to "SK",
            "iceland" to "IS", "ایسلند" to "IS",
            "moldova" to "MD", "مولداوی" to "MD",
            "albania" to "AL", "آلبانی" to "AL",
            "bosnia" to "BA", "بوسنی" to "BA",
            "cyprus" to "CY", "قبرس" to "CY",
            "kazakhstan" to "KZ", "قزاقستان" to "KZ",
            "bahrain" to "BH", "بحرین" to "BH",
            "kuwait" to "KW", "کویت" to "KW",
            "oman" to "OM", "عمان" to "OM",
            "qatar" to "QA", "قطر" to "QA",
            "saudi" to "SA", "عربستان" to "SA",
            "armenia" to "AM", "yerevan" to "AM", "ارمنستان" to "AM",
            "georgia" to "GE", "tbilisi" to "GE", "گرجستان" to "GE",
            "azerbaijan" to "AZ", "baku" to "AZ", "آذربایجان" to "AZ",
            "brazil" to "BR", "برزیل" to "BR",
            "mexico" to "MX", "مکزیک" to "MX",
            "argentina" to "AR", "آرژانتین" to "AR",
            "chile" to "CL", "شیلی" to "CL",
            "colombia" to "CO", "کلمبیا" to "CO",
            "peru" to "PE", "پرو" to "PE",
            "new zealand" to "NZ", "auckland" to "NZ", "نیوزیلند" to "NZ",
            "south africa" to "ZA", "johannesburg" to "ZA", "آفریقای جنوبی" to "ZA",
            "thailand" to "TH", "bangkok" to "TH", "تایلند" to "TH",
            "philippines" to "PH", "manila" to "PH", "فیلیپین" to "PH",
            "vietnam" to "VN", "ویتنام" to "VN",
            "indonesia" to "ID", "jakarta" to "ID", "اندونزی" to "ID",
            "malaysia" to "MY", "مالزی" to "MY",
            "taiwan" to "TW", "تایوان" to "TW",
            "iran" to "IR", "tehran" to "IR", "ایران" to "IR"
        )
        for ((kw, cc) in keywordMap) {
            if (lower.contains(kw)) return cc
        }
        val knownIsos = setOf(
            "DE", "NL", "US", "TR", "GB", "UK", "FR", "CA", "CH", "AT", "SE", "NO", "FI", "DK",
            "BE", "ES", "IT", "IE", "PL", "CZ", "RO", "RS", "LT", "LV", "LU", "PT", "RU", "SK",
            "SI", "HR", "IS", "MD", "AL", "BA", "CY", "JP", "SG", "IN", "ID", "MY", "TH", "PH",
            "VN", "TW", "AU", "NZ", "AE", "OM", "QA", "SA", "HK", "KR", "BG", "HU", "EE", "UA",
            "IR", "KZ", "BH", "KW", "AM", "GE", "AZ", "BR", "MX", "AR", "CL", "CO", "PE", "ZA", "GR"
        )
        val isoMatches = Regex("""(?:^|[^a-zA-Z])([A-Za-z]{2})(?:$|[^a-zA-Z])""").findAll(combined)
        for (m in isoMatches) {
            val cand = m.groupValues[1].uppercase(Locale.US)
            if (cand in knownIsos) return if (cand == "UK") "GB" else cand
        }
        val tldMatch = Regex("""\.([a-z]{2})$""").find(host.trim().lowercase(Locale.US))
        if (tldMatch != null) {
            val cc = tldMatch.groupValues[1].uppercase(Locale.US)
            if (cc in knownIsos) return if (cc == "UK") "GB" else cc
        }
        return "AUTO"
    }

    fun registerWarpCredentials(): WarpCredentials {
        try {
            val raw = RamerNative.registerWarp()
            val obj = JSONObject(raw)
            val priv = obj.optString("private_key", "")
            val pub = obj.optString("public_key", "")
            val peerPub = obj.optString("peer_public_key", "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=")
            val v4 = obj.optString("ipv4", "172.16.0.2/32")
            val v6 = obj.optString("ipv6", "2606:4700:110::2/128")
            val regOk = obj.optBoolean("registration_ok", false)
            val note = obj.optString("status_note", "حساب Aether آماده است.")
            val resArr = obj.optJSONArray("reserved")
            val reserved = mutableListOf<Int>()
            if (resArr != null && resArr.length() >= 3) {
                reserved.add(resArr.optInt(0, 0))
                reserved.add(resArr.optInt(1, 0))
                reserved.add(resArr.optInt(2, 0))
            } else {
                reserved.addAll(listOf(0, 0, 0))
            }
            if (priv.isNotEmpty() && pub.isNotEmpty()) {
                return WarpCredentials(
                    deviceId = obj.optString("device_id", UUID.randomUUID().toString()),
                    privateKey = priv,
                    publicKey = pub,
                    ipv4 = v4,
                    ipv6 = v6,
                    peerPublicKey = peerPub,
                    reserved = reserved,
                    registrationMode = if (regOk) "cloudflare-live" else "native-x25519",
                    statusNote = note
                )
            }
        } catch (_: Throwable) {
        }

        val rng = SecureRandom()
        val priv = ByteArray(32)
        rng.nextBytes(priv)
        priv[0] = (priv[0].toInt() and 248).toByte()
        priv[31] = ((priv[31].toInt() and 127) or 64).toByte()
        val pub = x25519Basepoint(priv)
        val privB64 = Base64.encodeToString(priv, Base64.NO_WRAP)
        val pubB64 = Base64.encodeToString(pub, Base64.NO_WRAP)
        return WarpCredentials(
            deviceId = UUID.randomUUID().toString(),
            privateKey = privB64,
            publicKey = pubB64,
            ipv4 = "172.16.0.2/32",
            ipv6 = "2606:4700:110::2/128",
            peerPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
            reserved = listOf(0, 0, 0),
            registrationMode = "local-x25519",
            statusNote = "کلید واقعی X25519 ساخته شد؛ هنگام اتصال ثبت‌نام کلودفلر تکمیل می‌شود."
        )
    }

    /**
     * Pure Kotlin RFC 7748 Curve25519 / X25519 basepoint scalar multiplication (u = 9).
     */
    fun x25519Basepoint(rawScalar: ByteArray): ByteArray {
        val k = rawScalar.copyOf(32)
        k[0] = (k[0].toInt() and 248).toByte()
        k[31] = ((k[31].toInt() and 127) or 64).toByte()

        val p = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19L))
        val a24 = BigInteger.valueOf(121665L)

        var scalar = BigInteger.ZERO
        for (i in 31 downTo 0) {
            scalar = scalar.shiftLeft(8).or(BigInteger.valueOf((k[i].toInt() and 0xFF).toLong()))
        }

        val u = BigInteger.valueOf(9L)
        val x1 = u
        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = u
        var z3 = BigInteger.ONE
        var swap = 0

        for (t in 254 downTo 0) {
            val kt = if (scalar.testBit(t)) 1 else 0
            swap = swap xor kt
            if (swap == 1) {
                val tx = x2; x2 = x3; x3 = tx
                val tz = z2; z2 = z3; z3 = tz
            }
            swap = kt

            val a = x2.add(z2).mod(p)
            val aa = a.multiply(a).mod(p)
            val b = x2.subtract(z2).mod(p)
            val bb = b.multiply(b).mod(p)
            val e = aa.subtract(bb).mod(p)
            val c = x3.add(z3).mod(p)
            val d = x3.subtract(z3).mod(p)
            val da = d.multiply(a).mod(p)
            val cb = c.multiply(b).mod(p)
            val daPlusCb = da.add(cb).mod(p)
            val daMinusCb = da.subtract(cb).mod(p)

            x3 = daPlusCb.multiply(daPlusCb).mod(p)
            z3 = x1.multiply(daMinusCb.multiply(daMinusCb).mod(p)).mod(p)
            x2 = aa.multiply(bb).mod(p)
            z2 = e.multiply(aa.add(a24.multiply(e).mod(p)).mod(p)).mod(p)
        }

        if (swap == 1) {
            x2 = x3
            z2 = z3
        }

        val invZ2 = z2.modPow(p.subtract(BigInteger.valueOf(2L)), p)
        val res = x2.multiply(invZ2).mod(p)
        val out = ByteArray(32)
        var tmp = res
        val mask = BigInteger.valueOf(0xFFL)
        for (i in 0 until 32) {
            out[i] = tmp.and(mask).toInt().toByte()
            tmp = tmp.shiftRight(8)
        }
        return out
    }

    private fun probeTlsMasqueEndpointMs(ip: String, port: Int, timeoutMs: Int): Int? {
        return try {
            val cleanIp = ip.trim().removePrefix("[").removeSuffix("]")
            if (!isPublicRoutableIp(cleanIp)) return null
            val targetHost = "www.cloudflare.com"
            val rawAddr = InetAddress.getByName(cleanIp)
            val pinnedAddr = InetAddress.getByAddress(targetHost, rawAddr.address)
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
                init(null as KeyStore?)
            }
            val sslCtx = SSLContext.getInstance("TLS")
            sslCtx.init(null, tmf.trustManagers, SecureRandom())
            val start = System.currentTimeMillis()
            val rawSock = sslCtx.socketFactory.createSocket() as SSLSocket
            rawSock.use { ssl ->
                ssl.soTimeout = timeoutMs
                val params = ssl.sslParameters
                params.serverNames = listOf(SNIHostName(targetHost))
                params.applicationProtocols = arrayOf("h2", "http/1.1")
                params.endpointIdentificationAlgorithm = "HTTPS"
                ssl.sslParameters = params
                ssl.connect(InetSocketAddress(pinnedAddr, port), timeoutMs)
                ssl.startHandshake()
                if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(targetHost, ssl.session)) {
                    return null
                }
                val rtt = (System.currentTimeMillis() - start).toInt()
                max(1, rtt)
            }
        } catch (_: Throwable) {
            null
        }
    }

    fun scanCleanEndpoints(
        deepScan: Boolean = false,
        warpPrivKey: String = "",
        warpPeerPubKey: String = "",
        ipMode: String = "all",
        scanMode: String = "balanced"
    ): List<EndpointScanResult> {
        val normMode = when (ipMode.trim().lowercase()) {
            "ipv4", "v4", "4" -> "ipv4"
            "ipv6", "v6", "6" -> "ipv6"
            else -> "all"
        }
        val cleanScanMode = when (scanMode.trim().lowercase()) {
            "turbo", "balanced", "thorough", "verified", "ironclad" -> scanMode.trim().lowercase()
            else -> if (deepScan) "thorough" else "balanced"
        }
        val effDeep = deepScan || cleanScanMode in setOf("thorough", "verified", "ironclad")
        if (warpPrivKey.isNotEmpty()) {
            try {
                val raw = RamerNative.scanWarpEndpointsWithMode(
                    warpPrivKey,
                    warpPeerPubKey.ifEmpty { "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=" },
                    effDeep,
                    "$normMode|$cleanScanMode"
                )
                val obj = JSONObject(raw)
                val arr = obj.optJSONArray("endpoints")
                if (obj.optBoolean("ok", false) && arr != null && arr.length() > 0) {
                    val out = mutableListOf<EndpointScanResult>()
                    for (i in 0 until arr.length()) {
                        val item = arr.optJSONObject(i) ?: continue
                        val epStr = item.optString("endpoint", "").trim()
                        val (parsedHost, parsedPort) = splitHostPortSafe(epStr)
                        if (parsedHost.isNotEmpty()) {
                            val portNum = parsedPort ?: 443
                            val rtt = item.optInt("latency_ms", 9999)
                            val isOk = item.optBoolean("ok", true)
                            val protoTag = item.optString("proto", "").trim()
                            val ipFam = item.optString("ip_family", if (parsedHost.contains(":")) "ipv6" else "ipv4")
                                .uppercase()
                            val labelPrefix = when {
                                protoTag.equals("masque-h3", ignoreCase = true) -> "MASQUE-H3"
                                protoTag.equals("masque-h2", ignoreCase = true) -> "MASQUE-H2"
                                portNum == 443 || portNum == 8443 || portNum == 4443 || portNum == 8095 -> "MASQUE"
                                else -> "Aether-UDP"
                            }
                            out.add(
                                EndpointScanResult(
                                    CleanEndpoint(parsedHost, portNum, labelPrefix, "$ipFam · $labelPrefix :$portNum"),
                                    rtt,
                                    isOk
                                )
                            )
                        }
                    }
                    if (out.isNotEmpty()) {
                        return out.sortedWith(compareBy<EndpointScanResult> { !it.reachable }.thenBy { it.latencyMs })
                    }
                }
            } catch (_: Throwable) {
            }
        }

        val v4Pool = if (deepScan) CLEAN_WARP_ENDPOINTS + DEEP_WARP_ENDPOINTS else CLEAN_WARP_ENDPOINTS
        val rawPool = when (normMode) {
            "ipv4" -> v4Pool
            "ipv6" -> CLEAN_WARP_IPV6_ENDPOINTS
            else -> v4Pool + CLEAN_WARP_IPV6_ENDPOINTS
        }
        val pool = rawPool.filter { it.family == "MASQUE" }
        val tlsTimeout = if (deepScan) 1800 else 2200
        return pool.map { ep ->
            val rtt = probeTlsMasqueEndpointMs(ep.ip, ep.port, tlsTimeout)
            EndpointScanResult(ep, rtt ?: 9999, rtt != null)
        }.sortedWith(compareBy<EndpointScanResult> { !it.reachable }.thenBy { it.latencyMs })
    }

    private fun decodeBase64Flexible(input: String): String {
        val norm = input.trim().replace('-', '+').replace('_', '/')
        val padLen = (4 - (norm.length % 4)) % 4
        val padded = norm + "=".repeat(padLen)
        return String(Base64.decode(padded, Base64.DEFAULT), Charsets.UTF_8)
    }

    private fun urlDecodePreservePlus(raw: String?): String {
        if (raw.isNullOrEmpty()) return ""
        return try {
            // Preserve literal '+' characters inside base64 keys/paths while still decoding %2F/%2B/etc.
            URLDecoder.decode(raw.replace("+", "%2B"), "UTF-8")
        } catch (_: Throwable) {
            raw
        }
    }

    private fun parseRawQueryMap(encodedQuery: String?): Map<String, String> {
        val out = mutableMapOf<String, String>()
        if (encodedQuery.isNullOrEmpty()) return out
        encodedQuery.split("&").forEach { pair ->
            if (pair.isEmpty()) return@forEach
            val idx = pair.indexOf('=')
            val k = (if (idx >= 0) urlDecodePreservePlus(pair.substring(0, idx)) else urlDecodePreservePlus(pair)).trim()
            val v = if (idx >= 0) urlDecodePreservePlus(pair.substring(idx + 1)) else ""
            if (k.isNotEmpty()) out[k] = v
        }
        return out
    }

    private fun normalizeRealityPublicKey(rawPbk: String): String {
        val trimmed = rawPbk.trim()
        if (trimmed.isEmpty()) return ""
        // Convert Standard Base64 to Unpadded RawURL Base64 required by Xray REALITY x25519 keys
        return trimmed
            .replace('+', '-')
            .replace('/', '_')
            .trimEnd('=')
    }

    private fun sanitizeJsonText(raw: String): String {
        var s = raw.trim().trimStart('\uFEFF')
        if (s.startsWith("```")) {
            val nl = s.indexOf('\n')
            if (nl >= 0) {
                s = s.substring(nl + 1).trim()
            }
            val endFence = s.lastIndexOf("```")
            if (endFence >= 0) {
                s = s.substring(0, endFence).trim()
            }
        }
        if (s.isEmpty()) return ""
        val noComments = StringBuilder(s.length)
        var inString = false
        var escaped = false
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (inString) {
                noComments.append(c)
                if (escaped) {
                    escaped = false
                } else if (c == '\\') {
                    escaped = true
                } else if (c == '"') {
                    inString = false
                }
                i++
                continue
            }
            if (c == '"') {
                inString = true
                noComments.append(c)
                i++
                continue
            }
            if (c == '/' && i + 1 < s.length) {
                if (s[i + 1] == '/') {
                    i += 2
                    while (i < s.length && s[i] != '\n') i++
                    if (i < s.length && s[i] == '\n') noComments.append('\n')
                    i++
                    continue
                }
                if (s[i + 1] == '*') {
                    i += 2
                    while (i + 1 < s.length && !(s[i] == '*' && s[i + 1] == '/')) i++
                    i += 2
                    continue
                }
            }
            noComments.append(c)
            i++
        }

        val cleaned = noComments.toString()
        val out = StringBuilder(cleaned.length)
        inString = false
        escaped = false
        var idx = 0
        while (idx < cleaned.length) {
            val c = cleaned[idx]
            if (inString) {
                out.append(c)
                if (escaped) {
                    escaped = false
                } else if (c == '\\') {
                    escaped = true
                } else if (c == '"') {
                    inString = false
                }
                idx++
                continue
            }
            if (c == '"') {
                inString = true
                out.append(c)
                idx++
                continue
            }
            if (c == ',') {
                var j = idx + 1
                while (j < cleaned.length && cleaned[j] in charArrayOf(' ', '\t', '\r', '\n')) j++
                if (j < cleaned.length && (cleaned[j] == '}' || cleaned[j] == ']')) {
                    idx++
                    continue
                }
            }
            out.append(c)
            idx++
        }
        return out.toString().trim()
    }

    private fun extractRemarkFromJson(obj: JSONObject?): String {
        if (obj == null) return ""
        for (key in listOf("remarks", "ps", "name", "title", "remark")) {
            val v = obj.optString(key, "").trim()
            if (v.isNotEmpty()) return v
        }
        return ""
    }

    private fun jsonOptIntFlexible(obj: JSONObject?, key: String, fallback: Int): Int {
        if (obj == null || !obj.has(key) || obj.isNull(key)) return fallback
        val raw = obj.opt(key)
        return when (raw) {
            is Number -> raw.toInt().takeIf { it > 0 } ?: fallback
            is String -> raw.trim().toIntOrNull()?.takeIf { it > 0 } ?: fallback
            else -> fallback
        }
    }

    private fun normalizeRealityShortId(raw: String): String {
        return raw.trim().lowercase(Locale.US).filter { it in '0'..'9' || it in 'a'..'f' }.take(16)
    }

    private fun extractSingBoxEchConfig(tlsObj: JSONObject): String {
        val echObj = tlsObj.optJSONObject("ech") ?: return ""
        if (!echObj.optBoolean("enabled", false)) return ""
        val cfgArr = echObj.optJSONArray("config")
        if (cfgArr != null && cfgArr.length() > 0) {
            return (0 until cfgArr.length())
                .mapNotNull { idx -> cfgArr.optString(idx, "").trim().ifEmpty { null } }
                .joinToString("\n")
        }
        return echObj.optString("config", "").trim()
    }

    private fun convertSingBoxOutboundToXrayKt(ob: JSONObject): JSONObject {
        if (ob.optString("protocol", "").trim().isNotEmpty()) return ob
        val sbType = ob.optString("type", "").trim().lowercase(Locale.US)
        if (sbType.isEmpty()) return ob
        val tag = ob.optString("tag", "").trim().ifEmpty { "proxy" }
        when (sbType) {
            "direct", "freedom" -> return JSONObject().put("tag", tag).put("protocol", "freedom")
            "block", "blackhole" -> return JSONObject().put("tag", tag).put("protocol", "blackhole")
            "dns" -> return JSONObject().put("tag", tag).put("protocol", "dns")
        }
        val server = ob.optString("server", "").trim()
        val port = jsonOptIntFlexible(ob, "server_port", 443)
        if (server.isEmpty()) return ob

        val xrayOut = JSONObject().put("tag", tag)
        var ssPluginNetwork = ""
        var ssPluginSecurity = ""
        var ssPluginHost = ""
        var ssPluginSni = ""
        var ssPluginPath = ""
        var ssPluginService = ""
        var ssPluginAlpn = ""
        var ssPluginFp = ""

        when (sbType) {
            "vless" -> {
                xrayOut.put("protocol", "vless")
                val user = JSONObject().apply {
                    put("id", ob.optString("uuid", "").trim())
                    put("encryption", normalizeVlessEncryption(ob.optString("encryption", "")))
                    val fl = ob.optString("flow", "").trim()
                    if (fl.isNotEmpty() && !fl.equals("none", ignoreCase = true)) {
                        put("flow", fl)
                    }
                }
                xrayOut.put("settings", JSONObject().put("vnext", JSONArray().put(JSONObject().apply {
                    put("address", server)
                    put("port", port)
                    put("users", JSONArray().put(user))
                })))
            }
            "vmess" -> {
                xrayOut.put("protocol", "vmess")
                val user = JSONObject().apply {
                    put("id", ob.optString("uuid", "").trim())
                    put("alterId", ob.optString("alter_id", "").trim().toIntOrNull() ?: ob.optInt("alter_id", 0))
                    put("security", ob.optString("security", "auto").trim().ifEmpty { "auto" })
                }
                xrayOut.put("settings", JSONObject().put("vnext", JSONArray().put(JSONObject().apply {
                    put("address", server)
                    put("port", port)
                    put("users", JSONArray().put(user))
                })))
            }
            "trojan" -> {
                xrayOut.put("protocol", "trojan")
                xrayOut.put("settings", JSONObject().put("servers", JSONArray().put(JSONObject().apply {
                    put("address", server)
                    put("port", port)
                    put("password", ob.optString("password", ""))
                })))
            }
            "shadowsocks", "ss" -> {
                xrayOut.put("protocol", "shadowsocks")
                xrayOut.put("settings", JSONObject().put("servers", JSONArray().put(JSONObject().apply {
                    put("address", server)
                    put("port", port)
                    put("method", normalizeShadowsocksMethod(ob.optString("method", "aes-256-gcm")))
                    put("password", ob.optString("password", ""))
                    val uotObj = ob.opt("udp_over_tcp")
                    if (uotObj == true || (uotObj is JSONObject && uotObj.optBoolean("enabled", false))) {
                        put("uot", true)
                    }
                })))
                val pName = ob.optString("plugin", "").trim().lowercase(Locale.US)
                val pOptsRaw = ob.optString("plugin_opts", "").trim()
                if (pName.isNotEmpty() && pOptsRaw.isNotEmpty()) {
                    val pOpts = mutableMapOf<String, String>()
                    pOptsRaw.split(";").forEach { seg ->
                        val eq = seg.indexOf('=')
                        if (eq > 0) {
                            pOpts[seg.substring(0, eq).trim().lowercase(Locale.US)] = urlDecodePreservePlus(seg.substring(eq + 1).trim())
                        } else if (seg.trim().isNotEmpty()) {
                            pOpts[seg.trim().lowercase(Locale.US)] = "true"
                        }
                    }
                    when {
                        pName.contains("v2ray-plugin") -> {
                            val pMode = pOpts["mode"]?.lowercase(Locale.US) ?: "websocket"
                            ssPluginNetwork = when (pMode) {
                                "grpc" -> "grpc"
                                "quic" -> "quic"
                                else -> "ws"
                            }
                            if (pOpts.containsKey("tls") && pOpts["tls"]?.lowercase(Locale.US) !in setOf("false", "0", "no")) {
                                ssPluginSecurity = "tls"
                            }
                            ssPluginHost = pOpts["host"].orEmpty()
                            ssPluginSni = pOpts["sni"] ?: ssPluginHost
                            ssPluginAlpn = pOpts["alpn"].orEmpty()
                            ssPluginFp = pOpts["fp"].orEmpty()
                            ssPluginService = pOpts["servicename"] ?: pOpts["service-name"].orEmpty()
                            val pPath = pOpts["path"].orEmpty()
                            if (pPath.isNotEmpty()) ssPluginPath = if (pPath.startsWith("/")) pPath else "/$pPath"
                        }
                        pName.contains("obfs") && pOpts["obfs"]?.lowercase(Locale.US) == "tls" -> {
                            ssPluginSni = pOpts["obfs-host"].orEmpty()
                        }
                    }
                }
            }
            "socks", "http" -> {
                xrayOut.put("protocol", sbType)
                val srv = JSONObject().apply {
                    put("address", server)
                    put("port", port)
                    val u = ob.optString("username", "")
                    if (u.isNotEmpty()) {
                        put("users", JSONArray().put(JSONObject().put("user", u).put("pass", ob.optString("password", ""))))
                    }
                }
                xrayOut.put("settings", JSONObject().put("servers", JSONArray().put(srv)))
            }
            else -> return ob
        }

        val stream = JSONObject().put("network", "tcp").put("security", "none")
        val tlsObj = ob.optJSONObject("tls")
        if (tlsObj != null && tlsObj.optBoolean("enabled", false)) {
            val sni = tlsObj.optString("server_name", "").trim()
            val utlsObj = tlsObj.optJSONObject("utls")
            val utlsEnabled = utlsObj == null || utlsObj.optBoolean("enabled", true)
            val utlsFp = if (utlsEnabled) utlsObj?.optString("fingerprint", "")?.trim().orEmpty() else ""
            val echCfg = extractSingBoxEchConfig(tlsObj)
            val realityObj = tlsObj.optJSONObject("reality")
            if (realityObj != null && realityObj.optBoolean("enabled", false)) {
                stream.put("security", "reality")
                stream.put("realitySettings", JSONObject().apply {
                    put("serverName", sni)
                    put("fingerprint", utlsFp.ifEmpty { "chrome" })
                    put("publicKey", normalizeRealityPublicKey(realityObj.optString("public_key", "")))
                    put("shortId", normalizeRealityShortId(realityObj.optString("short_id", "")))
                    put("spiderX", "/")
                })
            } else {
                stream.put("security", "tls")
                stream.put("tlsSettings", JSONObject().apply {
                    put("serverName", sni)
                    put("allowInsecure", tlsObj.optBoolean("insecure", false))
                    tlsObj.optJSONArray("alpn")?.let { if (it.length() > 0) put("alpn", it) }
                    if (utlsFp.isNotEmpty()) put("fingerprint", utlsFp)
                    if (echCfg.isNotEmpty()) put("echConfigList", echCfg)
                })
            }
        } else if (ssPluginSecurity == "tls") {
            stream.put("security", "tls")
            stream.put("tlsSettings", JSONObject().apply {
                put("serverName", ssPluginSni.ifEmpty { server })
                if (ssPluginFp.isNotEmpty()) put("fingerprint", ssPluginFp)
                if (ssPluginAlpn.isNotEmpty()) {
                    val arr = JSONArray()
                    ssPluginAlpn.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { arr.put(it) }
                    if (arr.length() > 0) put("alpn", arr)
                }
            })
        } else if (sbType == "trojan" && tlsObj == null) {
            stream.put("security", "tls")
            stream.put("tlsSettings", JSONObject().put("serverName", server))
        }

        val trObj = ob.optJSONObject("transport")
        if (trObj != null) {
            val trType = trObj.optString("type", "").trim().lowercase(Locale.US)
            var path = trObj.optString("path", "/").ifEmpty { "/" }
            when (trType) {
                "ws" -> {
                    stream.put("network", "ws")
                    val maxEd = trObj.optInt("max_early_data", 0)
                    if (maxEd > 0 && !path.contains("ed=")) {
                        path = if (path.contains("?")) "$path&ed=$maxEd" else "$path?ed=$maxEd"
                    }
                    val wsSet = JSONObject().put("path", path)
                    val hdrs = trObj.optJSONObject("headers")
                    if (hdrs != null && hdrs.length() > 0) {
                        val normHdrs = JSONObject()
                        hdrs.keys().forEach { k ->
                            val v = hdrs.opt(k)
                            if (k.equals("host", ignoreCase = true)) {
                                val hVal = if (v is JSONArray) v.optString(0, "") else v?.toString().orEmpty()
                                if (hVal.isNotEmpty()) normHdrs.put("Host", hVal)
                            } else if (v != null) {
                                normHdrs.put(k, v)
                            }
                        }
                        if (normHdrs.length() > 0) wsSet.put("headers", normHdrs)
                    }
                    stream.put("wsSettings", wsSet)
                }
                "grpc" -> {
                    stream.put("network", "grpc")
                    stream.put("grpcSettings", JSONObject().apply {
                        put("serviceName", trObj.optString("service_name", ""))
                        val auth = trObj.optString("authority", "").trim()
                        if (auth.isNotEmpty()) put("authority", auth)
                        if (trObj.optBoolean("permit_without_stream", false)) {
                            put("multiMode", true)
                        }
                    })
                }
                "http", "h2" -> {
                    stream.put("network", "xhttp")
                    val xhSet = JSONObject().put("path", path).put("mode", "stream-one")
                    val hArr = trObj.optJSONArray("host")
                    val hStr = trObj.optString("host", "").trim()
                    if (hArr != null && hArr.length() > 0) {
                        val h0 = hArr.optString(0, "").trim()
                        if (h0.isNotEmpty()) xhSet.put("host", h0)
                    } else if (hStr.isNotEmpty()) {
                        xhSet.put("host", hStr)
                    }
                    stream.put("xhttpSettings", xhSet)
                }
                "httpupgrade" -> {
                    stream.put("network", "httpupgrade")
                    val huSet = JSONObject().put("path", path)
                    val hStr = trObj.optString("host", "").trim()
                    if (hStr.isNotEmpty()) huSet.put("host", hStr)
                    stream.put("httpupgradeSettings", huSet)
                }
                "xhttp", "splithttp" -> {
                    stream.put("network", "xhttp")
                    val xhSet = JSONObject().put("path", path)
                    val hStr = trObj.optString("host", "").trim()
                    if (hStr.isNotEmpty()) xhSet.put("host", hStr)
                    val mStr = trObj.optString("mode", "").trim()
                    if (mStr.isNotEmpty()) xhSet.put("mode", mStr)
                    stream.put("xhttpSettings", xhSet)
                }
            }
        } else if (ssPluginNetwork == "ws") {
            stream.put("network", "ws")
            val wsSet = JSONObject().put("path", ssPluginPath.ifEmpty { "/" })
            if (ssPluginHost.isNotEmpty()) wsSet.put("headers", JSONObject().put("Host", ssPluginHost))
            stream.put("wsSettings", wsSet)
        } else if (ssPluginNetwork == "grpc") {
            stream.put("network", "grpc")
            stream.put("grpcSettings", JSONObject().put("serviceName", ssPluginService.ifEmpty { ssPluginPath.trimStart('/') }))
        }
        xrayOut.put("streamSettings", stream)
        return xrayOut
    }

    private fun jsonNonBlankString(ob: JSONObject, vararg keys: String): String {
        for (k in keys) {
            if (ob.has(k) && !ob.isNull(k)) {
                val raw = ob.opt(k)
                if (raw is String || raw is Number || raw is Boolean) {
                    val v = raw.toString().trim()
                    if (v.isNotEmpty() && !v.equals("null", ignoreCase = true)) {
                        return v
                    }
                }
            }
        }
        return ""
    }

    private fun jsonFirstNonNullValue(ob: JSONObject, vararg keys: String): Any? {
        for (k in keys) {
            if (ob.has(k) && !ob.isNull(k)) {
                val v = ob.opt(k)
                if (v is String && v.trim().isEmpty()) continue
                return v
            }
        }
        return null
    }

    private fun convertSingBoxOutboundToEntry(ob: JSONObject, diagnostics: MutableList<String>? = null): String? {
        val rawProto = jsonNonBlankString(ob, "protocol").lowercase(Locale.US)
        if (rawProto.isNotEmpty()) {
            if (rawProto in setOf("freedom", "blackhole", "dns")) return null
            val tag = jsonNonBlankString(ob, "tag").ifEmpty { rawProto.uppercase(Locale.US) }
            val wrapped = JSONObject()
                .put("remarks", tag)
                .put("outbounds", JSONArray().put(ob))
            return wrapped.toString()
        }
        val sbType = jsonNonBlankString(ob, "type").lowercase(Locale.US)
        if (sbType.isEmpty() || sbType in setOf("direct", "block", "dns", "selector", "urltest", "freedom", "blackhole")) {
            return null
        }
        val tag = jsonNonBlankString(ob, "tag")
        when (sbType) {
            "anytls" -> {
                val server = jsonNonBlankString(ob, "server", "address")
                val port = jsonOptIntFlexible(ob, "server_port", jsonOptIntFlexible(ob, "port", 443))
                val pass = jsonNonBlankString(ob, "password")
                if (server.isEmpty() || pass.isEmpty() || port !in 1..65535) return null
                val tlsObj = ob.optJSONObject("tls")
                val sni = tlsObj?.let { jsonNonBlankString(it, "server_name") }.orEmpty().ifEmpty { server }
                val insecure = tlsObj?.optBoolean("insecure", false) == true
                val alpnArr = tlsObj?.optJSONArray("alpn")
                val alpn = if (alpnArr != null && alpnArr.length() > 0) {
                    (0 until alpnArr.length()).mapNotNull { alpnArr.optString(it, "").trim().ifEmpty { null } }.joinToString(",")
                } else ""
                val qp = mutableListOf("sni=${urlEncodeComponent(sni)}")
                if (alpn.isNotEmpty()) qp.add("alpn=${urlEncodeComponent(alpn)}")
                if (insecure) qp.add("insecure=1")
                val label = tag.ifEmpty { "AnyTLS-$server" }
                return "anytls://${urlEncodeComponent(pass)}@${formatEndpoint(server, port)}?${qp.joinToString("&")}#${urlEncodeComponent(label)}"
            }
            "snell" -> {
                val (parsed, snellErr) = parseSingBoxSnellOutbound(ob)
                if (parsed != null) {
                    return buildProxyUriFromParsed(parsed)
                }
                val reason = "Snell(${tag.ifEmpty { jsonNonBlankString(ob, "server", "address").ifEmpty { "?" } }}): ${snellErr ?: "خطای ناشناخته"}"
                diagnostics?.add(reason)
                try {
                    android.util.Log.w("RamerConfig", "Skipped sing-box Snell outbound — $reason")
                } catch (_: Throwable) {
                }
                return null
            }
            "wireguard" -> {
                // Supports both legacy outbound wireguard and Sing-Box 1.11+ endpoint wireguard format
                val peer0 = ob.optJSONArray("peers")?.optJSONObject(0)
                val server = (peer0?.let { jsonNonBlankString(it, "address") }.orEmpty()
                    .ifEmpty { jsonNonBlankString(ob, "server", "address") })
                val port = if (peer0 != null && peer0.has("port") && !peer0.isNull("port")) jsonOptIntFlexible(peer0, "port", 51820)
                else jsonOptIntFlexible(ob, "server_port", 51820)
                val priv = jsonNonBlankString(ob, "private_key")
                val peerPub = (peer0?.let { jsonNonBlankString(it, "public_key") }.orEmpty()
                    .ifEmpty { jsonNonBlankString(ob, "peer_public_key") })
                if (server.isEmpty() || priv.isEmpty() || peerPub.isEmpty() || port !in 1..65535) return null
                val localArr = ob.optJSONArray("local_address") ?: ob.optJSONArray("address")
                val localIp = if (localArr != null && localArr.length() > 0) {
                    (0 until localArr.length()).mapNotNull { localArr.optString(it, "").trim().ifEmpty { null } }.joinToString(",")
                } else {
                    jsonNonBlankString(ob, "local_address").ifEmpty { "172.16.0.2/32" }
                }
                val psk = peer0?.let { jsonNonBlankString(it, "pre_shared_key") }.orEmpty()
                    .ifEmpty { jsonNonBlankString(ob, "pre_shared_key") }
                val resArr = peer0?.optJSONArray("reserved") ?: ob.optJSONArray("reserved")
                val reserved = if (resArr != null && resArr.length() == 3) {
                    "${resArr.optInt(0)},${resArr.optInt(1)},${resArr.optInt(2)}"
                } else {
                    jsonNonBlankString(ob, "reserved")
                }
                val mtu = jsonOptIntFlexible(ob, "mtu", 1280).coerceIn(576, 1500)
                val qp = mutableListOf(
                    "publickey=${urlEncodeComponent(peerPub)}",
                    "address=${urlEncodeComponent(localIp)}",
                    "mtu=$mtu"
                )
                if (psk.isNotEmpty()) qp.add("presharedkey=${urlEncodeComponent(psk)}")
                if (reserved.isNotEmpty()) qp.add("reserved=${urlEncodeComponent(reserved)}")
                val label = tag.ifEmpty { "WireGuard-$server" }
                return "wireguard://${urlEncodeComponent(priv)}@${formatEndpoint(server, port)}?${qp.joinToString("&")}#${urlEncodeComponent(label)}"
            }
            "vless", "vmess", "trojan", "shadowsocks", "ss", "socks", "http" -> {
                val converted = convertSingBoxOutboundToXrayKt(ob)
                if (converted.optString("protocol", "").isEmpty()) return null
                val wrapped = JSONObject()
                    .put("remarks", tag.ifEmpty { sbType.uppercase(Locale.US) })
                    .put("outbounds", JSONArray().put(converted))
                normalizeXrayRootJsonForXrayCore(wrapped)
                return wrapped.toString()
            }
            else -> return null
        }
    }

    /**
     * Parses an official sing-box / Surge-style Snell JSON outbound without silent data loss.
     * Supports string `obfs_mode` ("none", "http", "tls", "plain", "disabled"), legacy object
     * `{mode, type, host, uri, enabled}`, `obfs_mode: false`, `psk`/`password`, `server`/`address`,
     * `server_port`/`port`, `userkey`/`user_key`/`client_id`, and ignores optional dialer/mode/network/reuse metadata.
     */
    fun parseSingBoxSnellOutbound(ob: JSONObject, fallbackRemark: String = ""): Pair<ParsedProxy?, String?> {
        val typeName = jsonNonBlankString(ob, "type", "protocol").lowercase(Locale.US)
        if (typeName != "snell") {
            return Pair(null, "نوع خروجی Snell معتبر نیست.")
        }
        val server = jsonNonBlankString(ob, "server", "address").trim('[', ']')
        if (server.isEmpty()) {
            return Pair(null, "آدرس سرور (server) در کانفیگ Snell خالی است.")
        }
        val portRaw = jsonFirstNonNullValue(ob, "server_port", "port")
            ?: return Pair(null, "پورت سرور (server_port) در کانفیگ Snell مشخص نشده است.")
        val port = when (portRaw) {
            is Number -> portRaw.toInt()
            is String -> portRaw.trim().toIntOrNull() ?: 0
            else -> 0
        }
        if (port !in 1..65535) {
            return Pair(null, "پورت سرور Snell نامعتبر است: $portRaw")
        }
        val psk = jsonNonBlankString(ob, "psk", "password")
        if (psk.isEmpty()) {
            return Pair(null, "کلید PSK در کانفیگ Snell خالی است.")
        }
        val ver = if (ob.has("version") && !ob.isNull("version")) {
            val vRaw = ob.opt("version")
            val parsedVer = when (vRaw) {
                is Number -> {
                    val d = vRaw.toDouble()
                    if (d % 1.0 == 0.0) d.toInt() else -1
                }
                is String -> vRaw.trim().trimStart('v', 'V').toIntOrNull() ?: -1
                else -> -1
            }
            if (parsedVer !in 1..5) {
                return Pair(null, "نسخه Snell نامعتبر یا پشتیبانی‌نشده است ($vRaw). فقط نسخه‌های ۱ تا ۵ در هسته فعلی پشتیبانی می‌شوند.")
            }
            parsedVer
        } else {
            4
        }

        val obfsObj = ob.optJSONObject("obfs_mode") ?: ob.optJSONObject("obfs")
        val rawObfs = when {
            obfsObj != null -> {
                if (obfsObj.has("enabled") && !obfsObj.isNull("enabled") && !obfsObj.optBoolean("enabled", true)) {
                    ""
                } else {
                    jsonNonBlankString(obfsObj, "mode", "type")
                }
            }
            ob.has("obfs_mode") && !ob.isNull("obfs_mode") -> {
                val rawVal = ob.opt("obfs_mode")
                if (rawVal is Boolean && !rawVal) "" else rawVal.toString().trim()
            }
            ob.has("obfs") && !ob.isNull("obfs") -> {
                val rawVal = ob.opt("obfs")
                if (rawVal is Boolean && !rawVal) "" else rawVal.toString().trim()
            }
            else -> ""
        }.lowercase(Locale.US)
        val obfsNorm = when (rawObfs) {
            "", "none", "off", "false", "plain", "disabled" -> ""
            "http", "obfs-http" -> "http"
            "tls", "obfs-tls" -> "tls"
            else -> return Pair(null, "حالت مبهم‌سازی (obfs_mode) نامعتبر یا پشتیبانی‌نشده در Snell: $rawObfs")
        }

        val obfsHost = (
            obfsObj?.let { jsonNonBlankString(it, "host") }.orEmpty()
                .ifEmpty { jsonNonBlankString(ob, "obfs_host", "obfs-host") }
        )
        val obfsUri = (
            obfsObj?.let { jsonNonBlankString(it, "uri") }.orEmpty()
                .ifEmpty { jsonNonBlankString(ob, "obfs_uri", "obfs-uri") }
        )
        val userKey = jsonNonBlankString(ob, "user_key", "userkey", "client_id")
        if (userKey.toByteArray(Charsets.UTF_8).size > 255) {
            return Pair(null, "طول user_key در Snell نباید بیشتر از ۲۵۵ بایت باشد.")
        }
        val tag = jsonNonBlankString(ob, "tag", "remarks").ifEmpty { fallbackRemark.trim() }.ifEmpty { "Snell-v$ver-$server" }

        val draft = ParsedProxy(
            scheme = "snell",
            tag = tag,
            host = server,
            port = port,
            idOrPassword = psk,
            sni = obfsHost.ifEmpty { server },
            network = "tcp",
            security = if (obfsNorm.isNotEmpty()) obfsNorm else "none",
            path = obfsUri.ifEmpty { "/" },
            wsHost = obfsHost,
            snellVersion = ver,
            snellObfs = obfsNorm,
            snellObfsHost = obfsHost,
            snellObfsUri = obfsUri,
            snellUserKey = userKey
        )
        return Pair(draft.copy(rawConfigText = buildProxyUriFromParsed(draft)), null)
    }

    private val ADBLOCKER_DOMAINS = listOf(
        "domain:doubleclick.net",
        "domain:googlesyndication.com",
        "domain:googleadservices.com",
        "domain:google-analytics.com",
        "domain:googletagmanager.com",
        "domain:adservice.google.com",
        "domain:connect.facebook.net",
        "domain:ads.yahoo.com",
        "domain:adnxs.com",
        "domain:appmeasurement.com",
        "domain:adjust.com",
        "domain:appsflyer.com",
        "domain:mixpanel.com",
        "domain:branch.io",
        "domain:taboola.com",
        "domain:outbrain.com",
        "domain:criteo.com",
        "domain:rubiconproject.com",
        "domain:pubmatic.com",
        "domain:unityads.unity3d.com",
        "domain:applovin.com",
        "domain:vungle.com",
        "domain:inmobi.com",
        "domain:tapsell.ir",
        "domain:yektanet.com",
        "domain:sabavision.com",
        "domain:adivery.com",
        "domain:magnetadservices.com"
    )

    fun isValidVlessEncryption(raw: String?): Boolean {
        val trimmed = (raw ?: "").trim()
        if (trimmed.isEmpty() || trimmed.equals("none", ignoreCase = true)) return true
        return trimmed.startsWith("mlkem768x25519plus.") && trimmed.length >= 30
    }

    fun normalizeVlessEncryption(raw: String?): String {
        val trimmed = (raw ?: "").trim()
        if (trimmed.startsWith("mlkem768x25519plus.") && trimmed.length >= 30) {
            return trimmed
        }
        return "none"
    }

    private fun parseFinalMaskJsonObject(raw: String?): JSONObject? {
        val s = (raw ?: "").trim()
        if (s.isEmpty() || s.equals("default", ignoreCase = true) || s.equals("none", ignoreCase = true)) return null
        if (!s.startsWith("{")) return null
        return try {
            val obj = JSONObject(s)
            if (obj.length() > 0) obj else null
        } catch (_: Throwable) {
            null
        }
    }

    private fun urlEncodeComponent(raw: String): String {
        return try {
            URLEncoder.encode(raw, "UTF-8").replace("+", "%20")
        } catch (_: Throwable) {
            raw
        }
    }

    private fun normalizeXrayRootJsonForXrayCore(root: JSONObject) {
        root.optJSONObject("log")?.let { logObj ->
            logObj.remove("access")
            logObj.remove("error")
            if (logObj.optString("loglevel", "").trim().isEmpty()) {
                logObj.put("loglevel", "error")
            }
        }
        val outbounds = root.optJSONArray("outbounds") ?: return
        var assignedPrimaryTag = false
        for (i in 0 until outbounds.length()) {
            val rawOb = outbounds.optJSONObject(i) ?: continue
            val ob = convertSingBoxOutboundToXrayKt(rawOb)
            if (ob !== rawOb) {
                outbounds.put(i, ob)
            }
            val proto = ob.optString("protocol", "").trim().lowercase(Locale.US)
            if (proto.isNotEmpty()) ob.put("protocol", proto)

            if (proto !in listOf("freedom", "blackhole", "dns", "")) {
                val curTag = ob.optString("tag", "").trim()
                if (curTag.isEmpty() && !assignedPrimaryTag) {
                    ob.put("tag", "proxy")
                    assignedPrimaryTag = true
                } else if (curTag == "proxy") {
                    assignedPrimaryTag = true
                }
            }

            val stream = ob.optJSONObject("streamSettings")
            var netName = stream?.optString("network", "tcp")?.trim()?.lowercase(Locale.US).orEmpty().ifEmpty { "tcp" }
            if (netName == "raw") netName = "tcp"
            else if (netName == "splithttp") netName = "xhttp"
            else if (netName == "mkcp") netName = "kcp"
            else if ((netName == "http" || netName == "h2") && stream != null) {
                netName = "xhttp"
                val httpSet = stream.optJSONObject("httpSettings")
                if (!stream.has("xhttpSettings")) {
                    val xhSet = JSONObject().put("mode", "stream-one")
                    if (httpSet != null) {
                        val hp = httpSet.optString("path", "").trim()
                        if (hp.isNotEmpty()) xhSet.put("path", hp)
                        val hArr = httpSet.optJSONArray("host")
                        val hStr = httpSet.optString("host", "").trim()
                        if (hArr != null && hArr.length() > 0) {
                            val h0 = hArr.optString(0, "").trim()
                            if (h0.isNotEmpty()) xhSet.put("host", h0)
                        } else if (hStr.isNotEmpty()) {
                            xhSet.put("host", hStr)
                        }
                    }
                    stream.put("xhttpSettings", xhSet)
                }
                stream.remove("httpSettings")
            }
            stream?.put("network", netName)
            val secName = stream?.optString("security", "none")?.trim()?.lowercase(Locale.US).orEmpty().ifEmpty { "none" }
            if (stream != null) {
                stream.put("security", secName)
                stream.optJSONObject("realitySettings")?.let { rSet ->
                    val pk = rSet.optString("publicKey", "")
                    if (pk.isNotEmpty()) rSet.put("publicKey", normalizeRealityPublicKey(pk))
                    if (rSet.has("shortId")) {
                        rSet.put("shortId", normalizeRealityShortId(rSet.optString("shortId", "")))
                    }
                }
                stream.optJSONObject("wsSettings")?.optJSONObject("headers")?.let { hdrs ->
                    val lowerKey = hdrs.keys().asSequence().firstOrNull { it.equals("host", ignoreCase = true) && it != "Host" }
                    if (lowerKey != null) {
                        val hv = hdrs.optString(lowerKey, "").trim()
                        hdrs.remove(lowerKey)
                        if (hv.isNotEmpty() && !hdrs.has("Host")) hdrs.put("Host", hv)
                    }
                }
                stream.optJSONObject("tlsSettings")?.let { tSet ->
                    tSet.remove("allowInsecure")
                    if (tSet.has("verifyPeerCertInNames")) {
                        val arr = tSet.optJSONArray("verifyPeerCertInNames")
                        if (arr != null && arr.length() > 0 && !tSet.has("verifyPeerCertByName")) {
                            val joined = (0 until arr.length()).mapNotNull { idx ->
                                arr.optString(idx, "").trim().ifEmpty { null }
                            }.joinToString(",")
                            if (joined.isNotEmpty()) tSet.put("verifyPeerCertByName", joined)
                        }
                        tSet.remove("verifyPeerCertInNames")
                    }
                    val fq = tSet.optString("echForceQuery", "").trim()
                    if (tSet.has("echForceQuery") && fq != "half" && fq != "full") {
                        tSet.remove("echForceQuery")
                    }
                    val cpRaw = tSet.opt("curvePreferences")
                    if (cpRaw is String) {
                        val arr = JSONArray()
                        cpRaw.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { arr.put(it) }
                        if (arr.length() > 0) tSet.put("curvePreferences", arr) else tSet.remove("curvePreferences")
                    }
                }
                stream.optJSONObject("kcpSettings")?.let { kcpSet ->
                    val udpMasks = JSONArray()
                    val seedStr = kcpSet.optString("seed", "").trim()
                    if (seedStr.isNotEmpty()) {
                        udpMasks.put(
                            JSONObject()
                                .put("type", "mkcp-aes128gcm")
                                .put("settings", JSONObject().put("password", seedStr))
                        )
                    }
                    val hdrType = kcpSet.optJSONObject("header")?.optString("type", "")?.trim().orEmpty()
                    if (hdrType.isNotEmpty() && !hdrType.equals("none", ignoreCase = true)) {
                        udpMasks.put(JSONObject().put("type", hdrType))
                    }
                    kcpSet.remove("header")
                    kcpSet.remove("seed")
                    if (udpMasks.length() > 0 && !stream.has("finalmask")) {
                        stream.put("finalmask", JSONObject().put("udp", udpMasks))
                    }
                }
                if (stream.has("finalMask") && !stream.has("finalmask")) {
                    stream.put("finalmask", stream.opt("finalMask"))
                }
                stream.remove("finalMask")
                if (stream.has("finalmask")) {
                    val fmVal = stream.opt("finalmask")
                    if (fmVal is String) {
                        val parsedFm = parseFinalMaskJsonObject(fmVal)
                        if (parsedFm != null) stream.put("finalmask", parsedFm) else stream.remove("finalmask")
                    } else if (fmVal == null || (fmVal is JSONObject && fmVal.length() == 0)) {
                        stream.remove("finalmask")
                    }
                }
                stream.optJSONObject("xhttpSettings")?.let { xhSet ->
                    if (xhSet.has("extra")) {
                        val exVal = xhSet.opt("extra")
                        if (exVal is String) {
                            try {
                                val exTrim = exVal.trim()
                                if (exTrim.startsWith("{")) xhSet.put("extra", JSONObject(exTrim)) else xhSet.remove("extra")
                            } catch (_: Throwable) {
                                xhSet.remove("extra")
                            }
                        } else if (exVal == null) {
                            xhSet.remove("extra")
                        }
                    }
                }
                stream.remove("browserDialer")
                stream.remove("dialMode")
                if (proto !in listOf("freedom", "blackhole", "dns", "")) {
                    val sockopt = stream.optJSONObject("sockopt") ?: JSONObject().also { stream.put("sockopt", it) }
                    if (!sockopt.has("tcpNoDelay")) sockopt.put("tcpNoDelay", true)
                    if (!sockopt.has("tcpKeepAliveInterval")) sockopt.put("tcpKeepAliveInterval", 15)
                }
            }

            val settings = ob.optJSONObject("settings") ?: continue
            if (settings.has("port")) {
                settings.put("port", jsonOptIntFlexible(settings, "port", 443))
            }
            val vnext = settings.optJSONArray("vnext")
            if (vnext != null) {
                for (vi in 0 until vnext.length()) {
                    val vObj = vnext.optJSONObject(vi) ?: continue
                    vObj.put("port", jsonOptIntFlexible(vObj, "port", 443))
                    val users = vObj.optJSONArray("users") ?: continue
                    for (ui in 0 until users.length()) {
                        val uObj = users.optJSONObject(ui) ?: continue
                        if (proto == "vless") {
                            // Xray v26 accepts "none" OR valid PQ mlkem768x25519plus.* encryption; blank/auto -> "none".
                            uObj.put("encryption", normalizeVlessEncryption(uObj.optString("encryption", "")))
                            val rawFlow = uObj.optString("flow", "").trim()
                            if (uObj.has("flow")) {
                                if (rawFlow.isEmpty() || rawFlow.equals("none", ignoreCase = true) ||
                                    (netName != "tcp" && netName != "raw") || (secName != "tls" && secName != "reality")
                                ) {
                                    uObj.remove("flow")
                                } else {
                                    uObj.put("flow", rawFlow)
                                }
                            }
                        } else if (proto == "vmess") {
                            if (uObj.has("alterId")) {
                                val rawAid = uObj.opt("alterId")
                                if (rawAid is String) {
                                    uObj.put("alterId", rawAid.trim().toIntOrNull() ?: 0)
                                }
                            }
                            if (uObj.optString("security", "").trim().isEmpty()) {
                                uObj.put("security", "auto")
                            }
                        }
                    }
                }
            }
            val servers = settings.optJSONArray("servers")
            if (servers != null) {
                for (si in 0 until servers.length()) {
                    val sObj = servers.optJSONObject(si) ?: continue
                    sObj.put("port", jsonOptIntFlexible(sObj, "port", 443))
                    if (proto == "shadowsocks") {
                        val rawM = sObj.optString("method", "").trim()
                        if (rawM.isNotEmpty()) {
                            sObj.put("method", normalizeShadowsocksMethod(rawM))
                        }
                    }
                }
            }
        }
    }

    private fun parseCustomXrayJson(rawInput: String): Pair<ParsedProxy?, String?> {
        var candidate = rawInput.trim().trimStart('\uFEFF')
        var fallbackRemark = ""
        if (candidate.startsWith("json://", ignoreCase = true)) {
            val afterScheme = candidate.substring("json://".length)
            fallbackRemark = urlDecodePreservePlus(afterScheme.substringAfter("#", ""))
            val payload = afterScheme.substringBefore("#").trim()
            candidate = when {
                payload.startsWith("{") || payload.startsWith("[") -> payload
                urlDecodePreservePlus(payload).trimStart().let { it.startsWith("{") || it.startsWith("[") } ->
                    urlDecodePreservePlus(payload).trim()
                else -> try {
                    decodeBase64Flexible(payload).trim()
                } catch (_: Throwable) {
                    payload
                }
            }
        } else if (!candidate.startsWith("{") && !candidate.startsWith("[") && !candidate.startsWith("```") && !candidate.contains("://")) {
            val decoded = try {
                decodeBase64Flexible(candidate).trim()
            } catch (_: Throwable) {
                ""
            }
            if (decoded.startsWith("{") || decoded.startsWith("[")) {
                candidate = decoded
            } else {
                return Pair(null, "فرمت JSON یا لینک کانفیگ معتبر نیست.")
            }
        }

        val cleaned = sanitizeJsonText(candidate)
        if (!cleaned.startsWith("{") && !cleaned.startsWith("[")) {
            return Pair(null, "فرمت JSON واردشده معتبر نیست.")
        }

        return try {
            var root: JSONObject? = null
            var outerRemark = fallbackRemark

            fun resolveObject(obj: JSONObject, depth: Int): JSONObject? {
                if (depth > 4) return null
                if (outerRemark.isEmpty()) outerRemark = extractRemarkFromJson(obj)
                if (obj.has("outbounds")) return obj
                if (obj.has("protocol") || (obj.optString("type", "").isNotEmpty() && obj.has("server"))) {
                    return JSONObject().put("outbounds", JSONArray().put(obj))
                }
                for (key in listOf("fullConfig", "config", "xray_config_json")) {
                    if (!obj.has(key)) continue
                    val nestedObj = obj.optJSONObject(key)
                    if (nestedObj != null) {
                        val resolved = resolveObject(nestedObj, depth + 1)
                        if (resolved != null) return resolved
                    } else {
                        val nestedStr = sanitizeJsonText(obj.optString(key, ""))
                        if (nestedStr.startsWith("{") || nestedStr.startsWith("[")) {
                            val resolved = if (nestedStr.startsWith("[")) {
                                val arr = JSONArray(nestedStr)
                                val f = arr.optJSONObject(0)
                                if (f != null && (f.has("protocol") || f.has("type")) && !f.has("outbounds")) {
                                    JSONObject().put("outbounds", arr)
                                } else if (f != null) {
                                    resolveObject(f, depth + 1)
                                } else null
                            } else {
                                resolveObject(JSONObject(nestedStr), depth + 1)
                            }
                            if (resolved != null) return resolved
                        }
                    }
                }
                return null
            }

            if (cleaned.startsWith("[")) {
                val arr = JSONArray(cleaned)
                if (arr.length() == 0) return Pair(null, "آرایه JSON خالی است.")
                val firstObj = arr.optJSONObject(0) ?: return Pair(null, "ساختار JSON آرایه نامعتبر است.")
                root = if ((firstObj.has("protocol") || firstObj.has("type")) && !firstObj.has("outbounds")) {
                    JSONObject().put("outbounds", arr)
                } else {
                    resolveObject(firstObj, 0)
                }
            } else {
                root = resolveObject(JSONObject(cleaned), 0)
            }

            if (root == null || !root.has("outbounds")) {
                return Pair(null, "فایل JSON فاقد بخش outbounds یا protocol معتبر Xray است.")
            }
            // Intercept sing-box Snell outbound(s) BEFORE Xray normalization so no Snell fields are dropped or downgraded.
            val rawOutbounds = root.optJSONArray("outbounds")
            if (rawOutbounds != null && rawOutbounds.length() > 0) {
                for (i in 0 until rawOutbounds.length()) {
                    val rawOb = rawOutbounds.optJSONObject(i) ?: continue
                    val obType = rawOb.optString("type", rawOb.optString("protocol", "")).trim().lowercase(Locale.US)
                    if (obType == "snell") {
                        return parseSingBoxSnellOutbound(rawOb, fallbackRemark = outerRemark)
                    }
                }
            }
            normalizeXrayRootJsonForXrayCore(root)
            val outbounds = root.optJSONArray("outbounds")
            if (outbounds == null || outbounds.length() == 0) {
                return Pair(null, "آرایه outbounds در فایل JSON خالی است.")
            }

            var primaryOut: JSONObject? = null
            for (i in 0 until outbounds.length()) {
                val ob = outbounds.optJSONObject(i) ?: continue
                val p = ob.optString("protocol", "").trim().lowercase(Locale.US)
                if (p.isNotEmpty() && p !in listOf("freedom", "blackhole", "dns")) {
                    primaryOut = ob
                    break
                }
            }
            if (primaryOut == null) primaryOut = outbounds.optJSONObject(0)
            if (primaryOut == null) return Pair(null, "خروجی معتبر در outbounds پیدا نشد.")

            val proto = primaryOut.optString("protocol", "xray").trim().ifEmpty { "xray" }.lowercase(Locale.US)
            if (primaryOut.optString("tag", "").trim().isEmpty()) {
                primaryOut.put("tag", "proxy")
            }
            val obTag = primaryOut.optString("tag", "proxy").trim()

            var host = "custom-xray"
            var port = 443
            var parsedId = "json"
            var parsedEnc = "none"
            var parsedFlow = ""
            val settings = primaryOut.optJSONObject("settings")
            if (settings != null) {
                val vnext0 = settings.optJSONArray("vnext")?.optJSONObject(0)
                val srv0 = settings.optJSONArray("servers")?.optJSONObject(0)
                val peer0 = settings.optJSONArray("peers")?.optJSONObject(0)
                when {
                    vnext0 != null -> {
                        host = vnext0.optString("address", host).trim().ifEmpty { host }
                        port = vnext0.optInt("port", port).takeIf { it in 1..65535 } ?: port
                        val u0 = vnext0.optJSONArray("users")?.optJSONObject(0)
                        if (u0 != null) {
                            parsedId = u0.optString("id", "json").trim().ifEmpty { "json" }
                            parsedEnc = if (proto == "vless") {
                                normalizeVlessEncryption(u0.optString("encryption", ""))
                            } else {
                                u0.optString("security", "auto").trim().ifEmpty { "auto" }
                            }
                            parsedFlow = u0.optString("flow", "").trim()
                        }
                    }
                    srv0 != null -> {
                        host = srv0.optString("address", host).trim().ifEmpty { host }
                        port = srv0.optInt("port", port).takeIf { it in 1..65535 } ?: port
                        parsedId = srv0.optString("password", "json").trim().ifEmpty { "json" }
                    }
                    peer0 != null -> {
                        val ep = peer0.optString("endpoint", "").trim()
                        if (ep.contains(":")) {
                            host = ep.substringBeforeLast(":").trim('[', ']')
                            port = ep.substringAfterLast(":").toIntOrNull()?.takeIf { it in 1..65535 } ?: 51820
                        }
                    }
                    settings.optString("address", "").isNotBlank() -> {
                        host = settings.optString("address", host).trim()
                        port = settings.optInt("port", port).takeIf { it in 1..65535 } ?: port
                    }
                }
            }

            val stream = primaryOut.optJSONObject("streamSettings")
            val net = stream?.optString("network", "tcp")?.trim()?.ifEmpty { "tcp" } ?: "tcp"
            val sec = stream?.optString("security", "none")?.trim()?.ifEmpty { "none" } ?: "none"
            val tlsObj = stream?.optJSONObject("tlsSettings")
            val realObj = stream?.optJSONObject("realitySettings")
            val wsObj = stream?.optJSONObject("wsSettings")
            val xhObj = stream?.optJSONObject("xhttpSettings")
            val huObj = stream?.optJSONObject("httpupgradeSettings")
            val sni = tlsObj?.optString("serverName", "")?.trim()?.ifEmpty { null }
                ?: realObj?.optString("serverName", "")?.trim()?.ifEmpty { null }
                ?: ""
            val wsHost = xhObj?.optString("host", "")?.trim()?.ifEmpty { null }
                ?: huObj?.optString("host", "")?.trim()?.ifEmpty { null }
                ?: wsObj?.optJSONObject("headers")?.optString("Host", "")?.trim()
                ?: ""
            val path = xhObj?.optString("path", "")?.trim()?.ifEmpty { null }
                ?: huObj?.optString("path", "")?.trim()?.ifEmpty { null }
                ?: wsObj?.optString("path", "")?.trim()?.ifEmpty { null }
                ?: "/"
            val mode = xhObj?.optString("mode", "")?.trim() ?: ""
            val extra = xhObj?.opt("extra")?.let { ex -> if (ex is JSONObject) ex.toString() else ex.toString() } ?: ""
            val finalMask = stream?.optJSONObject("finalmask")?.toString() ?: ""
            val alpn = tlsObj?.optJSONArray("alpn")?.let { arr ->
                (0 until arr.length()).mapNotNull { idx -> arr.optString(idx, "").trim().ifEmpty { null } }.joinToString(",")
            } ?: ""
            val fp = tlsObj?.optString("fingerprint", "")?.trim()?.ifEmpty { null }
                ?: realObj?.optString("fingerprint", "")?.trim()
                ?: ""
            val pcs = tlsObj?.optString("pinnedPeerCertSha256", "")?.trim() ?: ""
            val vcn = tlsObj?.optString("verifyPeerCertByName", "")?.trim() ?: ""
            val ech = tlsObj?.optString("echConfigList", "")?.trim() ?: ""
            val echFq = tlsObj?.optString("echForceQuery", "")?.trim() ?: ""
            val curve = tlsObj?.optJSONArray("curvePreferences")?.let { arr ->
                (0 until arr.length()).mapNotNull { idx -> arr.optString(idx, "").trim().ifEmpty { null } }.joinToString(",")
            } ?: ""
            val pbk = realObj?.optString("publicKey", "")?.trim() ?: ""
            val sid = realObj?.optString("shortId", "")?.trim() ?: ""
            val spx = realObj?.optString("spiderX", "")?.trim() ?: ""
            val pqv = realObj?.optString("mldsa65Verify", "")?.trim() ?: ""
            val targetStrategy = root.optJSONObject("routing")?.optString("domainStrategy", "AsIs")?.trim()?.ifEmpty { "AsIs" } ?: "AsIs"

            root.optJSONObject("log")?.let { logObj ->
                logObj.remove("access")
                logObj.remove("error")
                if (logObj.optString("loglevel", "").isEmpty()) {
                    logObj.put("loglevel", "error")
                }
            }

            val displayTag = outerRemark.ifEmpty {
                extractRemarkFromJson(root).ifEmpty {
                    extractRemarkFromJson(primaryOut).ifEmpty {
                        if (obTag.isNotEmpty() && obTag != "proxy") obTag
                        else if (host != "custom-xray") "Xray-${proto.uppercase(Locale.US)} ($host)"
                        else "Xray-JSON ($proto)"
                    }
                }
            }

            Pair(
                ParsedProxy(
                    scheme = proto,
                    tag = displayTag,
                    host = host,
                    port = port,
                    idOrPassword = parsedId,
                    sni = sni,
                    network = net,
                    security = sec,
                    path = path,
                    wsHost = wsHost,
                    fp = fp,
                    alpn = alpn,
                    flow = parsedFlow,
                    pbk = pbk,
                    sid = sid,
                    spx = spx,
                    extra = extra,
                    ech = ech,
                    mode = mode,
                    rawXrayJson = root.toString(),
                    encryption = parsedEnc,
                    finalMask = finalMask,
                    targetStrategy = targetStrategy,
                    pcs = pcs,
                    vcn = vcn,
                    curve = curve,
                    echForceQuery = echFq,
                    pqv = pqv
                ),
                null
            )
        } catch (_: Throwable) {
            Pair(null, "فرمت JSON واردشده معتبر نیست.")
        }
    }

    private fun inflateZlibBytes(src: ByteArray): ByteArray {
        val tryOffsets = if (src.size > 4) listOf(4, 0) else listOf(0)
        var lastErr: Throwable? = null
        for (off in tryOffsets) {
            for (nowrap in listOf(false, true)) {
                val inflater = Inflater(nowrap)
                try {
                    inflater.setInput(src, off, src.size - off)
                    val baos = ByteArrayOutputStream()
                    val buf = ByteArray(4096)
                    var total = 0
                    while (!inflater.finished() && total < 4 * 1024 * 1024) {
                        val n = inflater.inflate(buf)
                        if (n <= 0) {
                            if (inflater.needsInput()) break
                            if (inflater.needsDictionary()) break
                        } else {
                            baos.write(buf, 0, n)
                            total += n
                        }
                    }
                    val out = baos.toByteArray()
                    if (out.isNotEmpty()) return out
                } catch (t: Throwable) {
                    lastErr = t
                } finally {
                    inflater.end()
                }
            }
        }
        throw lastErr ?: IllegalArgumentException("Unable to inflate vpn:// payload")
    }

    private fun splitEndpointHostPort(rawEp: String, defaultPort: Int = 51820): Pair<String, Int> {
        val clean = rawEp.trim()
        if (clean.isEmpty()) return Pair("", defaultPort)
        if (clean.startsWith("[")) {
            val endBr = clean.indexOf(']')
            if (endBr > 0) {
                val innerRaw = clean.substring(1, endBr).trim()
                val innerNoPath = innerRaw.substringBefore('/').trim()
                val rest = clean.substring(endBr + 1).trim().substringBefore('/').trim()
                val outerPort = if (rest.startsWith(":")) rest.substring(1).trim().toIntOrNull()?.takeIf { it in 1..65535 } else null
                // Handle malformed bracketed host:port/ links like [example.xyz:51821/]:51820
                val innerFirstColon = innerNoPath.indexOf(':')
                val innerLastColon = innerNoPath.lastIndexOf(':')
                if (innerLastColon > 0 && innerFirstColon == innerLastColon) {
                    val innerHost = innerNoPath.substring(0, innerLastColon).trim()
                    val innerPort = innerNoPath.substring(innerLastColon + 1).trim().toIntOrNull()?.takeIf { it in 1..65535 }
                    if (innerHost.isNotEmpty()) {
                        return Pair(innerHost, innerPort ?: outerPort ?: defaultPort)
                    }
                }
                return Pair(innerNoPath, (outerPort ?: defaultPort).coerceIn(1, 65535))
            }
        }
        val noPath = clean.substringBefore('/').trim()
        val firstColon = noPath.indexOf(':')
        val lastColon = noPath.lastIndexOf(':')
        if (lastColon > 0 && firstColon == lastColon) {
            val h = noPath.substring(0, lastColon).trim()
            val p = noPath.substring(lastColon + 1).trim().toIntOrNull()
            if (p != null && p in 1..65535) {
                return Pair(h, p)
            }
        }
        return Pair(noPath.trim('[', ']'), defaultPort)
    }

    fun parseWireguardOrAmneziaIni(rawIni: String, tagHint: String = ""): Pair<ParsedProxy?, String?> {
        val clean = rawIni.trim().trimStart('\uFEFF')
        var section = ""
        val iface = mutableMapOf<String, String>()
        val peer = mutableMapOf<String, String>()
        var inlineTag = tagHint.trim()

        for (rawLine in clean.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty()) continue
            if (line.startsWith("#") || line.startsWith(";")) {
                val cBody = line.substring(1).trim()
                if (inlineTag.isEmpty() && cBody.isNotEmpty() && !cBody.contains("=")) {
                    inlineTag = cBody
                }
                continue
            }
            if (line.startsWith("[") && line.endsWith("]")) {
                section = line.substring(1, line.length - 1).trim().lowercase(Locale.US)
                continue
            }
            val eq = line.indexOf('=')
            if (eq <= 0) continue
            val k = line.substring(0, eq).trim().lowercase(Locale.US)
            val rawV = line.substring(eq + 1).trim()
            val v = if (k in setOf("i1", "i2", "i3", "i4", "i5", "privatekey", "publickey", "presharedkey")) {
                rawV
            } else {
                rawV.replace(Regex("""\s+[#;].*$"""), "").trim()
            }
            if (section == "interface") iface[k] = v
            else if (section == "peer") peer[k] = v
        }

        val privKey = (iface["privatekey"] ?: "").trim()
        val peerPub = (peer["publickey"] ?: "").trim()
        val (host, port) = splitEndpointHostPort(peer["endpoint"] ?: "", 51820)
        if (privKey.isEmpty() || peerPub.isEmpty() || host.isEmpty()) {
            return Pair(null, "فایل WireGuard / AmneziaWG فاقد PrivateKey، PublicKey یا Endpoint معتبر است.")
        }

        val jc = iface["jc"]?.toIntOrNull() ?: 0
        val jmin = iface["jmin"]?.toIntOrNull() ?: 0
        val jmax = iface["jmax"]?.toIntOrNull() ?: 0
        val s1 = iface["s1"]?.toIntOrNull() ?: 0
        val s2 = iface["s2"]?.toIntOrNull() ?: 0
        val h1Raw = iface["h1"]?.trim().orEmpty()
        val h2Raw = iface["h2"]?.trim().orEmpty()
        val h3Raw = iface["h3"]?.trim().orEmpty()
        val h4Raw = iface["h4"]?.trim().orEmpty()
        val h1 = h1Raw.substringBefore("-").trim().toLongOrNull() ?: 1L
        val h2 = h2Raw.substringBefore("-").trim().toLongOrNull() ?: 2L
        val h3 = h3Raw.substringBefore("-").trim().toLongOrNull() ?: 3L
        val h4 = h4Raw.substringBefore("-").trim().toLongOrNull() ?: 4L
        val i1 = iface["i1"]?.trim().orEmpty()
        val i2 = iface["i2"]?.trim().orEmpty()
        val i3 = iface["i3"]?.trim().orEmpty()
        val i4 = iface["i4"]?.trim().orEmpty()
        val i5 = iface["i5"]?.trim().orEmpty()
        val isAmnezia = jc > 0 || s1 > 0 || s2 > 0 ||
            iface.containsKey("h1") || iface.containsKey("h2") ||
            i1.isNotEmpty() || i2.isNotEmpty() || i3.isNotEmpty() || i4.isNotEmpty() || i5.isNotEmpty()

        val mtu = (iface["mtu"]?.toIntOrNull() ?: if (isAmnezia) 1376 else 1280).coerceIn(576, 1500)
        val localIp = (iface["address"] ?: "10.8.0.2/32").trim()
        val wgDns = (iface["dns"] ?: "1.1.1.1,8.8.8.8").trim()
        val psk = (peer["presharedkey"] ?: iface["presharedkey"] ?: "").trim()

        return Pair(
            ParsedProxy(
                scheme = if (isAmnezia) "amneziawg" else "wireguard",
                tag = inlineTag.ifEmpty { if (isAmnezia) "AmneziaWG-$host" else "WireGuard-$host" },
                host = host,
                port = port,
                idOrPassword = privKey,
                sni = "",
                network = "udp",
                security = if (isAmnezia) "amneziawg" else "wireguard",
                path = "/",
                mtu = mtu,
                localIp = localIp,
                peerPublicKey = peerPub,
                presharedKey = psk,
                wgDns = wgDns,
                awgJc = jc,
                awgJmin = jmin,
                awgJmax = jmax,
                awgS1 = s1,
                awgS2 = s2,
                awgH1 = h1,
                awgH2 = h2,
                awgH3 = h3,
                awgH4 = h4,
                awgI1 = i1,
                awgI2 = i2,
                awgI3 = i3,
                awgI4 = i4,
                awgI5 = i5,
                rawConfigText = clean,
                awgH1Range = h1Raw,
                awgH2Range = h2Raw,
                awgH3Range = h3Raw,
                awgH4Range = h4Raw
            ),
            null
        )
    }

    private fun parseAmneziaVpnUri(rawUri: String): Pair<ParsedProxy?, String?> {
        val after = rawUri.substring("vpn://".length)
        val tagHint = urlDecodePreservePlus(after.substringAfter("#", ""))
        val payload = after.substringBefore("#").trim()
        if (payload.isEmpty()) {
            return Pair(null, "لینک vpn:// (AmneziaVPN) خالی است.")
        }
        return try {
            val rawBytes = safeDecodeB64Bytes(payload)
            val jsonStr = try {
                String(inflateZlibBytes(rawBytes), Charsets.UTF_8).trim()
            } catch (_: Throwable) {
                String(rawBytes, Charsets.UTF_8).trim()
            }
            if (!jsonStr.startsWith("{")) {
                return Pair(null, "محتوای باینری لینک vpn:// (AmneziaVPN) قابل رمزگشایی نیست.")
            }
            val rootObj = JSONObject(jsonStr)
            val desc = rootObj.optString("description", "").trim()
            val defaultTag = tagHint.ifEmpty { desc }.ifEmpty { "AmneziaVPN" }
            val containers = rootObj.optJSONArray("containers")
            val defName = rootObj.optString("defaultContainer", "").trim()
            var pickedObj: JSONObject? = null
            if (containers != null) {
                for (i in 0 until containers.length()) {
                    val c = containers.optJSONObject(i) ?: continue
                    if (defName.isNotEmpty() && c.optString("container") == defName) {
                        pickedObj = c
                        break
                    }
                    if (pickedObj == null && (c.has("awg") || c.has("wireguard") || c.has("xray"))) {
                        pickedObj = c
                    }
                }
            }
            val wgOrAwgObj = pickedObj?.optJSONObject("awg") ?: pickedObj?.optJSONObject("wireguard")
            if (wgOrAwgObj != null) {
                val lastCfg = wgOrAwgObj.optString("last_config", "").trim()
                val iniText = if (lastCfg.startsWith("{")) {
                    JSONObject(lastCfg).optString("config", "")
                } else {
                    lastCfg
                }
                if (iniText.contains("[Interface]", ignoreCase = true)) {
                    val (parsedIni, errIni) = parseWireguardOrAmneziaIni(iniText, defaultTag)
                    if (parsedIni != null) {
                        return Pair(parsedIni.copy(rawConfigText = rawUri), null)
                    }
                    return Pair(null, errIni)
                }
            }
            val xrayObj = pickedObj?.optJSONObject("xray")
            val xrayCfg = xrayObj?.optString("last_config", "")?.trim().orEmpty()
            if (xrayCfg.startsWith("{")) {
                return parseCustomXrayJson(xrayCfg)
            }
            Pair(null, "پروتکل پشتیبانی‌شده در بسته Amnezia vpn:// پیدا نشد.")
        } catch (t: Throwable) {
            Pair(null, "ساختار لینک vpn:// (AmneziaVPN) نامعتبر است: ${t.message ?: ""}")
        }
    }

    fun parseProxyUri(rawUri: String): Pair<ParsedProxy?, String?> {
        val trimmed = rawUri.trim().trimStart('\uFEFF')
        if (trimmed.isEmpty()) {
            return Pair(null, "لطفاً یک لینک VLESS، VMess، Trojan، Shadowsocks، AnyTLS، Snell، WireGuard، AmneziaVPN، SOCKS/HTTP یا JSON وارد کنید.")
        }

        val lowerTrim = trimmed.lowercase(Locale.US)
        if (lowerTrim.startsWith("vpn://")) {
            return parseAmneziaVpnUri(trimmed)
        }
        if ((trimmed.contains("[Interface]", ignoreCase = true) && trimmed.contains("[Peer]", ignoreCase = true)) ||
            (Regex("(?im)^\\s*PrivateKey\\s*=").containsMatchIn(trimmed) && Regex("(?im)^\\s*Endpoint\\s*=").containsMatchIn(trimmed))
        ) {
            return parseWireguardOrAmneziaIni(trimmed)
        }

        if (trimmed.startsWith("{") || trimmed.startsWith("[") || trimmed.startsWith("```") || trimmed.startsWith("json://", ignoreCase = true) || !trimmed.contains("://")) {
            val jsonTry = parseCustomXrayJson(trimmed)
            if (jsonTry.first != null) return jsonTry
            if (trimmed.startsWith("{") || trimmed.startsWith("[") || trimmed.startsWith("```") || trimmed.startsWith("json://", ignoreCase = true)) {
                return jsonTry
            }
        }

        if (lowerTrim.startsWith("vmess://")) {
            val b64 = trimmed.substring("vmess://".length).substringBefore("#").trim()
            if (b64.isEmpty()) return Pair(null, "ساختار لینک VMess ناقص است.")
            return try {
                val jsonStr = decodeBase64Flexible(b64)
                val obj = JSONObject(jsonStr)
                val host = obj.optString("add", "").trim().trim('[', ']')
                val port = obj.optString("port", "443").toIntOrNull() ?: obj.optInt("port", 443)
                val id = obj.optString("id", "").trim()
                if (host.isEmpty() || id.isEmpty() || port !in 1..65535) {
                    return Pair(null, "فیلدهای آدرس، پورت یا UUID در لینک VMess نامعتبر است.")
                }
                val tlsRaw = obj.optString("tls", "").trim()
                val netRaw = obj.optString("net", "tcp").trim().ifEmpty { "tcp" }
                val wsHost = obj.optString("host", "").trim()
                val sni = obj.optString("sni", "").trim().ifEmpty { wsHost.ifEmpty { host } }
                val allowInsec = obj.optString("allowInsecure", "") == "1" ||
                    obj.optBoolean("allowInsecure", false) ||
                    obj.optInt("allowInsecure", 0) == 1
                val encScy = obj.optString("scy", "")
                    .ifEmpty { obj.optString("security", "") }
                    .ifEmpty { obj.optString("encryption", "") }
                    .ifEmpty { "auto" }
                val vmessService = obj.optString("serviceName", obj.optString("service_name", "")).trim()
                val vmessAuth = obj.optString("authority", "").trim()
                val vmessMode = obj.optString("mode", "").trim()
                val vmessExtra = obj.optString("extra", "").trim()
                val vmessEch = obj.optString("ech", obj.optString("echConfigList", "")).trim()
                Pair(
                    ParsedProxy(
                        scheme = "vmess",
                        tag = obj.optString("ps", "").ifBlank { "VMess-$host" },
                        host = host,
                        port = port,
                        idOrPassword = id,
                        sni = sni,
                        network = netRaw,
                        security = if (tlsRaw.equals("tls", ignoreCase = true)) "tls" else "none",
                        path = obj.optString("path", "/").ifEmpty { "/" },
                        wsHost = wsHost,
                        fp = obj.optString("fp", "").trim(),
                        alpn = obj.optString("alpn", "").trim(),
                        serviceName = vmessService,
                        authority = vmessAuth,
                        extra = vmessExtra,
                        ech = vmessEch,
                        mode = vmessMode,
                        headerType = obj.optString("type", "").trim(),
                        allowInsecure = allowInsec,
                        aid = obj.optString("aid", "0").toIntOrNull() ?: obj.optInt("aid", 0),
                        method = encScy,
                        encryption = encScy
                    ),
                    null
                )
            } catch (_: Throwable) {
                Pair(null, "کدگذاری Base64 یا JSON لینک VMess قابل خواندن نیست.")
            }
        }

        if (lowerTrim.startsWith("ss://")) {
            return parseShadowsocksUri(trimmed)
        }

        val socksMatch = Regex("^(socks5h?|socks4a?|socks)://", RegexOption.IGNORE_CASE).find(trimmed)
        if (socksMatch != null) {
            val sockVer = socksMatch.groupValues[1].lowercase(Locale.US)
            val afterScheme = trimmed.substring(socksMatch.value.length)
            val fragPart = urlDecodePreservePlus(afterScheme.substringAfter("#", ""))
            var body = afterScheme.substringBefore("#").trim()
            val queryStr = body.substringAfter("?", "")
            body = body.substringBefore("?").trim()
            val qp = parseRawQueryMap(queryStr)
            var tag = fragPart.ifEmpty { qp["remarks"] ?: qp["remark"] ?: qp["name"] ?: "" }

            if (!body.contains(":") && !body.contains("@")) {
                val decodedBody = safeTryB64Utf8(body)
                if (decodedBody.contains(":") || decodedBody.contains("@")) {
                    body = decodedBody
                }
            }

            var userPart = ""
            var passPart = ""
            val hostPortPart: String
            val atIdx = body.lastIndexOf('@')
            if (atIdx >= 0) {
                var authRaw = urlDecodePreservePlus(body.substring(0, atIdx))
                hostPortPart = body.substring(atIdx + 1)
                if (!authRaw.contains(":") && authRaw.length >= 4 && !authRaw.equals("null", true) && !authRaw.equals("none", true)) {
                    val decodedAuth = safeTryB64Utf8(authRaw)
                    if (decodedAuth.contains(":")) authRaw = decodedAuth
                }
                if (authRaw.contains(":")) {
                    userPart = authRaw.substringBefore(":")
                    passPart = authRaw.substringAfter(":")
                } else {
                    userPart = authRaw
                }
            } else {
                hostPortPart = body
            }
            if (userPart.isEmpty() && (!qp["user"].isNullOrEmpty() || !qp["username"].isNullOrEmpty())) {
                userPart = qp["user"] ?: qp["username"] ?: ""
                passPart = qp["pass"] ?: qp["password"] ?: passPart
            }
            val (host, port) = splitEndpointHostPort(hostPortPart, 1080)
            if (host.isEmpty() || port !in 1..65535) {
                return Pair(null, "آدرس سرور یا شماره پورت در لینک SOCKS نامعتبر است.")
            }
            if (tag.isEmpty()) tag = "SOCKS-$host"
            val useTls = (qp["security"] ?: "").equals("tls", ignoreCase = true)
            return Pair(
                ParsedProxy(
                    scheme = "socks",
                    tag = tag,
                    host = host,
                    port = port,
                    idOrPassword = passPart,
                    sni = qp["sni"] ?: host,
                    network = "tcp",
                    security = if (useTls) "tls" else "none",
                    path = "/",
                    method = userPart.ifEmpty { null },
                    targetStrategy = "AsIs",
                    socksVersion = sockVer
                ),
                null
            )
        }

        val scheme = when {
            lowerTrim.startsWith("vless://") -> "vless"
            lowerTrim.startsWith("trojan://") -> "trojan"
            lowerTrim.startsWith("anytls://") -> "anytls"
            lowerTrim.startsWith("snell://") -> "snell"
            lowerTrim.startsWith("amneziawg://") || lowerTrim.startsWith("awg://") -> "amneziawg"
            lowerTrim.startsWith("wireguard://") || lowerTrim.startsWith("wg://") -> "wireguard"
            lowerTrim.startsWith("https://") || lowerTrim.startsWith("http://") -> "http"
            else -> return Pair(
                null,
                "فرمت لینک باید با vless:// ،vmess:// ،trojan:// ،ss:// ،anytls:// ،snell:// ،wireguard:// ،amneziawg:// ،vpn:// ،socks:// ،http:// یا {JSON} شروع شود."
            )
        }

        if (scheme == "wireguard" || scheme == "amneziawg") {
            return try {
                val rawAfterScheme = trimmed.substringAfter("://")
                val hashIdx = rawAfterScheme.indexOf('#')
                val beforeHash = if (hashIdx >= 0) rawAfterScheme.substring(0, hashIdx) else rawAfterScheme
                val rawFrag = if (hashIdx >= 0) rawAfterScheme.substring(hashIdx + 1) else ""
                val qIdx = beforeHash.indexOf('?')
                val hostAndAuth = if (qIdx >= 0) beforeHash.substring(0, qIdx) else beforeHash
                val rawQuery = if (qIdx >= 0) beforeHash.substring(qIdx + 1) else ""
                val atIdx = hostAndAuth.lastIndexOf('@')
                val rawUserInfo = if (atIdx >= 0) urlDecodePreservePlus(hostAndAuth.substring(0, atIdx)) else ""
                val hostPortPart = if (atIdx >= 0) hostAndAuth.substring(atIdx + 1) else hostAndAuth
                val (host, port) = splitEndpointHostPort(hostPortPart, 51820)
                if (host.isEmpty() || port !in 1..65535) {
                    return Pair(null, "آدرس سرور یا شماره پورت در لینک WireGuard/AmneziaWG نامعتبر است.")
                }
                val qp = parseRawQueryMap(rawQuery)
                val tag = urlDecodePreservePlus(rawFrag).ifEmpty { "${scheme.uppercase(Locale.US)}-$host" }
                val privKey = rawUserInfo.ifEmpty {
                    qp["privatekey"] ?: qp["privateKey"] ?: qp["private_key"] ?: qp["secretKey"] ?: qp["secretkey"] ?: ""
                }
                val peerPub = qp["publickey"] ?: qp["publicKey"] ?: qp["peerPublicKey"] ?: qp["peer_public_key"] ?: qp["peer"] ?: ""
                if (privKey.isEmpty() || peerPub.isEmpty()) {
                    return Pair(null, "کلید خصوصی یا کلید عمومی (publickey) در لینک WireGuard/AmneziaWG پیدا نشد.")
                }
                val jc = qp["jc"]?.toIntOrNull() ?: 0
                val jmin = qp["jmin"]?.toIntOrNull() ?: 0
                val jmax = qp["jmax"]?.toIntOrNull() ?: 0
                val s1 = qp["s1"]?.toIntOrNull() ?: 0
                val s2 = qp["s2"]?.toIntOrNull() ?: 0
                val h1Raw = qp["h1"]?.trim().orEmpty()
                val h2Raw = qp["h2"]?.trim().orEmpty()
                val h3Raw = qp["h3"]?.trim().orEmpty()
                val h4Raw = qp["h4"]?.trim().orEmpty()
                val h1 = h1Raw.substringBefore("-").trim().toLongOrNull() ?: 1L
                val h2 = h2Raw.substringBefore("-").trim().toLongOrNull() ?: 2L
                val h3 = h3Raw.substringBefore("-").trim().toLongOrNull() ?: 3L
                val h4 = h4Raw.substringBefore("-").trim().toLongOrNull() ?: 4L
                val i1 = qp["i1"] ?: ""
                val i2 = qp["i2"] ?: ""
                val i3 = qp["i3"] ?: ""
                val i4 = qp["i4"] ?: ""
                val i5 = qp["i5"] ?: ""
                val isAmz = scheme == "amneziawg" || jc > 0 || s1 > 0 || s2 > 0 ||
                    qp.containsKey("h1") || i1.isNotEmpty() || i2.isNotEmpty()
                val effScheme = if (isAmz) "amneziawg" else "wireguard"
                val mtu = (qp["mtu"]?.toIntOrNull() ?: if (isAmz) 1376 else 1280).coerceIn(576, 1500)
                val reserved = qp["reserved"] ?: ""
                val localIp = qp["address"] ?: qp["ip"] ?: "172.16.0.2/32"
                val wgDns = qp["dns"] ?: "1.1.1.1,8.8.8.8"
                val psk = qp["presharedkey"] ?: qp["psk"] ?: ""
                Pair(
                    ParsedProxy(
                        scheme = effScheme,
                        tag = tag,
                        host = host,
                        port = port,
                        idOrPassword = privKey,
                        sni = "",
                        network = "udp",
                        security = effScheme,
                        path = "/",
                        mtu = mtu,
                        reserved = reserved,
                        localIp = localIp,
                        peerPublicKey = peerPub,
                        presharedKey = psk,
                        wgDns = wgDns,
                        awgJc = jc,
                        awgJmin = jmin,
                        awgJmax = jmax,
                        awgS1 = s1,
                        awgS2 = s2,
                        awgH1 = h1,
                        awgH2 = h2,
                        awgH3 = h3,
                        awgH4 = h4,
                        awgI1 = i1,
                        awgI2 = i2,
                        awgI3 = i3,
                        awgI4 = i4,
                        awgI5 = i5,
                        rawConfigText = trimmed,
                        awgH1Range = h1Raw,
                        awgH2Range = h2Raw,
                        awgH3Range = h3Raw,
                        awgH4Range = h4Raw
                    ),
                    null
                )
            } catch (_: Throwable) {
                Pair(null, "لینک WireGuard/AmneziaWG قابل تجزیه نیست؛ فرمت آن را بررسی کنید.")
            }
        }

        return try {
            val uri = Uri.parse(trimmed)
            val host = (uri.host ?: "").trim('[', ']')
            val defaultPort = when (scheme) {
                "http" -> if (lowerTrim.startsWith("https://")) 443 else 8080
                else -> 443
            }
            val port = if (uri.port > 0) uri.port else defaultPort
            val rawUserInfo = urlDecodePreservePlus(uri.userInfo)
            if (host.isEmpty() || port !in 1..65535) {
                return Pair(null, "آدرس سرور یا شماره پورت در لینک نامعتبر است.")
            }

            // Parse raw encodedQuery manually so base64 '+' characters in pbk/sid/path/publickey are NEVER corrupted!
            val qp = parseRawQueryMap(uri.encodedQuery)
            val tag = urlDecodePreservePlus(uri.encodedFragment).ifEmpty { "${scheme.uppercase(Locale.US)}-$host" }

            if (scheme == "http") {
                val userPart = if (rawUserInfo.contains(":")) rawUserInfo.substringBefore(":") else rawUserInfo
                val passPart = if (rawUserInfo.contains(":")) rawUserInfo.substringAfter(":") else ""
                val useTls = lowerTrim.startsWith("https://") || (qp["security"] ?: "").equals("tls", ignoreCase = true)
                return Pair(
                    ParsedProxy(
                        scheme = scheme,
                        tag = tag,
                        host = host,
                        port = port,
                        idOrPassword = passPart,
                        sni = qp["sni"] ?: host,
                        network = "tcp",
                        security = if (useTls) "tls" else "none",
                        path = "/",
                        method = userPart.ifEmpty { null }
                    ),
                    null
                )
            }

            if (scheme == "anytls") {
                if (rawUserInfo.isEmpty()) {
                    return Pair(null, "رمز عبور (password) در لینک AnyTLS پیدا نشد.")
                }
                val sni = (qp["sni"] ?: qp["peer"] ?: "").trim().ifEmpty { host }
                val alpn = (qp["alpn"] ?: "").trim()
                val allowInsecureRaw = (qp["allowInsecure"] ?: qp["insecure"] ?: "0").lowercase(Locale.US)
                val allowInsecure = allowInsecureRaw in listOf("1", "true", "yes")
                return Pair(
                    ParsedProxy(
                        scheme = "anytls",
                        tag = tag.ifEmpty { "AnyTLS-$host" },
                        host = host,
                        port = port,
                        idOrPassword = rawUserInfo,
                        sni = sni,
                        network = "tcp",
                        security = "tls",
                        path = "/",
                        alpn = alpn,
                        allowInsecure = allowInsecure,
                        rawConfigText = trimmed
                    ),
                    null
                )
            }

            if (scheme == "snell") {
                if (rawUserInfo.isEmpty()) {
                    return Pair(null, "کلید PSK در لینک Snell پیدا نشد.")
                }
                val verParam = (qp["version"] ?: qp["v"])?.trim()
                val ver = if (verParam.isNullOrEmpty()) {
                    4
                } else {
                    val parsedVer = verParam.toIntOrNull()
                    if (parsedVer == null || parsedVer !in 1..5) {
                        return Pair(null, "نسخه Snell نامعتبر یا پشتیبانی‌نشده است ($verParam). فقط نسخه‌های ۱ تا ۵ پشتیبانی می‌شوند.")
                    }
                    parsedVer
                }
                val rawObfs = (qp["obfs"] ?: qp["obfs-mode"] ?: qp["obfs_mode"] ?: "").trim().lowercase(Locale.US)
                val obfsNorm = when (rawObfs) {
                    "", "none", "off" -> ""
                    "http", "tls" -> rawObfs
                    else -> return Pair(null, "حالت مبهم‌سازی (obfs) نامعتبر یا پشتیبانی‌نشده در Snell: $rawObfs")
                }
                val obfsHost = (qp["obfs-host"] ?: qp["obfs_host"] ?: qp["obfshost"] ?: qp["host"] ?: "").trim()
                val obfsUri = (qp["obfs-uri"] ?: qp["obfs_uri"] ?: "").trim()
                val userKey = (qp["userkey"] ?: qp["user-key"] ?: qp["user_key"] ?: qp["client_id"] ?: "").trim()
                if (userKey.toByteArray(Charsets.UTF_8).size > 255) {
                    return Pair(null, "طول user_key در Snell نباید بیشتر از ۲۵۵ بایت باشد.")
                }
                val draft = ParsedProxy(
                    scheme = "snell",
                    tag = tag.ifEmpty { "Snell-v$ver-$host" },
                    host = host,
                    port = port,
                    idOrPassword = rawUserInfo,
                    sni = obfsHost.ifEmpty { host },
                    network = "tcp",
                    security = if (obfsNorm.isNotEmpty()) obfsNorm else "none",
                    path = obfsUri.ifEmpty { "/" },
                    wsHost = obfsHost,
                    snellVersion = ver,
                    snellObfs = obfsNorm,
                    snellObfsHost = obfsHost,
                    snellObfsUri = obfsUri,
                    snellUserKey = userKey
                )
                return Pair(draft.copy(rawConfigText = buildProxyUriFromParsed(draft)), null)
            }

            if (rawUserInfo.isEmpty()) {
                return Pair(null, "شناسه کاربری (UUID/Password) در لینک پیدا نشد.")
            }

            val wsHost = qp["host"] ?: ""
            val sni = (qp["sni"] ?: qp["server_name"] ?: "").ifEmpty { wsHost }.ifEmpty { host }
            val pbk = normalizeRealityPublicKey(qp["pbk"] ?: qp["publicKey"] ?: qp["public_key"] ?: "")
            var sec = (qp["security"] ?: "").lowercase(Locale.US)
            if (sec.isEmpty()) {
                // Standard V2RayNG/Trojan URIs omit security=tls because TLS is implicit in Trojan
                sec = when {
                    pbk.isNotEmpty() -> "reality"
                    scheme == "trojan" -> "tls"
                    else -> "none"
                }
            }
            val net = (qp["type"] ?: qp["net"] ?: "tcp").lowercase(Locale.US)
            val path = (qp["path"] ?: "").ifEmpty { "/" }
            val serviceName = qp["serviceName"] ?: qp["service_name"] ?: ""
            val authority = qp["authority"] ?: ""
            val extra = qp["extra"] ?: ""
            val seed = qp["seed"] ?: ""
            val ech = qp["ech"] ?: qp["echConfigList"] ?: ""
            val echForceQuery = (qp["echForceQuery"] ?: "").trim()
            val mode = qp["mode"] ?: ""
            val flowRaw = (qp["flow"] ?: "").trim()
            val flow = if (flowRaw.equals("none", ignoreCase = true)) "" else flowRaw
            val fp = qp["fp"] ?: ""
            val alpn = qp["alpn"] ?: ""
            val sid = normalizeRealityShortId(qp["sid"] ?: qp["short_id"] ?: "")
            val spx = qp["spx"] ?: ""
            val pcs = (qp["pcs"] ?: qp["pinnedPeerCertSha256"] ?: "").trim()
            val vcn = (qp["vcn"] ?: qp["verifyPeerCertByName"] ?: "").trim()
            val curve = (qp["curve"] ?: qp["curvePreferences"] ?: "").trim()
            val pqv = (qp["pqv"] ?: qp["mldsa65Verify"] ?: "").trim()
            val rawFm = (qp["finalmask"] ?: qp["finalMask"] ?: qp["fm"] ?: "").trim()
            val finalMask = if (rawFm.equals("default", ignoreCase = true) || rawFm.equals("none", ignoreCase = true)) "" else rawFm
            val dialMode = (qp["dialMode"] ?: qp["dialmode"] ?: "").trim()
            val browserDialer = (qp["browserDialer"] ?: qp["browserdialer"] ?: "0").lowercase(Locale.US) in listOf("1", "true", "yes")
            val targetStrategy = (qp["targetStrategy"] ?: qp["domainStrategy"] ?: "AsIs").trim().ifEmpty { "AsIs" }
            val headerType = qp["headerType"] ?: ""
            val rawEnc = (qp["encryption"] ?: qp["Encryption"] ?: "").trim()
            val enc = if (scheme == "vless") normalizeVlessEncryption(rawEnc) else rawEnc.ifEmpty { "none" }
            val allowInsecureRaw = (qp["allowInsecure"] ?: qp["insecure"] ?: "0").lowercase(Locale.US)
            val allowInsecure = allowInsecureRaw in listOf("1", "true", "yes")

            Pair(
                ParsedProxy(
                    scheme = scheme,
                    tag = tag,
                    host = host,
                    port = port,
                    idOrPassword = rawUserInfo,
                    sni = sni,
                    network = net,
                    security = sec,
                    path = path,
                    wsHost = wsHost,
                    fp = fp,
                    alpn = alpn,
                    flow = flow,
                    pbk = pbk,
                    sid = sid,
                    spx = spx,
                    serviceName = serviceName,
                    authority = authority,
                    extra = extra,
                    seed = seed,
                    ech = ech,
                    mode = mode,
                    headerType = headerType,
                    allowInsecure = allowInsecure,
                    method = enc,
                    encryption = enc,
                    finalMask = finalMask,
                    dialMode = dialMode,
                    browserDialer = browserDialer,
                    targetStrategy = targetStrategy,
                    pcs = pcs,
                    vcn = vcn,
                    curve = curve,
                    echForceQuery = echForceQuery,
                    pqv = pqv
                ),
                null
            )
        } catch (_: Throwable) {
            Pair(null, "ساختار URL لینک ورودی نامعتبر است.")
        }
    }

    private fun normalizeShadowsocksMethod(raw: String): String {
        val m = raw.trim().lowercase(Locale.US)
        if (m.isEmpty()) return "aes-256-gcm"
        return when (m) {
            "plain", "dummy", "none" -> "none"
            "chacha20-poly1305", "xchacha20-poly1305", "aead_chacha20_poly1305" -> "chacha20-ietf-poly1305"
            "aead_aes_256_gcm", "aes-256-ietf-gcm" -> "aes-256-gcm"
            "aead_aes_128_gcm", "aes-128-ietf-gcm" -> "aes-128-gcm"
            "aead_aes_192_gcm", "aes-192-ietf-gcm" -> "aes-192-gcm"
            "chacha20" -> "chacha20-ietf"
            "2022-blake3-chacha20-ietf-poly1305" -> "2022-blake3-chacha20-poly1305"
            else -> m
        }
    }

    private fun isKnownShadowsocksMethod(raw: String): Boolean {
        val m = raw.trim().lowercase(Locale.US)
        if (m.isEmpty()) return false
        return m.startsWith("2022-blake3-") ||
            m.startsWith("aes-") ||
            m.startsWith("aead_") ||
            m.startsWith("chacha20") ||
            m.startsWith("xchacha20") ||
            m.startsWith("rc4") ||
            m.startsWith("camellia-") ||
            m.startsWith("salsa20") ||
            m in setOf("none", "plain", "dummy", "bf-cfb", "cast5-cfb", "des-cfb", "idea-cfb", "seed-cfb")
    }

    private fun parseShadowsocksUri(trimmed: String): Pair<ParsedProxy?, String?> {
        return try {
            val withoutScheme = trimmed.substring(5) // preserves ss:// or SS://
            val fragPart = withoutScheme.substringAfter("#", "")
            val tag = urlDecodePreservePlus(fragPart).ifEmpty { "Shadowsocks" }
            val beforeFrag = withoutScheme.substringBefore("#")
            val rawQuery = beforeFrag.substringAfter("?", "")
            val mainPart = beforeFrag.substringBefore("?").trim().trimEnd('/')

            val methodPassHostPort = if (mainPart.contains("@")) {
                val atIdx = mainPart.lastIndexOf('@')
                val rawUserPart = urlDecodePreservePlus(mainPart.substring(0, atIdx)).trim()
                val hostPortPart = mainPart.substring(atIdx + 1).trim().trimEnd('/')
                val decodedUser = if (rawUserPart.contains(":") && isKnownShadowsocksMethod(rawUserPart.substringBefore(":"))) {
                    // Valid SIP002 plaintext userinfo including SS-2022 (2022-blake3-*:KEY) and multi-user keys
                    rawUserPart
                } else {
                    try {
                        val b64Decoded = decodeBase64Flexible(rawUserPart)
                        if (b64Decoded.contains(":") && isKnownShadowsocksMethod(b64Decoded.substringBefore(":"))) {
                            b64Decoded
                        } else if (rawUserPart.contains(":")) {
                            rawUserPart
                        } else if (b64Decoded.contains(":")) {
                            b64Decoded
                        } else {
                            rawUserPart
                        }
                    } catch (_: Throwable) {
                        rawUserPart
                    }
                }
                "$decodedUser@$hostPortPart"
            } else {
                // Legacy full-base64 ss://BASE64(method:password@host:port)#tag
                decodeBase64Flexible(urlDecodePreservePlus(mainPart).trim())
            }

            val splitAt = methodPassHostPort.lastIndexOf('@')
            if (splitAt <= 0 || splitAt >= methodPassHostPort.length - 1) {
                return Pair(null, "ساختار لینک Shadowsocks نامعتبر است.")
            }
            val creds = methodPassHostPort.substring(0, splitAt)
            if (!creds.contains(":")) {
                return Pair(null, "متد رمزنگاری یا رمز عبور Shadowsocks یافت نشد.")
            }
            val hostPort = methodPassHostPort.substring(splitAt + 1).trim().trimEnd('/')
            val method = normalizeShadowsocksMethod(creds.substringBefore(":"))
            val password = creds.substringAfter(":")
            val (host, port) = splitEndpointHostPort(hostPort, 8388)

            if (host.isEmpty() || port !in 1..65535 || method.isEmpty() || (password.isEmpty() && method != "none")) {
                return Pair(null, "پارامترهای لینک Shadowsocks ناقص است.")
            }

            val qp = parseRawQueryMap(rawQuery)
            val pluginRaw = urlDecodePreservePlus((qp["plugin"] ?: "").trim())
            val uotFlag = (qp["uot"] ?: qp["udp-over-tcp"] ?: "").lowercase(Locale.US) in setOf("1", "true", "yes")
            var network = "tcp"
            var security = "none"
            var sni = ""
            var wsHost = ""
            var path = "/"
            var headerType = ""
            var serviceName = ""
            var alpn = ""
            var fp = ""
            if (pluginRaw.isNotEmpty()) {
                val pParts = pluginRaw.split(";")
                val pName = pParts.firstOrNull()?.trim()?.lowercase(Locale.US).orEmpty()
                val pOpts = mutableMapOf<String, String>()
                pParts.drop(1).forEach { seg ->
                    val eq = seg.indexOf('=')
                    if (eq > 0) {
                        val k = seg.substring(0, eq).trim().lowercase(Locale.US)
                        val v = urlDecodePreservePlus(seg.substring(eq + 1).trim())
                        pOpts[k] = v
                    } else if (seg.trim().isNotEmpty()) {
                        pOpts[seg.trim().lowercase(Locale.US)] = "true"
                    }
                }
                when {
                    pName.contains("v2ray-plugin") -> {
                        val pMode = pOpts["mode"]?.lowercase(Locale.US) ?: "websocket"
                        when (pMode) {
                            "websocket", "ws" -> network = "ws"
                            "grpc" -> {
                                network = "grpc"
                                serviceName = pOpts["servicename"] ?: pOpts["service-name"] ?: pOpts["path"].orEmpty().trimStart('/')
                            }
                            "quic" -> network = "quic"
                        }
                        if (pOpts.containsKey("tls") && pOpts["tls"]?.lowercase(Locale.US) !in setOf("false", "0", "no")) {
                            security = "tls"
                        }
                        wsHost = pOpts["host"].orEmpty()
                        sni = pOpts["sni"] ?: wsHost
                        alpn = pOpts["alpn"].orEmpty()
                        fp = pOpts["fp"].orEmpty()
                        val pPath = pOpts["path"].orEmpty()
                        if (pPath.isNotEmpty()) path = if (pPath.startsWith("/")) pPath else "/$pPath"
                    }
                    pName.contains("obfs") -> {
                        val obfsMode = pOpts["obfs"]?.lowercase(Locale.US).orEmpty()
                        if (obfsMode == "http") {
                            headerType = "http"
                            wsHost = pOpts["obfs-host"].orEmpty()
                        } else if (obfsMode == "tls") {
                            sni = pOpts["obfs-host"].orEmpty()
                        }
                    }
                }
            }

            Pair(
                ParsedProxy(
                    scheme = "ss",
                    tag = tag,
                    host = host,
                    port = port,
                    idOrPassword = password,
                    sni = sni,
                    network = network,
                    security = security,
                    path = path,
                    wsHost = wsHost,
                    fp = fp,
                    alpn = alpn,
                    serviceName = serviceName,
                    headerType = headerType,
                    method = method,
                    rawConfigText = trimmed,
                    ssPlugin = pluginRaw,
                    ssUot = uotFlag
                ),
                null
            )
        } catch (_: Throwable) {
            Pair(null, "خطا در خواندن لینک Shadowsocks.")
        }
    }

    fun buildProxyUriFromParsed(p: ParsedProxy): String {
        if (!p.rawXrayJson.isNullOrBlank()) {
            return try {
                val root = JSONObject(p.rawXrayJson)
                if (p.tag.isNotEmpty()) root.put("remarks", p.tag)
                if (p.targetStrategy.isNotEmpty()) {
                    val routing = root.optJSONObject("routing") ?: JSONObject().also { root.put("routing", it) }
                    routing.put("domainStrategy", p.targetStrategy)
                }
                val outs = root.optJSONArray("outbounds")
                val ob = if (outs != null && outs.length() > 0) outs.optJSONObject(0) else null
                if (ob != null) {
                    val settings = ob.optJSONObject("settings")
                    val vnext0 = settings?.optJSONArray("vnext")?.optJSONObject(0)
                    val srv0 = settings?.optJSONArray("servers")?.optJSONObject(0)
                    if (vnext0 != null) {
                        if (p.host.isNotEmpty()) vnext0.put("address", p.host)
                        if (p.port in 1..65535) vnext0.put("port", p.port)
                        val u0 = vnext0.optJSONArray("users")?.optJSONObject(0)
                        if (u0 != null) {
                            if (p.idOrPassword.isNotEmpty() && p.idOrPassword != "json") u0.put("id", p.idOrPassword)
                            if (p.scheme == "vless") u0.put("encryption", normalizeVlessEncryption(p.encryption))
                            if (p.flow.isNotEmpty()) u0.put("flow", p.flow) else u0.remove("flow")
                        }
                    } else if (srv0 != null) {
                        if (p.host.isNotEmpty()) srv0.put("address", p.host)
                        if (p.port in 1..65535) srv0.put("port", p.port)
                        if (p.idOrPassword.isNotEmpty() && p.idOrPassword != "json") srv0.put("password", p.idOrPassword)
                    }
                    val stream = ob.optJSONObject("streamSettings") ?: JSONObject().also { ob.put("streamSettings", it) }
                    if (p.network.isNotEmpty()) stream.put("network", p.network)
                    if (p.security.isNotEmpty()) stream.put("security", p.security)
                    val fmObj = parseFinalMaskJsonObject(p.finalMask)
                    if (fmObj != null) stream.put("finalmask", fmObj) else stream.remove("finalmask")
                }
                normalizeXrayRootJsonForXrayCore(root)
                root.toString()
            } catch (_: Throwable) {
                p.rawXrayJson
            }
        }

        if (p.scheme == "vmess") {
            return try {
                val obj = JSONObject().apply {
                    put("v", "2")
                    put("ps", p.tag.ifEmpty { "VMess-${p.host}" })
                    put("add", p.host)
                    put("port", p.port.coerceIn(1, 65535))
                    put("id", p.idOrPassword)
                    put("aid", p.aid)
                    put("scy", p.encryption.ifEmpty { p.method ?: "auto" })
                    put("net", p.network.ifEmpty { "tcp" })
                    put("type", p.headerType.ifEmpty { "none" })
                    put("host", p.wsHost)
                    put("path", p.path.ifEmpty { "/" })
                    put("tls", if (p.security == "tls") "tls" else "")
                    put("sni", p.sni)
                    if (p.alpn.isNotEmpty()) put("alpn", p.alpn)
                    if (p.fp.isNotEmpty()) put("fp", p.fp)
                }
                "vmess://" + Base64.encodeToString(obj.toString().toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
            } catch (_: Throwable) {
                ""
            }
        }

        if (p.scheme == "ss") {
            val formattedHost = if (p.host.contains(":") && !p.host.startsWith("[")) "[${p.host}]" else p.host
            val method = normalizeShadowsocksMethod(p.method ?: "aes-256-gcm")
            val userInfoRaw = "$method:${p.idOrPassword}"
            val userInfoB64 = Base64.encodeToString(
                userInfoRaw.toByteArray(Charsets.UTF_8),
                Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
            )
            val qParts = mutableListOf<String>()
            val effPlugin = p.ssPlugin.trim().ifEmpty {
                if (p.network == "ws") {
                    val segs = mutableListOf("v2ray-plugin", "mode=websocket")
                    if (p.security == "tls") segs.add("tls")
                    if (p.wsHost.isNotEmpty()) segs.add("host=${p.wsHost}")
                    if (p.path.isNotEmpty() && p.path != "/") segs.add("path=${p.path}")
                    segs.joinToString(";")
                } else ""
            }
            if (effPlugin.isNotEmpty()) qParts.add("plugin=${urlEncodeComponent(effPlugin)}")
            if (p.ssUot) qParts.add("uot=1")
            val qs = if (qParts.isNotEmpty()) "?${qParts.joinToString("&")}" else ""
            val fragStr = if (p.tag.trim().isNotEmpty()) "#${urlEncodeComponent(p.tag.trim())}" else ""
            return "ss://$userInfoB64@$formattedHost:${p.port.coerceIn(1, 65535)}$qs$fragStr"
        }

        if (p.scheme == "socks" || p.scheme == "http") {
            val formattedHost = if (p.host.contains(":") && !p.host.startsWith("[")) "[${p.host}]" else p.host
            val schemeStr = if (p.scheme == "http" && p.security == "tls") "https" else p.scheme
            val u = (p.method ?: "").trim()
            val pass = p.idOrPassword
            val authPart = when {
                u.isNotEmpty() && pass.isNotEmpty() -> "${urlEncodeComponent(u)}:${urlEncodeComponent(pass)}@"
                u.isNotEmpty() -> "${urlEncodeComponent(u)}@"
                else -> ""
            }
            val qParts = mutableListOf<String>()
            if (p.scheme == "socks" && p.security == "tls") qParts.add("security=tls")
            if (p.sni.isNotEmpty() && p.sni != p.host) qParts.add("sni=${urlEncodeComponent(p.sni)}")
            val qs = if (qParts.isNotEmpty()) "?${qParts.joinToString("&")}" else ""
            val fragStr = if (p.tag.trim().isNotEmpty()) "#${urlEncodeComponent(p.tag.trim())}" else ""
            val defPort = if (p.scheme == "socks") 1080 else 8080
            return "$schemeStr://$authPart$formattedHost:${p.port.takeIf { it in 1..65535 } ?: defPort}$qs$fragStr"
        }

        if (p.scheme == "anytls") {
            val formattedHost = if (p.host.contains(":") && !p.host.startsWith("[")) "[${p.host}]" else p.host
            val qParts = mutableListOf<String>()
            if (p.sni.isNotEmpty() && p.sni != p.host) qParts.add("sni=${urlEncodeComponent(p.sni)}")
            if (p.alpn.isNotEmpty()) qParts.add("alpn=${urlEncodeComponent(p.alpn)}")
            if (p.allowInsecure) qParts.add("insecure=1")
            val qs = if (qParts.isNotEmpty()) "?${qParts.joinToString("&")}" else ""
            val fragStr = if (p.tag.trim().isNotEmpty()) "#${urlEncodeComponent(p.tag.trim())}" else ""
            return "anytls://${urlEncodeComponent(p.idOrPassword)}@$formattedHost:${p.port.coerceIn(1, 65535)}$qs$fragStr"
        }

        if (p.scheme == "snell") {
            val formattedHost = if (p.host.contains(":") && !p.host.startsWith("[")) "[${p.host}]" else p.host
            val qParts = mutableListOf<String>()
            qParts.add("version=${p.snellVersion.coerceIn(1, 5)}")
            val obfsClean = p.snellObfs.trim().lowercase(Locale.US)
            if (obfsClean == "http" || obfsClean == "tls") {
                qParts.add("obfs=$obfsClean")
                val oh = p.snellObfsHost.ifEmpty { p.wsHost }.trim()
                if (oh.isNotEmpty()) qParts.add("obfs-host=${urlEncodeComponent(oh)}")
                val ou = p.snellObfsUri.trim()
                if (ou.isNotEmpty() && obfsClean == "http") qParts.add("obfs-uri=${urlEncodeComponent(ou)}")
            }
            val uk = p.snellUserKey.trim()
            if (uk.isNotEmpty()) qParts.add("userkey=${urlEncodeComponent(uk)}")
            val fragStr = if (p.tag.trim().isNotEmpty()) "#${urlEncodeComponent(p.tag.trim())}" else ""
            return "snell://${urlEncodeComponent(p.idOrPassword)}@$formattedHost:${p.port.coerceIn(1, 65535)}?${qParts.joinToString("&")}$fragStr"
        }

        if (p.scheme == "wireguard" || p.scheme == "amneziawg") {
            val formattedHost = if (p.host.contains(":") && !p.host.startsWith("[")) "[${p.host}]" else p.host
            val qParts = mutableListOf<String>()
            fun addWg(k: String, v: String?) {
                val clean = (v ?: "").trim()
                if (clean.isNotEmpty()) qParts.add("${urlEncodeComponent(k)}=${urlEncodeComponent(clean)}")
            }
            addWg("publickey", p.peerPublicKey)
            addWg("presharedkey", p.presharedKey)
            addWg("address", p.localIp)
            addWg("dns", p.wgDns)
            qParts.add("mtu=${p.mtu.coerceIn(576, 1500)}")
            addWg("reserved", p.reserved)
            if (p.scheme == "amneziawg" || p.awgJc > 0 || p.awgS1 > 0 || p.awgS2 > 0) {
                qParts.add("jc=${p.awgJc}")
                qParts.add("jmin=${p.awgJmin}")
                qParts.add("jmax=${p.awgJmax}")
                qParts.add("s1=${p.awgS1}")
                qParts.add("s2=${p.awgS2}")
                qParts.add("h1=${p.awgH1Range.ifEmpty { p.awgH1.toString() }}")
                qParts.add("h2=${p.awgH2Range.ifEmpty { p.awgH2.toString() }}")
                qParts.add("h3=${p.awgH3Range.ifEmpty { p.awgH3.toString() }}")
                qParts.add("h4=${p.awgH4Range.ifEmpty { p.awgH4.toString() }}")
                addWg("i1", p.awgI1)
                addWg("i2", p.awgI2)
                addWg("i3", p.awgI3)
                addWg("i4", p.awgI4)
                addWg("i5", p.awgI5)
            }
            val fragStr = if (p.tag.trim().isNotEmpty()) "#${urlEncodeComponent(p.tag.trim())}" else ""
            return "${p.scheme}://${urlEncodeComponent(p.idOrPassword)}@$formattedHost:${p.port.coerceIn(1, 65535)}?${qParts.joinToString("&")}$fragStr"
        }

        val queryParts = mutableListOf<String>()
        fun addParam(k: String, v: String?) {
            val clean = (v ?: "").trim()
            if (clean.isNotEmpty()) queryParts.add("${urlEncodeComponent(k)}=${urlEncodeComponent(clean)}")
        }
        val net = p.network.trim().ifEmpty { "tcp" }
        val sec = p.security.trim().ifEmpty { "none" }
        if (p.scheme == "vless") {
            addParam("encryption", normalizeVlessEncryption(p.encryption))
        }
        addParam("type", net)
        addParam("security", sec)
        if (p.flow.isNotEmpty()) addParam("flow", p.flow)
        if (p.headerType.isNotEmpty() && p.headerType != "none") addParam("headerType", p.headerType)
        if (p.mode.isNotEmpty()) addParam("mode", p.mode)
        if (p.wsHost.isNotEmpty()) addParam("host", p.wsHost)
        if (p.path.isNotEmpty() && p.path != "/") addParam("path", p.path)
        else if (net in listOf("ws", "xhttp", "splithttp", "httpupgrade", "http")) addParam("path", p.path.ifEmpty { "/" })
        if (p.extra.isNotEmpty()) addParam("extra", p.extra)
        if (p.serviceName.isNotEmpty()) addParam("serviceName", p.serviceName)
        if (p.authority.isNotEmpty()) addParam("authority", p.authority)
        val cleanFm = p.finalMask.trim()
        if (cleanFm.isNotEmpty() && !cleanFm.equals("default", ignoreCase = true) && !cleanFm.equals("none", ignoreCase = true)) {
            addParam("fm", cleanFm)
        }
        if (p.dialMode.isNotEmpty()) addParam("dialMode", p.dialMode)
        if (p.browserDialer) addParam("browserDialer", "1")
        if (p.targetStrategy.isNotEmpty() && p.targetStrategy != "AsIs") addParam("targetStrategy", p.targetStrategy)
        if (p.sni.isNotEmpty()) addParam("sni", p.sni)
        if (p.alpn.isNotEmpty()) addParam("alpn", p.alpn)
        if (p.fp.isNotEmpty()) addParam("fp", p.fp)
        if (p.pcs.isNotEmpty()) addParam("pcs", p.pcs)
        if (p.vcn.isNotEmpty()) addParam("vcn", p.vcn)
        if (p.ech.isNotEmpty()) addParam("ech", p.ech)
        if (p.echForceQuery.isNotEmpty()) addParam("echForceQuery", p.echForceQuery)
        if (p.curve.isNotEmpty()) addParam("curve", p.curve)
        if (p.pbk.isNotEmpty()) addParam("pbk", normalizeRealityPublicKey(p.pbk))
        if (p.sid.isNotEmpty()) addParam("sid", p.sid)
        if (p.spx.isNotEmpty()) addParam("spx", p.spx)
        if (p.pqv.isNotEmpty()) addParam("pqv", p.pqv)

        val formattedHost = if (p.host.contains(":") && !p.host.startsWith("[")) "[${p.host}]" else p.host
        val queryStr = if (queryParts.isNotEmpty()) "?${queryParts.joinToString("&")}" else ""
        val fragStr = if (p.tag.trim().isNotEmpty()) "#${urlEncodeComponent(p.tag.trim())}" else ""
        val schemePrefix = when (p.scheme) {
            "trojan", "vless" -> p.scheme
            else -> p.scheme
        }
        return "$schemePrefix://${urlEncodeComponent(p.idOrPassword)}@$formattedHost:${p.port.coerceIn(1, 65535)}$queryStr$fragStr"
    }

    private fun buildAdBlockerRoutingRule(): JSONObject = JSONObject().apply {
        put("type", "field")
        put("domain", JSONArray(ADBLOCKER_DOMAINS))
        put("outboundTag", "block")
    }

    fun buildXrayConfigJson(
        parsed: ParsedProxy,
        regime: String,
        customSni: String,
        enableFragment: Boolean,
        domesticSplit: Boolean,
        resolvers: List<String>,
        adBlocker: Boolean = false
    ): String {
        if (!parsed.rawXrayJson.isNullOrBlank()) {
            val root = JSONObject(parsed.rawXrayJson)
            normalizeXrayRootJsonForXrayCore(root)
            root.put("inbounds", JSONArray().put(buildLocalSocksInbound()))
            val policyObj = root.optJSONObject("policy") ?: JSONObject().also { root.put("policy", it) }
            val levelsObj = policyObj.optJSONObject("levels") ?: JSONObject().also { policyObj.put("levels", it) }
            val lvl0 = levelsObj.optJSONObject("0") ?: JSONObject().also { levelsObj.put("0", it) }
            if (!lvl0.has("handshake")) lvl0.put("handshake", 8)
            if (!lvl0.has("connIdle")) lvl0.put("connIdle", 300)
            if (lvl0.optInt("bufferSize", 0) < 512) lvl0.put("bufferSize", 512)

            val outs = root.optJSONArray("outbounds") ?: JSONArray().also { root.put("outbounds", it) }
            var hasBlock = false
            for (i in 0 until outs.length()) {
                val ob = outs.optJSONObject(i) ?: continue
                if (ob.optString("tag") == "block") hasBlock = true
            }
            val cleanCustomSni = customSni.trim()
            if (cleanCustomSni.isNotEmpty()) {
                for (i in 0 until outs.length()) {
                    val ob = outs.optJSONObject(i) ?: continue
                    val p = ob.optString("protocol", "").lowercase(Locale.US)
                    if (p in listOf("freedom", "blackhole", "dns")) continue
                    val stream = ob.optJSONObject("streamSettings") ?: continue
                    stream.optJSONObject("tlsSettings")?.put("serverName", cleanCustomSni)
                    stream.optJSONObject("realitySettings")?.put("serverName", cleanCustomSni)
                    break
                }
            }
            if (adBlocker) {
                if (!hasBlock) outs.put(JSONObject().put("tag", "block").put("protocol", "blackhole"))
                val routingObj = root.optJSONObject("routing") ?: JSONObject().also { root.put("routing", it) }
                val oldRules = routingObj.optJSONArray("rules") ?: JSONArray()
                val newRules = JSONArray().put(buildAdBlockerRoutingRule())
                for (ri in 0 until oldRules.length()) newRules.put(oldRules.get(ri))
                routingObj.put("rules", newRules)
            }
            return root.toString(2)
        }

        val effSni = customSni.trim().ifEmpty { parsed.sni.ifEmpty { parsed.host } }
        val effWsHost = (parsed.wsHost.ifEmpty { effSni }).substringBefore(",").trim()
        // Never touch REALITY, auto initial baseline, or standard-mode configs with forced packet fragmentation
        val useFragment = regime != "standard" && regime != "auto" && enableFragment && parsed.security == "tls"

        val normNet = when (parsed.network.lowercase(Locale.US)) {
            "raw", "" -> "tcp"
            "splithttp", "h2", "http" -> "xhttp"
            "mkcp" -> "kcp"
            else -> parsed.network.lowercase(Locale.US)
        }

        val outbound = JSONObject().apply {
            put("tag", "proxy")
            when (parsed.scheme) {
                "vless" -> {
                    put("protocol", "vless")
                    put("settings", JSONObject().put("vnext", JSONArray().put(JSONObject().apply {
                        put("address", parsed.host)
                        put("port", parsed.port)
                        put("users", JSONArray().put(JSONObject().apply {
                            put("id", parsed.idOrPassword)
                            // Preserve valid PQ mlkem768x25519plus.* encryption or normalize empty/auto to "none"
                            put("encryption", normalizeVlessEncryption(parsed.encryption.ifEmpty { parsed.method ?: "" }))
                            // Xray allows flow (xtls-rprx-vision) ONLY over tcp/raw with TLS or REALITY
                            val cleanFlow = parsed.flow.trim()
                            if (cleanFlow.isNotEmpty() &&
                                !cleanFlow.equals("none", ignoreCase = true) &&
                                normNet == "tcp" &&
                                (parsed.security == "tls" || parsed.security == "reality")
                            ) {
                                put("flow", cleanFlow)
                            }
                        }))
                    })))
                }
                "vmess" -> {
                    put("protocol", "vmess")
                    put("settings", JSONObject().put("vnext", JSONArray().put(JSONObject().apply {
                        put("address", parsed.host)
                        put("port", parsed.port)
                        put("users", JSONArray().put(JSONObject().apply {
                            put("id", parsed.idOrPassword)
                            put("alterId", parsed.aid)
                            put("security", parsed.encryption.ifEmpty { parsed.method ?: "auto" })
                        }))
                    })))
                }
                "trojan" -> {
                    put("protocol", "trojan")
                    put("settings", JSONObject().put("servers", JSONArray().put(JSONObject().apply {
                        put("address", parsed.host)
                        put("port", parsed.port)
                        put("password", parsed.idOrPassword)
                    })))
                }
                "ss" -> {
                    put("protocol", "shadowsocks")
                    put("settings", JSONObject().put("servers", JSONArray().put(JSONObject().apply {
                        put("address", parsed.host)
                        put("port", parsed.port)
                        put("method", normalizeShadowsocksMethod(parsed.method ?: "aes-256-gcm"))
                        put("password", parsed.idOrPassword)
                        if (parsed.ssUot) put("uot", true)
                    })))
                }
                "wireguard", "amneziawg" -> {
                    put("protocol", "wireguard")
                    put("settings", JSONObject().apply {
                        put("secretKey", parsed.idOrPassword)
                        val addrArr = JSONArray()
                        parsed.localIp.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { addrArr.put(it) }
                        if (addrArr.length() == 0) addrArr.put("172.16.0.2/32")
                        put("address", addrArr)
                        put("mtu", parsed.mtu.coerceIn(576, 1500))
                        if (parsed.reserved.isNotEmpty()) {
                            val resArr = JSONArray()
                            val intParts = parsed.reserved.split(",").mapNotNull { it.trim().toIntOrNull() }
                            if (intParts.size == 3) {
                                intParts.forEach { resArr.put(it.coerceIn(0, 255)) }
                            } else {
                                try {
                                    val dec = Base64.decode(parsed.reserved.trim(), Base64.DEFAULT)
                                    if (dec.size >= 3) {
                                        for (idx in 0 until 3) resArr.put(dec[idx].toInt() and 0xff)
                                    }
                                } catch (_: Throwable) {
                                }
                            }
                            if (resArr.length() == 3) put("reserved", resArr)
                        }
                        put("peers", JSONArray().put(JSONObject().apply {
                            put("publicKey", parsed.peerPublicKey)
                            if (parsed.presharedKey.isNotEmpty()) put("preSharedKey", parsed.presharedKey)
                            put("allowedIPs", JSONArray().put("0.0.0.0/0").put("::/0"))
                            put("endpoint", formatEndpoint(parsed.host, parsed.port))
                            put("keepAlive", 20)
                        }))
                        put("noKernelTun", true)
                    })
                }
                "socks", "http" -> {
                    put("protocol", parsed.scheme)
                    put("settings", JSONObject().put("servers", JSONArray().put(JSONObject().apply {
                        put("address", parsed.host)
                        put("port", parsed.port)
                        val u = (parsed.method ?: "").trim()
                        val pass = parsed.idOrPassword
                        if (u.isNotEmpty() || pass.isNotEmpty()) {
                            put("users", JSONArray().put(JSONObject().apply {
                                put("user", u)
                                put("pass", pass)
                            }))
                        }
                    })))
                }
            }

            if (parsed.scheme != "wireguard" && parsed.scheme != "amneziawg") {
                val stream = JSONObject().apply {
                    put("network", normNet)
                    put("security", parsed.security.ifEmpty { "none" })

                    if (parsed.security == "tls") {
                        put("tlsSettings", JSONObject().apply {
                            put("serverName", effSni)
                            if (parsed.fp.isNotEmpty()) {
                                put("fingerprint", parsed.fp)
                            }
                            if (parsed.ech.isNotEmpty()) {
                                put("echConfigList", parsed.ech)
                            }
                            if (parsed.echForceQuery == "half" || parsed.echForceQuery == "full") {
                                put("echForceQuery", parsed.echForceQuery)
                            }
                            if (parsed.pcs.isNotEmpty()) {
                                put("pinnedPeerCertSha256", parsed.pcs)
                            }
                            if (parsed.vcn.isNotEmpty()) {
                                put("verifyPeerCertByName", parsed.vcn)
                            }
                            if (parsed.curve.isNotEmpty()) {
                                val cArr = JSONArray()
                                parsed.curve.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { cArr.put(it) }
                                if (cArr.length() > 0) put("curvePreferences", cArr)
                            }
                            if (parsed.alpn.isNotEmpty()) {
                                val arr = JSONArray()
                                parsed.alpn.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { arr.put(it) }
                                put("alpn", arr)
                            }
                        })
                    } else if (parsed.security == "reality") {
                        put("realitySettings", JSONObject().apply {
                            put("serverName", effSni)
                            put("fingerprint", parsed.fp.ifEmpty { "chrome" })
                            put("publicKey", normalizeRealityPublicKey(parsed.pbk))
                            put("shortId", normalizeRealityShortId(parsed.sid))
                            put("spiderX", parsed.spx.ifEmpty { "/" })
                            if (parsed.pqv.isNotEmpty()) {
                                put("mldsa65Verify", parsed.pqv)
                            }
                        })
                    }

                    when (normNet) {
                        "ws" -> put("wsSettings", JSONObject().apply {
                            put("path", parsed.path.ifEmpty { "/" })
                            if (effWsHost.isNotEmpty()) {
                                put("headers", JSONObject().put("Host", effWsHost))
                            }
                        })
                        "grpc" -> put("grpcSettings", JSONObject().apply {
                            put("serviceName", parsed.serviceName.ifEmpty { parsed.path.trimStart('/') })
                            put("multiMode", parsed.mode == "multi")
                            if (parsed.authority.isNotEmpty()) {
                                put("authority", parsed.authority)
                            }
                        })
                        "xhttp" -> put("xhttpSettings", JSONObject().apply {
                            put("path", parsed.path.ifEmpty { "/" })
                            if (effWsHost.isNotEmpty()) put("host", effWsHost)
                            val effXMode = parsed.mode.ifEmpty {
                                if (parsed.network.equals("http", ignoreCase = true) || parsed.network.equals("h2", ignoreCase = true)) {
                                    "stream-one"
                                } else {
                                    ""
                                }
                            }
                            if (effXMode.isNotEmpty()) put("mode", effXMode)
                            if (parsed.extra.isNotEmpty()) {
                                try {
                                    put("extra", JSONObject(parsed.extra))
                                } catch (_: Throwable) {
                                }
                            }
                        })
                        "httpupgrade" -> put("httpupgradeSettings", JSONObject().apply {
                            put("path", parsed.path.ifEmpty { "/" })
                            if (effWsHost.isNotEmpty()) put("host", effWsHost)
                        })
                        "kcp" -> {
                            put("kcpSettings", JSONObject().put("mtu", 1350).put("tti", 20))
                            val udpMasks = JSONArray()
                            if (parsed.seed.isNotEmpty()) {
                                udpMasks.put(
                                    JSONObject()
                                        .put("type", "mkcp-aes128gcm")
                                        .put("settings", JSONObject().put("password", parsed.seed))
                                )
                            }
                            if (parsed.headerType.isNotEmpty() && !parsed.headerType.equals("none", ignoreCase = true)) {
                                udpMasks.put(JSONObject().put("type", parsed.headerType))
                            }
                            if (udpMasks.length() > 0 && parseFinalMaskJsonObject(parsed.finalMask) == null) {
                                put("finalmask", JSONObject().put("udp", udpMasks))
                            }
                        }
                        "quic" -> put("quicSettings", JSONObject().apply {
                            put("security", parsed.method?.ifEmpty { "none" } ?: "none")
                            if (parsed.path.isNotEmpty() && parsed.path != "/") put("key", parsed.path.trimStart('/'))
                            if (parsed.headerType.isNotEmpty()) {
                                put("header", JSONObject().put("type", parsed.headerType))
                            }
                        })
                        "tcp" -> {
                            if (parsed.headerType == "http") {
                                val pathArr = JSONArray()
                                parsed.path.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach {
                                    pathArr.put(if (it.startsWith("/")) it else "/$it")
                                }
                                if (pathArr.length() == 0) pathArr.put("/")
                                put("tcpSettings", JSONObject().put("header", JSONObject().apply {
                                    put("type", "http")
                                    put("request", JSONObject().apply {
                                        put("path", pathArr)
                                        if (effWsHost.isNotEmpty()) {
                                            val hArr = JSONArray()
                                            parsed.wsHost.ifEmpty { effWsHost }.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { hArr.put(it) }
                                            if (hArr.length() > 0) put("headers", JSONObject().put("Host", hArr))
                                        }
                                    })
                                }))
                            }
                        }
                    }

                    parseFinalMaskJsonObject(parsed.finalMask)?.let { fmObj ->
                        put("finalmask", fmObj)
                    }

                    put("sockopt", JSONObject().apply {
                        if (useFragment) put("dialerProxy", "fragment")
                        put("tcpNoDelay", true)
                        put("tcpKeepAliveInterval", 15)
                    })
                }
                put("streamSettings", stream)
            }
        }

        val isWgProto = parsed.scheme == "wireguard" || parsed.scheme == "amneziawg"
        val outbounds = JSONArray().apply {
            put(outbound)
            if (useFragment && !isWgProto) {
                put(JSONObject().apply {
                    put("tag", "fragment")
                    put("protocol", "freedom")
                    put("settings", JSONObject().put("fragment", JSONObject().apply {
                        put("packets", if (regime == "severe") "1-3" else "tlshello")
                        put("length", when (regime) {
                            "severe" -> "10-30"
                            "blackout" -> "12-28"
                            else -> "40-80"
                        })
                        put("interval", when (regime) {
                            "severe" -> "5-15"
                            "blackout" -> "2-6"
                            else -> "2-8"
                        })
                    }))
                    put("streamSettings", JSONObject().put("sockopt", JSONObject().put("tcpNoDelay", true)))
                })
            }
            put(JSONObject().put("tag", "dns-out").put("protocol", "dns"))
            put(JSONObject().put("tag", "direct").put("protocol", "freedom"))
            put(JSONObject().put("tag", "block").put("protocol", "blackhole"))
        }

        val xrayIranDomains = JSONArray().apply {
            IRANIAN_DIRECT_DOMAINS.forEach { d ->
                val clean = d.trimStart('.')
                if (clean.isNotEmpty()) put("domain:$clean")
            }
        }
        val domResolverIp = resolvers.firstOrNull {
            it != "1.1.1.1" && it != "1.0.0.1" && it != "8.8.8.8" && it != "8.8.4.4" && it != "9.9.9.9"
        } ?: "178.22.122.100"
        val isTcpOnlyTransport = normNet in listOf("ws", "xhttp", "httpupgrade") || parsed.scheme == "socks" || parsed.scheme == "http"
        val rules = JSONArray().apply {
            if (adBlocker) {
                put(buildAdBlockerRoutingRule())
            }
            if (domesticSplit) {
                // MUST precede dns-internal -> proxy so queries to Iranian DNS servers for .ir domains leave directly
                put(JSONObject().apply {
                    put("type", "field")
                    put("inboundTag", JSONArray().put("dns-internal"))
                    put("ip", JSONArray().apply {
                        put(domResolverIp)
                        listOf("178.22.122.100", "185.51.200.2", "10.202.10.202", "217.218.127.127", "217.218.155.155")
                            .distinct()
                            .forEach { if (it != domResolverIp) put(it) }
                    })
                    put("outboundTag", "direct")
                })
            }
            // Route remaining internal DNS queries through proxy so ISP DNS tampering cannot hang foreign sites
            put(JSONObject().apply {
                put("type", "field")
                put("inboundTag", JSONArray().put("dns-internal"))
                put("outboundTag", "proxy")
            })
            // Route both TCP and UDP port 53 through Xray internal DNS engine
            put(JSONObject().apply {
                put("type", "field")
                put("inboundTag", JSONArray().put("socks-in"))
                put("network", "tcp,udp")
                put("port", 53)
                put("outboundTag", "dns-out")
            })
            // For TCP-only CDN transports (ws/xhttp/httpupgrade) or TCP SOCKS/HTTP, reject UDP/443 QUIC so browsers use TCP HTTPS cleanly
            if (isTcpOnlyTransport) {
                put(JSONObject().apply {
                    put("type", "field")
                    put("network", "udp")
                    put("port", 443)
                    put("outboundTag", "block")
                })
            }
            put(JSONObject().apply {
                put("type", "field")
                put("ip", JSONArray().put("10.0.0.0/8").put("172.16.0.0/12").put("192.168.0.0/16").put("127.0.0.0/8"))
                put("outboundTag", "direct")
            })
            if (domesticSplit) {
                put(JSONObject().apply {
                    put("type", "field")
                    put("domain", xrayIranDomains)
                    put("outboundTag", "direct")
                })
                put(JSONObject().apply {
                    put("type", "field")
                    put("ip", JSONArray().apply {
                        IRANIAN_DIRECT_CIDRS.forEach { put(it) }
                    })
                    put("outboundTag", "direct")
                })
            }
            // Explicit catch-all default route to proxy outbound
            put(JSONObject().apply {
                put("type", "field")
                put("network", "tcp,udp")
                put("outboundTag", "proxy")
            })
        }

        // For SOCKS/HTTP outbounds omit bare UDP DNS "1.1.1.1" (TCP-only SOCKS servers fail UDP-Associate)
        val dnsServers = JSONArray().apply {
            put("tcp://1.1.1.1")
            put("tcp://8.8.8.8")
            if (parsed.scheme != "socks" && parsed.scheme != "http") {
                put("1.1.1.1")
            }
            if (domesticSplit) {
                put(JSONObject().apply {
                    put("address", domResolverIp)
                    put("domains", xrayIranDomains)
                })
            }
        }

        // High-throughput buffer policy (512 KB) to prevent mid-session speed stalls
        val policy = JSONObject().apply {
            put("levels", JSONObject().put("0", JSONObject().apply {
                put("handshake", 8)
                put("connIdle", 300)
                put("uplinkOnly", 2)
                put("downlinkOnly", 5)
                put("bufferSize", 512)
            }))
            put("system", JSONObject().apply {
                put("statsInboundUplink", false)
                put("statsInboundDownlink", false)
            })
        }

        val domainStrat = if (parsed.scheme == "socks" || parsed.scheme == "http") {
            "AsIs"
        } else {
            when (parsed.targetStrategy.trim()) {
                "AsIs", "IPIfNonMatch", "IPOnDemand" -> parsed.targetStrategy.trim()
                else -> "IPIfNonMatch"
            }
        }

        return JSONObject().apply {
            put("log", JSONObject().put("loglevel", "error"))
            put("policy", policy)
            put("dns", JSONObject().apply {
                put("tag", "dns-internal")
                put("queryStrategy", "UseIPv4")
                put("servers", dnsServers)
            })
            put("inbounds", JSONArray().put(buildLocalSocksInbound()))
            put("outbounds", outbounds)
            put("routing", JSONObject().apply {
                put("domainStrategy", domainStrat)
                put("rules", rules)
            })
        }.toString(2)
    }

    private fun buildLocalSocksInbound(): JSONObject = JSONObject().apply {
        put("tag", "socks-in")
        put("listen", "127.0.0.1")
        put("port", 10808)
        put("protocol", "socks")
        put("settings", JSONObject().apply {
            put("auth", "noauth")
            put("udp", true)
            put("ip", "127.0.0.1")
        })
        put("sniffing", JSONObject().apply {
            put("enabled", true)
            put("destOverride", JSONArray().put("http").put("tls").put("quic"))
            put("routeOnly", true)
        })
    }

    @Volatile
    private var cachedCaSpkiHashesHex: String? = null

    fun collectTrustedCaSpkiHashesHex(): String {
        cachedCaSpkiHashesHex?.let { return it }
        val hashes = LinkedHashSet<String>()
        try {
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            tmf.init(null as KeyStore?)
            val digest = MessageDigest.getInstance("SHA-1")
            for (tm in tmf.trustManagers) {
                if (tm is X509TrustManager) {
                    for (issuer in tm.acceptedIssuers ?: emptyArray()) {
                        val spki = issuer.publicKey?.encoded ?: continue
                        val sha1 = digest.digest(spki)
                        val hex = sha1.joinToString("") { "%02x".format(Locale.US, it.toInt() and 0xff) }
                        if (hex.length == 40) hashes.add(hex)
                        if (hashes.size >= 256) break
                    }
                }
                if (hashes.size >= 256) break
            }
        } catch (_: Throwable) {
        }
        val joined = hashes.joinToString(",")
        if (joined.isNotEmpty()) {
            cachedCaSpkiHashesHex = joined
        }
        return joined
    }

    fun validateIkev2EapInput(
        host: String,
        username: String,
        password: String,
        portStr: String = "4500"
    ): String? {
        if (host.trim().isEmpty()) {
            return "آدرس IP یا دامنه سرور IKEv2 را وارد کنید."
        }
        val cleanPort = portStr.trim()
        if (cleanPort.isNotEmpty()) {
            val p = cleanPort.toIntOrNull()
            if (p == null || p !in 1..65535) {
                return "پورت IKEv2 باید بین 1 تا 65535 باشد (مثلاً 4500 یا 500)."
            }
        }
        if (username.trim().isEmpty() || password.trim().isEmpty()) {
            return "نام کاربری و رمز عبور EAP الزامی است."
        }
        return null
    }

    private fun decodeIkev2Component(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return ""
        return try {
            URLDecoder.decode(trimmed, "UTF-8")
        } catch (_: Throwable) {
            Uri.decode(trimmed) ?: trimmed
        }
    }

    fun parseIkev2Uri(rawInput: String): Pair<ParsedIkev2Uri?, String?> {
        val raw = rawInput.trim()
        if (raw.isEmpty()) {
            return Pair(null, "لینک ikev2:// خالی است.")
        }
        if (!raw.startsWith("ikev2://", ignoreCase = true)) {
            return Pair(null, "فرمت لینک باید با ikev2:// شروع شود.")
        }
        return try {
            val normalized = "ikev2://" + raw.substring("ikev2://".length).trim()
            val uri = Uri.parse(normalized)
            val host = (uri.host ?: "").trim()
            val port = if (uri.port > 0) uri.port.coerceIn(1, 65535) else 4500
            val rawUserInfo = uri.encodedUserInfo ?: ""
            val colonIdx = rawUserInfo.indexOf(':')
            val user: String
            val pass: String
            if (colonIdx >= 0) {
                user = decodeIkev2Component(rawUserInfo.substring(0, colonIdx)).trim()
                pass = decodeIkev2Component(rawUserInfo.substring(colonIdx + 1))
            } else {
                user = decodeIkev2Component(rawUserInfo).trim()
                pass = ""
            }
            val identity = (
                uri.getQueryParameter("identity") ?: uri.getQueryParameter("server_identity") ?: ""
            ).trim()
            val autoCaRaw = (uri.getQueryParameter("autoca") ?: uri.getQueryParameter("auto_ca") ?: "true")
                .trim().lowercase(Locale.US)
            val autoCa = autoCaRaw != "false" && autoCaRaw != "0" && autoCaRaw != "no"
            val name = decodeIkev2Component(uri.encodedFragment ?: "").trim().ifEmpty { host }
            val err = validateIkev2EapInput(host, user, pass, port.toString())
            if (err != null) {
                Pair(null, err)
            } else {
                Pair(
                    ParsedIkev2Uri(
                        name = name,
                        host = host,
                        port = port,
                        serverIdentity = identity,
                        user = user,
                        pass = pass,
                        autoCa = autoCa
                    ),
                    null
                )
            }
        } catch (_: Throwable) {
            Pair(null, "ساختار لینک ikev2:// نامعتبر است.")
        }
    }

    fun evaluateSafetyGuardrails(
        guardrails: SafetyGuardrailsState,
        qpsPerResolver: Int,
        resolverCount: Int
    ): SafetyAuditSummary {
        val totalQps = qpsPerResolver * max(1, resolverCount)
        val checks = mutableListOf<SafetyCheckItem>()

        checks.add(
            SafetyCheckItem(
                title = "تفکیک ترافیک داخلی و بانکی (.ir)",
                detail = if (guardrails.domesticSplitTunnel)
                    "دامنه‌ها و بانک‌های ایرانی مستقیم باز می‌شوند تا سرعت و امنیت حفظ شود."
                else "غیرفعال است؛ تمام ترافیک از تونل عبور می‌کند.",
                status = if (guardrails.domesticSplitTunnel) "pass" else "warn"
            )
        )

        val batteryOk = guardrails.batterySafeQpsCap <= 12 && totalQps <= 60
        checks.add(
            SafetyCheckItem(
                title = "کنترل مصرف باتری و نرخ بسته‌ها",
                detail = if (batteryOk)
                    "سقف ایمن فعال است ($qpsPerResolver QPS روی هر ریزالور)."
                else "نرخ بالا ($totalQps QPS مجموع) مصرف باتری را افزایش می‌دهد.",
                status = if (batteryOk) "pass" else "warn"
            )
        )

        checks.add(
            SafetyCheckItem(
                title = "رمزنگاری سرتاسری (Noise-IK / XTLS / ChaCha20)",
                detail = if (guardrails.enforceE2eEncryption)
                    "تمامی بسته‌ها پیش از خروج از گوشی رمزنگاری می‌شوند."
                else "خطر امنیتی: بدون رمزنگاری سرتاسری ترافیک قابل شنود است.",
                status = if (guardrails.enforceE2eEncryption) "pass" else "fail"
            )
        )

        checks.add(
            SafetyCheckItem(
                title = "سرویس استاندارد بدون نیاز به Root",
                detail = "از VpnService رسمی اندروید بدون دستکاری سیستم استفاده می‌شود.",
                status = if (guardrails.nonRootVpnService) "pass" else "warn"
            )
        )

        checks.add(
            SafetyCheckItem(
                title = "محافظت ضدتکثیر (Anti-Amplification)",
                detail = if (guardrails.antiAmplification)
                    "نسبت پاسخ به درخواست کنترل شده است."
                else "عدم محدودیت تکثیر می‌تواند مصرف سرور را بالا ببرد.",
                status = if (guardrails.antiAmplification) "pass" else "warn"
            )
        )

        checks.add(
            SafetyCheckItem(
                title = "جلوگیری از نشت DNS و Kill Switch",
                detail = if (guardrails.dnsLeakProtection && guardrails.killSwitch)
                    "درخواست‌های DNS مستقیم به تونل امن هدایت می‌شوند."
                else "اختیاری و در حالت خاموش است؛ از تنظیمات قابل فعال‌سازی است.",
                status = if (guardrails.dnsLeakProtection && guardrails.killSwitch) "pass" else "warn"
            )
        )

        val failCount = checks.count { it.status == "fail" }
        val passCount = checks.count { it.status == "pass" }
        val riskLevel = when {
            failCount > 0 -> "unsafe"
            passCount == checks.size -> "safe"
            else -> "caution"
        }
        val batteryLabel = when {
            totalQps <= 36 -> "بهینه"
            totalQps <= 60 -> "متعادل"
            else -> "سنگین"
        }
        return SafetyAuditSummary(passCount, checks.size, riskLevel, batteryLabel, checks)
    }

    fun readSystemHttpProxy(): Pair<String, Int>? {
        val h1 = (System.getProperty("http.proxyHost") ?: "").trim()
        val p1 = (System.getProperty("http.proxyPort") ?: "").trim().toIntOrNull()
        if (h1.isNotEmpty() && p1 != null && p1 in 1..65535) {
            return h1 to p1
        }
        val h2 = (System.getProperty("https.proxyHost") ?: "").trim()
        val p2 = (System.getProperty("https.proxyPort") ?: "").trim().toIntOrNull()
        if (h2.isNotEmpty() && p2 != null && p2 in 1..65535) {
            return h2 to p2
        }
        return null
    }

    fun buildNativeTunnelProfile(
        mode: String,
        regime: String,
        endpoint: String,
        sni: String,
        sharedSecret: String,
        fragmentSize: Int,
        maxQps: Int,
        resolvers: List<String>,
        domesticSplit: Boolean,
        enforceE2E: Boolean,
        antiAmp: Boolean,
        connectTimeoutSec: Int = 300,
        warpCreds: WarpCredentials? = null,
        savedWarpEndpoint: String = "",
        warpJunkCount: Int = 4,
        warpDeepScan: Boolean = false,
        aetherCustomEnabled: Boolean = false,
        aetherFastConnect: Boolean = false,
        aetherProto: String = "auto",
        aetherTransport: String = "auto",
        xrayConfigJson: String = "",
        proxyUuid: String = "",
        proxyPassword: String = "",
        proxyNetwork: String = "tcp",
        proxyPath: String = "/",
        proxySecurity: String = "tls",
        ikev2ServerIdentity: String = "",
        ikev2Host: String = "",
        ikev2Port: Int = 4500,
        ikev2User: String = "",
        ikev2Pass: String = "",
        ikev2ViaAether: Boolean = false,
        ikev2AutoCa: Boolean = true,
        psiphonMode: String = "auto",
        psiphonDirectProto: String = "auto",
        psiphonCdnProto: String = "auto",
        psiphonRegion: String = "auto",
        psiphonCdnProvider: String = "auto",
        psiphonCdnHost: String = "",
        psiphonCdnEdgeIps: String = "",
        psiphonBeastMode: Boolean = true,
        psiphonDeepScan: Boolean = false,
        psiphonViaAether: Boolean = true,
        psiphonProxyEnabled: Boolean = false,
        psiphonProxyMode: String = "custom",
        psiphonProxyHost: String = "",
        psiphonProxyPort: Int = 10808,
        psiphonProxyAuth: Boolean = false,
        psiphonProxyUser: String = "",
        psiphonProxyPass: String = "",
        psiphonProxyDomain: String = "",
        psiphonSshUser: String = "",
        psiphonSshPass: String = "",
        psiphonDataDir: String = "",
        killSwitch: Boolean = true,
        adBlocker: Boolean = false,
        splitTunnelMode: String = "all",
        splitTunnelPackages: List<String> = emptyList(),
        dnsEngine: String = "soar",
        dnsDomain: String = "",
        dnsPubKey: String = "",
        dnsDoHUrl: String = "",
        dnsTransport: String = "udp",
        dnsTcpMode: String = "auto",
        dnsRecordType: String = "",
        dnsPayloadSize: Int = 0,
        dnsMaxQname: Int = 0,
        dnsMaxLabels: Int = 0,
        dnsClientIdSize: Int = 0,
        dnsRps: Int = 0,
        dnsIdleTimeoutSec: Int = 0,
        dnsKeepaliveSec: Int = 0,
        dnsUdpTimeoutMs: Int = 0,
        dnsMaxAnswer: Int = 0,
        dnsSafeQname: Int = 0,
        dnsCountry: String = "IR",
        dnsDiscoveryList: String = "soar",
        dnsDiscoveryCustom: String = "",
        dnsResolverMode: String = "roundrobin",
        dnsRrSpread: Int = 0,
        dnsDnsttCompat: Boolean = false,
        dnsDiscovery: Boolean = true,
        dnsSocksUser: String = "",
        dnsSocksPass: String = "",
        dnsSshEnabled: Boolean = false,
        dnsSshHost: String = "",
        dnsSshPort: Int = 22,
        dnsSshUser: String = "",
        dnsSshPass: String = "",
        dnsSshPrivKey: String = "",
        dnsSshPassphrase: String = "",
        dnsScanLimit: Int = 0,
        dnsScanWorkers: Int = 0,
        dnsScanSource: String = "",
        connectionMode: String = "vpn",
        localListenIp: String = DEFAULT_PROXY_LISTEN_IP,
        localSocksPort: Int = DEFAULT_PROXY_SOCKS_PORT,
        localHttpPort: Int = DEFAULT_PROXY_HTTP_PORT,
        proxyAuthUser: String = "",
        proxyAuthPass: String = "",
        parsedWireguard: ParsedProxy? = null,
        masqueSni: String = "",
        masqueDeepSni: Boolean = false,
        proxyViaWarpInWarp: Boolean = false,
        warpLocationHint: String = "DE",
        aetherH3Opener: String = "auto",
        aetherNat64Country: String = "off",
        aetherHandshakeVia: String = "off",
        customDnsEnabled: Boolean = false,
        customDns: String = "",
        aiUnlockEnabled: Boolean = false,
        aiUnlockDns: String = "",
        torViaAether: Boolean = true,
        torTunnelType: String = "auto",
        torExitCountry: String = "auto",
        torBridges: String = "",
        torSocksPort: Int = 19050,
        torControlPort: Int = 19051,
        torCookiePath: String = "",
        firefoxAccessToken: String = "",
        firefoxRefreshToken: String = "",
        firefoxProxyPassJwt: String = "",
        firefoxRegion: String = "auto",
        firefoxProxyHost: String = "",
        firefoxTransport: String = "auto",
        warpIpMode: String = "all",
        aetherScanMode: String = "balanced",
        psiphonBeastWorkers: Int = 50
    ): String {
        val resolverArr = JSONArray()
        resolvers.forEach { resolverArr.put(it) }
        val suffixArr = JSONArray()
        if (domesticSplit) {
            IRANIAN_DIRECT_DOMAINS.forEach { suffixArr.put(it) }
        }
        val splitPkgArr = JSONArray()
        splitTunnelPackages
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
            .forEach { splitPkgArr.put(it) }

        val cleanListenIp = localListenIp.trim().ifEmpty { DEFAULT_PROXY_LISTEN_IP }
        val effSocksPort = localSocksPort.coerceIn(1024, 65535)
        val effHttpPort = localHttpPort.coerceIn(1024, 65535)
        val effConnMode = if (connectionMode.equals("proxy", ignoreCase = true)) "proxy" else "vpn"
        val isAetherMode = mode == "aether" || mode == "warp"
        val effEndpoint = if (isAetherMode && !aetherCustomEnabled) "" else endpoint
        val effMasqueSni = if ((isAetherMode || mode == "psiphon") && !aetherCustomEnabled) "" else masqueSni.trim()

        return JSONObject().apply {
            put("mode", mode)
            put("connection_mode", effConnMode)
            put("regime", regime)
            put("endpoint", effEndpoint)
            put("connect_timeout_sec", connectTimeoutSec.coerceIn(15, 360))
            put("sni", sni)
            if (effMasqueSni.isNotEmpty()) put("masque_sni", effMasqueSni)
            put("shared_secret", sharedSecret.ifEmpty { "ramer-session-key" })
            put("fragment_size", fragmentSize.coerceIn(0, 64))
            put("max_qps_per_resolver", maxQps.coerceIn(1, 10))
            put("resolvers", resolverArr)
            put("domestic_suffixes", suffixArr)
            put("bypass_iran", domesticSplit)
            put("split_tunnel_mode", splitTunnelMode.ifEmpty { "all" })
            put("split_tunnel_packages", splitPkgArr)
            put("enforce_e2e_encryption", enforceE2E)
            put("anti_amplification_lock", antiAmp)
            put("kill_switch", killSwitch)
            put("ad_blocker", adBlocker)
            put("custom_dns_enabled", customDnsEnabled)
            put("custom_dns", customDns.trim())
            put("ai_unlock_enabled", aiUnlockEnabled)
            put("ai_unlock_dns", aiUnlockDns.trim())
            put("local_socks_addr", "$cleanListenIp:$effSocksPort")
            put("local_http_addr", "$cleanListenIp:$effHttpPort")
            if (proxyAuthUser.trim().isNotEmpty()) {
                put("proxy_auth_user", proxyAuthUser.trim())
                put("proxy_auth_pass", proxyAuthPass)
            }
            val normIpMode = warpIpMode.trim().lowercase().let {
                if (it == "ipv4" || it == "ipv6") it else "all"
            }
            put("warp_ip_mode", normIpMode)

            fun appendAetherOptions() {
                val effSavedWarp = if (aetherCustomEnabled) savedWarpEndpoint else ""
                val fallbacksArr = JSONArray()
                val seenEps = HashSet<String>()
                if (effSavedWarp.isNotEmpty()) {
                    fallbacksArr.put(effSavedWarp)
                    seenEps.add(effSavedWarp)
                }
                CLEAN_WARP_ENDPOINTS.forEach {
                    val ep = "${it.ip}:${it.port}"
                    if (seenEps.add(ep)) fallbacksArr.put(ep)
                }
                if (warpDeepScan) {
                    DEEP_WARP_ENDPOINTS.forEach {
                        val ep = "${it.ip}:${it.port}"
                        if (seenEps.add(ep)) fallbacksArr.put(ep)
                    }
                }
                CLEAN_WARP_IPV6_ENDPOINTS.forEach {
                    val ep = formatEndpoint(it.ip, it.port)
                    if (seenEps.add(ep)) fallbacksArr.put(ep)
                }
                if (effSavedWarp.isNotEmpty()) put("saved_warp_endpoint", effSavedWarp)
                put("aether_custom_enabled", aetherCustomEnabled)
                put("aether_fast_connect", aetherFastConnect)
                put("warp_junk_count", warpJunkCount.coerceIn(0, 12))
                val normScanMode = aetherScanMode.trim().lowercase().let {
                    if (it in listOf("turbo", "balanced", "thorough", "verified", "ironclad")) it else if (warpDeepScan) "thorough" else "balanced"
                }
                put("warp_deep_scan", warpDeepScan || normScanMode in listOf("thorough", "verified", "ironclad"))
                put("aether_scan_mode", normScanMode)
                put("masque_deep_sni", masqueDeepSni)
                put("aether_proto", aetherProto.ifEmpty { "auto" })
                put("aether_transport", aetherTransport.ifEmpty { "auto" })
                put("aether_h3_opener", aetherH3Opener.ifEmpty { "auto" })
                put("aether_nat64_country", aetherNat64Country.ifEmpty { "off" })
                put("aether_handshake_via", aetherHandshakeVia.trim().ifEmpty { "off" })
                put("warp_fallbacks", fallbacksArr)
                if (warpCreds != null) {
                    put("warp_registration_ok", warpCreds.registrationMode == "cloudflare-live")
                    put("warp_private_key", warpCreds.privateKey)
                    put("warp_peer_public_key", warpCreds.peerPublicKey)
                    put("warp_local_ip", warpCreds.ipv4)
                    put("warp_reserved", JSONArray(warpCreds.reserved))
                }
            }

            when (mode) {
                "aether", "warp" -> {
                    appendAetherOptions()
                    if (psiphonDataDir.isNotEmpty()) put("psiphon_data_dir", psiphonDataDir)
                }
                "psiphon" -> {
                    val effCdnProvider = psiphonCdnProvider.ifEmpty { "auto" }
                    put("psiphon_mode", psiphonMode)
                    put("psiphon_direct_proto", psiphonDirectProto)
                    put("psiphon_cdn_proto", psiphonCdnProto.ifEmpty { "auto" })
                    put("psiphon_region", psiphonRegion)
                    put("psiphon_cdn_provider", effCdnProvider)
                    put("psiphon_cdn_host", psiphonCdnHost.ifEmpty { defaultSniForPsiphonProvider(effCdnProvider) })
                    put("psiphon_beast_mode", psiphonBeastMode)
                    put("psiphon_beast_workers", psiphonBeastWorkers.coerceIn(20, 150))
                    put("psiphon_deep_scan", psiphonDeepScan)
                    val effViaAether = psiphonViaAether && !psiphonProxyEnabled
                    put("psiphon_via_aether", effViaAether)
                    put("psiphon_proxy_enabled", psiphonProxyEnabled)
                    if (psiphonProxyEnabled) {
                        val effProxyMode = if (psiphonProxyMode.equals("system", ignoreCase = true)) "system" else "custom"
                        put("psiphon_proxy_mode", effProxyMode)
                        if (effProxyMode == "system") {
                            val sysProxy = readSystemHttpProxy()
                            if (sysProxy != null) {
                                put("psiphon_proxy_host", sysProxy.first)
                                put("psiphon_proxy_port", sysProxy.second)
                            }
                        } else {
                            put("psiphon_proxy_host", psiphonProxyHost.trim())
                            put("psiphon_proxy_port", psiphonProxyPort.coerceIn(1, 65535))
                            put("psiphon_proxy_auth", psiphonProxyAuth)
                            if (psiphonProxyAuth) {
                                put("psiphon_proxy_user", psiphonProxyUser.trim())
                                put("psiphon_proxy_pass", psiphonProxyPass)
                                if (psiphonProxyDomain.trim().isNotEmpty()) {
                                    put("psiphon_proxy_domain", psiphonProxyDomain.trim())
                                }
                            }
                        }
                    }
                    if (effViaAether) {
                        appendAetherOptions()
                    }
                    val normalizedCdnEdges = parsePsiphonEdgeIps(psiphonCdnEdgeIps)
                    if (normalizedCdnEdges.isNotEmpty()) {
                        put("psiphon_cdn_edge_ips", normalizedCdnEdges.joinToString(", "))
                    } else if (psiphonCdnEdgeIps.trim().isNotEmpty()) {
                        put("psiphon_cdn_edge_ips", psiphonCdnEdgeIps.trim())
                    }
                    if (psiphonSshUser.isNotEmpty()) put("psiphon_ssh_user", psiphonSshUser)
                    if (psiphonSshPass.isNotEmpty()) put("psiphon_ssh_pass", psiphonSshPass)
                    if (psiphonDataDir.isNotEmpty()) put("psiphon_data_dir", psiphonDataDir)
                }
                "tor", "onion", "tor-aether" -> {
                    put("tor_via_aether", torViaAether)
                    put("tor_tunnel_type", torTunnelType.trim().lowercase(Locale.US).ifEmpty { "auto" })
                    put("tor_exit_country", if (torExitCountry.equals("auto", ignoreCase = true)) "" else torExitCountry.trim().uppercase(Locale.US))
                    put("tor_bridges", torBridges.trim())
                    put("tor_socks_port", torSocksPort.coerceIn(1024, 65535))
                    put("tor_control_port", torControlPort.coerceIn(1024, 65535))
                    if (torCookiePath.isNotEmpty()) put("tor_cookie_path", torCookiePath)
                    if (torViaAether) {
                        appendAetherOptions()
                    }
                }
                "firefox" -> {
                    put("firefox_access_token", firefoxAccessToken.trim())
                    put("firefox_refresh_token", firefoxRefreshToken.trim())
                    put("firefox_proxypass_jwt", firefoxProxyPassJwt.trim())
                    put("firefox_region", firefoxRegion.trim().lowercase(Locale.US).ifEmpty { "auto" })
                    put("firefox_proxy_host", firefoxProxyHost.trim())
                    val normFfTransport = when (firefoxTransport.trim().lowercase(Locale.US)) {
                        "h1" -> "h1"
                        "h2" -> "h2"
                        "h3" -> "h3"
                        else -> "auto"
                    }
                    put("firefox_transport", normFfTransport)
                }
                "ikev2", "relay", "ikev2-eap" -> {
                    val effHost = ikev2Host.trim().ifEmpty { endpoint.substringBefore(":").trim() }
                    val effPort = ikev2Port.coerceIn(1, 65535)
                    put("ikev2_host", effHost)
                    put("ikev2_port", effPort)
                    put("ikev2_server_identity", ikev2ServerIdentity.trim())
                    put("ikev2_user", ikev2User.trim())
                    put("ikev2_pass", ikev2Pass)
                    put("ikev2_via_aether", ikev2ViaAether)
                    put("ikev2_auto_ca", ikev2AutoCa)
                    if (ikev2AutoCa) {
                        val caHashesHex = collectTrustedCaSpkiHashesHex()
                        if (caHashesHex.isNotEmpty()) put("ikev2_ca_hashes_hex", caHashesHex)
                    }
                    if (ikev2ViaAether) {
                        appendAetherOptions()
                    }
                }
                "xray", "vless", "vmess", "trojan", "ss", "anytls", "snell", "wireguard", "amneziawg", "socks", "http" -> {
                    if (mode == "anytls" && parsedWireguard != null) {
                        put("anytls_uri", parsedWireguard.rawConfigText.ifEmpty { buildProxyUriFromParsed(parsedWireguard) })
                        put("anytls_password", parsedWireguard.idOrPassword)
                        if (parsedWireguard.alpn.isNotEmpty()) put("anytls_alpn", parsedWireguard.alpn)
                        put("anytls_insecure", parsedWireguard.allowInsecure)
                    }
                    if (mode == "snell" && parsedWireguard != null) {
                        val canonicalSnellUri = buildProxyUriFromParsed(parsedWireguard)
                        put("snell_uri", canonicalSnellUri)
                        put("snell_psk", parsedWireguard.idOrPassword)
                        put("snell_version", parsedWireguard.snellVersion.coerceIn(1, 5))
                        if (parsedWireguard.snellObfs.isNotEmpty()) put("snell_obfs", parsedWireguard.snellObfs)
                        if (parsedWireguard.snellObfsHost.isNotEmpty()) put("snell_obfs_host", parsedWireguard.snellObfsHost)
                        if (parsedWireguard.snellObfsUri.isNotEmpty()) put("snell_obfs_uri", parsedWireguard.snellObfsUri)
                        if (parsedWireguard.snellUserKey.isNotEmpty()) put("snell_user_key", parsedWireguard.snellUserKey)
                    }
                    if (xrayConfigJson.isNotEmpty() && mode != "anytls" && mode != "snell") {
                        put("xray_config_json", xrayConfigJson)
                    }
                    if (proxyUuid.isNotEmpty()) put("proxy_uuid", proxyUuid)
                    if (proxyPassword.isNotEmpty()) put("proxy_password", proxyPassword)
                    put("proxy_network", proxyNetwork)
                    put("proxy_path", proxyPath)
                    put("proxy_security", proxySecurity)
                    if (proxyViaWarpInWarp) {
                        put("proxy_via_warp_in_warp", true)
                        put("warp_location_hint", warpLocationHint.trim().ifEmpty { "DE" })
                        appendAetherOptions()
                    }
                    if (parsedWireguard != null && (parsedWireguard.scheme == "wireguard" || parsedWireguard.scheme == "amneziawg")) {
                        put("wg_private_key", parsedWireguard.idOrPassword)
                        put("wg_peer_public_key", parsedWireguard.peerPublicKey)
                        put("wg_preshared_key", parsedWireguard.presharedKey)
                        put("wg_endpoint", formatEndpoint(parsedWireguard.host, parsedWireguard.port))
                        put("wg_local_ip", parsedWireguard.localIp.ifEmpty { "172.16.0.2/32" })
                        put("wg_dns", parsedWireguard.wgDns.ifEmpty { "1.1.1.1,8.8.8.8" })
                        put("wg_mtu", parsedWireguard.mtu)
                        if (parsedWireguard.reserved.isNotEmpty()) {
                            val resArr = JSONArray()
                            parsedWireguard.reserved.split(",").mapNotNull { it.trim().toIntOrNull() }.forEach { resArr.put(it) }
                            if (resArr.length() == 3) put("wg_reserved", resArr)
                        }
                        put("awg_jc", parsedWireguard.awgJc)
                        put("awg_jmin", parsedWireguard.awgJmin)
                        put("awg_jmax", parsedWireguard.awgJmax)
                        put("awg_s1", parsedWireguard.awgS1)
                        put("awg_s2", parsedWireguard.awgS2)
                        put("awg_h1", parsedWireguard.awgH1Range.ifEmpty { parsedWireguard.awgH1.toString() })
                        put("awg_h2", parsedWireguard.awgH2Range.ifEmpty { parsedWireguard.awgH2.toString() })
                        put("awg_h3", parsedWireguard.awgH3Range.ifEmpty { parsedWireguard.awgH3.toString() })
                        put("awg_h4", parsedWireguard.awgH4Range.ifEmpty { parsedWireguard.awgH4.toString() })
                        if (parsedWireguard.awgI1.isNotEmpty()) put("awg_i1", parsedWireguard.awgI1)
                        if (parsedWireguard.awgI2.isNotEmpty()) put("awg_i2", parsedWireguard.awgI2)
                        if (parsedWireguard.awgI3.isNotEmpty()) put("awg_i3", parsedWireguard.awgI3)
                        if (parsedWireguard.awgI4.isNotEmpty()) put("awg_i4", parsedWireguard.awgI4)
                        if (parsedWireguard.awgI5.isNotEmpty()) put("awg_i5", parsedWireguard.awgI5)
                    }
                }
                "blackout-dns", "dns", "soar", "soar_ssh", "dnstt", "dnstt_ssh", "vaydns", "vaydns_ssh", "sayedns", "sayedns_ssh", "noizdns", "noizdns_ssh", "doh" -> {
                    put("dns_engine", dnsEngine.ifEmpty { "soar" })
                    put("dns_domain", dnsDomain.trim())
                    put("dns_pubkey", dnsPubKey.trim())
                    if (dnsDoHUrl.trim().isNotEmpty()) put("dns_doh_url", dnsDoHUrl.trim())
                    put("dns_transport", dnsTransport.ifEmpty { "udp" })
                    put("dns_tcp_mode", dnsTcpMode.ifEmpty { "auto" })
                    put("dns_discovery", dnsDiscovery)
                    put("dns_country", dnsCountry.ifEmpty { "IR" })
                    put("dns_discovery_list", dnsDiscoveryList.ifEmpty { "soar" })
                    if (dnsDiscoveryCustom.trim().isNotEmpty()) put("dns_discovery_custom", dnsDiscoveryCustom.trim())
                    put("dns_resolver_mode", dnsResolverMode.ifEmpty { "roundrobin" })
                    if (dnsRrSpread > 0) put("dns_rr_spread", dnsRrSpread)
                    put("dns_dnstt_compat", dnsDnsttCompat || dnsEngine.startsWith("dnstt") || dnsEngine.startsWith("sayedns") || dnsEngine.startsWith("noizdns"))
                    if (dnsRecordType.trim().isNotEmpty()) put("dns_record_type", dnsRecordType.trim().uppercase(Locale.US))
                    if (dnsPayloadSize > 0) put("dns_payload_size", dnsPayloadSize)
                    if (dnsMaxQname > 0) put("dns_max_qname_len", dnsMaxQname)
                    if (dnsMaxLabels > 0) put("dns_max_num_labels", dnsMaxLabels)
                    if (dnsClientIdSize > 0) put("dns_client_id_size", dnsClientIdSize)
                    if (dnsRps > 0) put("dns_rps", dnsRps)
                    if (dnsIdleTimeoutSec > 0) put("dns_idle_timeout_sec", dnsIdleTimeoutSec)
                    if (dnsKeepaliveSec > 0) put("dns_keepalive_sec", dnsKeepaliveSec)
                    if (dnsUdpTimeoutMs > 0) put("dns_udp_timeout_ms", dnsUdpTimeoutMs)
                    if (dnsMaxAnswer > 0) put("dns_max_answer", dnsMaxAnswer)
                    if (dnsSafeQname > 0) put("dns_safe_qname", dnsSafeQname)
                    if (dnsSocksUser.trim().isNotEmpty()) put("dns_socks_user", dnsSocksUser.trim())
                    if (dnsSocksPass.isNotEmpty()) put("dns_socks_pass", dnsSocksPass)
                    put("dns_ssh_enabled", dnsSshEnabled || dnsEngine.endsWith("_ssh"))
                    if (dnsSshHost.trim().isNotEmpty()) put("dns_ssh_host", dnsSshHost.trim())
                    put("dns_ssh_port", dnsSshPort.coerceIn(1, 65535))
                    if (dnsSshUser.trim().isNotEmpty()) put("dns_ssh_user", dnsSshUser.trim())
                    if (dnsSshPass.isNotEmpty()) put("dns_ssh_pass", dnsSshPass)
                    if (dnsSshPrivKey.trim().isNotEmpty()) put("dns_ssh_priv_key", dnsSshPrivKey.trim())
                    if (dnsSshPassphrase.isNotEmpty()) put("dns_ssh_passphrase", dnsSshPassphrase)
                    if (dnsScanLimit != 0) put("dns_scan_limit", dnsScanLimit)
                    if (dnsScanWorkers > 0) put("dns_scan_workers", dnsScanWorkers)
                    if (dnsScanSource.trim().isNotEmpty()) put("dns_scan_source", dnsScanSource.trim().lowercase(Locale.US))
                }
            }
        }.toString(2)
    }

    fun decodeSubscriptionTitle(rawHeader: String?): String {
        val raw = (rawHeader ?: "").trim()
        if (raw.isEmpty()) return ""
        if (raw.lowercase(Locale.US).startsWith("base64:")) {
            return try {
                val b64 = raw.substring("base64:".length).trim().replace('-', '+').replace('_', '/')
                val padded = b64 + "=".repeat((4 - b64.length % 4) % 4)
                String(Base64.decode(padded, Base64.DEFAULT), Charsets.UTF_8).trim()
            } catch (_: Throwable) {
                raw
            }
        }
        return try {
            URLDecoder.decode(raw, "UTF-8").trim()
        } catch (_: Throwable) {
            raw
        }
    }

    fun extractFilenameFromDisposition(header: String?): String {
        val raw = (header ?: "").trim()
        if (raw.isEmpty()) return ""
        val utf8Match = Regex("filename\\*\\s*=\\s*(?:utf-8|UTF-8)''([^;]+)").find(raw)
        if (utf8Match != null) {
            val v = utf8Match.groupValues[1].trim().trim('"', '\'')
            return try {
                URLDecoder.decode(v, "UTF-8")
            } catch (_: Throwable) {
                v
            }
        }
        val plainMatch = Regex("filename\\s*=\\s*\"([^\"]+)\"|filename\\s*=\\s*([^;\\s]+)", RegexOption.IGNORE_CASE).find(raw)
        return (plainMatch?.groupValues?.getOrNull(1)?.ifEmpty { null }
            ?: plainMatch?.groupValues?.getOrNull(2) ?: "")
            .trim()
            .trim('"', '\'')
    }

    fun parseSubscriptionUserinfo(rawHeader: String?): LongArray {
        var upload = 0L
        var download = 0L
        var total = 0L
        var expire = 0L
        val raw = (rawHeader ?: "").trim()
        if (raw.isEmpty()) return longArrayOf(0L, 0L, 0L, 0L)
        for (part in raw.split(Regex("[;\\s,]+"))) {
            val eq = part.indexOf('=')
            if (eq <= 0) continue
            val k = part.substring(0, eq).trim().lowercase(Locale.US)
            val vDouble = part.substring(eq + 1).trim().toDoubleOrNull() ?: continue
            if (!vDouble.isFinite() || vDouble < 0.0) continue
            val v = vDouble.toLong()
            when (k) {
                "upload" -> upload = v
                "download" -> download = v
                "total" -> total = v
                "expire" -> expire = if (v > 1_000_000_000_000L) v / 1000L else v
            }
        }
        return longArrayOf(upload, download, total, expire)
    }

    fun formatSubscriptionBytes(bytes: Long): String {
        val safe = max(0L, bytes)
        return when {
            safe < 1024L -> "$safe B"
            safe < 1024L * 1024L -> String.format(Locale.US, "%.1f KB", safe / 1024.0)
            safe < 1024L * 1024L * 1024L -> String.format(Locale.US, "%.1f MB", safe / (1024.0 * 1024.0))
            safe < 1024L * 1024L * 1024L * 1024L -> String.format(Locale.US, "%.2f GB", safe / (1024.0 * 1024.0 * 1024.0))
            else -> String.format(Locale.US, "%.2f TB", safe / (1024.0 * 1024.0 * 1024.0 * 1024.0))
        }
    }

    fun computeSubscriptionMetrics(
        sub: V2raySubscriptionData,
        nowMs: Long = System.currentTimeMillis()
    ): V2raySubscriptionMetrics {
        val usedBytes = max(0L, sub.uploadBytes + sub.downloadBytes)
        val hasVolumeLimit = sub.totalBytes > 0L
        val totalBytes = if (hasVolumeLimit) sub.totalBytes else null
        val remainingBytes = if (hasVolumeLimit) max(0L, sub.totalBytes - usedBytes) else null
        val usagePercent = if (hasVolumeLimit && sub.totalBytes > 0L) {
            ((usedBytes.toDouble() / sub.totalBytes.toDouble()) * 100.0).roundToInt().coerceIn(0, 100)
        } else {
            null
        }

        val hasExpiry = sub.expireUnixSec > 0L
        val nowSec = nowMs / 1000L
        val remainingSeconds = if (hasExpiry) sub.expireUnixSec - nowSec else null

        val expiryLabel = if (hasExpiry && remainingSeconds != null) {
            when {
                remainingSeconds <= 0L -> "منقضی شده"
                remainingSeconds < 3600L -> "${max(1L, ceil(remainingSeconds / 60.0).toLong())} دقیقه مانده"
                remainingSeconds < 86400L -> "${ceil(remainingSeconds / 3600.0).toLong()} ساعت مانده"
                else -> {
                    val days = remainingSeconds / 86400L
                    val hours = (remainingSeconds % 86400L) / 3600L
                    if (hours > 0L && days < 7L) "$days روز و $hours ساعت مانده" else "$days روز مانده"
                }
            }
        } else {
            "نامحدود"
        }

        val isExpired = hasExpiry && remainingSeconds != null && remainingSeconds <= 0L
        val isDepleted = hasVolumeLimit && remainingBytes != null && remainingBytes <= 0L
        val isNearVolume = hasVolumeLimit && usagePercent != null && usagePercent >= 80
        val isNearExpiry = hasExpiry && remainingSeconds != null && remainingSeconds in 1L..(3L * 86400L)

        val status = when {
            isExpired -> "expired"
            isDepleted -> "depleted"
            isNearVolume || isNearExpiry -> "warning"
            !hasVolumeLimit && !hasExpiry -> "unlimited"
            else -> "active"
        }

        val statusLabel = when (status) {
            "expired" -> "منقضی شده"
            "depleted" -> "اتمام حجم"
            "warning" -> "رو به اتمام"
            "unlimited" -> "نامحدود"
            else -> "فعال"
        }

        val volumeSummaryLabel = if (hasVolumeLimit && totalBytes != null) {
            "${formatSubscriptionBytes(usedBytes)} مصرف از ${formatSubscriptionBytes(totalBytes)}"
        } else if (usedBytes > 0L) {
            "${formatSubscriptionBytes(usedBytes)} مصرف (حجم نامحدود)"
        } else {
            "حجم نامحدود"
        }

        val remainingVolumeLabel = if (hasVolumeLimit && remainingBytes != null) {
            "${formatSubscriptionBytes(remainingBytes)} باقیمانده"
        } else {
            "نامحدود"
        }

        return V2raySubscriptionMetrics(
            usedBytes = usedBytes,
            remainingBytes = remainingBytes,
            totalBytes = totalBytes,
            usagePercent = usagePercent,
            hasVolumeLimit = hasVolumeLimit,
            hasExpiry = hasExpiry,
            remainingSeconds = remainingSeconds,
            status = status,
            statusLabel = statusLabel,
            volumeSummaryLabel = volumeSummaryLabel,
            remainingVolumeLabel = remainingVolumeLabel,
            expiryLabel = expiryLabel
        )
    }

    private val subSchemeRegex = Regex("^(vless|vmess|trojan|ss|anytls|snell|wireguard|wg|amneziawg|awg|vpn|socks|socks4|socks4a|socks5|socks5h|http|https|json)://", RegexOption.IGNORE_CASE)
    private val inlineProxyUriRegex = Regex("(vless|vmess|trojan|ss|anytls|snell|wireguard|wg|amneziawg|awg|vpn|socks|socks4|socks4a|socks5|socks5h|http|https)://[^\\s<>\"'`]+", RegexOption.IGNORE_CASE)

    fun extractMultipleProxyUris(rawText: String): List<String> {
        val raw = rawText.trim().trimStart('\uFEFF')
        if (raw.isEmpty()) return emptyList()
        val (sub, _) = parseV2raySubscriptionBody(url = "", body = raw)
        if (sub != null && sub.uris.isNotEmpty()) {
            return sub.uris
        }
        val (single, singleErr) = parseProxyUri(raw)
        if (singleErr == null && single != null) {
            return listOf(single.rawXrayJson ?: buildProxyUriFromParsed(single).ifEmpty { raw })
        }
        return emptyList()
    }

    fun parseV2raySubscriptionBody(
        url: String,
        body: String,
        userinfoHeader: String? = null,
        profileTitleHeader: String? = null,
        dispositionHeader: String? = null,
        updateIntervalHeader: String? = null,
        customTitle: String? = null
    ): Pair<V2raySubscriptionData?, String?> {
        val rawBody = body.trim().trimStart('\uFEFF')
        if (rawBody.isEmpty()) {
            return Pair(null, "پاسخ لینک اشتراک خالی است.")
        }

        var decodedText = rawBody
        val looksRawJson = rawBody.startsWith("{") || rawBody.startsWith("[")
        val hasWgIni = rawBody.contains("[Interface]", ignoreCase = true) && rawBody.contains("[Peer]", ignoreCase = true)
        val hasDirectProxyLines = !looksRawJson && (hasWgIni || inlineProxyUriRegex.containsMatchIn(rawBody) || rawBody.lineSequence().any {
            val t = it.trim()
            subSchemeRegex.containsMatchIn(t) || t.startsWith("{")
        })
        if (!looksRawJson && !hasDirectProxyLines && !rawBody.contains("#profile-title") && !rawBody.contains("#subscription-userinfo")) {
            try {
                val compact = rawBody.replace(Regex("\\s+"), "").replace('-', '+').replace('_', '/')
                val padded = compact + "=".repeat((4 - compact.length % 4) % 4)
                val candidate = String(Base64.decode(padded, Base64.DEFAULT), Charsets.UTF_8)
                val candTrim = candidate.trim().trimStart('\uFEFF')
                if (
                    subSchemeRegex.containsMatchIn(candTrim) ||
                    inlineProxyUriRegex.containsMatchIn(candTrim) ||
                    (candTrim.contains("[Interface]", ignoreCase = true) && candTrim.contains("[Peer]", ignoreCase = true)) ||
                    candTrim.contains("://") ||
                    candTrim.contains("#profile-title") ||
                    candTrim.startsWith("{") ||
                    candTrim.startsWith("[")
                ) {
                    decodedText = candidate
                }
            } catch (_: Throwable) {
            }
        }

        var bodyTitle = ""
        var bodyUserinfo = ""
        var bodyUpdateHrs = 0
        val validUris = mutableListOf<String>()
        val seen = HashSet<String>()
        val skippedDiagnostics = mutableListOf<String>()

        fun addCandidate(candidateText: String) {
            val (parsed, err) = parseProxyUri(candidateText)
            if (err == null && parsed != null) {
                val canonical = parsed.rawXrayJson ?: buildProxyUriFromParsed(parsed).ifEmpty { candidateText.trim() }
                if (seen.add(canonical)) {
                    validUris.add(canonical)
                }
            } else if (!err.isNullOrBlank()) {
                skippedDiagnostics.add(err)
                try {
                    android.util.Log.w("RamerConfig", "Skipped subscription entry: $err")
                } catch (_: Throwable) {
                }
            }
        }

        if (decodedText.contains("[Interface]", ignoreCase = true) && decodedText.contains("[Peer]", ignoreCase = true)) {
            val iniChunks = decodedText.split(Regex("(?im)(?=^\\[Interface\\])"))
                .map { it.trim() }
                .filter { it.contains("[Interface]", ignoreCase = true) && it.contains("[Peer]", ignoreCase = true) }
            for (chunk in iniChunks) {
                addCandidate(chunk)
            }
        }

        val cleanedFull = sanitizeJsonText(decodedText)
        if (validUris.isEmpty() && cleanedFull.startsWith("[")) {
            try {
                val arr = JSONArray(cleanedFull)
                for (i in 0 until arr.length()) {
                    val elem = arr.optJSONObject(i) ?: continue
                    val extracted = convertSingBoxOutboundToEntry(elem, skippedDiagnostics)
                    if (extracted != null) addCandidate(extracted) else addCandidate(elem.toString())
                }
            } catch (_: Throwable) {
            }
        } else if (validUris.isEmpty() && cleanedFull.startsWith("{")) {
            try {
                val rootObj = JSONObject(cleanedFull)
                val outboundsArr = rootObj.optJSONArray("outbounds")
                val endpointsArr = rootObj.optJSONArray("endpoints")
                if (outboundsArr != null || endpointsArr != null) {
                    if (outboundsArr != null) {
                        for (i in 0 until outboundsArr.length()) {
                            val ob = outboundsArr.optJSONObject(i) ?: continue
                            val entry = convertSingBoxOutboundToEntry(ob, skippedDiagnostics) ?: continue
                            addCandidate(entry)
                        }
                    }
                    if (endpointsArr != null) {
                        for (i in 0 until endpointsArr.length()) {
                            val ep = endpointsArr.optJSONObject(i) ?: continue
                            val entry = convertSingBoxOutboundToEntry(ep, skippedDiagnostics) ?: continue
                            addCandidate(entry)
                        }
                    }
                }
            } catch (_: Throwable) {
            }
            if (validUris.isEmpty()) {
                addCandidate(cleanedFull)
            }
        }

        if (validUris.isEmpty()) {
            for (rawLine in decodedText.lineSequence()) {
                val line = rawLine.trim()
                if (line.isEmpty()) continue
                if (line.startsWith("#")) {
                    val lower = line.lowercase(Locale.US)
                    when {
                        lower.startsWith("#profile-title:") -> bodyTitle = decodeSubscriptionTitle(line.substring("#profile-title:".length))
                        lower.startsWith("#subscription-userinfo:") -> bodyUserinfo = line.substring("#subscription-userinfo:".length).trim()
                        lower.startsWith("#profile-update-interval:") -> {
                            bodyUpdateHrs = line.substring("#profile-update-interval:".length).trim().toIntOrNull()?.coerceAtLeast(0) ?: 0
                        }
                    }
                    continue
                }
                if (subSchemeRegex.containsMatchIn(line) || line.startsWith("{")) {
                    val inlineMatches = inlineProxyUriRegex.findAll(line).toList()
                    if (inlineMatches.size > 1) {
                        inlineMatches.forEach { m -> addCandidate(m.value) }
                    } else {
                        addCandidate(line)
                    }
                } else {
                    inlineProxyUriRegex.findAll(line).forEach { m ->
                        addCandidate(m.value)
                    }
                }
            }
        }

        if (validUris.isEmpty()) {
            val detail = skippedDiagnostics.firstOrNull()?.let { " (دلیل: $it)" }.orEmpty()
            return Pair(null, "هیچ کانفیگ معتبر V2Ray، WireGuard، Amnezia یا JSON در لینک اشتراک پیدا نشد.$detail")
        }

        val infoArr = parseSubscriptionUserinfo(userinfoHeader?.trim()?.ifEmpty { null } ?: bodyUserinfo)
        val hdrTitle = decodeSubscriptionTitle(profileTitleHeader)
        val dispTitle = extractFilenameFromDisposition(dispositionHeader)
        val fallbackHost = try {
            if (url.trim().isNotEmpty()) URL(url.trim()).host.ifEmpty { "اشتراک V2Ray" } else "اشتراک V2Ray"
        } catch (_: Throwable) {
            "اشتراک V2Ray"
        }
        val cleanCustomTitle = customTitle?.trim()?.take(80).orEmpty()
        val title = cleanCustomTitle.ifEmpty {
            hdrTitle.ifEmpty { bodyTitle.ifEmpty { dispTitle.ifEmpty { fallbackHost } } }
        }
        val hdrHrs = updateIntervalHeader?.trim()?.toIntOrNull()?.coerceAtLeast(0) ?: 0
        val updateHrs = if (hdrHrs > 0) hdrHrs else bodyUpdateHrs

        val sub = V2raySubscriptionData(
            id = "sub_${System.currentTimeMillis()}_${absHashShort(url.ifEmpty { title })}",
            title = title,
            url = url.trim(),
            uploadBytes = infoArr[0],
            downloadBytes = infoArr[1],
            totalBytes = infoArr[2],
            expireUnixSec = infoArr[3],
            updateIntervalHours = updateHrs,
            updatedAtMs = System.currentTimeMillis(),
            uris = validUris,
            customTitle = cleanCustomTitle.isNotEmpty()
        )
        return Pair(sub, null)
    }

    private fun absHashShort(s: String): String {
        var h = 2166136261L
        for (ch in s) {
            h = h xor ch.code.toLong()
            h *= 16777619L
        }
        return (h and 0x7FFFFFFFL).toString(36)
    }

    fun isPublicRoutableIp(rawIp: String): Boolean {
        val clean = rawIp.trim().removePrefix("[").removeSuffix("]").substringBefore('%')
        if (clean.isEmpty()) return false
        return try {
            val addr = InetAddress.getByName(clean)
            isPublicInetAddress(addr)
        } catch (_: Throwable) {
            false
        }
    }

    private fun isPublicInetAddress(addr: InetAddress): Boolean {
        if (addr.isAnyLocalAddress || addr.isLoopbackAddress || addr.isLinkLocalAddress ||
            addr.isSiteLocalAddress || addr.isMulticastAddress
        ) {
            return false
        }
        val b = addr.address
        if (addr is Inet4Address && b.size == 4) {
            val b0 = b[0].toInt() and 0xFF
            val b1 = b[1].toInt() and 0xFF
            if (b0 == 0 || b0 == 10 || b0 == 127) return false
            if (b0 == 100 && b1 in 64..127) return false // CGNAT & Alibaba metadata 100.100.100.200
            if (b0 == 169 && b1 == 254) return false // Link-local & AWS/GCP/Azure/ECS metadata
            if (b0 == 172 && b1 in 16..31) return false
            if (b0 == 192 && b1 == 168) return false
            if (b0 == 192 && b1 == 0 && (b[2].toInt() and 0xFF) == 0) return false
            if (b0 == 192 && b1 == 0 && (b[2].toInt() and 0xFF) == 2) return false
            if (b0 == 198 && (b1 == 18 || b1 == 19)) return false
            if (b0 == 198 && b1 == 51 && (b[2].toInt() and 0xFF) == 100) return false
            if (b0 == 203 && b1 == 0 && (b[2].toInt() and 0xFF) == 113) return false
            if (b0 >= 224) return false
            return true
        }
        if (addr is Inet6Address && b.size == 16) {
            val b0 = b[0].toInt() and 0xFF
            val b1 = b[1].toInt() and 0xFF
            // :: and ::1
            val allZeroPrefix = (0 until 15).all { b[it].toInt() == 0 }
            if (allZeroPrefix && ((b[15].toInt() and 0xFF) == 0 || (b[15].toInt() and 0xFF) == 1)) return false
            // ::ffff:0:0/96 IPv4-mapped
            if ((0 until 10).all { b[it].toInt() == 0 } && (b[10].toInt() and 0xFF) == 0xFF && (b[11].toInt() and 0xFF) == 0xFF) {
                val mappedV4 = InetAddress.getByAddress(b.copyOfRange(12, 16))
                return isPublicInetAddress(mappedV4)
            }
            if ((b0 and 0xFE) == 0xFC) return false // ULA fc00::/7
            if (b0 == 0xFE && (b1 and 0xC0) == 0x80) return false // fe80::/10 link-local
            if (b0 == 0xFE && (b1 and 0xC0) == 0xC0) return false // fec0::/10 deprecated site-local
            if (b0 == 0xFF) return false // ff00::/8 multicast
            // 64:ff9b::/96 NAT64
            if (b0 == 0x00 && b1 == 0x64 && (b[2].toInt() and 0xFF) == 0xFF && (b[3].toInt() and 0xFF) == 0x9B) return false
            // 2001:db8::/32 doc
            if (b0 == 0x20 && b1 == 0x01 && (b[2].toInt() and 0xFF) == 0x0D && (b[3].toInt() and 0xFF) == 0xB8) return false
            return true
        }
        return false
    }

    fun validatePublicSubscriptionUrl(rawUrl: String, skipDnsResolution: Boolean = false): String? {
        val clean = rawUrl.trim()
        val uri = try {
            URL(clean)
        } catch (_: Throwable) {
            return "لینک نامعتبر است."
        }
        val scheme = uri.protocol.lowercase(Locale.US)
        if (scheme != "https" && scheme != "http") {
            return "آدرس لینک اشتراک باید با https:// یا http:// شروع شود."
        }
        if (!uri.userInfo.isNullOrEmpty()) {
            return "استفاده از نام کاربری یا رمز عبور در آدرس مجاز نیست."
        }
        val host = uri.host.trim().removePrefix("[").removeSuffix("]").lowercase(Locale.US)
        if (host.isEmpty()) {
            return "هاست لینک نامعتبر است."
        }
        if (host == "localhost" || host == "metadata" || host == "metadata.google.internal" ||
            host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".arpa")
        ) {
            return "آدرس‌های داخلی یا لوکال مجاز نیستند."
        }
        val port = uri.port
        if (port != -1 && port != 80 && port != 443 && port < 1024) {
            return "پورت مقصد در آدرس اشتراک مجاز نیست."
        }
        val looksLikeIpLiteral = host.all { it in '0'..'9' || it == '.' } || host.contains(":")
        if (skipDnsResolution && !looksLikeIpLiteral) {
            // When routing through Ramer's active local SOCKS5 proxy during a DNS/internet blackout,
            // defer hostname resolution to the remote tunnel exit instead of failing local DNS lookup.
            return null
        }
        return try {
            val addrs = InetAddress.getAllByName(host)
            if (addrs.isEmpty() || addrs.any { !isPublicInetAddress(it) }) {
                "دسترسی به آدرس‌های خصوصی، لوکال یا متادیتا مسدود شده است."
            } else {
                null
            }
        } catch (_: Throwable) {
            "نام دامنه قابل حل نبود."
        }
    }

    private data class RawSubResponse(
        val body: String,
        val userinfo: String?,
        val profileTitle: String?,
        val disposition: String?,
        val updateInterval: String?
    )

    private val singBoxWarningRegex = Regex(
        "(use\\s+sing-?box|سینگ\\s*باکس|سینک\\s*باکس|سینگ‌باکس|سینک‌باکس|update\\s+your\\s+(client|app)|unsupported\\s+client|در\\s+سینگ|در\\s+سینک|با\\s+سینگ|با\\s+سینک)",
        RegexOption.IGNORE_CASE
    )

    private fun subLooksLikeSingBoxPlaceholder(sub: V2raySubscriptionData?, rawBody: String): Boolean {
        if (sub == null || sub.uris.isEmpty()) return true
        val tags = sub.uris.mapNotNull { u ->
            val p = parseProxyUri(u).first
            (p?.tag.orEmpty() + " " + p?.host.orEmpty()).trim().ifEmpty { null }
        }
        val warningHits = tags.count { singBoxWarningRegex.containsMatchIn(it) }
        if (warningHits > 0) {
            return true
        }
        if (sub.uris.size <= 2 && singBoxWarningRegex.containsMatchIn(rawBody.take(4096))) {
            return true
        }
        return false
    }

    private fun fetchRawSubscriptionWithUa(
        cleanUrl: String,
        userAgent: String,
        proxyPort: Int = 0,
        fastTimeout: Boolean = false
    ): Pair<RawSubResponse?, String?> {
        val useProxy = proxyPort in 1..65535
        var currentUrl = cleanUrl
        var redirects = 0
        while (redirects <= 3) {
            validatePublicSubscriptionUrl(currentUrl, skipDnsResolution = useProxy)?.let { errMsg ->
                return Pair(null, errMsg)
            }
            var conn: HttpURLConnection? = null
            try {
                val urlObj = URL(currentUrl)
                val rawConn = if (useProxy) {
                    val socksProxy = java.net.Proxy(
                        java.net.Proxy.Type.SOCKS,
                        java.net.InetSocketAddress("127.0.0.1", proxyPort)
                    )
                    urlObj.openConnection(socksProxy)
                } else {
                    urlObj.openConnection()
                }
                conn = (rawConn as HttpURLConnection).apply {
                    requestMethod = "GET"
                    instanceFollowRedirects = false
                    connectTimeout = if (fastTimeout && !useProxy) 7500 else 14000
                    readTimeout = if (fastTimeout && !useProxy) 11000 else 18000
                    setRequestProperty("User-Agent", userAgent)
                    setRequestProperty("Accept", "application/json, text/plain, */*")
                }
                val status = conn.responseCode
                if (status in listOf(301, 302, 303, 307, 308)) {
                    val loc = conn.getHeaderField("Location")?.trim() ?: ""
                    if (loc.isEmpty()) {
                        return Pair(null, "ریدایرکت نامعتبر از سرور اشتراک.")
                    }
                    val resolved = URL(urlObj, loc).toString()
                    validatePublicSubscriptionUrl(resolved, skipDnsResolution = useProxy)?.let { errMsg ->
                        return Pair(null, "ریدایرکت غیرمجاز از سرور اشتراک: $errMsg")
                    }
                    currentUrl = resolved
                    redirects++
                    continue
                }
                if (status < 200 || status >= 300) {
                    return Pair(null, "سرور اشتراک کد خطای HTTP $status برگرداند.")
                }

                val maxBytes = 12 * 1024 * 1024
                val baos = ByteArrayOutputStream()
                conn.inputStream.use { input ->
                    val buf = ByteArray(8192)
                    var totalRead = 0
                    while (true) {
                        val n = input.read(buf)
                        if (n <= 0) break
                        totalRead += n
                        if (totalRead > maxBytes) {
                            return Pair(null, "حجم پاسخ اشتراک بیش از حد مجاز (۱۲ مگابایت) است.")
                        }
                        baos.write(buf, 0, n)
                    }
                }

                val bodyStr = baos.toString("UTF-8")
                fun headerIgnoreCase(name: String): String? {
                    conn.headerFields?.forEach { (k, vals) ->
                        if (k != null && k.equals(name, ignoreCase = true) && !vals.isNullOrEmpty()) {
                            return vals.firstOrNull()
                        }
                    }
                    return conn.getHeaderField(name)
                }

                return Pair(
                    RawSubResponse(
                        body = bodyStr,
                        userinfo = headerIgnoreCase("Subscription-Userinfo"),
                        profileTitle = headerIgnoreCase("Profile-Title"),
                        disposition = headerIgnoreCase("Content-Disposition"),
                        updateInterval = headerIgnoreCase("Profile-Update-Interval")
                    ),
                    null
                )
            } catch (t: Throwable) {
                return Pair(null, "دریافت لینک اشتراک ناموفق بود: ${t.message ?: "خطای شبکه"}")
            } finally {
                try {
                    conn?.disconnect()
                } catch (_: Throwable) {
                }
            }
        }
        return Pair(null, "تعداد ریدایرکت‌های لینک اشتراک بیش از حد مجاز است.")
    }

    private fun fetchV2raySubscriptionSingleMode(
        cleanUrl: String,
        customTitle: String?,
        proxyPort: Int,
        fastTimeout: Boolean
    ): Pair<V2raySubscriptionData?, String?> {
        val useProxy = proxyPort in 1..65535
        validatePublicSubscriptionUrl(cleanUrl, skipDnsResolution = useProxy)?.let { errMsg ->
            return Pair(null, errMsg)
        }

        // Try v2rayNG first, then automatically fall back to Sing-Box User-Agents
        // whenever the subscription fails, is empty, or returns a "use sing-box" notice.
        val userAgents = listOf(
            "v2rayNG/1.9.16",
            "SFA/1.11.0 (sing-box 1.11.0)",
            "sing-box 1.11.0"
        )
        var bestSub: V2raySubscriptionData? = null
        var bestIsPlaceholder = true
        var lastErr: String? = null
        var savedUserinfo: String? = null
        var savedTitle: String? = null
        var savedDisp: String? = null
        var savedInterval: String? = null

        for (ua in userAgents) {
            val (resp, netErr) = fetchRawSubscriptionWithUa(cleanUrl, ua, proxyPort = proxyPort, fastTimeout = fastTimeout)
            if (resp == null) {
                lastErr = netErr ?: lastErr
                continue
            }
            if (savedUserinfo.isNullOrBlank()) savedUserinfo = resp.userinfo
            if (savedTitle.isNullOrBlank()) savedTitle = resp.profileTitle
            if (savedDisp.isNullOrBlank()) savedDisp = resp.disposition
            if (savedInterval.isNullOrBlank()) savedInterval = resp.updateInterval

            val (parsedSub, parseErr) = parseV2raySubscriptionBody(
                url = cleanUrl,
                body = resp.body,
                userinfoHeader = resp.userinfo ?: savedUserinfo,
                profileTitleHeader = resp.profileTitle ?: savedTitle,
                dispositionHeader = resp.disposition ?: savedDisp,
                updateIntervalHeader = resp.updateInterval ?: savedInterval,
                customTitle = customTitle
            )
            if (parsedSub == null) {
                lastErr = parseErr ?: lastErr
                continue
            }
            val isPlaceholder = subLooksLikeSingBoxPlaceholder(parsedSub, resp.body)
            val prev = bestSub
            if (prev == null || (bestIsPlaceholder && !isPlaceholder) ||
                (isPlaceholder == bestIsPlaceholder && parsedSub.uris.size > prev.uris.size)
            ) {
                bestSub = parsedSub
                bestIsPlaceholder = isPlaceholder
            }
            if (!isPlaceholder && parsedSub.uris.isNotEmpty()) {
                return Pair(bestSub, null)
            }
        }

        if (bestSub != null) {
            return Pair(bestSub, null)
        }
        return Pair(null, lastErr ?: "دریافت لینک اشتراک ناموفق بود.")
    }

    /**
     * Fetches a V2Ray/sing-box subscription trying DIRECT internet first.
     * If direct fetch fails and [fallbackProxyPort] > 0 (an active VPN tunnel inside Ramer),
     * automatically retries over SOCKS5 127.0.0.1:[fallbackProxyPort].
     * Returns Triple(subscription, error, usedVpnProxy).
     */
    fun fetchV2raySubscriptionWithSource(
        rawUrl: String,
        customTitle: String? = null,
        fallbackProxyPort: Int = 0
    ): Triple<V2raySubscriptionData?, String?, Boolean> {
        val cleanUrl = rawUrl.trim()
        val hasVpnFallback = fallbackProxyPort in 1..65535
        val (directSub, directErr) = fetchV2raySubscriptionSingleMode(
            cleanUrl = cleanUrl,
            customTitle = customTitle,
            proxyPort = 0,
            fastTimeout = hasVpnFallback
        )
        if (directSub != null && directSub.uris.isNotEmpty()) {
            return Triple(directSub, null, false)
        }
        if (hasVpnFallback) {
            val (proxySub, proxyErr) = fetchV2raySubscriptionSingleMode(
                cleanUrl = cleanUrl,
                customTitle = customTitle,
                proxyPort = fallbackProxyPort,
                fastTimeout = false
            )
            if (proxySub != null && proxySub.uris.isNotEmpty()) {
                return Triple(proxySub, null, true)
            }
            return Triple(null, proxyErr ?: directErr ?: "دریافت لینک اشتراک (مستقیم و با فیلترشکن فعال) ناموفق بود.", false)
        }
        return Triple(null, directErr ?: "دریافت لینک اشتراک ناموفق بود.", false)
    }

    fun fetchV2raySubscription(
        rawUrl: String,
        customTitle: String? = null,
        fallbackProxyPort: Int = 0
    ): Pair<V2raySubscriptionData?, String?> {
        val (sub, err, _) = fetchV2raySubscriptionWithSource(rawUrl, customTitle, fallbackProxyPort)
        return Pair(sub, err)
    }

    /**
     * Fetches a subscription or free repository with 1 initial attempt + retries (default 3 total attempts)
     * and short linear backoff. When [fallbackProxyPort] is active, each attempt tries direct first and
     * automatically falls back to Ramer's active VPN proxy.
     */
    fun fetchV2raySubscriptionWithRetry(
        rawUrl: String,
        maxAttempts: Int = 3,
        retryDelayMs: Long = 900L,
        customTitle: String? = null,
        fallbackProxyPort: Int = 0
    ): Pair<V2raySubscriptionData?, String?> {
        val attempts = maxAttempts.coerceIn(1, 5)
        var lastErr: String? = null
        for (i in 1..attempts) {
            val (sub, err) = fetchV2raySubscription(rawUrl, customTitle, fallbackProxyPort)
            if (sub != null && sub.uris.isNotEmpty()) {
                return Pair(sub, null)
            }
            lastErr = err
            if (i < attempts && retryDelayMs > 0L) {
                try {
                    Thread.sleep(retryDelayMs * i)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    break
                }
            }
        }
        return Pair(null, lastErr ?: "دریافت لینک اشتراک ناموفق بود.")
    }

    fun subscriptionToJson(sub: V2raySubscriptionData): JSONObject = JSONObject().apply {
        put("id", sub.id)
        put("title", sub.title)
        put("custom_title", sub.customTitle)
        put("url", sub.url)
        put("upload_bytes", sub.uploadBytes)
        put("download_bytes", sub.downloadBytes)
        put("total_bytes", sub.totalBytes)
        put("expire_unix_sec", sub.expireUnixSec)
        put("update_interval_hours", sub.updateIntervalHours)
        put("updated_at_ms", sub.updatedAtMs)
        val arr = JSONArray()
        sub.uris.forEach { arr.put(it) }
        put("uris", arr)
    }

    fun subscriptionFromJson(obj: JSONObject): V2raySubscriptionData? {
        val urisArr = obj.optJSONArray("uris") ?: return null
        val uris = mutableListOf<String>()
        for (i in 0 until urisArr.length()) {
            val u = urisArr.optString(i, "").trim()
            if (u.isNotEmpty()) uris.add(u)
        }
        if (uris.isEmpty()) return null
        return V2raySubscriptionData(
            id = obj.optString("id", "sub_${System.currentTimeMillis()}"),
            title = obj.optString("title", "اشتراک V2Ray"),
            url = obj.optString("url", ""),
            uploadBytes = obj.optLong("upload_bytes", 0L),
            downloadBytes = obj.optLong("download_bytes", 0L),
            totalBytes = obj.optLong("total_bytes", 0L),
            expireUnixSec = obj.optLong("expire_unix_sec", 0L),
            updateIntervalHours = obj.optInt("update_interval_hours", 0),
            updatedAtMs = obj.optLong("updated_at_ms", System.currentTimeMillis()),
            uris = uris,
            customTitle = obj.optBoolean("custom_title", false)
        )
    }

    private fun normalizeDnsEngineName(raw: String, pubKey: String, dnsttCompat: Boolean, hasSsh: Boolean): String {
        val e = raw.trim().lowercase(Locale.US)
        val base = when (e) {
            "unbar", "soar", "soar_ssh" -> if (hasSsh || e.endsWith("_ssh")) "soar_ssh" else "soar"
            "vaydns", "vaydns_ssh" -> if (hasSsh || e.endsWith("_ssh")) "vaydns_ssh" else "vaydns"
            "dnstt", "dnstt_ssh", "dnst", "slipnet" -> if (hasSsh || e.endsWith("_ssh")) "dnstt_ssh" else "dnstt"
            "sayedns", "sayedns_ssh", "noizdns", "noizdns_ssh" -> if (hasSsh || e.endsWith("_ssh")) "sayedns_ssh" else "sayedns"
            "doh" -> "doh"
            else -> {
                val cleanKey = pubKey.trim()
                if (cleanKey.length == 64 && cleanKey.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                    if (dnsttCompat) {
                        if (hasSsh) "dnstt_ssh" else "dnstt"
                    } else {
                        if (hasSsh) "vaydns_ssh" else "vaydns"
                    }
                } else {
                    if (hasSsh) "soar_ssh" else "soar"
                }
            }
        }
        return base
    }

    private fun splitResolverCsv(raw: String): List<String> {
        return raw.split(',', ';', '\n', ' ')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .map { tok ->
                val parts = tok.split(':')
                if (parts.size == 3 && parts[0].count { it == '.' } == 3) {
                    "${parts[0]}:${parts[1].ifEmpty { "53" }}"
                } else {
                    tok
                }
            }
            .distinct()
    }

    const val FREE_V2RAY_WARNING_TEXT =
        "🚨 هشدار: کانفیگ‌های این مخزن های رایگان و موارد مشابه، از منابع آنلاین عمومی دستچین شده، بدون مالک/مدیر مشخص بوده، و همچنین شرایط حریم خصوصی مشخصی ندارند.\nبرخی کانفیگ‌ها حتی رمزنگاری هم ندارند.\nهنگام استفاده از سایت‌های حساس، از جمله صرافی، به این موارد توجه کنید و سازنده این اپلیکیشن هیچ مسئولیتی در قبال این مخزن ها ندارد."

    val DNS_RECORD_TYPES = listOf("TXT", "AAAA", "CNAME", "A", "MX", "NS", "SRV", "NULL", "CAA")

    private fun isBinaryEncryptedSlipnetPayload(rawInput: String): Boolean {
        val raw = rawInput.trim()
        val isHex = raw.startsWith("slipnet-enc://", ignoreCase = true)
        val isBundle = raw.startsWith("slipnet-bundle-enc://", ignoreCase = true)
        if (!isHex && !isBundle) return false
        val prefixLen = if (isHex) "slipnet-enc://".length else "slipnet-bundle-enc://".length
        val b64 = raw.substring(prefixLen).substringBefore("#").trim()
        if (b64.isEmpty()) return false
        return try {
            val payload = safeDecodeB64Bytes(b64)
            if (isHex) payload.size >= 1 + 12 + 16 && payload[0].toInt() == 0x01
            else payload.size >= 1 + 16 + 12 + 16 && payload[0].toInt() == 0x01
        } catch (_: Throwable) {
            false
        }
    }

    private fun tryUnwrapPlainSlipnetEncrypted(rawInput: String): String? {
        val raw = rawInput.trim()
        val isHex = raw.startsWith("slipnet-enc://", ignoreCase = true)
        val isBundle = raw.startsWith("slipnet-bundle-enc://", ignoreCase = true)
        if (!isHex && !isBundle) return null
        val prefixLen = if (isHex) "slipnet-enc://".length else "slipnet-bundle-enc://".length
        val b64 = raw.substring(prefixLen).substringBefore("#").trim()
        if (b64.isEmpty()) return null
        val decoded = try {
            String(safeDecodeB64Bytes(b64), Charsets.UTF_8).trim()
        } catch (_: Throwable) {
            return null
        }
        val lower = decoded.lowercase(Locale.US)
        if (decoded.startsWith("{") ||
            lower.startsWith("slipnet://") ||
            lower.startsWith("unbar://") ||
            lower.startsWith("soar://") ||
            lower.startsWith("dnstt://") ||
            lower.startsWith("dnst://") ||
            lower.startsWith("vaydns://") ||
            lower.startsWith("sayedns://") ||
            lower.startsWith("noizdns://") ||
            lower.startsWith("doh://")
        ) {
            return decoded
        }
        if (decoded.count { it == '|' } >= 3) {
            return "slipnet://$b64"
        }
        return null
    }

    fun detectDnsEncryptedScheme(rawInput: String): String? {
        val raw = rawInput.trim()
        if (tryUnwrapPlainSlipnetEncrypted(raw) != null) return null
        return when {
            raw.startsWith("slipnet-enc://", ignoreCase = true) -> if (isBinaryEncryptedSlipnetPayload(raw)) "hex" else "hex"
            raw.startsWith("slipnet-bundle-enc://", ignoreCase = true) -> if (isBinaryEncryptedSlipnetPayload(raw)) "password" else "password"
            else -> null
        }
    }

    private fun safeDecodeB64Bytes(raw: String): ByteArray {
        val clean = raw.trim().replace('-', '+').replace('_', '/')
        val pad = (4 - clean.length % 4) % 4
        return Base64.decode(clean + "=".repeat(pad), Base64.DEFAULT)
    }

    private fun safeTryB64Utf8(raw: String): String {
        val t = raw.trim()
        if (t.isEmpty()) return ""
        return try {
            String(safeDecodeB64Bytes(t), Charsets.UTF_8).trim()
        } catch (_: Throwable) {
            t
        }
    }

    private fun decryptSlipnetEncryptedPayload(rawInput: String, decryptSecret: String): Pair<String?, String?> {
        val raw = rawInput.trim()
        tryUnwrapPlainSlipnetEncrypted(raw)?.let { unwrapped ->
            return Pair(unwrapped, null)
        }
        val secret = decryptSecret.trim()
        if (raw.startsWith("slipnet-enc://", ignoreCase = true)) {
            if (secret.length != 64 || !secret.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                return Pair(null, "لینک slipnet-enc:// با رمزنگاری AES-256-GCM قفل شده است؛ بدون کلید ۶۴ کاراکتری ناشر قابل بازگشایی نیست (یا نسخه باز soar:// / slipnet:// وارد کنید).")
            }
            return try {
                val b64 = raw.substring("slipnet-enc://".length).substringBefore("#").trim()
                val payload = safeDecodeB64Bytes(b64)
                if (payload.size < 1 + 12 + 16 || payload[0].toInt() != 0x01) {
                    return Pair(null, "فرمت باینری slipnet-enc:// نامعتبر است.")
                }
                val keyBytes = ByteArray(32) { i ->
                    secret.substring(i * 2, i * 2 + 2).toInt(16).toByte()
                }
                val iv = payload.copyOfRange(1, 13)
                val ct = payload.copyOfRange(13, payload.size)
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(128, iv))
                Pair(String(cipher.doFinal(ct), Charsets.UTF_8).trim(), null)
            } catch (_: Throwable) {
                Pair(null, "رمزگشایی slipnet-enc:// ناموفق بود؛ کلید ۶۴ کاراکتری را بررسی کنید.")
            }
        }
        if (raw.startsWith("slipnet-bundle-enc://", ignoreCase = true)) {
            if (secret.isEmpty()) {
                return Pair(null, "برای باز کردن لینک slipnet-bundle-enc:// باید رمز عبور بسته را وارد کنید.")
            }
            return try {
                val b64 = raw.substring("slipnet-bundle-enc://".length).substringBefore("#").trim()
                val payload = safeDecodeB64Bytes(b64)
                if (payload.size < 1 + 16 + 12 + 16 || payload[0].toInt() != 0x01) {
                    return Pair(null, "فرمت باینری slipnet-bundle-enc:// نامعتبر است.")
                }
                val salt = payload.copyOfRange(1, 17)
                val iv = payload.copyOfRange(17, 29)
                val ct = payload.copyOfRange(29, payload.size)
                val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                val spec = PBEKeySpec(secret.toCharArray(), salt, 600000, 256)
                val keyBytes = factory.generateSecret(spec).encoded
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(128, iv))
                Pair(String(cipher.doFinal(ct), Charsets.UTF_8).trim(), null)
            } catch (_: Throwable) {
                Pair(null, "رمز عبور slipnet-bundle-enc:// اشتباه است یا فایل بسته خراب است.")
            }
        }
        return Pair(raw, null)
    }

    private fun normalizeDnsRecordType(raw: String?): String {
        val clean = (raw ?: "").trim().uppercase(Locale.US)
        return if (clean in DNS_RECORD_TYPES) clean else ""
    }

    private fun normalizeDnsTcpMode(raw: String?): String {
        return when ((raw ?: "").trim().lowercase(Locale.US)) {
            "on", "tcp" -> "on"
            "only" -> "only"
            "off", "udp" -> "off"
            else -> "auto"
        }
    }

    fun parseDnsConfigUri(rawInput: String, decryptSecret: String = ""): Pair<DnsTunnelProfile?, String?> {
        val raw = rawInput.trim().trimStart('\uFEFF')
        if (raw.isEmpty()) {
            return Pair(null, "لطفاً لینک soar://، unbar://، slipnet://، slipnet-enc://، slipnet-bundle-enc://، dnstt://، vaydns:// یا JSON را وارد کنید.")
        }
        tryUnwrapPlainSlipnetEncrypted(raw)?.let { unwrapped ->
            return parseDnsConfigUri(unwrapped)
        }
        val encScheme = detectDnsEncryptedScheme(raw)
        if (encScheme != null) {
            if (decryptSecret.trim().isEmpty()) {
                val msg = if (encScheme == "hex") {
                    "این لینک slipnet-enc:// با AES-256-GCM رمزگذاری شده و نیازمند کلید ۶۴ کاراکتری Hex ناشر است. اگر کلید ندارید از لینک باز soar://، unbar:// یا slipnet:// استفاده کنید."
                } else {
                    "لینک slipnet-bundle-enc:// با رمز عبور محافظت شده است؛ رمز عبور را وارد کنید."
                }
                return Pair(null, msg)
            }
            val (plain, decErr) = decryptSlipnetEncryptedPayload(raw, decryptSecret)
            if (plain == null || decErr != null) {
                return Pair(null, decErr ?: "خطا در رمزگشایی لینک.")
            }
            val pLower = plain.lowercase(Locale.US)
            val innerTarget = if (
                pLower.startsWith("slipnet://") ||
                pLower.startsWith("unbar://") ||
                pLower.startsWith("soar://") ||
                pLower.startsWith("dnstt://") ||
                pLower.startsWith("dnst://") ||
                pLower.startsWith("vaydns://") ||
                pLower.startsWith("sayedns://") ||
                pLower.startsWith("noizdns://") ||
                pLower.startsWith("doh://") ||
                plain.startsWith("{")
            ) {
                plain
            } else {
                "slipnet://$plain"
            }
            return parseDnsConfigUri(innerTarget)
        }

        val cleanedJson = sanitizeJsonText(raw)
        if (cleanedJson.startsWith("{")) {
            return parseDnsJsonObject(cleanedJson, raw)
        }

        val lower = raw.lowercase(Locale.US)
        if (lower.startsWith("unbar://") || lower.startsWith("soar://")) {
            val isSoarScheme = lower.startsWith("soar://")
            val schemeLabel = if (isSoarScheme) "soar" else "unbar"
            val rest = raw.substring(if (isSoarScheme) "soar://".length else "unbar://".length)
            if (!rest.contains("?") && !rest.contains("@") && !rest.contains(".")) {
                try {
                    val decoded = decodeBase64Flexible(rest.substringBefore("#")).trim()
                    if (decoded.startsWith("{")) {
                        return parseDnsJsonObject(decoded, raw)
                    }
                    if (decoded.count { it == '|' } >= 2) {
                        val parts = decoded.split('|')
                        val pDomain = parts.getOrNull(0)?.trim().orEmpty().trimEnd('.')
                        val pKey = parts.getOrNull(1)?.trim().orEmpty()
                        val pRes = splitResolverCsv(parts.getOrNull(2).orEmpty()).ifEmpty { DEFAULT_DOMESTIC_RESOLVERS.toList() }
                        val pName = urlDecodePreservePlus(rest.substringAfter("#", ""))
                            .ifEmpty { parts.getOrNull(3)?.trim().orEmpty() }
                            .ifEmpty { "Soar ($pDomain)" }
                        if (pDomain.isNotEmpty() && pKey.isNotEmpty()) {
                            return Pair(
                                DnsTunnelProfile(
                                    id = "dns_${System.currentTimeMillis()}_${absHashShort(raw)}",
                                    name = pName,
                                    engine = "soar",
                                    domain = pDomain,
                                    pubKey = pKey,
                                    resolvers = pRes,
                                    tcpMode = "auto",
                                    discoveryEnabled = true,
                                    discoveryCountry = "IR",
                                    discoveryList = "soar",
                                    rawUri = raw
                                ),
                                null
                            )
                        }
                    }
                } catch (_: Throwable) {
                }
            }
            return try {
                val uri = Uri.parse(raw)
                val q = parseRawQueryMap(uri.encodedQuery)
                val dataParam = q["data"] ?: q["config"]
                if (!dataParam.isNullOrEmpty()) {
                    try {
                        val decData = decodeBase64Flexible(dataParam).trim()
                        if (decData.startsWith("{")) return parseDnsJsonObject(decData, raw)
                    } catch (_: Throwable) {
                    }
                }
                val domain = (q["zone"] ?: q["domain"] ?: q["ns"] ?: q["server"] ?: uri.host ?: "").trim().trimEnd('.')
                val pubKey = (q["key"] ?: q["pubkey"] ?: q["pk"] ?: q["server_key"] ?: q["public_key"] ?: uri.userInfo ?: "").trim()
                val resRaw = q["resolver"] ?: q["resolvers"] ?: q["dns"] ?: ""
                val resList = splitResolverCsv(resRaw).ifEmpty { DEFAULT_DOMESTIC_RESOLVERS.toList() }
                val sshUser = (q["ssh_user"] ?: "").trim()
                val sshPass = (q["ssh_pass"] ?: "").trim()
                val sshHost = (q["ssh_host"] ?: "127.0.0.1").trim()
                val sshPort = (q["ssh_port"] ?: "22").toIntOrNull()?.coerceIn(1, 65535) ?: 22
                val hasSsh = (q["ssh"] == "1" || q["ssh"] == "true" || sshUser.isNotEmpty())
                val eng = normalizeDnsEngineName(q["engine"] ?: "soar", pubKey, false, hasSsh)
                val fallbackName = if (isSoarScheme) "Soar ($domain)" else "Unbar ($domain)"
                val name = urlDecodePreservePlus(uri.fragment).ifEmpty { q["name"] ?: q["remark"] ?: domain }.ifEmpty { fallbackName }
                if (domain.isEmpty() || pubKey.isEmpty()) {
                    Pair(null, "لینک $schemeLabel:// باید شامل دامنه (zone/domain) و کلید عمومی (key/pubkey) باشد.")
                } else {
                    Pair(
                        DnsTunnelProfile(
                            id = "dns_${System.currentTimeMillis()}_${absHashShort(raw)}",
                            name = name,
                            engine = eng,
                            domain = domain,
                            pubKey = pubKey,
                            dohUrl = (q["doh"] ?: q["doh_url"] ?: "https://1.1.1.1/dns-query").trim(),
                            transport = when ((q["transport"] ?: "udp").lowercase(Locale.US)) {
                                "doh" -> "doh"
                                "dot" -> "dot"
                                else -> "udp"
                            },
                            resolvers = resList,
                            tcpMode = normalizeDnsTcpMode(q["tcp"] ?: "auto"),
                            discoveryEnabled = (q["discovery"] ?: "1") != "0",
                            discoveryCountry = (q["country"] ?: "IR").uppercase(Locale.US),
                            discoveryList = when ((q["list"] ?: q["discovery_list"] ?: "soar").lowercase(Locale.US)) {
                                "app" -> "app"
                                "custom" -> "custom"
                                else -> "soar"
                            },
                            recordType = normalizeDnsRecordType(q["type"] ?: q["record_type"] ?: q["rr"]),
                            maxQnameLen = (q["max_qname"] ?: "0").toIntOrNull() ?: 0,
                            maxAnswer = (q["max_answer"] ?: "0").toIntOrNull() ?: 0,
                            safeQname = (q["safe_qname"] ?: "0").toIntOrNull() ?: 0,
                            sshEnabled = hasSsh,
                            sshHost = sshHost,
                            sshPort = sshPort,
                            sshUser = sshUser,
                            sshPass = sshPass,
                            rawUri = raw
                        ),
                        null
                    )
                }
            } catch (t: Throwable) {
                Pair(null, "خطا در خواندن لینک $schemeLabel://: ${t.message ?: "نامعتبر"}")
            }
        }

        if (lower.startsWith("slipnet://")) {
            val payloadPart = raw.substring("slipnet://".length).substringBefore("#").trim()
            val remarkFrag = raw.substringAfter("#", "").let { urlDecodePreservePlus(it) }
            val decoded = try {
                decodeBase64Flexible(payloadPart).trim()
            } catch (_: Throwable) {
                ""
            }
            if (decoded.startsWith("{")) {
                return parseDnsJsonObject(decoded, raw)
            }
            if (decoded.isNotEmpty()) {
                val pipeParts = decoded.split('|')
                if (pipeParts.size >= 4) {
                    val verOrType = pipeParts[0].trim()
                    val offset = if (verOrType.toIntOrNull() != null) 1 else 0
                    fun fieldAt(v1IdxWithVer: Int): String {
                        val idx = if (offset == 1) v1IdxWithVer else v1IdxWithVer - 1
                        return pipeParts.getOrNull(idx)?.trim().orEmpty()
                    }

                    val rawType = fieldAt(1)
                    val name = remarkFrag.ifEmpty { fieldAt(2) }
                    val domain = fieldAt(3).trimEnd('.')
                    val baseRes = splitResolverCsv(fieldAt(4))
                    var pubKey = fieldAt(8)
                    val isValidPub = (pubKey.length == 64 && pubKey.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) ||
                        (pubKey.length in 43..44 && !pubKey.contains("://") && !pubKey.contains("."))
                    if (!isValidPub) {
                        pubKey = ""
                        for (i in (offset + 4) until pipeParts.size) {
                            val tf = pipeParts[i].trim()
                            if ((tf.length == 64 && tf.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) ||
                                (tf.length in 43..44 && !tf.contains("://") && !tf.contains("."))) {
                                pubKey = tf
                                break
                            }
                        }
                    }

                    var dohUrl = fieldAt(10)
                    if (!dohUrl.startsWith("https://", ignoreCase = true)) {
                        dohUrl = pipeParts.drop(offset + 4).map { it.trim() }
                            .firstOrNull { it.startsWith("https://", ignoreCase = true) }
                            ?: "https://1.1.1.1/dns-query"
                    }

                    val socksUser = fieldAt(12)
                    val socksPass = fieldAt(13)
                    val sshHost = fieldAt(15).ifEmpty { "127.0.0.1" }
                    val sshPort = fieldAt(16).toIntOrNull()?.coerceIn(1, 65535) ?: 22
                    val sshUser = fieldAt(17)
                    val sshPass = fieldAt(18)
                    val rawTransport = fieldAt(22).lowercase(Locale.US)
                    val transport = when {
                        rawTransport == "doh" || rawType.equals("doh", ignoreCase = true) -> "doh"
                        rawTransport == "dot" -> "dot"
                        else -> "udp"
                    }
                    val sshAuthType = if (fieldAt(23).equals("key", ignoreCase = true)) "key" else "password"
                    val sshPrivKey = if (fieldAt(24).isNotEmpty()) safeTryB64Utf8(fieldAt(24)) else ""
                    val sshPassphrase = if (fieldAt(25).isNotEmpty()) safeTryB64Utf8(fieldAt(25)) else ""

                    val hiddenFlag = fieldAt(36) == "1" || fieldAt(36).equals("true", ignoreCase = true)
                    val hiddenRes = if (hiddenFlag && fieldAt(37).isNotEmpty()) {
                        splitResolverCsv(safeTryB64Utf8(fieldAt(37)))
                    } else {
                        emptyList()
                    }
                    val resList = (baseRes + hiddenRes).distinct().ifEmpty { DEFAULT_DOMESTIC_RESOLVERS.toList() }

                    val dnsPayloadSize = fieldAt(39).toIntOrNull() ?: 0
                    val compatFlag = fieldAt(41) == "1" || fieldAt(41).equals("true", ignoreCase = true)
                    var recordType = normalizeDnsRecordType(fieldAt(42))
                    if (recordType.isEmpty()) {
                        recordType = pipeParts.drop(offset + 4).map { normalizeDnsRecordType(it) }.firstOrNull { it.isNotEmpty() }.orEmpty()
                    }
                    val maxQnameLen = fieldAt(43).toIntOrNull() ?: 0
                    val rps = fieldAt(44).toIntOrNull() ?: 0
                    val idleTimeoutSec = fieldAt(45).toIntOrNull() ?: 0
                    val keepaliveSec = fieldAt(46).toIntOrNull() ?: 0
                    val udpTimeoutMs = fieldAt(47).toIntOrNull() ?: 0
                    val maxNumLabels = fieldAt(48).toIntOrNull() ?: 0
                    val clientIdSize = fieldAt(49).toIntOrNull() ?: 0
                    val resolverMode = if (fieldAt(60).equals("fanout", ignoreCase = true)) "fanout" else "roundrobin"
                    val rrSpreadCount = fieldAt(61).toIntOrNull() ?: 0
                    val discRaw = fieldAt(79)
                    val discoveryEnabled = if (discRaw.isNotEmpty()) (discRaw != "0" && !discRaw.equals("false", ignoreCase = true)) else true
                    val discoveryCountry = fieldAt(80).ifEmpty { "IR" }.uppercase(Locale.US)
                    val tcpMode = normalizeDnsTcpMode(fieldAt(81).ifEmpty { "auto" })
                    val discoveryList = when (fieldAt(82).lowercase(Locale.US)) {
                        "app" -> "app"
                        "custom" -> "custom"
                        else -> "soar"
                    }
                    val discoveryCustom = fieldAt(83)

                    val hasSsh = rawType.contains("ssh", ignoreCase = true) || sshUser.isNotEmpty() || sshPrivKey.isNotEmpty()
                    val dnsttCompat = compatFlag || rawType.contains("dnstt", ignoreCase = true) ||
                        rawType.contains("noiz", ignoreCase = true) || rawType.contains("saye", ignoreCase = true) ||
                        rawType.contains("slipstream", ignoreCase = true)
                    val engine = normalizeDnsEngineName(rawType, pubKey, dnsttCompat, hasSsh)
                    if (domain.isEmpty() && engine != "doh") {
                        return Pair(null, "دامنه سرور DNS در لینک slipnet:// پیدا نشد.")
                    }
                    return Pair(
                        DnsTunnelProfile(
                            id = "dns_${System.currentTimeMillis()}_${absHashShort(raw)}",
                            name = name.ifEmpty { "SlipNet ($domain)" },
                            engine = engine,
                            domain = domain,
                            pubKey = pubKey,
                            dohUrl = dohUrl,
                            transport = transport,
                            resolvers = resList,
                            tcpMode = tcpMode,
                            discoveryEnabled = discoveryEnabled,
                            discoveryCountry = discoveryCountry,
                            discoveryList = discoveryList,
                            discoveryCustom = discoveryCustom,
                            resolverMode = resolverMode,
                            rrSpreadCount = rrSpreadCount,
                            dnsttCompat = dnsttCompat,
                            recordType = recordType,
                            dnsPayloadSize = dnsPayloadSize,
                            maxQnameLen = maxQnameLen,
                            maxNumLabels = maxNumLabels,
                            clientIdSize = clientIdSize,
                            rps = rps,
                            idleTimeoutSec = idleTimeoutSec,
                            keepaliveSec = keepaliveSec,
                            udpTimeoutMs = udpTimeoutMs,
                            socksUser = socksUser,
                            socksPass = socksPass,
                            sshEnabled = hasSsh,
                            sshHost = sshHost,
                            sshPort = sshPort,
                            sshUser = sshUser,
                            sshPass = sshPass,
                            sshAuthType = sshAuthType,
                            sshPrivKey = sshPrivKey,
                            sshPassphrase = sshPassphrase,
                            rawUri = raw
                        ),
                        null
                    )
                }
            }
        }

        if (lower.startsWith("dnstt://") || lower.startsWith("dnst://") || lower.startsWith("vaydns://") ||
            lower.startsWith("sayedns://") || lower.startsWith("noizdns://") || lower.startsWith("slipstream://") ||
            lower.startsWith("doh://") || lower.startsWith("dns://")
        ) {
            val scheme = raw.substringBefore("://").lowercase(Locale.US)
            val rest = raw.substringAfter("://")
            if (!rest.contains("?") && !rest.contains(".")) {
                try {
                    val decoded = decodeBase64Flexible(rest.substringBefore("#")).trim()
                    if (decoded.startsWith("{")) {
                        return parseDnsJsonObject(decoded, raw)
                    }
                } catch (_: Throwable) {
                }
            }
            return try {
                val uri = Uri.parse(raw)
                val q = parseRawQueryMap(uri.encodedQuery)
                val domain = (q["domain"] ?: q["ns"] ?: q["zone"] ?: uri.host ?: "").trim().trimEnd('.')
                val pubKey = (q["key"] ?: q["pubkey"] ?: q["pk"] ?: uri.userInfo ?: "").trim()
                val resList = splitResolverCsv(q["resolver"] ?: q["resolvers"] ?: q["dns"] ?: "").ifEmpty {
                    DEFAULT_DOMESTIC_RESOLVERS.toList()
                }
                val dohUrl = (q["doh"] ?: q["doh_url"] ?: if (scheme == "doh" && domain.isNotEmpty()) "https://$domain/dns-query" else "https://1.1.1.1/dns-query").trim()
                val dnsttCompat = scheme.startsWith("dnst") || scheme.startsWith("sayedns") || scheme.startsWith("noizdns") ||
                    q["dnstt"] == "1" || q["dnstt"] == "true"
                val sshUser = (q["ssh_user"] ?: "").trim()
                val hasSsh = q["ssh"] == "1" || q["ssh"] == "true" || sshUser.isNotEmpty()
                val defaultEng = when (scheme) {
                    "vaydns" -> "vaydns"
                    "doh" -> "doh"
                    "sayedns", "noizdns" -> "sayedns"
                    else -> "dnstt"
                }
                val engine = normalizeDnsEngineName(q["engine"] ?: defaultEng, pubKey, dnsttCompat, hasSsh)
                val name = urlDecodePreservePlus(uri.fragment).ifEmpty { q["name"] ?: domain }.ifEmpty { "${engine.uppercase(Locale.US)} ($domain)" }
                if ((domain.isEmpty() && engine != "doh") || (engine != "doh" && pubKey.isEmpty())) {
                    Pair(null, "لینک $scheme:// نیاز به دامنه (domain) و کلید عمومی (key/pubkey) دارد.")
                } else {
                    Pair(
                        DnsTunnelProfile(
                            id = "dns_${System.currentTimeMillis()}_${absHashShort(raw)}",
                            name = name,
                            engine = engine,
                            domain = domain,
                            pubKey = pubKey,
                            dohUrl = dohUrl,
                            transport = if (q["doh"] != null || q["transport"] == "doh" || engine == "doh") "doh" else (q["transport"] ?: "udp"),
                            resolvers = resList,
                            tcpMode = normalizeDnsTcpMode(q["tcp"] ?: "auto"),
                            dnsttCompat = dnsttCompat,
                            recordType = normalizeDnsRecordType(q["type"] ?: q["record_type"] ?: q["rr"]),
                            maxQnameLen = (q["qname"] ?: q["max_qname"] ?: "0").toIntOrNull() ?: 0,
                            maxNumLabels = (q["labels"] ?: q["max_labels"] ?: "0").toIntOrNull() ?: 0,
                            clientIdSize = (q["clientid"] ?: q["client_id_size"] ?: "0").toIntOrNull() ?: 0,
                            rps = (q["rps"] ?: "0").toIntOrNull() ?: 0,
                            idleTimeoutSec = (q["idle"] ?: "0").toIntOrNull() ?: 0,
                            keepaliveSec = (q["keepalive"] ?: "0").toIntOrNull() ?: 0,
                            sshEnabled = hasSsh,
                            sshHost = (q["ssh_host"] ?: "127.0.0.1").trim(),
                            sshPort = (q["ssh_port"] ?: "22").toIntOrNull()?.coerceIn(1, 65535) ?: 22,
                            sshUser = sshUser,
                            sshPass = (q["ssh_pass"] ?: "").trim(),
                            rawUri = raw
                        ),
                        null
                    )
                }
            } catch (t: Throwable) {
                Pair(null, "خطا در تحلیل لینک $scheme://: ${t.message ?: "نامعتبر"}")
            }
        }

        return Pair(null, "فرمت لینک DNS پشتیبانی نمی‌شود. از soar://، unbar://، slipnet://، slipnet-enc://، slipnet-bundle-enc://، dnstt://، vaydns:// یا JSON استفاده کنید.")
    }

    private fun parseDnsJsonObject(jsonText: String, rawOrig: String): Pair<DnsTunnelProfile?, String?> {
        return try {
            val obj = JSONObject(sanitizeJsonText(jsonText))
            val domain = obj.optString("zone", "")
                .ifEmpty { obj.optString("domain", "") }
                .ifEmpty { obj.optString("dns_domain", "") }
                .ifEmpty { obj.optString("tunnel_domain", "") }
                .trim()
                .trimEnd('.')
            val pubKey = obj.optString("server_key", "")
                .ifEmpty { obj.optString("pubkey", "") }
                .ifEmpty { obj.optString("dns_pubkey", "") }
                .ifEmpty { obj.optString("public_key", "") }
                .trim()
            val dohUrl = obj.optString("doh_url", "")
                .ifEmpty { obj.optString("dns_doh_url", "https://1.1.1.1/dns-query") }
                .trim()
            val resolvers = mutableListOf<String>()
            val rArr = obj.optJSONArray("resolvers")
            if (rArr != null) {
                for (i in 0 until rArr.length()) {
                    val v = rArr.optString(i, "").trim()
                    if (v.isNotEmpty()) resolvers.add(v)
                }
            } else {
                resolvers.addAll(splitResolverCsv(obj.optString("resolvers", "")))
            }
            if (resolvers.isEmpty()) resolvers.addAll(DEFAULT_DOMESTIC_RESOLVERS)
            val sshUser = obj.optString("ssh_user", "").ifEmpty { obj.optString("dns_ssh_user", "") }.trim()
            val sshPass = obj.optString("ssh_pass", "").ifEmpty { obj.optString("dns_ssh_pass", "") }
            val sshHost = obj.optString("ssh_host", "").ifEmpty { obj.optString("dns_ssh_host", "127.0.0.1") }.trim()
            val sshPort = jsonOptIntFlexible(obj, "ssh_port", jsonOptIntFlexible(obj, "dns_ssh_port", 22))
            val hasSsh = obj.optBoolean("ssh_enabled", obj.optBoolean("dns_ssh_enabled", sshUser.isNotEmpty()))
            val dnsttCompat = obj.optBoolean("dnstt_compat", obj.optBoolean("dns_dnstt_compat", false))
            val rawEng = obj.optString("engine", "").ifEmpty { obj.optString("dns_engine", "") }
            val engine = normalizeDnsEngineName(rawEng, pubKey, dnsttCompat, hasSsh)
            if (domain.isEmpty() && engine != "doh") {
                return Pair(null, "فیلد دامنه (zone یا domain) در JSON پیدا نشد.")
            }
            val name = obj.optString("name", "").ifEmpty { obj.optString("remarks", domain) }.ifEmpty { "DNS ($domain)" }
            Pair(
                DnsTunnelProfile(
                    id = "dns_${System.currentTimeMillis()}_${absHashShort(rawOrig)}",
                    name = name,
                    engine = engine,
                    domain = domain,
                    pubKey = pubKey,
                    dohUrl = dohUrl,
                    transport = obj.optString("transport", obj.optString("dns_transport", "udp")),
                    resolvers = resolvers,
                    tcpMode = normalizeDnsTcpMode(obj.optString("tcp", obj.optString("dns_tcp_mode", "auto"))),
                    discoveryEnabled = obj.optBoolean("dns_discovery", true),
                    discoveryCountry = obj.optString("country", obj.optString("dns_country", "IR")).uppercase(Locale.US),
                    dnsttCompat = dnsttCompat,
                    recordType = normalizeDnsRecordType(obj.optString("record_type", obj.optString("dns_record_type", obj.optString("rr", "")))),
                    dnsPayloadSize = obj.optInt("payload_size", obj.optInt("dns_payload_size", 0)),
                    maxQnameLen = obj.optInt("max_qname_len", obj.optInt("dns_max_qname_len", 0)),
                    maxNumLabels = obj.optInt("max_num_labels", obj.optInt("dns_max_num_labels", 0)),
                    clientIdSize = obj.optInt("client_id_size", obj.optInt("dns_client_id_size", 0)),
                    rps = obj.optInt("rps", obj.optInt("dns_rps", 0)),
                    idleTimeoutSec = obj.optInt("idle_timeout", obj.optInt("dns_idle_timeout_sec", 0)),
                    keepaliveSec = obj.optInt("keepalive", obj.optInt("dns_keepalive_sec", 0)),
                    udpTimeoutMs = obj.optInt("udp_timeout", obj.optInt("dns_udp_timeout_ms", 0)),
                    maxAnswer = obj.optInt("max_answer", obj.optInt("dns_max_answer", 0)),
                    safeQname = obj.optInt("safe_qname", obj.optInt("dns_safe_qname", 0)),
                    sshEnabled = hasSsh,
                    sshHost = sshHost,
                    sshPort = sshPort,
                    sshUser = sshUser,
                    sshPass = sshPass,
                    rawUri = rawOrig
                ),
                null
            )
        } catch (t: Throwable) {
            Pair(null, "ساختار JSON پروفایل DNS معتبر نیست: ${t.message ?: ""}")
        }
    }

    fun dnsProfileToJson(p: DnsTunnelProfile): JSONObject = JSONObject().apply {
        put("id", p.id)
        put("name", p.name)
        put("engine", p.engine)
        put("domain", p.domain)
        put("pubkey", p.pubKey)
        put("doh_url", p.dohUrl)
        put("transport", p.transport)
        put("resolvers", JSONArray(p.resolvers))
        put("tcp_mode", p.tcpMode)
        put("discovery", p.discoveryEnabled)
        put("discovery_country", p.discoveryCountry)
        put("discovery_list", p.discoveryList)
        put("discovery_custom", p.discoveryCustom)
        put("resolver_mode", p.resolverMode)
        put("rr_spread", p.rrSpreadCount)
        put("dnstt_compat", p.dnsttCompat)
        put("record_type", p.recordType)
        put("payload_size", p.dnsPayloadSize)
        put("max_qname", p.maxQnameLen)
        put("max_labels", p.maxNumLabels)
        put("client_id_size", p.clientIdSize)
        put("rps", p.rps)
        put("idle_timeout", p.idleTimeoutSec)
        put("keepalive", p.keepaliveSec)
        put("udp_timeout", p.udpTimeoutMs)
        put("max_answer", p.maxAnswer)
        put("safe_qname", p.safeQname)
        put("socks_user", p.socksUser)
        put("socks_pass", p.socksPass)
        put("ssh_enabled", p.sshEnabled)
        put("ssh_host", p.sshHost)
        put("ssh_port", p.sshPort)
        put("ssh_user", p.sshUser)
        put("ssh_pass", p.sshPass)
        put("ssh_auth_type", p.sshAuthType)
        put("ssh_priv_key", p.sshPrivKey)
        put("ssh_passphrase", p.sshPassphrase)
        put("raw_uri", p.rawUri)
        put("active_resolvers", JSONArray(p.activeResolvers))
        put("max_selected_resolvers", p.maxSelectedResolvers.coerceIn(1, 12))
        put("qps_per_resolver", p.qpsPerResolver.coerceIn(1, 10))
    }

    fun dnsProfileFromJson(obj: JSONObject): DnsTunnelProfile? {
        val id = obj.optString("id", "").trim()
        if (id.isEmpty()) return null
        val rArr = obj.optJSONArray("resolvers")
        val resList = mutableListOf<String>()
        if (rArr != null) {
            for (i in 0 until rArr.length()) {
                val r = rArr.optString(i, "").trim()
                if (r.isNotEmpty()) resList.add(r)
            }
        }
        val actArr = obj.optJSONArray("active_resolvers")
        val actResList = mutableListOf<String>()
        if (actArr != null) {
            for (i in 0 until actArr.length()) {
                val r = actArr.optString(i, "").trim()
                if (r.isNotEmpty()) actResList.add(r)
            }
        }
        val effResList = resList.ifEmpty { DEFAULT_DOMESTIC_RESOLVERS.toList() }
        val maxSel = obj.optInt("max_selected_resolvers", 4).coerceIn(1, 12)
        val effActList = if (actResList.isNotEmpty()) {
            actResList.filter { it in effResList }.take(maxSel).ifEmpty { effResList.take(maxSel) }
        } else {
            effResList.take(maxSel)
        }
        return DnsTunnelProfile(
            id = id,
            name = obj.optString("name", "پروفایل DNS"),
            engine = obj.optString("engine", "soar"),
            domain = obj.optString("domain", ""),
            pubKey = obj.optString("pubkey", ""),
            dohUrl = obj.optString("doh_url", "https://1.1.1.1/dns-query"),
            transport = obj.optString("transport", "udp"),
            resolvers = effResList,
            tcpMode = normalizeDnsTcpMode(obj.optString("tcp_mode", "auto")),
            discoveryEnabled = obj.optBoolean("discovery", true),
            discoveryCountry = obj.optString("discovery_country", "IR"),
            discoveryList = obj.optString("discovery_list", "soar"),
            discoveryCustom = obj.optString("discovery_custom", ""),
            resolverMode = obj.optString("resolver_mode", "roundrobin"),
            rrSpreadCount = obj.optInt("rr_spread", 0),
            dnsttCompat = obj.optBoolean("dnstt_compat", false),
            recordType = normalizeDnsRecordType(obj.optString("record_type", "")),
            dnsPayloadSize = obj.optInt("payload_size", 0),
            maxQnameLen = obj.optInt("max_qname", 0),
            maxNumLabels = obj.optInt("max_labels", 0),
            clientIdSize = obj.optInt("client_id_size", 0),
            rps = obj.optInt("rps", 0),
            idleTimeoutSec = obj.optInt("idle_timeout", 0),
            keepaliveSec = obj.optInt("keepalive", 0),
            udpTimeoutMs = obj.optInt("udp_timeout", 0),
            maxAnswer = obj.optInt("max_answer", 0),
            safeQname = obj.optInt("safe_qname", 0),
            socksUser = obj.optString("socks_user", ""),
            socksPass = obj.optString("socks_pass", ""),
            sshEnabled = obj.optBoolean("ssh_enabled", false),
            sshHost = obj.optString("ssh_host", "127.0.0.1"),
            sshPort = obj.optInt("ssh_port", 22),
            sshUser = obj.optString("ssh_user", ""),
            sshPass = obj.optString("ssh_pass", ""),
            sshAuthType = obj.optString("ssh_auth_type", "password"),
            sshPrivKey = obj.optString("ssh_priv_key", ""),
            sshPassphrase = obj.optString("ssh_passphrase", ""),
            rawUri = obj.optString("raw_uri", ""),
            activeResolvers = effActList,
            maxSelectedResolvers = maxSel,
            qpsPerResolver = obj.optInt("qps_per_resolver", 4).coerceIn(1, 10)
        )
    }

    fun buildDnsShareUri(p: DnsTunnelProfile): String {
        val raw = p.rawUri.trim()
        if (raw.isNotEmpty()) return raw
        val qParts = mutableListOf<String>()
        fun addQ(k: String, v: String?) {
            val clean = (v ?: "").trim()
            if (clean.isNotEmpty()) qParts.add("${urlEncodeComponent(k)}=${urlEncodeComponent(clean)}")
        }
        addQ("zone", p.domain)
        addQ("key", p.pubKey)
        addQ("engine", p.engine)
        if (p.resolvers.isNotEmpty()) addQ("resolvers", p.resolvers.joinToString(","))
        addQ("transport", p.transport)
        addQ("type", p.recordType)
        if (p.transport == "doh") addQ("doh", p.dohUrl)
        if (p.tcpMode != "auto") addQ("tcp", p.tcpMode)
        if (p.sshEnabled && p.sshUser.isNotEmpty()) {
            addQ("ssh", "1")
            addQ("ssh_host", p.sshHost)
            addQ("ssh_port", p.sshPort.toString())
            addQ("ssh_user", p.sshUser)
            addQ("ssh_pass", p.sshPass)
        }
        val frag = if (p.name.trim().isNotEmpty()) "#${urlEncodeComponent(p.name.trim())}" else ""
        return "unbar://?${qParts.joinToString("&")}$frag"
    }

    data class LaunchAdPayload(
        val badge: String,
        val title: String,
        val description: String,
        val imageUrl: String,
        val htmlUrl: String,
        val htmlContent: String,
        val clickUrl: String,
        val ctaText: String
    )

    // Configure an HTTPS JSON feed URL here to serve dynamic sponsor/ad creatives on app launch.
    // Supported JSON fields: badge, title, description, image_url, html_url, html_content, click_url, cta_text
    const val LAUNCH_AD_CONFIG_URL = ""

    fun fetchLaunchAdPayload(configUrl: String = LAUNCH_AD_CONFIG_URL): LaunchAdPayload? {
        val cleanUrl = configUrl.trim()
        if (!cleanUrl.startsWith("https://", ignoreCase = true)) {
            return null
        }
        if (validatePublicSubscriptionUrl(cleanUrl) != null) {
            return null
        }
        var conn: HttpsURLConnection? = null
        return try {
            conn = (URL(cleanUrl).openConnection() as HttpsURLConnection).apply {
                connectTimeout = 1500
                readTimeout = 1500
                instanceFollowRedirects = false
                requestMethod = "GET"
                setRequestProperty("Accept", "application/json")
                setRequestProperty("User-Agent", "RAMVPN-AdLoader/1.0")
            }
            if (conn.responseCode !in 200..299) return null
            val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val obj = JSONObject(body)
            LaunchAdPayload(
                badge = obj.optString("badge", "تبلیغ اسپانسر").trim().ifEmpty { "تبلیغ اسپانسر" },
                title = obj.optString("title", "").trim(),
                description = obj.optString("description", "").trim(),
                imageUrl = obj.optString("image_url", "").trim(),
                htmlUrl = obj.optString("html_url", "").trim(),
                htmlContent = obj.optString("html_content", "").trim(),
                clickUrl = obj.optString("click_url", "").trim(),
                ctaText = obj.optString("cta_text", "مشاهده بیشتر").trim().ifEmpty { "مشاهده بیشتر" }
            )
        } catch (_: Throwable) {
            null
        } finally {
            try {
                conn?.disconnect()
            } catch (_: Throwable) {
            }
        }
    }
}
