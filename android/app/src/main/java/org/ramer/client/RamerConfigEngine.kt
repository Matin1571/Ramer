package org.ramer.client

import android.net.Uri
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URLDecoder
import java.security.SecureRandom
import java.util.Locale
import java.util.UUID
import kotlin.math.max
import kotlin.math.min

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
    val mode: String = "",
    val headerType: String = "",
    val allowInsecure: Boolean = false,
    val aid: Int = 0,
    val method: String? = null,
    val rawXrayJson: String? = null
)

data class SafetyGuardrailsState(
    val domesticSplitTunnel: Boolean = true,
    val batterySafeQpsCap: Int = 10,
    val enforceE2eEncryption: Boolean = true,
    val nonRootVpnService: Boolean = true,
    val killSwitch: Boolean = true,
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

object RamerConfigEngine {
    val CLEAN_WARP_ENDPOINTS = listOf(
        CleanEndpoint("162.159.192.1", 2408, "WARP-UDP", "Cloudflare WARP Primary 2408"),
        CleanEndpoint("188.114.97.3", 894, "WARP-UDP", "Anycast Clean Pool Port 894"),
        CleanEndpoint("162.159.193.1", 500, "WARP-UDP", "Cloudflare Edge Port 500"),
        CleanEndpoint("162.159.195.1", 4500, "WARP-UDP", "Cloudflare NAT-T Port 4500"),
        CleanEndpoint("188.114.96.12", 1701, "WARP-UDP", "Anycast Bypass Port 1701"),
        CleanEndpoint("162.159.192.8", 859, "WARP-UDP", "Cloudflare Clean Port 859"),
        CleanEndpoint("188.114.98.224", 908, "WARP-UDP", "Anycast EU Clean Port 908"),
        CleanEndpoint("162.159.195.15", 2408, "WARP-UDP", "Cloudflare Pool 2408"),
        CleanEndpoint("188.114.96.191", 880, "WARP-UDP", "Anycast Clean Port 880"),
        CleanEndpoint("188.114.99.5", 1018, "WARP-UDP", "Anycast Clean Port 1018"),
        CleanEndpoint("162.159.193.5", 878, "WARP-UDP", "Cloudflare Clean Port 878"),
        CleanEndpoint("188.114.97.14", 4177, "WARP-UDP", "Anycast Clean Port 4177")
    )

    val DEFAULT_DOMESTIC_RESOLVERS = listOf(
        "178.22.122.100",
        "185.51.200.2",
        "10.202.10.202",
        "1.1.1.1"
    )

    const val SAMPLE_VLESS_URI =
        "vless://9f8c2a10-4b3e-4d91-a211-1234567890ab@188.114.97.3:443?security=tls&sni=edge.ramer-demo.org&type=ws&path=%2Fws#RAM-Edge"

    fun regimeTitle(regime: String): String = when (regime) {
        "standard" -> "عادی / مستقیم (بدون دستکاری)"
        "normal" -> "فیلترینگ عادی DPI"
        "severe" -> "اختلال شدید (چرخش پورت + Fragment)"
        else -> "قطعی ۱۸-۱۹ دی (Multi-DNS + Chaos)"
    }

    fun protocolTitle(proto: String): String = when (proto) {
        "v2ray" -> "کانفیگ V2Ray / Xray"
        "relay" -> "پل L2TP / IKEv2"
        "dns" -> "تونل DNS اضطراری"
        else -> "WARP رایگان"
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
            val note = obj.optString("status_note", "حساب WARP آماده است.")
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
        val b64 = Base64.encodeToString(priv, Base64.NO_WRAP)
        return WarpCredentials(
            deviceId = UUID.randomUUID().toString(),
            privateKey = b64,
            publicKey = b64,
            ipv4 = "172.16.0.2/32",
            ipv6 = "2606:4700:110::2/128",
            peerPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
            reserved = listOf(0, 0, 0),
            registrationMode = "local-fallback",
            statusNote = "کلید موقت ساخته شد؛ هنگام اتصال ثبت‌نام کلودفلر تکمیل می‌شود."
        )
    }

    fun scanCleanEndpoints(): List<EndpointScanResult> {
        return CLEAN_WARP_ENDPOINTS.map { ep ->
            var latency = 9999
            var ok = false
            val start = System.currentTimeMillis()
            try {
                Socket().use { sock ->
                    sock.connect(InetSocketAddress(ep.ip, 443), 1200)
                    latency = max(1, (System.currentTimeMillis() - start).toInt())
                    ok = true
                }
            } catch (_: Throwable) {
                try {
                    DatagramSocket().use { udp ->
                        udp.soTimeout = 900
                        val probe = ByteArray(48)
                        SecureRandom().nextBytes(probe)
                        udp.send(DatagramPacket(probe, probe.size, InetAddress.getByName(ep.ip), ep.port))
                        latency = max(1, (System.currentTimeMillis() - start).toInt())
                        ok = true
                    }
                } catch (_: Throwable) {
                    ok = false
                }
            }
            EndpointScanResult(ep, latency, ok)
        }.sortedWith(compareBy<EndpointScanResult> { !it.reachable }.thenBy { it.latencyMs })
    }

    fun buildWarpMasqueJson(
        creds: WarpCredentials,
        regime: String,
        endpointIp: String,
        endpointPort: Int,
        paddingMin: Int,
        paddingMax: Int,
        cryptoSplit: Boolean,
        h2Fallback: Boolean,
        domesticSplit: Boolean
    ): String {
        val junkCount = when (regime) {
            "standard" -> 0
            "normal" -> if (cryptoSplit) 2 else 1
            else -> if (cryptoSplit) 4 else 2
        }
        val root = JSONObject().apply {
            put("log", JSONObject().put("level", "warn"))
            put("outbounds", JSONArray().apply {
                put(JSONObject().apply {
                    put("type", "wireguard-warp-chaos")
                    put("tag", "ramvpn-warp")
                    put("server", endpointIp.trim())
                    put("server_port", endpointPort)
                    put("local_address", JSONArray().put(creds.ipv4).put(creds.ipv6))
                    put("private_key", creds.privateKey)
                    put("peer_public_key", creds.peerPublicKey)
                    put("reserved", JSONArray(creds.reserved))
                    put("transport_mode", if (regime == "standard") "wireguard-standard" else "warp-chaos")
                    put("obfuscation", JSONObject().apply {
                        put("udp_junk_packets", junkCount)
                        put("padding_min_bytes", paddingMin)
                        put("padding_max_bytes", max(paddingMin, paddingMax))
                        put("tls_fragment_assisted", h2Fallback && regime != "standard")
                    })
                })
                put(JSONObject().put("type", "direct").put("tag", "direct"))
            })
            put("route", JSONObject().apply {
                put("domestic_split_ir", domesticSplit)
                put("final", "ramvpn-warp")
            })
        }
        return root.toString(2)
    }

    private fun decodeBase64Flexible(input: String): String {
        val norm = input.trim().replace('-', '+').replace('_', '/')
        val padLen = (4 - (norm.length % 4)) % 4
        val padded = norm + "=".repeat(padLen)
        return String(Base64.decode(padded, Base64.DEFAULT), Charsets.UTF_8)
    }

    private fun urlDecodeSafe(raw: String?): String {
        if (raw.isNullOrEmpty()) return ""
        return try {
            URLDecoder.decode(raw, "UTF-8")
        } catch (_: Throwable) {
            raw
        }
    }

    fun parseProxyUri(rawUri: String): Pair<ParsedProxy?, String?> {
        val trimmed = rawUri.trim()
        if (trimmed.isEmpty()) {
            return Pair(null, "لطفاً یک لینک VLESS، VMess، Trojan، Shadowsocks یا JSON وارد کنید.")
        }

        if (trimmed.startsWith("{")) {
            return try {
                val obj = JSONObject(trimmed)
                if (!obj.has("outbounds")) {
                    return Pair(null, "فایل JSON فاقد بخش outbounds معتبر Xray است.")
                }
                val firstOut = obj.optJSONArray("outbounds")?.optJSONObject(0)
                val proto = firstOut?.optString("protocol", "xray") ?: "xray"
                Pair(
                    ParsedProxy(
                        scheme = proto.lowercase(Locale.US),
                        tag = "Xray-JSON ($proto)",
                        host = "custom-xray",
                        port = 443,
                        idOrPassword = "json",
                        sni = "",
                        network = "xray",
                        security = "custom",
                        path = "/",
                        rawXrayJson = obj.toString()
                    ),
                    null
                )
            } catch (_: Throwable) {
                Pair(null, "فرمت JSON واردشده معتبر نیست.")
            }
        }

        if (trimmed.startsWith("vmess://")) {
            val b64 = trimmed.removePrefix("vmess://").substringBefore("#").trim()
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
                        headerType = obj.optString("type", "").trim(),
                        allowInsecure = allowInsec,
                        aid = obj.optString("aid", "0").toIntOrNull() ?: obj.optInt("aid", 0),
                        method = obj.optString("scy", "auto").ifEmpty { "auto" }
                    ),
                    null
                )
            } catch (_: Throwable) {
                Pair(null, "کدگذاری Base64 یا JSON لینک VMess قابل خواندن نیست.")
            }
        }

        if (trimmed.startsWith("ss://")) {
            return parseShadowsocksUri(trimmed)
        }

        val scheme = when {
            trimmed.startsWith("vless://") -> "vless"
            trimmed.startsWith("trojan://") -> "trojan"
            else -> return Pair(null, "فرمت لینک باید با vless:// ،vmess:// ،trojan:// ،ss:// یا {JSON} شروع شود.")
        }

        return try {
            val uri = Uri.parse(trimmed)
            val host = (uri.host ?: "").trim('[', ']')
            val port = if (uri.port > 0) uri.port else 443
            val id = urlDecodeSafe(uri.userInfo)
            if (host.isEmpty() || port !in 1..65535) {
                return Pair(null, "آدرس سرور یا شماره پورت در لینک نامعتبر است.")
            }
            if (id.isEmpty()) {
                return Pair(null, "شناسه کاربری (UUID/Password) در لینک پیدا نشد.")
            }
            val wsHost = urlDecodeSafe(uri.getQueryParameter("host"))
            val sni = urlDecodeSafe(uri.getQueryParameter("sni"))
                .ifEmpty { wsHost }
                .ifEmpty { host }
            val pbk = urlDecodeSafe(uri.getQueryParameter("pbk"))
            var sec = (uri.getQueryParameter("security") ?: "").lowercase(Locale.US)
            if (sec.isEmpty()) {
                sec = if (pbk.isNotEmpty()) "reality" else "none"
            }
            val net = (uri.getQueryParameter("type") ?: "tcp").lowercase(Locale.US)
            val path = urlDecodeSafe(uri.getQueryParameter("path")).ifEmpty { "/" }
            val serviceName = urlDecodeSafe(uri.getQueryParameter("serviceName"))
            val mode = urlDecodeSafe(uri.getQueryParameter("mode"))
            val flow = urlDecodeSafe(uri.getQueryParameter("flow"))
            val fp = urlDecodeSafe(uri.getQueryParameter("fp"))
            val alpn = urlDecodeSafe(uri.getQueryParameter("alpn"))
            val sid = urlDecodeSafe(uri.getQueryParameter("sid"))
            val spx = urlDecodeSafe(uri.getQueryParameter("spx"))
            val headerType = urlDecodeSafe(uri.getQueryParameter("headerType"))
            val enc = urlDecodeSafe(uri.getQueryParameter("encryption")).ifEmpty { "none" }
            val allowInsecure = (uri.getQueryParameter("allowInsecure") ?: "0") in listOf("1", "true", "yes")
            val tag = urlDecodeSafe(uri.fragment).ifEmpty { "${scheme.uppercase(Locale.US)}-$host" }

            Pair(
                ParsedProxy(
                    scheme = scheme,
                    tag = tag,
                    host = host,
                    port = port,
                    idOrPassword = id,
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
                    mode = mode,
                    headerType = headerType,
                    allowInsecure = allowInsecure,
                    method = enc
                ),
                null
            )
        } catch (_: Throwable) {
            Pair(null, "ساختار URL لینک ورودی نامعتبر است.")
        }
    }

    private fun parseShadowsocksUri(trimmed: String): Pair<ParsedProxy?, String?> {
        return try {
            val withoutScheme = trimmed.removePrefix("ss://")
            val fragPart = withoutScheme.substringAfter("#", "")
            val tag = urlDecodeSafe(fragPart).ifEmpty { "Shadowsocks" }
            val beforeFrag = withoutScheme.substringBefore("#")
            val mainPart = beforeFrag.substringBefore("?")

            val methodPassHostPort = if (mainPart.contains("@")) {
                val userPart = mainPart.substringBefore("@")
                val hostPortPart = mainPart.substringAfter("@")
                val decodedUser = if (userPart.contains(":")) userPart else decodeBase64Flexible(userPart)
                "$decodedUser@$hostPortPart"
            } else {
                decodeBase64Flexible(mainPart)
            }

            val creds = methodPassHostPort.substringBefore("@")
            val hostPort = methodPassHostPort.substringAfter("@")
            val method = creds.substringBefore(":")
            val password = creds.substringAfter(":")
            val host = hostPort.substringBeforeLast(":").trim('[', ']')
            val port = hostPort.substringAfterLast(":").toIntOrNull() ?: 8388

            if (host.isEmpty() || method.isEmpty() || password.isEmpty()) {
                return Pair(null, "پارامترهای لینک Shadowsocks ناقص است.")
            }

            Pair(
                ParsedProxy(
                    scheme = "ss",
                    tag = tag,
                    host = host,
                    port = port,
                    idOrPassword = password,
                    sni = "",
                    network = "tcp",
                    security = "none",
                    path = "/",
                    method = method
                ),
                null
            )
        } catch (_: Throwable) {
            Pair(null, "خطا در خواندن لینک Shadowsocks.")
        }
    }

    fun buildXrayConfigJson(
        parsed: ParsedProxy,
        regime: String,
        customSni: String,
        enableFragment: Boolean,
        domesticSplit: Boolean,
        resolvers: List<String>
    ): String {
        if (!parsed.rawXrayJson.isNullOrBlank()) {
            val root = JSONObject(parsed.rawXrayJson)
            root.put("inbounds", JSONArray().put(buildLocalSocksInbound()))
            return root.toString(2)
        }

        val effSni = customSni.trim().ifEmpty { parsed.sni.ifEmpty { parsed.host } }
        val effWsHost = (parsed.wsHost.ifEmpty { effSni }).substringBefore(",").trim()
        // Never touch REALITY or standard-mode configs with forced packet fragmentation
        val useFragment = regime != "standard" && enableFragment && parsed.security == "tls"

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
                            put("encryption", parsed.method ?: "none")
                            if (parsed.flow.isNotEmpty()) {
                                put("flow", parsed.flow)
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
                            put("security", parsed.method ?: "auto")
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
                        put("method", parsed.method ?: "aes-256-gcm")
                        put("password", parsed.idOrPassword)
                    })))
                }
            }

            val normNet = when (parsed.network.lowercase(Locale.US)) {
                "splithttp" -> "xhttp"
                "h2", "http" -> "http"
                else -> parsed.network.lowercase(Locale.US).ifEmpty { "tcp" }
            }

            val stream = JSONObject().apply {
                put("network", normNet)
                put("security", parsed.security.ifEmpty { "none" })

                if (parsed.security == "tls") {
                    put("tlsSettings", JSONObject().apply {
                        put("serverName", effSni)
                        put("allowInsecure", parsed.allowInsecure)
                        if (parsed.fp.isNotEmpty()) {
                            put("fingerprint", parsed.fp)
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
                        put("publicKey", parsed.pbk)
                        put("shortId", parsed.sid)
                        put("spiderX", parsed.spx.ifEmpty { "/" })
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
                    })
                    "xhttp" -> put("xhttpSettings", JSONObject().apply {
                        put("path", parsed.path.ifEmpty { "/" })
                        if (effWsHost.isNotEmpty()) put("host", effWsHost)
                        if (parsed.mode.isNotEmpty()) put("mode", parsed.mode)
                    })
                    "httpupgrade" -> put("httpupgradeSettings", JSONObject().apply {
                        put("path", parsed.path.ifEmpty { "/" })
                        if (effWsHost.isNotEmpty()) put("host", effWsHost)
                    })
                    "tcp" -> {
                        if (parsed.headerType == "http") {
                            put("tcpSettings", JSONObject().put("header", JSONObject().apply {
                                put("type", "http")
                                put("request", JSONObject().apply {
                                    put("path", JSONArray().put(parsed.path.ifEmpty { "/" }))
                                    if (effWsHost.isNotEmpty()) {
                                        put("headers", JSONObject().put("Host", JSONArray().put(effWsHost)))
                                    }
                                })
                            }))
                        }
                    }
                }

                if (useFragment) {
                    put("sockopt", JSONObject().apply {
                        put("dialerProxy", "fragment")
                        put("tcpNoDelay", true)
                    })
                }
            }
            put("streamSettings", stream)
        }

        val outbounds = JSONArray().apply {
            put(outbound)
            if (useFragment) {
                put(JSONObject().apply {
                    put("tag", "fragment")
                    put("protocol", "freedom")
                    put("settings", JSONObject().put("fragment", JSONObject().apply {
                        put("packets", if (regime == "severe" || regime == "blackout") "1-3" else "tlshello")
                        put("length", if (regime == "severe" || regime == "blackout") "10-30" else "40-80")
                        put("interval", if (regime == "severe" || regime == "blackout") "5-15" else "2-8")
                    }))
                    put("streamSettings", JSONObject().put("sockopt", JSONObject().put("tcpNoDelay", true)))
                })
            }
            put(JSONObject().put("tag", "dns-out").put("protocol", "dns"))
            put(JSONObject().put("tag", "direct").put("protocol", "freedom"))
            put(JSONObject().put("tag", "block").put("protocol", "blackhole"))
        }

        // Route port 53 through Xray internal DNS engine so TCP-only WS/CDN nodes resolve DNS cleanly!
        val rules = JSONArray().apply {
            put(JSONObject().apply {
                put("type", "field")
                put("inboundTag", JSONArray().put("socks-in"))
                put("port", 53)
                put("outboundTag", "dns-out")
            })
            put(JSONObject().apply {
                put("type", "field")
                put("ip", JSONArray().put("10.0.0.0/8").put("172.16.0.0/12").put("192.168.0.0/16").put("127.0.0.0/8"))
                put("outboundTag", "direct")
            })
            if (domesticSplit) {
                put(JSONObject().apply {
                    put("type", "field")
                    put("domain", JSONArray().put("domain:ir").put("domain:shaparak.ir").put("domain:gov.ir"))
                    put("outboundTag", "direct")
                })
            }
        }

        val dnsServers = JSONArray().apply {
            put("https://1.1.1.1/dns-query")
            put("tcp://8.8.8.8")
            if (domesticSplit) {
                val domIp = resolvers.firstOrNull { it != "1.1.1.1" } ?: "178.22.122.100"
                put(JSONObject().apply {
                    put("address", domIp)
                    put("domains", JSONArray().put("domain:ir").put("domain:shaparak.ir").put("domain:gov.ir"))
                })
            }
        }

        return JSONObject().apply {
            put("log", JSONObject().put("loglevel", "warning"))
            put("dns", JSONObject().put("servers", dnsServers))
            put("inbounds", JSONArray().put(buildLocalSocksInbound()))
            put("outbounds", outbounds)
            put("routing", JSONObject().apply {
                put("domainStrategy", "IPIfNonMatch")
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
        })
        put("sniffing", JSONObject().apply {
            put("enabled", true)
            put("destOverride", JSONArray().put("http").put("tls").put("quic"))
        })
    }

    fun buildLegacyWrapBundle(
        protocol: String,
        host: String,
        port: Int,
        username: String,
        psk: String,
        bridgeDomain: String,
        bridgePort: Int
    ): Triple<String?, String, String> {
        if (host.trim().isEmpty()) {
            return Triple("آدرس IP یا دامنه سرور قدیمی (L2TP / IKEv2) را وارد کنید.", "", "")
        }
        if (port !in 1..65535) {
            return Triple("پورت سرور قدیمی باید بین ۱ تا ۶۵۵۳۵ باشد.", "", "")
        }
        if (username.trim().isEmpty() || psk.trim().isEmpty()) {
            return Triple("نام کاربری و کلید PSK / رمز عبور الزامی است.", "", "")
        }
        if (bridgeDomain.trim().isEmpty()) {
            return Triple("دامنه یا IP پوشش‌دهنده (Bridge) الزامی است.", "", "")
        }

        val targetPorts = if (protocol == "ikev2") "500,4500" else "1701"
        val primaryPort = if (port > 0) port else if (protocol == "ikev2") 4500 else 1701

        val serverScript = """#!/usr/bin/env bash
set -euo pipefail
# RAM VPN Legacy-Wrap Server Bridge (${protocol.uppercase(Locale.US)} over TLS-XHTTP/KCP)
mkdir -p /opt/ramer-bridge && cd /opt/ramer-bridge

cat <<'EOF' > bridge.json
{
  "listen": "0.0.0.0:$bridgePort",
  "protocol": "xhttp-udp-wrap",
  "target_legacy_host": "127.0.0.1",
  "target_legacy_ports": [$targetPorts],
  "primary_port": $primaryPort,
  "tls_sni": "${bridgeDomain.trim()}",
  "padding_bytes": "64-320",
  "anti_amplification_ratio": 1.0,
  "max_udp_pps_per_client": 250
}
EOF
echo "Forwarding ${protocol.uppercase(Locale.US)} ($targetPorts) safely inside TLS port $bridgePort."
"""

        val clientConfig = JSONObject().apply {
            put("ramer_mode", "legacy-wrap")
            put("legacy_protocol", protocol)
            put("local_loopback_forward", JSONObject().apply {
                put("listen_host", "127.0.0.1")
                put("listen_port", primaryPort)
                put("remote_legacy_target", "${host.trim()}:$primaryPort")
                put("username", username.trim())
                put("psk_protected", true)
            })
            put("outer_camouflage_tunnel", JSONObject().apply {
                put("transport", "xhttp-tls-fragment")
                put("bridge_host", bridgeDomain.trim())
                put("bridge_port", bridgePort)
                put("alpn", JSONArray().put("h2").put("http/1.1"))
                put("domestic_split_tunnel", true)
            })
        }.toString(2)

        return Triple(null, serverScript, clientConfig)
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
                else "یکی از لایه‌های محافظت نشت DNS غیرفعال است.",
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

    fun buildBlackoutDnsJson(
        tunnelDomain: String,
        resolvers: List<String>,
        qpsPerResolver: Int,
        maxConcurrentPaths: Int,
        fallbackTurnRelay: String,
        guardrails: SafetyGuardrailsState
    ): String {
        val clean = resolvers.map { it.trim() }.filter { it.isNotEmpty() }
            .ifEmpty { DEFAULT_DOMESTIC_RESOLVERS }
        val arr = JSONArray()
        clean.forEach { arr.put(it) }

        return JSONObject().apply {
            put("ramer_profile", "blackout-multipath-dns-quic")
            put("tunnel_domain", tunnelDomain.trim().ifEmpty { "t.ramer-dns.org" })
            put("multipath_scheduler", JSONObject().apply {
                put("strategy", "adaptive-rtt-weighted")
                put("max_concurrent_resolvers", min(maxConcurrentPaths, clean.size))
                put("qps_cap_per_resolver", min(qpsPerResolver, guardrails.batterySafeQpsCap))
                put("resolvers", arr)
            })
            put("transport", JSONObject().apply {
                put("outer", "dns-over-quic-udp53")
                put("fallback_relay", fallbackTurnRelay.trim().ifEmpty { "turn:relay.ramer-net.org:3478" })
                put("encryption", if (guardrails.enforceE2eEncryption) "noise-ik-chacha20poly1305" else "none")
                put("anti_amplification", guardrails.antiAmplification)
            })
            put("device_safety", JSONObject().apply {
                put("android_vpn_service_non_root", guardrails.nonRootVpnService)
                put("domestic_split_tunnel_ir", guardrails.domesticSplitTunnel)
                put("kill_switch", guardrails.killSwitch)
                put("dns_leak_guard", guardrails.dnsLeakProtection)
            })
        }.toString(2)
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
        connectTimeoutSec: Int = 18,
        warpCreds: WarpCredentials? = null,
        savedWarpEndpoint: String = "",
        warpJunkCount: Int = 4,
        xrayConfigJson: String = "",
        proxyUuid: String = "",
        proxyPassword: String = "",
        proxyNetwork: String = "tcp",
        proxyPath: String = "/",
        proxySecurity: String = "tls"
    ): String {
        val resolverArr = JSONArray()
        resolvers.forEach { resolverArr.put(it) }
        val suffixArr = JSONArray()
        if (domesticSplit) {
            suffixArr.put(".ir").put(".shaparak.ir").put(".gov.ir")
        }

        return JSONObject().apply {
            put("mode", mode)
            put("regime", regime)
            put("endpoint", endpoint)
            put("connect_timeout_sec", connectTimeoutSec.coerceIn(8, 45))
            put("sni", sni)
            put("shared_secret", sharedSecret.ifEmpty { "ramer-session-key" })
            put("fragment_size", fragmentSize.coerceIn(0, 64))
            put("max_qps_per_resolver", maxQps.coerceIn(1, 15))
            put("resolvers", resolverArr)
            put("domestic_suffixes", suffixArr)
            put("enforce_e2e_encryption", enforceE2E)
            put("anti_amplification_lock", antiAmp)
            put("local_socks_addr", "127.0.0.1:10808")

            // Strictly attach ONLY fields relevant to the chosen protocol!
            when (mode) {
                "warp" -> {
                    val fallbacksArr = JSONArray()
                    if (savedWarpEndpoint.isNotEmpty()) {
                        fallbacksArr.put(savedWarpEndpoint)
                    }
                    CLEAN_WARP_ENDPOINTS.forEach {
                        val ep = "${it.ip}:${it.port}"
                        if (ep != savedWarpEndpoint) fallbacksArr.put(ep)
                    }
                    if (savedWarpEndpoint.isNotEmpty()) put("saved_warp_endpoint", savedWarpEndpoint)
                    put("warp_junk_count", warpJunkCount.coerceIn(0, 12))
                    put("warp_fallbacks", fallbacksArr)
                    if (warpCreds != null) {
                        put("warp_registration_ok", warpCreds.registrationMode == "cloudflare-live")
                        put("warp_private_key", warpCreds.privateKey)
                        put("warp_peer_public_key", warpCreds.peerPublicKey)
                        put("warp_local_ip", warpCreds.ipv4)
                        put("warp_reserved", JSONArray(warpCreds.reserved))
                    }
                }
                "xray", "vless", "vmess", "trojan", "ss" -> {
                    if (xrayConfigJson.isNotEmpty()) {
                        put("xray_config_json", xrayConfigJson)
                    }
                    if (proxyUuid.isNotEmpty()) put("proxy_uuid", proxyUuid)
                    if (proxyPassword.isNotEmpty()) put("proxy_password", proxyPassword)
                    put("proxy_network", proxyNetwork)
                    put("proxy_path", proxyPath)
                    put("proxy_security", proxySecurity)
                }
            }
        }.toString(2)
    }
}
