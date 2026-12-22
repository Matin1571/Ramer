package org.ramer.client

import android.content.Context
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Manages the bundled native Tor binary (libtor.so from info.guardianproject:tor-android)
 * directly out of applicationInfo.nativeLibraryDir to comply with Android W^X / SELinux policies.
 */
object TorProcessManager {
    private val lock = Any()
    private val runningFlag = AtomicBoolean(false)

    @Volatile
    private var torProcess: Process? = null

    @Volatile
    private var activeControlPort: Int = 19051

    @Volatile
    private var activeCookieFile: File? = null

    @Volatile
    var lastBootstrapLine: String = ""
        private set

    @Volatile
    var lastBootstrapProgress: Int = -1
        private set

    @Volatile
    var lastError: String = ""
        private set

    private val bootstrapPercentRegex = Regex("""Bootstrapped\s+(\d+)%""")

    fun getTorBaseDir(context: Context): File =
        File(context.noBackupFilesDir, "tor").apply { mkdirs() }

    fun getControlCookieFile(context: Context): File =
        File(File(getTorBaseDir(context), "data"), "control_auth_cookie")

    fun isTorBinaryPresent(context: Context): Boolean {
        val bin = File(context.applicationInfo.nativeLibraryDir, "libtor.so")
        return bin.exists() && bin.length() > 100_000L
    }

    fun hasGeoIpFiles(context: Context): Boolean {
        val base = getTorBaseDir(context)
        val v4 = File(base, "geoip")
        return v4.exists() && v4.length() > 10_000L
    }

    private fun enforceOwnerOnlyDir(dir: File) {
        try {
            dir.setReadable(false, false)
            dir.setWritable(false, false)
            dir.setExecutable(false, false)
            dir.setReadable(true, true)
            dir.setWritable(true, true)
            dir.setExecutable(true, true)
        } catch (_: Throwable) {
        }
    }

    private fun formatTorPath(path: String): String {
        val clean = path.trim()
        return if (clean.any { it.isWhitespace() || it == '"' || it == '\\' }) {
            "\"" + clean.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
        } else {
            clean
        }
    }

    private fun isValidSocksEndpoint(value: String): Boolean {
        val idx = value.lastIndexOf(':')
        if (idx <= 0 || idx >= value.length - 1) return false
        val host = value.substring(0, idx).trim()
        val port = value.substring(idx + 1).trim().toIntOrNull() ?: return false
        return host.isNotEmpty() && port in 1..65535 && !host.any { it.isWhitespace() }
    }

    private fun copyAssetIfNeeded(context: Context, assetPath: String, dest: File) {
        try {
            if (dest.exists() && dest.length() > 10_000L) return
            context.assets.open(assetPath).use { input ->
                val tmp = File(dest.parentFile, "${dest.name}.tmp")
                tmp.outputStream().use { out -> input.copyTo(out) }
                if (tmp.length() > 10_000L) {
                    if (dest.exists()) dest.delete()
                    tmp.renameTo(dest)
                } else {
                    tmp.delete()
                }
            }
        } catch (_: Throwable) {
            // Asset may not be bundled in offline/local builds; Tor still runs in Auto country mode.
        }
    }

    fun hasSnowflakePlugin(context: Context): Boolean {
        val bin = File(context.applicationInfo.nativeLibraryDir, "libsnowflake.so")
        return bin.exists() && bin.length() > 50_000L
    }

    fun hasLyrebirdPlugin(context: Context): Boolean {
        val bin = File(context.applicationInfo.nativeLibraryDir, "liblyrebird.so")
        return bin.exists() && bin.length() > 50_000L
    }

    fun startTor(
        context: Context,
        socksPort: Int,
        controlPort: Int,
        upstreamSocksProxy: String?,
        exitCountry: String,
        rawBridges: String,
        tunnelType: String = "auto",
        onLog: ((String) -> Unit)? = null
    ): Boolean {
        synchronized(lock) {
            stopTorLocked()
            lastError = ""
            lastBootstrapLine = ""
            lastBootstrapProgress = -1

            val nativeLibDir = File(context.applicationInfo.nativeLibraryDir)
            val torBin = File(nativeLibDir, "libtor.so")
            if (!torBin.exists()) {
                lastError = "فایل هسته Tor (libtor.so) در بسته نصبی یافت نشد."
                return false
            }

            val normTunnel = tunnelType.trim().lowercase(Locale.US).ifEmpty { "auto" }
            val snowflakeBin = File(nativeLibDir, "libsnowflake.so")
            val lyrebirdBin = File(nativeLibDir, "liblyrebird.so")
            val hasSnowflake = snowflakeBin.exists() && snowflakeBin.length() > 50_000L
            val hasLyrebird = lyrebirdBin.exists() && lyrebirdBin.length() > 50_000L

            if (normTunnel == "snowflake" && !hasSnowflake) {
                lastError = "افزونه Snowflake \u200E(libsnowflake.so)\u200E در این بسته نصبی وجود ندارد. حالت «خودکار» یا «Aether ← Tor» را انتخاب کنید."
                return false
            }
            if ((normTunnel == "webtunnel" || normTunnel == "obfs4") && !hasLyrebird) {
                lastError = "افزونه ${if (normTunnel == "webtunnel") "WebTunnel" else "obfs4"} \u200E(liblyrebird.so)\u200E در این بسته نصبی وجود ندارد. حالت «خودکار» یا پل مستقیم را انتخاب کنید."
                return false
            }

            val baseDir = getTorBaseDir(context)
            enforceOwnerOnlyDir(baseDir)
            val dataDir = File(baseDir, "data").apply { mkdirs() }
            enforceOwnerOnlyDir(dataDir)

            // Remove stale lock/cookie files so a previous killed daemon never blocks startup.
            for (staleName in listOf("lock", "control_auth_cookie")) {
                val f = File(dataDir, staleName)
                if (f.exists()) {
                    try {
                        f.delete()
                    } catch (_: Throwable) {
                    }
                }
            }
            val cookieFile = File(dataDir, "control_auth_cookie")

            copyAssetIfNeeded(context, "tor/geoip", File(baseDir, "geoip"))
            copyAssetIfNeeded(context, "tor/geoip6", File(baseDir, "geoip6"))

            val geoipV4 = File(baseDir, "geoip")
            val geoipV6 = File(baseDir, "geoip6")
            val hasGeoV4 = geoipV4.exists() && geoipV4.canRead() && geoipV4.length() > 10_000L
            val hasGeoV6 = geoipV6.exists() && geoipV6.canRead() && geoipV6.length() > 10_000L

            val cleanUpstream = upstreamSocksProxy?.trim().orEmpty()
            val viaUpstreamSocks = cleanUpstream.isNotEmpty() &&
                !cleanUpstream.equals("direct", ignoreCase = true) &&
                isValidSocksEndpoint(cleanUpstream)

            val sb = StringBuilder()
            sb.appendLine("DisableNetwork 0")
            sb.appendLine("SocksPort 127.0.0.1:$socksPort")
            sb.appendLine("ControlPort 127.0.0.1:$controlPort")
            sb.appendLine("CookieAuthentication 1")
            sb.appendLine("CookieAuthFile ${formatTorPath(cookieFile.absolutePath)}")
            sb.appendLine("DataDirectory ${formatTorPath(dataDir.absolutePath)}")
            // Persist consensus/microdescs & guards so repeat connections bootstrap in seconds.
            sb.appendLine("AvoidDiskWrites 0")
            sb.appendLine("ClientOnly 1")
            sb.appendLine("SafeLogging 1")
            sb.appendLine("DormantCanceledByStartup 1")
            sb.appendLine("ReducedConnectionPadding 1")
            sb.appendLine("KeepalivePeriod 60")
            if (hasGeoV4) {
                sb.appendLine("GeoIPFile ${formatTorPath(geoipV4.absolutePath)}")
            }
            if (hasGeoV6) {
                sb.appendLine("GeoIPv6File ${formatTorPath(geoipV6.absolutePath)}")
            }

            if (viaUpstreamSocks) {
                // Force IPv4 guards cleanly through Aether's local SOCKS5 proxy so Tor never stalls on IPv6.
                sb.appendLine("ClientUseIPv6 0")
                sb.appendLine("Socks5Proxy $cleanUpstream")
            }

            val ccRaw = exitCountry.trim().lowercase(Locale.US)
            if (ccRaw.length == 2 && ccRaw != "auto" && ccRaw.all { it in 'a'..'z' } && hasGeoV4) {
                sb.appendLine("ExitNodes {$ccRaw}")
                sb.appendLine("StrictNodes 1")
            }

            val bridgeLines = mutableListOf<String>()
            val bridgeStartPrefixes = listOf("snowflake ", "obfs4 ", "obfs3 ", "obfs2 ", "webtunnel ", "meek_lite ", "scramblesuit ")
            val ipv4StartRegex = Regex("""^\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}\b""")
            for (rawLine in rawBridges.lineSequence()) {
                val trimmed = rawLine.trim()
                if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
                val clean = if (trimmed.lowercase(Locale.US).startsWith("bridge ")) {
                    trimmed.substring(7).trim()
                } else {
                    trimmed
                }
                if (clean.isEmpty()) continue
                val low = clean.lowercase(Locale.US)
                val isNewEntry = bridgeStartPrefixes.any { low.startsWith(it) } ||
                    ipv4StartRegex.containsMatchIn(clean) ||
                    clean.startsWith("[")
                if (!isNewEntry && bridgeLines.isNotEmpty() && clean.contains("=")) {
                    // Join wrapped key=value parameters back onto the preceding bridge line.
                    bridgeLines[bridgeLines.lastIndex] = bridgeLines.last() + " " + clean
                } else if (clean.length >= 6 && !clean.contains("\n") && !clean.contains("\r")) {
                    bridgeLines.add(clean)
                }
            }

            val effectiveBridges = mutableListOf<String>()
            when (normTunnel) {
                "snowflake" -> {
                    val sfBridges = bridgeLines.filter { it.lowercase(Locale.US).startsWith("snowflake ") }
                    if (sfBridges.isNotEmpty()) {
                        effectiveBridges.addAll(sfBridges)
                    } else {
                        effectiveBridges.add(
                            "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=www.cdn.office.net,cdn.sstatic.net,ajax.aspnetcdn.com ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,stun:stun.bluesip.net:3478,stun:stun.voip.blackberry.com:3478 utls-imitate=hellorandomizedalpn"
                        )
                        effectiveBridges.add(
                            "snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA url=https://1098762253.rsc.cdn77.org/ fronts=www.cdn.office.net,cdn.sstatic.net,ajax.aspnetcdn.com ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,stun:stun.bluesip.net:3478,stun:stun.voip.blackberry.com:3478 utls-imitate=hellorandomizedalpn"
                        )
                    }
                }
                "webtunnel" -> {
                    val wtBridges = bridgeLines.filter { it.lowercase(Locale.US).startsWith("webtunnel ") }
                    if (wtBridges.isEmpty()) {
                        lastError = "برای حالت WebTunnel حداقل یک پل webtunnel وارد کنید."
                        return false
                    }
                    effectiveBridges.addAll(wtBridges)
                }
                "obfs4" -> {
                    val o4Bridges = bridgeLines.filter { it.lowercase(Locale.US).startsWith("obfs4 ") }
                    if (o4Bridges.isEmpty()) {
                        lastError = "برای حالت obfs4 حداقل یک پل obfs4 وارد کنید."
                        return false
                    }
                    effectiveBridges.addAll(o4Bridges)
                }
                "direct" -> {
                    // Vanilla/direct bridges only (never emit unsupported PT lines)
                    effectiveBridges.addAll(
                        bridgeLines.filter {
                            val low = it.lowercase(Locale.US)
                            !low.startsWith("snowflake ") &&
                                !low.startsWith("obfs4 ") &&
                                !low.startsWith("webtunnel ") &&
                                !low.startsWith("meek_lite ")
                        }
                    )
                }
                else -> {
                    // Auto: keep only bridges whose pluggable transport binary is actually present.
                    for (bl in bridgeLines) {
                        val low = bl.lowercase(Locale.US)
                        when {
                            low.startsWith("snowflake ") -> if (hasSnowflake) effectiveBridges.add(bl)
                            low.startsWith("obfs4 ") || low.startsWith("webtunnel ") || low.startsWith("meek_lite ") ||
                                low.startsWith("obfs3 ") || low.startsWith("scramblesuit ") -> {
                                if (hasLyrebird) effectiveBridges.add(bl)
                            }
                            else -> effectiveBridges.add(bl)
                        }
                    }
                }
            }

            if (effectiveBridges.isNotEmpty()) {
                val activeUsesSnowflake = effectiveBridges.any { it.lowercase(Locale.US).startsWith("snowflake ") }
                val activeUsesLyrebird = effectiveBridges.any {
                    val low = it.lowercase(Locale.US)
                    low.startsWith("obfs4 ") ||
                        low.startsWith("webtunnel ") ||
                        low.startsWith("meek_lite ") ||
                        low.startsWith("obfs3 ") ||
                        low.startsWith("scramblesuit ")
                }
                if (activeUsesSnowflake && hasSnowflake) {
                    sb.appendLine("ClientTransportPlugin snowflake exec ${formatTorPath(snowflakeBin.absolutePath)}")
                }
                if (activeUsesLyrebird && hasLyrebird) {
                    sb.appendLine("ClientTransportPlugin meek_lite,obfs2,obfs3,obfs4,scramblesuit,webtunnel exec ${formatTorPath(lyrebirdBin.absolutePath)}")
                }
                sb.appendLine("UseBridges 1")
                for (bl in effectiveBridges.take(24)) {
                    sb.appendLine("Bridge $bl")
                }
            }

            val torrc = File(baseDir, "torrc")
            torrc.writeText(sb.toString(), Charsets.UTF_8)

            return try {
                val pb = ProcessBuilder(
                    torBin.absolutePath,
                    "-f",
                    torrc.absolutePath
                )
                pb.directory(baseDir)
                val env = pb.environment()
                env["HOME"] = baseDir.absolutePath
                env["TMPDIR"] = baseDir.absolutePath
                env["LD_LIBRARY_PATH"] = nativeLibDir.absolutePath
                pb.redirectErrorStream(true)
                val proc = pb.start()
                torProcess = proc
                activeControlPort = controlPort
                activeCookieFile = cookieFile
                runningFlag.set(true)

                Thread({
                    val recentWarnings = ArrayDeque<String>()
                    try {
                        BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                            var line = reader.readLine()
                            while (line != null) {
                                val pctMatch = bootstrapPercentRegex.find(line)
                                if (pctMatch != null) {
                                    pctMatch.groupValues.getOrNull(1)?.toIntOrNull()?.let { pct ->
                                        lastBootstrapProgress = pct
                                    }
                                }
                                if (line.contains("Bootstrapped ") || line.contains("[err]") || line.contains("[warn]")) {
                                    val trimmed = line.take(240)
                                    lastBootstrapLine = trimmed
                                    if (line.contains("[warn]")) {
                                        if (recentWarnings.size >= 3) {
                                            recentWarnings.removeFirst()
                                        }
                                        recentWarnings.addLast(trimmed)
                                    } else if (line.contains("[err]")) {
                                        val isGenericCfgErr = line.contains("Reading config failed", ignoreCase = true)
                                        lastError = if (isGenericCfgErr && recentWarnings.isNotEmpty()) {
                                            (recentWarnings.joinToString(" | ") + " | " + trimmed).take(420)
                                        } else {
                                            trimmed
                                        }
                                    }
                                    onLog?.invoke(line)
                                }
                                line = reader.readLine()
                            }
                        }
                    } catch (_: Throwable) {
                    } finally {
                        if (torProcess === proc) {
                            val exitCode = try { proc.exitValue() } catch (_: Throwable) { 0 }
                            if (exitCode != 0 && lastError.isEmpty()) {
                                lastError = if (recentWarnings.isNotEmpty()) {
                                    recentWarnings.joinToString(" | ").take(360)
                                } else {
                                    "هسته Tor با کد $exitCode متوقف شد."
                                }
                            }
                            runningFlag.set(false)
                        }
                    }
                }, "ramer-tor-stdout").apply {
                    isDaemon = true
                    start()
                }
                true
            } catch (t: Throwable) {
                lastError = "خطا در اجرای هسته Tor: ${t.message ?: "نامشخص"}"
                runningFlag.set(false)
                false
            }
        }
    }

    fun isRunning(): Boolean {
        val p = torProcess ?: return false
        return try {
            p.isAlive && runningFlag.get()
        } catch (_: Throwable) {
            false
        }
    }

    fun detectExitCountryFromControl(): String {
        val port = activeControlPort
        val cookieFile = activeCookieFile
        if (port <= 0 || !isRunning()) return ""
        return try {
            val cookieHex = if (cookieFile != null && cookieFile.exists() && cookieFile.length() == 32L) {
                cookieFile.readBytes().joinToString("") { "%02x".format(it) }
            } else {
                ""
            }
            val authCmd = if (cookieHex.isNotEmpty()) {
                "AUTHENTICATE $cookieHex\r\n"
            } else {
                "AUTHENTICATE \"\"\r\n"
            }
            fun readBlock(inp: BufferedReader): String {
                val sb = StringBuilder()
                while (true) {
                    val line = inp.readLine() ?: break
                    if (line.startsWith("250 OK")) break
                    if (line.startsWith("5")) return ""
                    sb.append(line).append('\n')
                }
                return sb.toString()
            }
            Socket().use { sock ->
                sock.connect(InetSocketAddress("127.0.0.1", port), 1200)
                sock.soTimeout = 2000
                val out = sock.getOutputStream()
                val inp = BufferedReader(InputStreamReader(sock.getInputStream()))
                out.write(authCmd.toByteArray(Charsets.US_ASCII))
                out.flush()
                if (!inp.readLine().orEmpty().startsWith("250")) return ""

                out.write("GETINFO circuit-status\r\n".toByteArray(Charsets.US_ASCII))
                out.flush()
                val circBody = readBlock(inp)
                var fp = ""
                var fallbackFp = ""
                for (rawLine in circBody.lineSequence()) {
                    val line = rawLine.trim()
                    if (!line.contains(" BUILT ") || line.contains("PURPOSE=HS_")) continue
                    val parts = line.split(Regex("\\s+"))
                    if (parts.size < 3) continue
                    val hops = parts[2].split(',')
                    if (hops.size < 3) continue
                    val lastHop = hops.last().trim()
                    if (!lastHop.startsWith("$")) continue
                    val cand = lastHop.removePrefix("$").substringBefore('~').substringBefore('=').uppercase(Locale.US)
                    if (cand.length < 16) continue
                    if (line.contains("PURPOSE=GENERAL")) {
                        fp = cand
                        break
                    } else if (fallbackFp.isEmpty()) {
                        fallbackFp = cand
                    }
                }
                if (fp.isEmpty()) fp = fallbackFp
                if (fp.isEmpty()) return ""

                out.write("GETINFO ns/id/$fp\r\n".toByteArray(Charsets.US_ASCII))
                out.flush()
                val nsBody = readBlock(inp)
                var exitIp = ""
                for (rawLine in nsBody.lineSequence()) {
                    val line = rawLine.trim()
                    if (!line.startsWith("r ")) continue
                    val fields = line.split(Regex("\\s+"))
                    if (fields.size >= 7 && fields[6].count { it == '.' } == 3) {
                        exitIp = fields[6].trim()
                        break
                    }
                }
                if (exitIp.isEmpty()) return ""

                out.write("GETINFO ip-to-country/$exitIp\r\nQUIT\r\n".toByteArray(Charsets.US_ASCII))
                out.flush()
                val ccBody = readBlock(inp)
                val marker = "ip-to-country/"
                for (rawLine in ccBody.lineSequence()) {
                    val idx = rawLine.indexOf(marker)
                    if (idx < 0) continue
                    val code = rawLine.substring(idx + marker.length).substringAfter('=', "").trim().uppercase(Locale.US)
                    if (code.length == 2 && code !in setOf("XX", "A1", "A2", "O1") && code.all { it in 'A'..'Z' }) {
                        return code
                    }
                }
                ""
            }
        } catch (_: Throwable) {
            ""
        }
    }

    fun sendNewNym(): Boolean {
        val port = activeControlPort
        val cookieFile = activeCookieFile
        if (port <= 0) return false
        return try {
            val cookieHex = if (cookieFile != null && cookieFile.exists() && cookieFile.length() == 32L) {
                cookieFile.readBytes().joinToString("") { "%02x".format(it) }
            } else {
                ""
            }
            val authCmd = if (cookieHex.isNotEmpty()) {
                "AUTHENTICATE $cookieHex\r\n"
            } else {
                "AUTHENTICATE \"\"\r\n"
            }
            Socket().use { sock ->
                sock.connect(InetSocketAddress("127.0.0.1", port), 1500)
                sock.soTimeout = 2000
                val out = sock.getOutputStream()
                val inp = BufferedReader(InputStreamReader(sock.getInputStream()))
                out.write(authCmd.toByteArray(Charsets.US_ASCII))
                out.flush()
                val authResp = inp.readLine().orEmpty()
                if (!authResp.startsWith("250")) return false
                out.write("SIGNAL NEWNYM\r\nQUIT\r\n".toByteArray(Charsets.US_ASCII))
                out.flush()
                val sigResp = inp.readLine().orEmpty()
                sigResp.startsWith("250")
            }
        } catch (_: Throwable) {
            false
        }
    }

    fun stopTor() {
        synchronized(lock) {
            stopTorLocked()
        }
    }

    private fun stopTorLocked() {
        runningFlag.set(false)
        val p = torProcess
        torProcess = null
        activeCookieFile = null
        if (p != null) {
            try {
                p.destroy()
                if (!p.waitFor(1200, TimeUnit.MILLISECONDS)) {
                    p.destroyForcibly()
                }
            } catch (_: Throwable) {
                try {
                    p.destroyForcibly()
                } catch (_: Throwable) {
                }
            }
        }
    }
}
