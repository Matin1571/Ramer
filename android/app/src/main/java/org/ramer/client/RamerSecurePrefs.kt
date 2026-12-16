package org.ramer.client

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONArray
import java.security.KeyStore
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.Executors
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * RamerSecurePrefs
 * Zero-dependency AES-256-GCM encrypted SharedPreferences backed by AndroidKeyStore
 * with transparent one-time migration & secure scrub of legacy plaintext prefs.
 */
class RamerSecurePrefs private constructor(
    private val appContext: Context,
    private val backing: SharedPreferences,
    private val secretKey: SecretKey
) : SharedPreferences {

    companion object {
        private const val VAULT_PREFS_NAME = "ramvpn_vault_v1"
        private const val LEGACY_PREFS_NAME = "ramvpn_prefs_v5"
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEYSTORE_ALIAS = "org.ramer.client.vault.aes256.v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val ENC_PREFIX = "enc_v1:"
        private const val TYPE_STR = "s:"
        private const val TYPE_INT = "i:"
        private const val TYPE_LONG = "l:"
        private const val TYPE_FLOAT = "f:"
        private const val TYPE_BOOL = "b:"
        private const val TYPE_SET = "t:"
        private const val META_MIGRATED = "__vault_migrated_v1"

        private val lock = Any()
        @Volatile
        private var instance: RamerSecurePrefs? = null

        fun open(context: Context): SharedPreferences {
            instance?.let { return it }
            synchronized(lock) {
                instance?.let { return it }
                val appCtx = context.applicationContext ?: context
                val backing = appCtx.getSharedPreferences(VAULT_PREFS_NAME, Context.MODE_PRIVATE)
                val key = resolveOrCreateVaultKey()
                val vault = RamerSecurePrefs(appCtx, backing, key)
                vault.migrateLegacyIfNeeded()
                instance = vault
                return vault
            }
        }

        private fun resolveOrCreateVaultKey(): SecretKey {
            var lastError: Throwable? = null
            for (attempt in 0..1) {
                try {
                    val ks = KeyStore.getInstance(KEYSTORE_PROVIDER)
                    ks.load(null)
                    if (attempt == 1 && ks.containsAlias(KEYSTORE_ALIAS)) {
                        try {
                            ks.deleteEntry(KEYSTORE_ALIAS)
                        } catch (_: Throwable) {
                        }
                    }
                    val existing = ks.getKey(KEYSTORE_ALIAS, null) as? SecretKey
                    if (existing != null) {
                        Cipher.getInstance(TRANSFORMATION).init(Cipher.ENCRYPT_MODE, existing)
                        return existing
                    }

                    val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
                    val spec = KeyGenParameterSpec.Builder(
                        KEYSTORE_ALIAS,
                        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
                    )
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(256)
                        .setRandomizedEncryptionRequired(true)
                        .build()
                    keyGen.init(spec)
                    val generated = keyGen.generateKey()
                    Cipher.getInstance(TRANSFORMATION).init(Cipher.ENCRYPT_MODE, generated)
                    return generated
                } catch (t: Throwable) {
                    lastError = t
                }
            }
            throw SecurityException("AndroidKeyStore AES-256-GCM unavailable; refusing insecure fallback", lastError)
        }
    }

    private val cryptoLock = Any()
    private val cacheLock = Any()
    private val rng = SecureRandom()
    private val cache = ConcurrentHashMap<String, String>()
    private val listeners = CopyOnWriteArraySet<SharedPreferences.OnSharedPreferenceChangeListener>()
    private val writeExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "ramvpn-vault-io").apply { isDaemon = true }
    }

    init {
        loadFromBacking()
    }

    private fun loadFromBacking() {
        val rawMap = backing.all
        for ((k, v) in rawMap) {
            if (k == META_MIGRATED) continue
            val rawStr = v as? String ?: continue
            val dec = decryptPayload(rawStr)
            if (dec != null) {
                cache[k] = dec
            }
        }
    }

    private fun migrateLegacyIfNeeded() {
        if (backing.getBoolean(META_MIGRATED, false)) return
        try {
            val legacy = appContext.getSharedPreferences(LEGACY_PREFS_NAME, Context.MODE_PRIVATE)
            val legacyAll = legacy.all
            if (legacyAll.isNotEmpty()) {
                val ed = backing.edit()
                for ((k, v) in legacyAll) {
                    if (v == null || cache.containsKey(k)) continue
                    val typed = encodeTypedValue(v) ?: continue
                    val enc = encryptPayload(typed)
                    if (enc != null) {
                        cache[k] = typed
                        ed.putString(k, enc)
                    }
                }
                ed.putBoolean(META_MIGRATED, true)
                ed.commit()
            } else {
                backing.edit().putBoolean(META_MIGRATED, true).apply()
            }
            // Scrub legacy plaintext file completely so stored secrets never linger unencrypted on disk
            try {
                legacy.edit().clear().commit()
            } catch (_: Throwable) {
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                try {
                    appContext.deleteSharedPreferences(LEGACY_PREFS_NAME)
                } catch (_: Throwable) {
                }
            }
        } catch (_: Throwable) {
            try {
                backing.edit().putBoolean(META_MIGRATED, true).apply()
            } catch (_: Throwable) {
            }
        }
    }

    private fun encodeTypedValue(v: Any): String? = when (v) {
        is String -> "$TYPE_STR$v"
        is Int -> "$TYPE_INT$v"
        is Long -> "$TYPE_LONG$v"
        is Float -> "$TYPE_FLOAT$v"
        is Boolean -> "$TYPE_BOOL$v"
        is Set<*> -> {
            val arr = JSONArray()
            v.forEach { if (it is String) arr.put(it) }
            "$TYPE_SET${arr}"
        }
        else -> null
    }

    private fun decodeTypedValue(typed: String): Any? = when {
        typed.startsWith(TYPE_STR) -> typed.substring(TYPE_STR.length)
        typed.startsWith(TYPE_INT) -> typed.substring(TYPE_INT.length).toIntOrNull()
        typed.startsWith(TYPE_LONG) -> typed.substring(TYPE_LONG.length).toLongOrNull()
        typed.startsWith(TYPE_FLOAT) -> typed.substring(TYPE_FLOAT.length).toFloatOrNull()
        typed.startsWith(TYPE_BOOL) -> typed.substring(TYPE_BOOL.length).toBooleanStrictOrNull()
        typed.startsWith(TYPE_SET) -> {
            try {
                val arr = JSONArray(typed.substring(TYPE_SET.length))
                val set = LinkedHashSet<String>()
                for (i in 0 until arr.length()) {
                    set.add(arr.optString(i, ""))
                }
                set
            } catch (_: Throwable) {
                emptySet<String>()
            }
        }
        else -> null
    }

    private fun encryptPayload(plain: String): String? = synchronized(cryptoLock) {
        try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, secretKey)
            val iv = cipher.iv ?: ByteArray(12).also { rng.nextBytes(it) }
            val ct = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
            val combined = ByteArray(1 + iv.size + ct.size)
            combined[0] = iv.size.toByte()
            System.arraycopy(iv, 0, combined, 1, iv.size)
            System.arraycopy(ct, 0, combined, 1 + iv.size, ct.size)
            "$ENC_PREFIX${Base64.encodeToString(combined, Base64.NO_WRAP)}"
        } catch (_: Throwable) {
            null
        }
    }

    private fun decryptPayload(raw: String): String? {
        if (!raw.startsWith(ENC_PREFIX)) return null
        return synchronized(cryptoLock) {
            try {
                val bytes = Base64.decode(raw.substring(ENC_PREFIX.length), Base64.NO_WRAP)
                if (bytes.size < 16) return@synchronized null
                val ivLen = bytes[0].toInt() and 0xFF
                if (ivLen < 8 || ivLen > 32 || bytes.size <= 1 + ivLen) return@synchronized null
                val iv = bytes.copyOfRange(1, 1 + ivLen)
                val ct = bytes.copyOfRange(1 + ivLen, bytes.size)
                val cipher = Cipher.getInstance(TRANSFORMATION)
                cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
                String(cipher.doFinal(ct), Charsets.UTF_8)
            } catch (_: Throwable) {
                null
            }
        }
    }

    override fun getAll(): MutableMap<String, *> {
        val out = LinkedHashMap<String, Any?>()
        for ((k, typed) in cache) {
            out[k] = decodeTypedValue(typed)
        }
        return out
    }

    override fun getString(key: String?, defValue: String?): String? {
        if (key == null) return defValue
        val typed = cache[key] ?: return defValue
        return if (typed.startsWith(TYPE_STR)) typed.substring(TYPE_STR.length) else defValue
    }

    override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? {
        if (key == null) return defValues
        val typed = cache[key] ?: return defValues
        if (!typed.startsWith(TYPE_SET)) return defValues
        val decoded = decodeTypedValue(typed) as? Set<*> ?: return defValues
        return decoded.mapNotNull { it as? String }.toMutableSet()
    }

    override fun getInt(key: String?, defValue: Int): Int {
        if (key == null) return defValue
        val typed = cache[key] ?: return defValue
        return if (typed.startsWith(TYPE_INT)) typed.substring(TYPE_INT.length).toIntOrNull() ?: defValue else defValue
    }

    override fun getLong(key: String?, defValue: Long): Long {
        if (key == null) return defValue
        val typed = cache[key] ?: return defValue
        return if (typed.startsWith(TYPE_LONG)) typed.substring(TYPE_LONG.length).toLongOrNull() ?: defValue else defValue
    }

    override fun getFloat(key: String?, defValue: Float): Float {
        if (key == null) return defValue
        val typed = cache[key] ?: return defValue
        return if (typed.startsWith(TYPE_FLOAT)) typed.substring(TYPE_FLOAT.length).toFloatOrNull() ?: defValue else defValue
    }

    override fun getBoolean(key: String?, defValue: Boolean): Boolean {
        if (key == null) return defValue
        val typed = cache[key] ?: return defValue
        return if (typed.startsWith(TYPE_BOOL)) typed.substring(TYPE_BOOL.length).toBooleanStrictOrNull() ?: defValue else defValue
    }

    override fun contains(key: String?): Boolean = key != null && cache.containsKey(key)

    override fun edit(): SharedPreferences.Editor = VaultEditor()

    override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {
        if (listener != null) listeners.add(listener)
    }

    override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {
        if (listener != null) listeners.remove(listener)
    }

    private inner class VaultEditor : SharedPreferences.Editor {
        private val pendingLock = Any()
        private val pendingPuts = LinkedHashMap<String, String>()
        private val pendingRemovals = LinkedHashSet<String>()
        private var clearRequested = false

        override fun putString(key: String?, value: String?): SharedPreferences.Editor {
            if (key == null) return this
            synchronized(pendingLock) {
                if (value == null) {
                    pendingRemovals.add(key)
                    pendingPuts.remove(key)
                } else {
                    pendingPuts[key] = "$TYPE_STR$value"
                    pendingRemovals.remove(key)
                }
            }
            return this
        }

        override fun putStringSet(key: String?, values: MutableSet<String>?): SharedPreferences.Editor {
            if (key == null) return this
            synchronized(pendingLock) {
                if (values == null) {
                    pendingRemovals.add(key)
                    pendingPuts.remove(key)
                } else {
                    val arr = JSONArray()
                    values.forEach { arr.put(it) }
                    pendingPuts[key] = "$TYPE_SET$arr"
                    pendingRemovals.remove(key)
                }
            }
            return this
        }

        override fun putInt(key: String?, value: Int): SharedPreferences.Editor {
            if (key == null) return this
            synchronized(pendingLock) {
                pendingPuts[key] = "$TYPE_INT$value"
                pendingRemovals.remove(key)
            }
            return this
        }

        override fun putLong(key: String?, value: Long): SharedPreferences.Editor {
            if (key == null) return this
            synchronized(pendingLock) {
                pendingPuts[key] = "$TYPE_LONG$value"
                pendingRemovals.remove(key)
            }
            return this
        }

        override fun putFloat(key: String?, value: Float): SharedPreferences.Editor {
            if (key == null) return this
            synchronized(pendingLock) {
                pendingPuts[key] = "$TYPE_FLOAT$value"
                pendingRemovals.remove(key)
            }
            return this
        }

        override fun putBoolean(key: String?, value: Boolean): SharedPreferences.Editor {
            if (key == null) return this
            synchronized(pendingLock) {
                pendingPuts[key] = "$TYPE_BOOL$value"
                pendingRemovals.remove(key)
            }
            return this
        }

        override fun remove(key: String?): SharedPreferences.Editor {
            if (key == null) return this
            synchronized(pendingLock) {
                pendingRemovals.add(key)
                pendingPuts.remove(key)
            }
            return this
        }

        override fun clear(): SharedPreferences.Editor {
            synchronized(pendingLock) {
                clearRequested = true
                pendingPuts.clear()
                pendingRemovals.clear()
            }
            return this
        }

        override fun commit(): Boolean = flushChanges(synchronous = true)

        override fun apply() {
            flushChanges(synchronous = false)
        }

        private fun flushChanges(synchronous: Boolean): Boolean {
            val doClear: Boolean
            val putsCopy: Map<String, String>
            val removalsCopy: Set<String>
            synchronized(pendingLock) {
                doClear = clearRequested
                putsCopy = LinkedHashMap(pendingPuts)
                removalsCopy = LinkedHashSet(pendingRemovals)
                clearRequested = false
                pendingPuts.clear()
                pendingRemovals.clear()
            }

            if (!doClear && putsCopy.isEmpty() && removalsCopy.isEmpty()) {
                return true
            }

            val changedKeys = LinkedHashSet<String>()
            val dirtyPuts = LinkedHashMap<String, String>()
            val dirtyRemovals = LinkedHashSet<String>()

            synchronized(cacheLock) {
                if (doClear) {
                    changedKeys.addAll(cache.keys)
                    cache.clear()
                }
                for (rk in removalsCopy) {
                    if (cache.remove(rk) != null || doClear) {
                        dirtyRemovals.add(rk)
                        changedKeys.add(rk)
                    }
                }
                for ((pk, typedVal) in putsCopy) {
                    if (doClear || cache[pk] != typedVal) {
                        cache[pk] = typedVal
                        dirtyPuts[pk] = typedVal
                        changedKeys.add(pk)
                    }
                }
            }

            if (!doClear && dirtyPuts.isEmpty() && dirtyRemovals.isEmpty()) {
                return true
            }

            fun persistTask(): Boolean {
                val ed = backing.edit()
                if (doClear) {
                    ed.clear()
                    ed.putBoolean(META_MIGRATED, true)
                }
                for (rk in dirtyRemovals) {
                    ed.remove(rk)
                }
                for ((pk, typedVal) in dirtyPuts) {
                    val enc = encryptPayload(typedVal) ?: return false
                    ed.putString(pk, enc)
                }
                return ed.commit()
            }

            val ok = if (synchronous) {
                try {
                    writeExecutor.submit<Boolean> { persistTask() }.get()
                } catch (_: Throwable) {
                    persistTask()
                }
            } else {
                try {
                    writeExecutor.execute {
                        try {
                            persistTask()
                        } catch (_: Throwable) {
                        }
                    }
                    true
                } catch (_: Throwable) {
                    false
                }
            }

            if (changedKeys.isNotEmpty()) {
                for (l in listeners) {
                    for (ck in changedKeys) {
                        try {
                            l.onSharedPreferenceChanged(this@RamerSecurePrefs, ck)
                        } catch (_: Throwable) {
                        }
                    }
                }
            }
            return ok
        }
    }
}
