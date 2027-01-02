package com.femboyisp.yip.security

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

enum class SecurityEnclaveType {
    STRONGBOX,
    TEE,
    /** Secure hardware, but the platform does not say which (SECURITY_LEVEL_UNKNOWN_SECURE). */
    TEE_UNKNOWN_LEVEL,
    SOFTWARE,
    UNKNOWN
}

data class KeystoreStatus(
    val enclaveType: SecurityEnclaveType,
    val description: String,
    val algorithm: String,
    val keyAlias: String,
    val isHardwareBacked: Boolean,
    val securityLevel: String
)

/**
 * Classifies where the Keystore holds a key, from [KeyInfo]: the security level on
 * API 31+ (`securityLevel`), else `isInsideSecureHardware`. Null inputs mean the key
 * could not be inspected.
 */
internal fun classifyKeySecurity(securityLevel: Int?, insideSecureHardware: Boolean?): SecurityEnclaveType {
    if (securityLevel != null) {
        return when (securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> SecurityEnclaveType.STRONGBOX
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> SecurityEnclaveType.TEE
            KeyProperties.SECURITY_LEVEL_SOFTWARE -> SecurityEnclaveType.SOFTWARE
            // UNKNOWN_SECURE: secure hardware, but the platform cannot say which.
            KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> SecurityEnclaveType.TEE_UNKNOWN_LEVEL
            else -> SecurityEnclaveType.UNKNOWN
        }
    }
    return when (insideSecureHardware) {
        true -> SecurityEnclaveType.TEE
        false -> SecurityEnclaveType.SOFTWARE
        null -> SecurityEnclaveType.UNKNOWN
    }
}

internal fun keystoreStatusFor(enclave: SecurityEnclaveType, keyAlias: String): KeystoreStatus {
    val (description, level) = when (enclave) {
        SecurityEnclaveType.TEE_UNKNOWN_LEVEL -> "Secure hardware protected" to "Secure hardware (level unknown)"
        SecurityEnclaveType.STRONGBOX -> "StrongBox hardware protected" to "StrongBox"
        SecurityEnclaveType.TEE -> "TEE hardware protected" to "Trusted execution environment"
        SecurityEnclaveType.SOFTWARE -> "Software keystore (not hardware backed)" to "Software"
        SecurityEnclaveType.UNKNOWN -> "Keystore state unknown" to "Unknown"
    }
    return KeystoreStatus(
        enclaveType = enclave,
        description = description,
        algorithm = "AES-256-GCM",
        keyAlias = keyAlias,
        isHardwareBacked = enclave == SecurityEnclaveType.STRONGBOX ||
            enclave == SecurityEnclaveType.TEE ||
            enclave == SecurityEnclaveType.TEE_UNKNOWN_LEVEL,
        securityLevel = level
    )
}

object KeystoreVault {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "yip_mesh_pq_root_key"
    private const val ALIAS_PREF = "vault_key_alias"
    private const val PREFS_NAME = "yip_secure_vault"
    private const val ENCRYPTED_MNEMONIC_KEY = "enc_mnemonic"
    private const val IV_KEY = "enc_mnemonic_iv"
    private const val LEGACY_NOTICE_KEY = "legacy_phrase_deleted_notice"

    init {
        try {
            System.loadLibrary("yip_app")
        } catch (_: UnsatisfiedLinkError) {
            try {
                System.loadLibrary("yip_core")
            } catch (_: UnsatisfiedLinkError) {}
        }
    }

    private external fun keyBackupCall(request: String): String?

    /** One key-backup request to yip-core (#114); see [KeyBackup]. */
    fun runKeyBackup(request: String): String? = try {
        keyBackupCall(request)
    } catch (_: UnsatisfiedLinkError) {
        // No native library in this build: callers report it as unavailable.
        null
    }

    /**
     * Reports where the vault key actually lives, from the Keystore's [KeyInfo].
     * Does Keystore I/O: call it off the main thread.
     */
    @Synchronized
    fun getStatus(context: Context): KeystoreStatus {
        val enclave = try {
            ensureHardwareKey(context)
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val key = keyStore.getKey(keyAlias(context), null) as? SecretKey
            if (key == null) {
                SecurityEnclaveType.UNKNOWN
            } else {
                val factory = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
                val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    classifyKeySecurity(info.securityLevel, null)
                } else {
                    @Suppress("DEPRECATION")
                    classifyKeySecurity(null, info.isInsideSecureHardware)
                }
            }
        } catch (e: Exception) {
            android.util.Log.w("KeystoreVault", "Could not inspect keystore key: ${e.message}")
            SecurityEnclaveType.UNKNOWN
        }
        return keystoreStatusFor(enclave, keyAlias(context))
    }

    @Synchronized
    fun ensureHardwareKey(context: Context): Boolean {
        return try {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (keyStore.containsAlias(keyAlias(context))) {
                return true
            }
            // Never replace the key while networks encrypted with it are
            // stored: a new key could never decrypt them.
            if (hasSecureString(context, "enrolled_profiles")) return false

            val keyGenerator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES,
                ANDROID_KEYSTORE
            )

            val builder = KeyGenParameterSpec.Builder(
                keyAlias(context),
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val hasStrongBox = context.packageManager.hasSystemFeature(
                    PackageManager.FEATURE_STRONGBOX_KEYSTORE
                )
                if (hasStrongBox) {
                    try {
                        builder.setIsStrongBoxBacked(true)
                        keyGenerator.init(builder.build())
                        keyGenerator.generateKey()
                        return true
                    } catch (_: Exception) {
                        // Fall back to standard TEE if StrongBox allocation fails
                        builder.setIsStrongBoxBacked(false)
                    }
                }
            }

            keyGenerator.init(builder.build())
            keyGenerator.generateKey()
            true
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Deletes the phrase older versions stored (#114). That phrase was never
     * tied to the profile keys, so it could not restore anything. Returns
     * true if one was found, so the app can say a new backup is needed.
     * Only the phrase is removed: the vault key and other secrets stay.
     */
    @Synchronized
    fun deleteLegacyMnemonic(context: Context): Boolean {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val had = prefs.contains(ENCRYPTED_MNEMONIC_KEY) || prefs.contains(IV_KEY)
        if (had) {
            prefs.edit()
                .remove(ENCRYPTED_MNEMONIC_KEY)
                .remove(IV_KEY)
                .putBoolean(LEGACY_NOTICE_KEY, true)
                .commit()
        }
        return had
    }

    /** True until the user dismisses the notice about the deleted old phrase. */
    fun legacyNoticePending(context: Context): Boolean =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(LEGACY_NOTICE_KEY, false)

    fun dismissLegacyNotice(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().remove(LEGACY_NOTICE_KEY).apply()
    }

    /** Stores the verified backup status for a profile, outside the profile. */
    fun saveBackupStatus(context: Context, profileId: String, status: org.json.JSONObject) {
        saveSecureString(context, "key_backup_status_$profileId", status.toString(), sync = true)
    }

    fun loadBackupStatus(context: Context, profileId: String): org.json.JSONObject? =
        loadSecureString(context, "key_backup_status_$profileId")?.let {
            try {
                org.json.JSONObject(it)
            } catch (_: Exception) {
                null
            }
        }

    @Synchronized
    fun saveSecureString(context: Context, key: String, value: String, sync: Boolean = false) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        ensureHardwareKey(context)
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val secretKey = keyStore.getKey(keyAlias(context), null) as? SecretKey
            ?: throw IllegalStateException("Hardware keystore secret key unavailable for key $key")

        try {
            val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, secretKey)
            val iv = cipher.iv
            val cipherText = cipher.doFinal(value.toByteArray(Charsets.UTF_8))
            prefs.edit()
                .putString("enc_${key}", android.util.Base64.encodeToString(cipherText, android.util.Base64.NO_WRAP))
                .putString("iv_${key}", android.util.Base64.encodeToString(iv, android.util.Base64.NO_WRAP))
                .remove("plain_${key}")
                .let { editor ->
                    if (sync) {
                        // Written to disk before returning, so a caller can
                        // report success honestly.
                        check(editor.commit()) { "Could not write secure key $key to disk" }
                    } else {
                        editor.apply()
                    }
                }
        } catch (e: Exception) {
            android.util.Log.e("KeystoreVault", "Hardware encryption failed for key $key: ${e.message}", e)
            throw IllegalStateException("Hardware encryption failed for key $key: ${e.message}", e)
        }
    }

    /** Whether a value is stored for `key`, readable or not. */
    fun hasSecureString(context: Context, key: String): Boolean =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).contains("enc_${key}")

    /** The Keystore name of the vault key; see [setAside]. */
    private fun keyAlias(context: Context): String =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getString(ALIAS_PREF, null) ?: KEY_ALIAS

    private fun canEncrypt(alias: String): Boolean =
        try {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, keyStore.getKey(alias, null) as SecretKey)
            cipher.doFinal(ByteArray(1))
            true
        } catch (_: Exception) {
            false
        }

    /**
     * Moves the stored value of `key` out of the way, still encrypted. If the
     * vault key is missing or can't encrypt, new values get a key under a new
     * name, so the old one is not replaced should it work again.
     */
    @Synchronized
    fun setAside(context: Context, key: String) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val aside = "${key}_unreadable_${System.currentTimeMillis()}"
        val editor = prefs.edit()
        for (part in listOf("enc_", "iv_")) {
            prefs.getString(part + key, null)?.let { editor.putString(part + aside, it) }
            editor.remove(part + key)
        }
        if (!canEncrypt(keyAlias(context))) {
            editor.putString(ALIAS_PREF, "${KEY_ALIAS}_${System.currentTimeMillis()}")
        }
        check(editor.commit()) { "Could not set the stored networks aside" }
    }

    @Synchronized
    fun loadSecureString(context: Context, key: String): String? {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val encBase64 = prefs.getString("enc_${key}", null)
        val ivBase64 = prefs.getString("iv_${key}", null)

        if (encBase64 != null && ivBase64 != null) {
            try {
                val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
                val secretKey = keyStore.getKey(keyAlias(context), null) as? SecretKey
                if (secretKey != null) {
                    val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
                    val iv = android.util.Base64.decode(ivBase64, android.util.Base64.NO_WRAP)
                    val spec = javax.crypto.spec.GCMParameterSpec(128, iv)
                    cipher.init(javax.crypto.Cipher.DECRYPT_MODE, secretKey, spec)
                    val decrypted = cipher.doFinal(android.util.Base64.decode(encBase64, android.util.Base64.NO_WRAP))
                    return String(decrypted, Charsets.UTF_8)
                }
            } catch (e: Exception) {
                android.util.Log.w("KeystoreVault", "Failed to decrypt secure key $key: ${e.message}")
            }
        }

        return null
    }
}
