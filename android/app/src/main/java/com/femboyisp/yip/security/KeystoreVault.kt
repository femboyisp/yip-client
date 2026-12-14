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
    private const val PREFS_NAME = "yip_secure_vault"
    private const val ENCRYPTED_MNEMONIC_KEY = "enc_mnemonic"
    private const val IV_KEY = "enc_mnemonic_iv"

    init {
        try {
            System.loadLibrary("yip_app")
        } catch (_: UnsatisfiedLinkError) {
            try {
                System.loadLibrary("yip_core")
            } catch (_: UnsatisfiedLinkError) {}
        }
    }

    private external fun generateMnemonic(): String

    /**
     * Reports where the vault key actually lives, from the Keystore's [KeyInfo].
     * Does Keystore I/O: call it off the main thread.
     */
    @Synchronized
    fun getStatus(context: Context): KeystoreStatus {
        val enclave = try {
            ensureHardwareKey(context)
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val key = keyStore.getKey(KEY_ALIAS, null) as? SecretKey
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
        return keystoreStatusFor(enclave, KEY_ALIAS)
    }

    @Synchronized
    fun ensureHardwareKey(context: Context): Boolean {
        return try {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (keyStore.containsAlias(KEY_ALIAS)) {
                return true
            }

            val keyGenerator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES,
                ANDROID_KEYSTORE
            )

            val builder = KeyGenParameterSpec.Builder(
                KEY_ALIAS,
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

    @Synchronized
    fun getOrGenerateMnemonic(context: Context): String {
        ensureHardwareKey(context)
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val encBase64 = prefs.getString(ENCRYPTED_MNEMONIC_KEY, null)
        val ivBase64 = prefs.getString(IV_KEY, null)

        if (encBase64 != null && ivBase64 != null) {
            try {
                val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
                val secretKey = keyStore.getKey(KEY_ALIAS, null) as? SecretKey
                if (secretKey != null) {
                    val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
                    val iv = android.util.Base64.decode(ivBase64, android.util.Base64.NO_WRAP)
                    val spec = javax.crypto.spec.GCMParameterSpec(128, iv)
                    cipher.init(javax.crypto.Cipher.DECRYPT_MODE, secretKey, spec)
                    val decrypted = cipher.doFinal(android.util.Base64.decode(encBase64, android.util.Base64.NO_WRAP))
                    val phrase = String(decrypted, Charsets.UTF_8)
                    if (phrase.isNotBlank()) {
                        return phrase
                    }
                }
            } catch (e: Exception) {
                android.util.Log.w("KeystoreVault", "Failed to decrypt stored mnemonic: ${e.message}")
            }
        }

        // Generate real BIP-39 mnemonic from yip-core
        val rawMnemonic = try {
            generateMnemonic().trim()
        } catch (_: Throwable) {
            ""
        }

        if (rawMnemonic.isNotBlank()) {
            try {
                val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
                val secretKey = keyStore.getKey(KEY_ALIAS, null) as? SecretKey
                if (secretKey != null) {
                    val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, secretKey)
                    val iv = cipher.iv
                    val cipherText = cipher.doFinal(rawMnemonic.toByteArray(Charsets.UTF_8))
                    prefs.edit()
                        .putString(ENCRYPTED_MNEMONIC_KEY, android.util.Base64.encodeToString(cipherText, android.util.Base64.NO_WRAP))
                        .putString(IV_KEY, android.util.Base64.encodeToString(iv, android.util.Base64.NO_WRAP))
                        .apply()
                }
            } catch (e: Exception) {
                android.util.Log.e("KeystoreVault", "Failed to encrypt mnemonic: ${e.message}")
            }
        }

        return rawMnemonic
    }

    @Synchronized
    fun saveSecureString(context: Context, key: String, value: String) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        ensureHardwareKey(context)
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val secretKey = keyStore.getKey(KEY_ALIAS, null) as? SecretKey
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
                .apply()
        } catch (e: Exception) {
            android.util.Log.e("KeystoreVault", "Hardware encryption failed for key $key: ${e.message}", e)
            throw IllegalStateException("Hardware encryption failed for key $key: ${e.message}", e)
        }
    }

    @Synchronized
    fun loadSecureString(context: Context, key: String): String? {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val encBase64 = prefs.getString("enc_${key}", null)
        val ivBase64 = prefs.getString("iv_${key}", null)

        if (encBase64 != null && ivBase64 != null) {
            try {
                val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
                val secretKey = keyStore.getKey(KEY_ALIAS, null) as? SecretKey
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
