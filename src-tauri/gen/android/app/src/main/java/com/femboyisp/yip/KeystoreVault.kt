package com.femboyisp.yip

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Log
import java.security.KeyStore
import java.security.ProviderException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class KeystoreVault(
    private val keyAlias: String = DEFAULT_KEY_ALIAS
) {
    companion object {
        private const val TAG = "KeystoreVault"
        const val DEFAULT_KEY_ALIAS = "yip_node_identity_master_key"
        private const val ANDROID_KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_LENGTH_BITS = 128
        private const val GCM_IV_LENGTH_BYTES = 12
    }

    private val keyStore: KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE_PROVIDER).apply {
        load(null)
    }

    /**
     * Retrieves an existing envelope master key from Android Keystore or generates a new one.
     */
    @Synchronized
    fun getOrCreateKey(): SecretKey {
        if (keyStore.containsAlias(keyAlias)) {
            val entry = keyStore.getEntry(keyAlias, null) as? KeyStore.SecretKeyEntry
            if (entry != null) {
                return entry.secretKey
            }
        }
        return generateEnvelopeKey()
    }

    /**
     * Generates a 256-bit AES master key in Android Keystore with StrongBox hardware protection
     * if supported by the device, gracefully falling back to hardware TEE.
     */
    private fun generateEnvelopeKey(): SecretKey {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                Log.i(TAG, "Attempting StrongBox hardware envelope key generation for alias: $keyAlias")
                return createKeyWithSpec(isStrongBox = true)
            } catch (e: Exception) {
                when (e) {
                    is StrongBoxUnavailableException, is ProviderException -> {
                        Log.w(TAG, "StrongBox unavailable on device, falling back to TEE Keystore: ${e.message}")
                    }
                    else -> {
                        Log.w(TAG, "Unexpected error generating StrongBox key, falling back to TEE: ${e.message}")
                    }
                }
            }
        }
        Log.i(TAG, "Generating standard TEE hardware envelope key for alias: $keyAlias")
        return createKeyWithSpec(isStrongBox = false)
    }

    private fun createKeyWithSpec(isStrongBox: Boolean): SecretKey {
        val keyGenerator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            ANDROID_KEYSTORE_PROVIDER
        )

        val purposes = KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        val builder = KeyGenParameterSpec.Builder(keyAlias, purposes)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && isStrongBox) {
            builder.setIsStrongBoxBacked(true)
        }

        keyGenerator.init(builder.build())
        return keyGenerator.generateKey()
    }

    /**
     * Encrypts sensitive secret material (e.g. Ed25519 signing key or ML-KEM private seed)
     * using AES-256-GCM envelope encryption.
     * Output format: [12-byte IV || Ciphertext + 16-byte GCM Tag]
     */
    fun encryptSecret(plaintext: ByteArray): ByteArray {
        val key = getOrCreateKey()
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv ?: throw IllegalStateException("Keystore AES-GCM cipher produced null IV")
        require(iv.size == GCM_IV_LENGTH_BYTES) {
            "Unexpected IV length: ${iv.size} bytes (expected $GCM_IV_LENGTH_BYTES)"
        }
        val ciphertextWithTag = cipher.doFinal(plaintext)

        val payload = ByteArray(iv.size + ciphertextWithTag.size)
        System.arraycopy(iv, 0, payload, 0, iv.size)
        System.arraycopy(ciphertextWithTag, 0, payload, iv.size, ciphertextWithTag.size)
        return payload
    }

    /**
     * Decrypts an envelope-encrypted ciphertext blob using the hardware-backed AES-256-GCM key.
     * Input format: [12-byte IV || Ciphertext + 16-byte GCM Tag]
     */
    fun decryptSecret(ciphertext: ByteArray): ByteArray {
        if (ciphertext.size < GCM_IV_LENGTH_BYTES + (GCM_TAG_LENGTH_BITS / 8)) {
            throw IllegalArgumentException(
                "Ciphertext payload length ${ciphertext.size} is too short to contain IV and GCM auth tag"
            )
        }

        val iv = ByteArray(GCM_IV_LENGTH_BYTES)
        System.arraycopy(ciphertext, 0, iv, 0, GCM_IV_LENGTH_BYTES)

        val cipherDataLength = ciphertext.size - GCM_IV_LENGTH_BYTES
        val cipherData = ByteArray(cipherDataLength)
        System.arraycopy(ciphertext, GCM_IV_LENGTH_BYTES, cipherData, 0, cipherDataLength)

        val key = getOrCreateKey()
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        val spec = GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv)
        cipher.init(Cipher.DECRYPT_MODE, key, spec)
        return cipher.doFinal(cipherData)
    }

    /**
     * Removes the master key from the Android Keystore.
     */
    @Synchronized
    fun deleteKey() {
        if (keyStore.containsAlias(keyAlias)) {
            keyStore.deleteEntry(keyAlias)
        }
    }
}
