package ir.iran.mesh

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Hardware-backed Android Keystore vault providing:
 *   - AES-256-GCM sealing for private keys, SQLite metadata, alerts, and receipts
 *   - HMAC-SHA256 key derivation for unlinkable rotating routing tags & local integrity
 *   - CSPRNG ephemeral node IDs, nonces, and peer tokens
 * Private keys and Keystore master material NEVER leave the device.
 */
object KeystoreCryptoVault {
    private const val PROVIDER = "AndroidKeyStore"
    private const val AES_KEY_ALIAS = "iran_mesh_master_key_v1"
    private const val HMAC_KEY_ALIAS = "iran_mesh_hmac_key_v1"
    private const val TRANSFORM = "AES/GCM/NoPadding"
    private const val HMAC_ALGO = "HmacSHA256"
    private const val GCM_TAG_BITS = 128
    private const val EPHEMERAL_EPOCH_MS = 15L * 60L * 1000L // 15-minute rotation window

    private val rng = SecureRandom()

    private fun getOrCreateMasterKey(): SecretKey {
        val ks = KeyStore.getInstance(PROVIDER).apply { load(null) }
        val existing = ks.getKey(AES_KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            AES_KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }

    private fun getOrCreateHmacKey(): SecretKey {
        val ks = KeyStore.getInstance(PROVIDER).apply { load(null) }
        val existing = ks.getKey(HMAC_KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            HMAC_KEY_ALIAS,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setKeySize(256)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }

    /** Generates cryptographically random bytes. */
    fun randomBytes(length: Int): ByteArray = ByteArray(length).also { rng.nextBytes(it) }

    /** Generates a rotating 8-hex ephemeral routing identifier (never 0x00000000 or 0xffffffff). */
    fun generateEphemeralNodeIdHex(): String {
        while (true) {
            val b = randomBytes(4)
            val hex = b.joinToString("") { "%02x".format(it) }
            if (hex != "00000000" && hex != "ffffffff") return hex
        }
    }

    /** Generates an opaque, unlinkable peer handle used strictly in RAM and JS bridge events. */
    fun generateOpaquePeerToken(prefix: String = "pt"): String {
        val bytes = randomBytes(8)
        return "${prefix}_${bytes.joinToString("") { "%02x".format(it) }}"
    }

    /**
     * Derives an unlinkable rotating 8-hex tag from an identifier using the Keystore HMAC key
     * and the current time bucket so passive observers cannot correlate sessions or devices.
     */
    fun deriveUnlinkableTag(rawId: String, nowMs: Long = System.currentTimeMillis(), windowMs: Long = EPHEMERAL_EPOCH_MS): String {
        val epoch = nowMs / windowMs
        val mac = hmacWithKeystore("$epoch:$rawId".toByteArray(Charsets.UTF_8))
        val tag = mac.copyOfRange(0, 4).joinToString("") { "%02x".format(it) }
        return if (tag == "00000000" || tag == "ffffffff") "01020304" else tag
    }

    /** One-way SHA-256 truncated hex digest (safe for opaque mailbox tags; never leaks MAC/IP). */
    fun hashOpaqueTag(input: String, lengthHex: Int = 16): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }.take(lengthHex.coerceIn(8, 64))
    }

    /** Computes HMAC-SHA256 using the hardware-backed Keystore HMAC key. */
    fun hmacWithKeystore(data: ByteArray): ByteArray {
        val mac = Mac.getInstance(HMAC_ALGO)
        mac.init(getOrCreateHmacKey())
        return mac.doFinal(data)
    }

    /** Computes HMAC-SHA256 using an explicit session/shared key bytes. */
    fun hmacSha256(keyBytes: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance(HMAC_ALGO)
        mac.init(SecretKeySpec(keyBytes, HMAC_ALGO))
        return mac.doFinal(data)
    }

    /** Constant-time equality verification preventing timing side-channels. */
    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean = MessageDigest.isEqual(a, b)

    /** Constant-time hex MAC verification. */
    fun verifyHmacHex(keyBytes: ByteArray, data: ByteArray, expectedHex: String): Boolean {
        if (expectedHex.length != 64) return false
        val actual = hmacSha256(keyBytes, data)
        val expected = runCatching {
            ByteArray(32) { i -> expectedHex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
        }.getOrNull() ?: return false
        return constantTimeEquals(actual, expected)
    }

    /** Encrypts secret bytes with the hardware-bound AES-256-GCM master key. */
    fun sealSecret(plaintext: ByteArray): String {
        val cipher = Cipher.getInstance(TRANSFORM)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateMasterKey())
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plaintext)
        val combined = ByteArray(1 + iv.size + ciphertext.size)
        combined[0] = iv.size.toByte()
        System.arraycopy(iv, 0, combined, 1, iv.size)
        System.arraycopy(ciphertext, 0, combined, 1 + iv.size, ciphertext.size)
        return Base64.encodeToString(combined, Base64.NO_WRAP)
    }

    /** Decrypts a secret previously sealed by sealSecret(). */
    fun unsealSecret(encoded: String): ByteArray {
        val combined = Base64.decode(encoded, Base64.NO_WRAP)
        require(combined.size > 17) { "Invalid sealed secret payload" }
        val ivLen = combined[0].toInt() and 0xff
        require(ivLen in 12..16 && combined.size > 1 + ivLen + 16) { "Corrupt sealed IV" }
        val iv = combined.copyOfRange(1, 1 + ivLen)
        val ciphertext = combined.copyOfRange(1 + ivLen, combined.size)
        val cipher = Cipher.getInstance(TRANSFORM)
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateMasterKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
        return cipher.doFinal(ciphertext)
    }

    /** Convenience helper sealing UTF-8 text into a prefixed Keystore-encrypted blob. */
    fun sealText(plaintext: String): String =
        if (plaintext.isEmpty()) "" else "KS1:" + sealSecret(plaintext.toByteArray(Charsets.UTF_8))

    /** Unseals text previously encrypted with sealText(); returns empty string if invalid/tampered. */
    fun unsealText(stored: String): String {
        if (stored.isEmpty()) return ""
        if (!stored.startsWith("KS1:")) return ""
        return runCatching {
            String(unsealSecret(stored.removePrefix("KS1:")), Charsets.UTF_8)
        }.getOrDefault("")
    }
}
