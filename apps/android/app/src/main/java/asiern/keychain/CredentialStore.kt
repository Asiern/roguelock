package asiern.keychain

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal class CredentialStore(context: Context) {
    private val preferences = context.getSharedPreferences("credentials", Context.MODE_PRIVATE)

    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (store.containsAlias(ALIAS)) return store.getKey(ALIAS, null) as SecretKey
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        if (Build.VERSION.SDK_INT >= 28) spec.setUnlockedDeviceRequired(true)
        generator.init(spec.build())
        return generator.generateKey()
    }

    fun get(name: String, firstByte: Int): ByteArray {
        val encoded = preferences.getString(name, null)
        val key = key()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        if (encoded == null) {
            val value = ByteArray(32) { (firstByte + it).toByte() }
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val encrypted = Protocol.concat(cipher.iv, cipher.doFinal(value))
            check(preferences.edit().putString(name, Base64.encodeToString(encrypted, Base64.NO_WRAP)).commit()) {
                "Could not save credentials"
            }
            return value
        }
        val encrypted = Base64.decode(encoded, Base64.NO_WRAP)
        check(encrypted.size >= 28) { "Invalid stored credential" }
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, Protocol.slice(encrypted, 0, 12)))
        return cipher.doFinal(Protocol.slice(encrypted, 12, encrypted.size))
    }

    private companion object { const val ALIAS = "roguelock.credentials" }
}
