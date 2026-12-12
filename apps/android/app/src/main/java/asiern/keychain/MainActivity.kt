package asiern.keychain

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.util.Locale
import java.util.concurrent.Executors

class MainActivity : ComponentActivity() {
    private val executor = Executors.newSingleThreadExecutor()
    private var mode by mutableStateOf(SecurityMode.AEAD)
    private var state by mutableStateOf("unknown")
    private var result by mutableStateOf("idle")
    private var error by mutableStateOf<String?>(null)
    private var info by mutableStateOf<String?>(null)
    private var trace by mutableStateOf("")
    private var busy by mutableStateOf(false)
    private var pendingAction: String? = null
    private var destroyed = false

    private val permissionLauncher = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { permissions ->
        val action = pendingAction
        pendingAction = null
        if (action != null) {
            if (permissions.isNotEmpty() && permissions.values.all { it }) start(action)
            else {
                error = "Bluetooth permission denied"
                result = "$action: error"
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            KeychainTheme {
                KeychainScreen(
                    state = state, result = result, error = error, info = info, trace = trace,
                    mode = mode, busy = busy, onMode = { mode = it }, onAction = ::start
                )
            }
        }
    }

    private fun start(action: String) {
        if (busy) return
        val permissions = if (Build.VERSION.SDK_INT >= 31) {
            arrayOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
        } else arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
        val missing = permissions.filter { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
        if (missing.isNotEmpty()) {
            pendingAction = action
            permissionLauncher.launch(missing.toTypedArray())
            return
        }
        val selectedMode = mode
        if (selectedMode == SecurityMode.DTLS) {
            result = "$action: error"
            error = "DTLS is not implemented"
            return
        }
        busy = true
        trace = ""
        error = null
        result = "$action: running"
        executor.execute { runOperation(action, selectedMode) }
    }

    private fun append(kind: String, outgoing: Boolean, bytes: ByteArray) {
        val hex = bytes.joinToString("") { "%02x".format(Locale.ROOT, it.toInt() and 0xff) }
        val line = "${if (outgoing) "TX" else "RX"} $kind $hex\n"
        runOnUiThread { if (!destroyed) trace += line }
    }

    private fun runOperation(action: String, selectedMode: SecurityMode) {
        try {
            val credentials = CredentialStore(this)
            val psk = credentials.get("device-psk", 0)
            val channel: Protocol.Channel = if (selectedMode == SecurityMode.AEAD) Protocol.Aead(psk) else Protocol.Plaintext()
            val detail = BleLink(this) { out, record -> append("rec", out, record) }.use { link ->
                link.connect()
                val session = LockSession(link, channel) { out, message -> append("msg", out, message) }
                session.handshake()
                if (action == "info") session.info()
                else session.actuate(action == "unlock", credentials.get("user-key", 0x20))
            }
            Log.i("Keychain", "RESULT $action ok $detail")
            runOnUiThread {
                if (!destroyed) {
                    if (action == "info") info = detail
                    state = if (detail.endsWith("unlocked")) "unlocked" else "locked"
                    result = "$action: ok $detail"
                    busy = false
                }
            }
        } catch (exception: Exception) {
            Log.e("Keychain", "RESULT $action error", exception)
            runOnUiThread {
                if (!destroyed) {
                    error = exception.message ?: exception.javaClass.simpleName
                    result = "$action: error"
                    busy = false
                }
            }
        }
    }

    override fun onDestroy() {
        destroyed = true
        executor.shutdownNow()
        super.onDestroy()
    }
}

internal enum class SecurityMode(val label: String) {
    PLAINTEXT("Plaintext"), AEAD("AEAD"), DTLS("DTLS")
}
