package asiern.keychain

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.location.LocationManager
import android.os.Build
import android.os.ParcelUuid
import java.io.Closeable
import java.util.UUID
import java.util.concurrent.BlockingQueue
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

@SuppressLint("MissingPermission")
internal class BleLink(context: Context, private val trace: (Boolean, ByteArray) -> Unit) : Closeable {
    private val context = context.applicationContext
    private val adapter = (context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager)?.adapter
    private val operations = LinkedBlockingQueue<Any>()
    private val records = LinkedBlockingQueue<Any>()
    private val reassembler = Protocol.Reassembler()
    private var gatt: BluetoothGatt? = null
    private var rx: BluetoothGattCharacteristic? = null

    private fun waitFor(queue: BlockingQueue<Any>, seconds: Long, name: String): Any {
        val value = queue.poll(seconds, TimeUnit.SECONDS) ?: error("Timed out: $name")
        if (value is Exception) throw value
        return value
    }

    fun connect() {
        val adapter = adapter
        check(adapter != null && adapter.isEnabled) { "Bluetooth is unavailable or turned off" }
        if (Build.VERSION.SDK_INT <= Build.VERSION_CODES.R) {
            val location = context.getSystemService(Context.LOCATION_SERVICE) as? LocationManager
                ?: error("Location service unavailable")
            @Suppress("DEPRECATION")
            val locationEnabled = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                location.isLocationEnabled
            } else {
                location.isProviderEnabled(LocationManager.GPS_PROVIDER) ||
                    location.isProviderEnabled(LocationManager.NETWORK_PROVIDER)
            }
            check(locationEnabled) {
                "Turn on Location in Android settings to find RogueLock. Android 8–11 requires it for Bluetooth scans."
            }
        }
        val scanner = adapter.bluetoothLeScanner ?: error("BLE scanner unavailable")
        val found = LinkedBlockingQueue<Any>()
        val scan = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) { found.offer(result.device) }
            override fun onScanFailed(errorCode: Int) { found.offer(IllegalStateException("BLE scan failed: $errorCode")) }
        }
        scanner.startScan(
            listOf(ScanFilter.Builder().setServiceUuid(ParcelUuid(SERVICE)).build()),
            ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build(), scan
        )
        val device = try { waitFor(found, 15, "finding RogueLock") as BluetoothDevice }
        finally { scanner.stopScan(scan) }
        val connection = device.connectGatt(context, false, callback, BluetoothDevice.TRANSPORT_LE)
            ?: error("Could not start BLE connection")
        gatt = connection
        waitFor(operations, 15, "connecting")
        check(connection.discoverServices()) { "Could not discover services" }
        waitFor(operations, 15, "service discovery")
        val service = connection.getService(SERVICE) ?: error("Lock service not found")
        rx = service.getCharacteristic(RX) ?: error("Lock RX characteristic not found")
        val tx = service.getCharacteristic(TX) ?: error("Lock TX characteristic not found")
        val descriptor = tx.getDescriptor(CCC) ?: error("Notifications unavailable")
        check(connection.setCharacteristicNotification(tx, true)) { "Notifications unavailable" }
        @Suppress("DEPRECATION")
        descriptor.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
        @Suppress("DEPRECATION")
        check(connection.writeDescriptor(descriptor)) { "Could not subscribe to notifications" }
        waitFor(operations, 5, "notification subscription")
    }

    fun send(record: ByteArray) {
        val connection = checkNotNull(gatt) { "Not connected" }
        val characteristic = checkNotNull(rx) { "Not connected" }
        trace(true, record)
        for (part in Protocol.fragment(record, 20)) {
            characteristic.writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
            @Suppress("DEPRECATION")
            characteristic.value = part
            @Suppress("DEPRECATION")
            check(connection.writeCharacteristic(characteristic)) { "Could not write BLE fragment" }
            waitFor(operations, 5, "BLE write")
        }
    }

    fun receive(): ByteArray = (waitFor(records, 5, "lock response") as ByteArray).also { trace(false, it) }

    private fun fail(message: String) {
        val error = IllegalStateException(message)
        operations.offer(error)
        records.offer(error)
    }

    private fun result(status: Int, operation: String) {
        if (status == BluetoothGatt.GATT_SUCCESS) operations.offer(true)
        else fail("$operation failed: $status")
    }

    private fun notification(value: ByteArray) {
        try {
            reassembler.feed(value)?.let { records.offer(it) }
        } catch (error: IllegalArgumentException) {
            operations.offer(error)
            records.offer(error)
        }
    }

    private val callback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
            if (status != BluetoothGatt.GATT_SUCCESS || newState == BluetoothProfile.STATE_DISCONNECTED)
                fail("BLE disconnected (status $status)")
            else if (newState == BluetoothProfile.STATE_CONNECTED) operations.offer(true)
        }
        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) = result(status, "Service discovery")
        override fun onDescriptorWrite(gatt: BluetoothGatt, descriptor: BluetoothGattDescriptor, status: Int) {
            if (descriptor.uuid == CCC) result(status, "Notification subscription")
        }
        override fun onCharacteristicWrite(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, status: Int) {
            if (characteristic.uuid == RX) result(status, "BLE write")
        }
        @Deprecated("Called on Android 12 and earlier")
        override fun onCharacteristicChanged(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic) {
            @Suppress("DEPRECATION")
            if (characteristic.uuid == TX) notification(characteristic.value)
        }
        override fun onCharacteristicChanged(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, value: ByteArray) {
            if (characteristic.uuid == TX) notification(value)
        }
    }

    override fun close() {
        gatt?.let { it.disconnect(); it.close() }
        gatt = null
    }

    private companion object {
        val SERVICE: UUID = UUID.fromString("9a7e0001-6f2b-4c1e-9b8a-526f67754c6b")
        val RX: UUID = UUID.fromString("9a7e0002-6f2b-4c1e-9b8a-526f67754c6b")
        val TX: UUID = UUID.fromString("9a7e0003-6f2b-4c1e-9b8a-526f67754c6b")
        val CCC: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
    }
}
