package ir.iran.mesh

import android.annotation.SuppressLint
import android.bluetooth.*
import android.bluetooth.le.*
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import java.nio.ByteBuffer
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue

/**
 * Privacy-hardened dual-role native Android BLE Mesh Engine:
 *   - Advertises service 0xFE99 with a ROTATING 4-byte ephemeral beacon (auto-rotates every 15 min)
 *   - Never sets device name in advertising payload (setIncludeDeviceName(false))
 *   - Maps BluetoothDevice MAC addresses to opaque RAM-only peerToken handles
 *   - NEVER emits or logs MAC addresses, Bluetooth device names, or per-device RSSI
 *   - Runs GATT Server + GATT Client simultaneously with 180-byte MTU-safe chunking
 *   - Enforces max reassembly payload size ceiling & stale buffer eviction
 */
@SuppressLint("MissingPermission")
class BleMeshEngine(
    private val context: Context,
    private val onPeerDiscovered: (peerToken: String) -> Unit,
    private val onPeerState: (peerToken: String, connected: Boolean) -> Unit,
    private val onPacketReceived: (fromPeerToken: String, bytes: ByteArray) -> Unit,
    private val onError: (code: String, message: String) -> Unit
) {
    companion object {
        val SERVICE_UUID: UUID = UUID.fromString("0000fe99-0000-1000-8000-00805f9b34fb")
        val TX_CHAR_UUID: UUID = UUID.fromString("0000fe9a-0000-1000-8000-00805f9b34fb")
        val RX_CHAR_UUID: UUID = UUID.fromString("0000fe9b-0000-1000-8000-00805f9b34fb")
        val ACK_CHAR_UUID: UUID = UUID.fromString("0000fe9c-0000-1000-8000-00805f9b34fb")
        val CCCD_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")

        const val HEADER_BYTES = 8
        const val MAX_CHUNK_BYTES = 180
        const val MAX_PAYLOAD_PER_CHUNK = MAX_CHUNK_BYTES - HEADER_BYTES
        const val MAX_ASSEMBLED_BYTES = 64 * 1024
        const val MAX_TOTAL_CHUNKS = (MAX_ASSEMBLED_BYTES + MAX_PAYLOAD_PER_CHUNK - 1) / MAX_PAYLOAD_PER_CHUNK
        const val MAX_SIMULTANEOUS_PEERS = 6
        const val BEACON_ROTATION_INTERVAL_MS = 15L * 60L * 1000L // 15 minutes
    }

    private val manager = context.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
    private val adapter: BluetoothAdapter? = manager.adapter
    private val mainHandler = Handler(Looper.getMainLooper())

    private var advertiser: BluetoothLeAdvertiser? = null
    private var scanner: BluetoothLeScanner? = null
    private var gattServer: BluetoothGattServer? = null
    private var rxChar: BluetoothGattCharacteristic? = null

    // Strictly RAM-only maps: raw Bluetooth addresses never escape this class
    private val activeGatts = ConcurrentHashMap<String, BluetoothGatt>() // key: peerToken
    private val serverSubscribed = ConcurrentHashMap.newKeySet<String>() // peerTokens
    private val addressToToken = ConcurrentHashMap<String, String>()
    private val tokenToAddress = ConcurrentHashMap<String, String>()
    private val reconnectAttempts = ConcurrentHashMap<String, Int>()
    private val writeQueue = ConcurrentLinkedQueue<Pair<BluetoothGatt, ByteArray>>()

    @Volatile private var currentBeaconHex: String = KeystoreCryptoVault.generateEphemeralNodeIdHex()
    @Volatile private var writeInFlight = false
    @Volatile private var running = false
    @Volatile private var lowPowerMode = false

    private val rotationRunnable = object : Runnable {
        override fun run() {
            if (!running) return
            rotateBeacon()
            mainHandler.postDelayed(this, BEACON_ROTATION_INTERVAL_MS)
        }
    }

    private class Reassembly(val total: Int, val startedAt: Long = System.currentTimeMillis()) {
        val chunks = ConcurrentHashMap<Int, ByteArray>()
    }
    private val incomingBuffers = ConcurrentHashMap<String, Reassembly>()

    private fun tokenForAddress(address: String): String {
        addressToToken[address]?.let { return it }
        val fresh = KeystoreCryptoVault.generateOpaquePeerToken("ble")
        val prev = addressToToken.putIfAbsent(address, fresh)
        val chosen = prev ?: fresh
        tokenToAddress[chosen] = address
        return chosen
    }

    private fun forgetToken(token: String) {
        val addr = tokenToAddress.remove(token)
        if (addr != null) {
            addressToToken.remove(addr, token)
            reconnectAttempts.remove(addr)
        }
    }

    fun start(backgroundLowPower: Boolean = false) {
        if (adapter == null || !adapter.isEnabled) {
            onError("BLE_DISABLED", "Bluetooth is unavailable or turned off.")
            return
        }
        lowPowerMode = backgroundLowPower
        if (running) return
        running = true
        currentBeaconHex = KeystoreCryptoVault.generateEphemeralNodeIdHex()
        startGattServer()
        startAdvertising()
        startScanning()
        mainHandler.postDelayed(rotationRunnable, BEACON_ROTATION_INTERVAL_MS)
    }

    /** Immediately rotates the advertised ephemeral BLE beacon (never uses static IDs). */
    fun rotateBeacon(): String {
        currentBeaconHex = KeystoreCryptoVault.generateEphemeralNodeIdHex()
        if (running) {
            stopAdvertising()
            startAdvertising()
        }
        return currentBeaconHex
    }

    fun setLowPowerMode(enabled: Boolean) {
        lowPowerMode = enabled
        if (running) {
            stopScanning()
            startScanning()
            stopAdvertising()
            startAdvertising()
        }
    }

    fun stop() {
        running = false
        mainHandler.removeCallbacks(rotationRunnable)
        stopScanning()
        stopAdvertising()
        activeGatts.values.forEach {
            runCatching { it.disconnect() }
            runCatching { it.close() }
        }
        activeGatts.clear()
        serverSubscribed.clear()
        addressToToken.clear()
        tokenToAddress.clear()
        reconnectAttempts.clear()
        runCatching { gattServer?.close() }
        gattServer = null
        incomingBuffers.clear()
        writeQueue.clear()
        writeInFlight = false
    }

    fun connectedPeerCount(): Int = (activeGatts.keys + serverSubscribed).size

    // -------------------- GATT Server --------------------

    private fun startGattServer() {
        gattServer = manager.openGattServer(context, serverCallback)
        val service = BluetoothGattService(SERVICE_UUID, BluetoothGattService.SERVICE_TYPE_PRIMARY)

        val tx = BluetoothGattCharacteristic(
            TX_CHAR_UUID,
            BluetoothGattCharacteristic.PROPERTY_WRITE or BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
            BluetoothGattCharacteristic.PERMISSION_WRITE
        )
        val rx = BluetoothGattCharacteristic(
            RX_CHAR_UUID,
            BluetoothGattCharacteristic.PROPERTY_NOTIFY or BluetoothGattCharacteristic.PROPERTY_READ,
            BluetoothGattCharacteristic.PERMISSION_READ
        )
        rx.addDescriptor(
            BluetoothGattDescriptor(
                CCCD_UUID,
                BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE
            )
        )
        val ack = BluetoothGattCharacteristic(
            ACK_CHAR_UUID,
            BluetoothGattCharacteristic.PROPERTY_READ or BluetoothGattCharacteristic.PROPERTY_NOTIFY,
            BluetoothGattCharacteristic.PERMISSION_READ
        )

        service.addCharacteristic(tx)
        service.addCharacteristic(rx)
        service.addCharacteristic(ack)
        rxChar = rx
        gattServer?.addService(service)
    }

    private val serverCallback = object : BluetoothGattServerCallback() {
        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
            val token = tokenForAddress(device.address)
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                onPeerState(token, true)
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                serverSubscribed.remove(token)
                onPeerState(token, false)
                if (!activeGatts.containsKey(token)) forgetToken(token)
            }
        }

        override fun onDescriptorWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            descriptor: BluetoothGattDescriptor,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray
        ) {
            if (descriptor.uuid == CCCD_UUID) {
                serverSubscribed.add(tokenForAddress(device.address))
            }
            if (responseNeeded) {
                gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, value)
            }
        }

        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray
        ) {
            if (characteristic.uuid == TX_CHAR_UUID) {
                handleIncomingChunk(tokenForAddress(device.address), value)
            }
            if (responseNeeded) {
                gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, null)
            }
        }
    }

    // -------------------- Rotating Ephemeral BLE Advertising --------------------

    private fun startAdvertising() {
        advertiser = adapter?.bluetoothLeAdvertiser ?: return
        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(
                if (lowPowerMode) AdvertiseSettings.ADVERTISE_MODE_LOW_POWER
                else AdvertiseSettings.ADVERTISE_MODE_BALANCED
            )
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
            .setConnectable(true)
            .build()

        // Only advertise a rotating 4-byte ephemeral beacon — never static node ID, MAC, or name
        val beaconBytes = currentBeaconHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val data = AdvertiseData.Builder()
            .addServiceUuid(ParcelUuid(SERVICE_UUID))
            .addServiceData(ParcelUuid(SERVICE_UUID), beaconBytes)
            .setIncludeDeviceName(false)
            .setIncludeTxPowerLevel(false)
            .build()

        advertiser?.startAdvertising(settings, data, advertiseCallback)
    }

    private fun stopAdvertising() {
        runCatching { advertiser?.stopAdvertising(advertiseCallback) }
    }

    private val advertiseCallback = object : AdvertiseCallback() {
        override fun onStartFailure(errorCode: Int) {
            onError("BLE_ADV_FAILED", "BLE advertising failed: code=$errorCode")
        }
    }

    // -------------------- Auto Scanning & Connect (Zero MAC/RSSI Exposure) --------------------

    private fun startScanning() {
        scanner = adapter?.bluetoothLeScanner ?: return
        val filter = ScanFilter.Builder().setServiceUuid(ParcelUuid(SERVICE_UUID)).build()
        val settings = ScanSettings.Builder()
            .setScanMode(
                if (lowPowerMode) ScanSettings.SCAN_MODE_LOW_POWER
                else ScanSettings.SCAN_MODE_BALANCED
            )
            .build()
        scanner?.startScan(listOf(filter), settings, scanCallback)
    }

    private fun stopScanning() {
        runCatching { scanner?.stopScan(scanCallback) }
    }

    private val scanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            val device = result.device ?: return
            val serviceData = result.scanRecord?.getServiceData(ParcelUuid(SERVICE_UUID))
            val peerBeaconHex = serviceData?.joinToString("") { "%02x".format(it) } ?: return
            if (peerBeaconHex.equals(currentBeaconHex, ignoreCase = true)) return

            val token = tokenForAddress(device.address)
            // Privacy guarantee: emit ONLY opaque peerToken — no MAC, no device name, no RSSI
            onPeerDiscovered(token)

            if (activeGatts.size < MAX_SIMULTANEOUS_PEERS && !activeGatts.containsKey(token)) {
                connectPeer(device, token)
            }
        }

        override fun onScanFailed(errorCode: Int) {
            onError("BLE_SCAN_FAILED", "BLE scan failed: code=$errorCode")
        }
    }

    private fun connectPeer(device: BluetoothDevice, token: String) {
        val gatt = device.connectGatt(context, false, clientCallback, BluetoothDevice.TRANSPORT_LE)
        if (gatt != null) {
            activeGatts[token] = gatt
        }
    }

    private val clientCallback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
            val addr = gatt.device.address
            val token = tokenForAddress(addr)
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                reconnectAttempts.remove(addr)
                gatt.requestMtu(MAX_CHUNK_BYTES + 12)
                onPeerState(token, true)
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                activeGatts.remove(token)
                runCatching { gatt.close() }
                onPeerState(token, false)
                scheduleReconnect(gatt.device, token)
            }
        }

        override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
            gatt.discoverServices()
        }

        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
            if (status != BluetoothGatt.GATT_SUCCESS) return
            val service = gatt.getService(SERVICE_UUID) ?: return
            val rx = service.getCharacteristic(RX_CHAR_UUID) ?: return
            gatt.setCharacteristicNotification(rx, true)
            rx.getDescriptor(CCCD_UUID)?.let { cccd ->
                cccd.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
                gatt.writeDescriptor(cccd)
            }
        }

        override fun onCharacteristicChanged(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic) {
            if (characteristic.uuid == RX_CHAR_UUID) {
                val token = tokenForAddress(gatt.device.address)
                handleIncomingChunk(token, characteristic.value ?: return)
            }
        }

        override fun onCharacteristicWrite(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, status: Int) {
            writeInFlight = false
            drainWriteQueue()
        }
    }

    private fun scheduleReconnect(device: BluetoothDevice, token: String) {
        if (!running) return
        val addr = device.address
        val attempts = (reconnectAttempts[addr] ?: 0) + 1
        if (attempts > 6) {
            forgetToken(token)
            return
        }
        reconnectAttempts[addr] = attempts
        val delayMs = minOf(60_000L, 2_000L * (1L shl (attempts - 1)))
        mainHandler.postDelayed({
            if (running && !activeGatts.containsKey(token)) {
                connectPeer(device, token)
            }
        }, delayMs)
    }

    // -------------------- Chunk Framing, Flow Control & Resume --------------------

    fun splitChunks(payload: ByteArray, msgId: Int, startSeq: Int = 0): List<ByteArray> {
        require(payload.size <= MAX_ASSEMBLED_BYTES) { "BLE payload exceeds MAX_ASSEMBLED_BYTES" }
        val total = maxOf(1, (payload.size + MAX_PAYLOAD_PER_CHUNK - 1) / MAX_PAYLOAD_PER_CHUNK)
        val out = mutableListOf<ByteArray>()
        for (seq in startSeq.coerceAtLeast(0) until total) {
            val start = seq * MAX_PAYLOAD_PER_CHUNK
            val end = minOf(payload.size, start + MAX_PAYLOAD_PER_CHUNK)
            val frame = ByteBuffer.allocate(HEADER_BYTES + (end - start))
            frame.putInt(msgId)
            frame.putShort(seq.toShort())
            frame.putShort(total.toShort())
            frame.put(payload, start, end - start)
            out.add(frame.array())
        }
        return out
    }

    /** Sends encrypted payload to a peer identified by its opaque RAM-only peerToken. */
    fun sendEncryptedByToken(peerToken: String, msgId: Int, encryptedPayload: ByteArray, resumeFromSeq: Int = 0): Boolean {
        if (encryptedPayload.isEmpty() || encryptedPayload.size > MAX_ASSEMBLED_BYTES) return false
        val gatt = activeGatts[peerToken]
        val chunks = splitChunks(encryptedPayload, msgId, resumeFromSeq)
        if (gatt != null) {
            chunks.forEach { writeQueue.add(gatt to it) }
            drainWriteQueue()
            return true
        }
        val realAddress = tokenToAddress[peerToken] ?: return false
        val device = manager.getConnectedDevices(BluetoothProfile.GATT_SERVER).firstOrNull { it.address == realAddress }
        val characteristic = rxChar
        if (device != null && characteristic != null) {
            chunks.forEach { chunk ->
                characteristic.value = chunk
                gattServer?.notifyCharacteristicChanged(device, characteristic, false)
            }
            return true
        }
        return false
    }

    fun broadcastEncrypted(encryptedPayload: ByteArray, msgId: Int): Boolean {
        val targets = (activeGatts.keys + serverSubscribed).distinct()
        if (targets.isEmpty()) return false
        var any = false
        for (token in targets) {
            if (sendEncryptedByToken(token, msgId, encryptedPayload)) any = true
        }
        return any
    }

    private fun drainWriteQueue() {
        if (writeInFlight) return
        val next = writeQueue.poll() ?: return
        val (gatt, chunk) = next
        val tx = gatt.getService(SERVICE_UUID)?.getCharacteristic(TX_CHAR_UUID) ?: return
        writeInFlight = true
        tx.value = chunk
        tx.writeType = BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
        val ok = gatt.writeCharacteristic(tx)
        if (!ok) {
            writeInFlight = false
            mainHandler.postDelayed({ drainWriteQueue() }, 80L)
        }
    }

    private fun handleIncomingChunk(fromToken: String, frame: ByteArray) {
        if (frame.size < HEADER_BYTES || frame.size > MAX_CHUNK_BYTES) return
        val now = System.currentTimeMillis()
        if (incomingBuffers.size > 32) {
            incomingBuffers.entries.removeIf { now - it.value.startedAt > 90_000L }
        }
        val buf = ByteBuffer.wrap(frame)
        val msgId = buf.int
        val seq = buf.short.toInt() and 0xffff
        val total = buf.short.toInt() and 0xffff
        if (total == 0 || total > MAX_TOTAL_CHUNKS || seq >= total) return

        val key = "$fromToken:$msgId"
        val entry = incomingBuffers.getOrPut(key) { Reassembly(total) }
        if (entry.total != total) return
        val data = frame.copyOfRange(HEADER_BYTES, frame.size)
        entry.chunks[seq] = data

        if (entry.chunks.size >= total) {
            incomingBuffers.remove(key)
            val totalSize = entry.chunks.values.sumOf { it.size }
            if (totalSize > MAX_ASSEMBLED_BYTES) return
            val assembled = ByteBuffer.allocate(totalSize)
            for (i in 0 until total) {
                val part = entry.chunks[i] ?: return
                assembled.put(part)
            }
            onPacketReceived(fromToken, assembled.array())
        }
    }
}
