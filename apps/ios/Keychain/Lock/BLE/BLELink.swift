import CoreBluetooth
import Foundation
import os

/// GATT byte pipe to a RogueLock (PROTOCOL.md §2-3): finds the lock by its
/// service UUID, connects, subscribes to TX and exchanges whole transport
/// messages (records). It knows nothing about security or commands.
///
/// All CoreBluetooth callbacks are delivered on the main queue, so the class
/// is main-actor isolated and its async API is safe to call from the UI.
@MainActor
final class BLELink: NSObject {
    private static let serviceUUID = CBUUID(string: LockProtocol.serviceUUID)
    private static let rxUUID = CBUUID(string: LockProtocol.rxCharacteristicUUID)
    private static let txUUID = CBUUID(string: LockProtocol.txCharacteristicUUID)

    private let log = Logger(subsystem: "asiern.Keychain", category: "ble")
    private var central: CBCentralManager!
    private var peripheral: CBPeripheral?
    private var rx: CBCharacteristic?
    private var tx: CBCharacteristic?

    private var reassembler = Reassembler(maxMessage: LockProtocol.maxMessage)
    private var inbox: [Data] = []

    private let powered = Waiter<Void>()
    private let discovered = Waiter<CBPeripheral>()
    private let connected = Waiter<Void>()
    private let gattReady = Waiter<Void>()
    private let written = Waiter<Void>()
    private let received = Waiter<Data>()

    /// Records as they crossed the air, for the on-screen exchange log.
    var onRecord: ((_ outgoing: Bool, _ record: Data) -> Void)?

    override init() {
        super.init()
        central = CBCentralManager(delegate: self, queue: nil)
    }

    var isConnected: Bool { peripheral?.state == .connected && tx?.isNotifying == true }

    // MARK: Connect

    func connect(timeout: Duration = .seconds(15)) async throws {
        try await waitPoweredOn()
        reassembler.reset()
        inbox.removeAll()

        central.scanForPeripherals(withServices: [Self.serviceUUID])
        let found: CBPeripheral
        do {
            found = try await discovered.wait(timeout: timeout, onTimeout: LockError.lockNotFound)
        } catch {
            central.stopScan()
            throw error
        }
        central.stopScan()

        peripheral = found
        found.delegate = self
        log.info("connecting to \(found.identifier, privacy: .public)")
        central.connect(found)
        do {
            try await connected.wait(timeout: timeout, onTimeout: LockError.timeout("connect"))
            found.discoverServices([Self.serviceUUID])
            try await gattReady.wait(timeout: timeout, onTimeout: LockError.timeout("GATT discovery"))
        } catch {
            disconnect()
            throw error
        }
    }

    private func waitPoweredOn() async throws {
        switch central.state {
        case .poweredOn: return
        case .unauthorized: throw LockError.bluetoothUnavailable("permission denied")
        case .unsupported: throw LockError.bluetoothUnavailable("unsupported device")
        case .poweredOff: throw LockError.bluetoothUnavailable("Bluetooth is off")
        default: try await powered.wait(timeout: .seconds(5), onTimeout: LockError.bluetoothUnavailable("not ready"))
        }
    }

    func disconnect() {
        if let peripheral { central.cancelPeripheralConnection(peripheral) }
        peripheral = nil
        rx = nil
        tx = nil
    }

    // MARK: Send / receive

    func send(_ record: Data) async throws {
        guard let peripheral, let rx, isConnected else { throw LockError.disconnected }
        onRecord?(true, record)
        let maxFragment = peripheral.maximumWriteValueLength(for: .withResponse)
        for fragment in Fragmenter.fragment(record, maxFragment: maxFragment) {
            peripheral.writeValue(fragment, for: rx, type: .withResponse)
            try await written.wait(timeout: .seconds(5), onTimeout: LockError.timeout("GATT write"))
        }
    }

    func receive(timeout: Duration = .seconds(5)) async throws -> Data {
        if !inbox.isEmpty { return inbox.removeFirst() }
        guard isConnected else { throw LockError.disconnected }
        return try await received.wait(timeout: timeout, onTimeout: LockError.timeout("response from lock"))
    }

    private func deliver(_ record: Data) {
        onRecord?(false, record)
        if received.isWaiting { received.resume(record) } else { inbox.append(record) }
    }

    private func failAll(_ error: Error) {
        for w in [connected, gattReady, written] as [Waiter<Void>] { w.fail(error) }
        received.fail(error)
    }
}

// MARK: - CBCentralManagerDelegate

extension BLELink: CBCentralManagerDelegate {
    nonisolated func centralManagerDidUpdateState(_ central: CBCentralManager) {
        MainActor.assumeIsolated {
            switch central.state {
            case .poweredOn: powered.resume(())
            case .unauthorized: powered.fail(LockError.bluetoothUnavailable("permission denied"))
            case .poweredOff:
                powered.fail(LockError.bluetoothUnavailable("Bluetooth is off"))
                failAll(LockError.disconnected)
            default: break
            }
        }
    }

    nonisolated func centralManager(_ central: CBCentralManager, didDiscover peripheral: CBPeripheral,
                                    advertisementData: [String: Any], rssi RSSI: NSNumber) {
        MainActor.assumeIsolated { discovered.resume(peripheral) }
    }

    nonisolated func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        MainActor.assumeIsolated { connected.resume(()) }
    }

    nonisolated func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral,
                                    error: Error?) {
        MainActor.assumeIsolated {
            connected.fail(LockError.gatt(error?.localizedDescription ?? "connection failed"))
        }
    }

    nonisolated func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral,
                                    error: Error?) {
        MainActor.assumeIsolated {
            log.info("disconnected: \(error?.localizedDescription ?? "by request", privacy: .public)")
            if self.peripheral == peripheral {
                self.peripheral = nil
                rx = nil
                tx = nil
            }
            failAll(LockError.disconnected)
        }
    }
}

// MARK: - CBPeripheralDelegate

extension BLELink: CBPeripheralDelegate {
    nonisolated func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        MainActor.assumeIsolated {
            guard error == nil, let service = peripheral.services?.first(where: { $0.uuid == Self.serviceUUID }) else {
                gattReady.fail(LockError.gatt("lock service not found"))
                return
            }
            peripheral.discoverCharacteristics([Self.rxUUID, Self.txUUID], for: service)
        }
    }

    nonisolated func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService,
                                error: Error?) {
        MainActor.assumeIsolated {
            rx = service.characteristics?.first { $0.uuid == Self.rxUUID }
            tx = service.characteristics?.first { $0.uuid == Self.txUUID }
            guard error == nil, rx != nil, let tx else {
                gattReady.fail(LockError.gatt("lock characteristics not found"))
                return
            }
            peripheral.setNotifyValue(true, for: tx)
        }
    }

    nonisolated func peripheral(_ peripheral: CBPeripheral,
                                didUpdateNotificationStateFor characteristic: CBCharacteristic, error: Error?) {
        MainActor.assumeIsolated {
            if let error { gattReady.fail(LockError.gatt(error.localizedDescription)) } else { gattReady.resume(()) }
        }
    }

    nonisolated func peripheral(_ peripheral: CBPeripheral, didWriteValueFor characteristic: CBCharacteristic,
                                error: Error?) {
        MainActor.assumeIsolated {
            if let error { written.fail(LockError.gatt(error.localizedDescription)) } else { written.resume(()) }
        }
    }

    nonisolated func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic,
                                error: Error?) {
        MainActor.assumeIsolated {
            guard characteristic.uuid == Self.txUUID, let value = characteristic.value else { return }
            do {
                if let record = try reassembler.feed(value) { deliver(record) }
            } catch {
                log.error("fragmentation: \(error.localizedDescription, privacy: .public)")
                received.fail(error)
            }
        }
    }
}
