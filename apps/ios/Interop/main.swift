// Interop harness: compiles the app's Lock/Core sources on macOS and exposes
// them over a line protocol on stdin/stdout so the Python reference
// implementation (tools/hil) can check wire compatibility without BLE.
//
//   build:  swiftc -O Keychain/Lock/Core/*.swift Interop/main.swift -o interop
//
//   > mode <plaintext|aead> <psk-hex>   < ok
//   > hello                             < <record-hex>|none
//   > server <record-hex>               < <record-hex>       (ClientFinished)
//   > seal <msg-hex>                    < <record-hex>
//   > open <record-hex>                 < <msg-hex>
//   > proof <key> <chal> <type> <seq> <uid>  < <proof-hex>
//   > frag <max> <msg-hex>              < <frag-hex>,<frag-hex>,...
//   errors:                             < err <LockError.code>

import CryptoKit
import Foundation

var channel: SecureChannel = PlaintextChannel()

func handle(_ parts: [String]) throws -> String {
    switch parts.first {
    case "mode":
        let psk = SymmetricKey(data: Data(hex: parts[2])!)
        channel = SecureChannels.make(SecurityMode(name: parts[1])!, psk: psk)
        return "ok"
    case "hello":
        return try channel.clientHello()?.hex ?? "none"
    case "server":
        return try channel.handleServerHello(Data(hex: parts[1])!).hex
    case "seal":
        return try channel.seal(Data(hex: parts[1])!).hex
    case "open":
        return try channel.open(Data(hex: parts[1])!).hex
    case "proof":
        return Actuation.proof(
            userKey: SymmetricKey(data: Data(hex: parts[1])!), challenge: Data(hex: parts[2])!,
            type: MessageType(rawValue: UInt8(parts[3])!)!, seq: UInt16(parts[4])!, userId: UInt16(parts[5])!
        ).hex
    case "frag":
        return Fragmenter.fragment(Data(hex: parts.count > 2 ? parts[2] : "")!, maxFragment: Int(parts[1])!)
            .map(\.hex).joined(separator: ",")
    default:
        return "err unknown_command"
    }
}

setvbuf(stdout, nil, _IOLBF, 0)
while let line = readLine() {
    let parts = line.split(separator: " ").map(String.init)
    do {
        print(try handle(parts))
    } catch let error as LockError {
        print("err \(error.code)")
    } catch {
        print("err \(error)")
    }
}
