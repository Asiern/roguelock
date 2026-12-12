import Foundation

/// GATT fragmentation (PROTOCOL.md §3). Header byte per fragment:
/// bit 7 START, bit 6 END, bits 0-5 fragment index (mod 64).
nonisolated enum Fragmenter {
    static let start: UInt8 = 0x80
    static let end: UInt8 = 0x40
    static let indexMask: UInt8 = 0x3F

    /// `maxFragment` includes the header byte (the usable ATT write length).
    static func fragment(_ message: Data, maxFragment: Int) -> [Data] {
        let chunk = max(1, maxFragment - 1)
        var out: [Data] = []
        var offset = 0
        var index: UInt8 = 0
        repeat {
            let n = min(chunk, message.count - offset)
            var header = index & indexMask
            if offset == 0 { header |= start }
            if offset + n == message.count { header |= end }
            var fragment = Data([header])
            fragment.append(message.slice(offset, n))
            out.append(fragment)
            offset += n
            index &+= 1
        } while offset < message.count
        return out
    }
}

nonisolated struct Reassembler {
    let maxMessage: Int
    private var buffer = Data()
    private var active = false
    private var next: UInt8 = 0

    init(maxMessage: Int) { self.maxMessage = maxMessage }

    mutating func reset() {
        buffer.removeAll()
        active = false
        next = 0
    }

    /// Returns the complete message, or nil while more fragments are needed.
    mutating func feed(_ fragment: Data) throws -> Data? {
        guard let header = fragment.first else {
            reset()
            throw LockError.fragmentation("empty fragment")
        }
        if header & Fragmenter.start != 0 {
            reset()
            active = true
        } else if !active {
            throw LockError.fragmentation("continuation without start")
        }
        guard header & Fragmenter.indexMask == next else {
            reset()
            throw LockError.fragmentation("fragment out of order")
        }
        guard buffer.count + fragment.count - 1 <= maxMessage else {
            reset()
            throw LockError.fragmentation("message too large")
        }
        buffer.append(fragment.dropFirst())
        next = (next + 1) & Fragmenter.indexMask
        guard header & Fragmenter.end != 0 else { return nil }
        let message = buffer
        reset()
        return message
    }
}
