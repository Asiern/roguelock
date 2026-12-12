import Foundation

nonisolated extension Data {
    mutating func appendU16(_ v: UInt16) {
        append(UInt8(v >> 8))
        append(UInt8(v & 0xFF))
    }

    mutating func appendU32(_ v: UInt32) {
        for shift in stride(from: 24, through: 0, by: -8) { append(UInt8((v >> UInt32(shift)) & 0xFF)) }
    }

    /// Big-endian read at a byte offset relative to `startIndex`.
    func readU16(at offset: Int) -> UInt16 {
        let i = startIndex + offset
        return UInt16(self[i]) << 8 | UInt16(self[i + 1])
    }

    func readU32(at offset: Int) -> UInt32 {
        let i = startIndex + offset
        return UInt32(self[i]) << 24 | UInt32(self[i + 1]) << 16 | UInt32(self[i + 2]) << 8 | UInt32(self[i + 3])
    }

    /// Byte at an offset relative to `startIndex` (slices keep their parent's indices).
    func byte(at offset: Int) -> UInt8 { self[startIndex + offset] }

    func slice(_ offset: Int, _ length: Int) -> Data {
        Data(self[(startIndex + offset)..<(startIndex + offset + length)])
    }

    func suffix(from offset: Int) -> Data { Data(self[(startIndex + offset)...]) }

    var hex: String { map { String(format: "%02x", $0) }.joined() }

    init?(hex: String) {
        guard hex.count % 2 == 0 else { return nil }
        var out = Data(capacity: hex.count / 2)
        var it = hex.makeIterator()
        while let hi = it.next(), let lo = it.next() {
            guard let b = UInt8(String([hi, lo]), radix: 16) else { return nil }
            out.append(b)
        }
        self = out
    }
}
