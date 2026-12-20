import Foundation

/// SSH wire encoding (RFC 4251, section 5): what goes into packets, the exchange hash and signatures.
struct WireWriter {
    private(set) var data = Data()

    mutating func byte(_ b: UInt8) { data.append(b) }

    mutating func bool(_ b: Bool) { data.append(b ? 1 : 0) }

    mutating func uint32(_ v: UInt32) { withUnsafeBytes(of: v.bigEndian) { data.append(contentsOf: $0) } }

    mutating func raw(_ d: Data) { data.append(d) }

    mutating func string(_ d: Data) {
        uint32(UInt32(d.count))
        data.append(d)
    }

    mutating func string(_ s: String) { string(Data(s.utf8)) }

    /// An unsigned big-endian number as mpint: no leading zeros, one zero byte in front if the top bit is set.
    mutating func mpint(_ unsigned: Data) {
        var d = unsigned.drop { $0 == 0 }
        if let first = d.first, first & 0x80 != 0 { d.insert(0, at: d.startIndex) }
        string(Data(d))
    }
}

enum WireError: Error {
    case truncated
}

struct WireReader {
    private let data: Data
    private var at: Int

    init(_ data: Data) {
        self.data = data
        at = data.startIndex
    }

    var remaining: Int { data.endIndex - at }

    mutating func byte() throws -> UInt8 {
        guard remaining >= 1 else { throw WireError.truncated }
        defer { at += 1 }
        return data[at]
    }

    mutating func bool() throws -> Bool { try byte() != 0 }

    mutating func uint32() throws -> UInt32 {
        guard remaining >= 4 else { throw WireError.truncated }
        defer { at += 4 }
        return data[at..<at + 4].reduce(0) { $0 << 8 | UInt32($1) }
    }

    mutating func raw(_ n: Int) throws -> Data {
        guard n >= 0, remaining >= n else { throw WireError.truncated }
        defer { at += n }
        return Data(data[at..<at + n])
    }

    mutating func string() throws -> Data { try raw(Int(try uint32())) }

    mutating func text() throws -> String { String(decoding: try string(), as: UTF8.self) }

    mutating func nameList() throws -> [String] {
        try text().split(separator: ",").map(String.init)
    }
}
