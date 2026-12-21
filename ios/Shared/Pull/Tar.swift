import Foundation

/// Reads the tar the server's `pull` writes: one `<id>.age` per waiting mail, its time the arrival. Only what Go's
/// archive/tar writes for that is understood: ustar headers, PAX extended headers (skipped except for path and mtime),
/// octal or base-256 numbers. A file cut short ends the reading; the entries before it count.
struct TarReader {
    struct Entry {
        var name: String
        var size: Int
        var modified: Date
    }

    private let handle: FileHandle

    init(_ handle: FileHandle) { self.handle = handle }

    /// Calls `body` for each regular file with a reader for exactly its bytes, in pieces of at most 64 KiB.
    mutating func forEach(_ body: (Entry, _ read: () throws -> Data?) throws -> Void) throws {
        var pax: [String: String] = [:]
        while let header = try readExactly(512) {
            if header.allSatisfy({ $0 == 0 }) { return } // end of archive
            guard Self.checksumOK(header) else { throw TarError.damaged }
            let type = header[156]
            guard let size = Self.number(header[124..<136]), size >= 0, size <= 1 << 34 else { throw TarError.damaged }
            var name = Self.string(header[0..<100])
            let prefix = Self.string(header[345..<500])
            if !prefix.isEmpty { name = prefix + "/" + name }
            let mtime = Self.number(header[136..<148]) ?? 0
            let padded = (size + 511) / 512 * 512

            switch type {
            case UInt8(ascii: "x"): // PAX header for the next entry
                guard size <= 64 * 1024, let data = try readExactly(padded) else { return }
                pax = Self.parsePAX(data.prefix(size))
                continue
            case UInt8(ascii: "g"):
                guard try skip(padded) else { return }
                continue
            case UInt8(ascii: "0"), 0:
                let entry = Entry(name: pax["path"] ?? name, size: size,
                                  modified: Date(timeIntervalSince1970: pax["mtime"].flatMap(Double.init) ?? Double(mtime)))
                pax = [:]
                var left = size
                var cut = false
                try body(entry) {
                    guard left > 0 else { return nil }
                    guard let piece = try readExactly(min(left, 64 * 1024)) else {
                        cut = true
                        throw TarError.truncated
                    }
                    left -= piece.count
                    return piece
                }
                if cut { return }
                // The body may stop early (an entry it does not want): skip the rest and the padding
                guard try skip(left + padded - size) else { return }
            default:
                pax = [:]
                guard try skip(padded) else { return }
            }
        }
    }

    /// nil at the end of the file or if it ends inside the requested bytes.
    private func readExactly(_ n: Int) throws -> Data? {
        guard n > 0 else { return Data() }
        var out = Data()
        while out.count < n {
            guard let more = try handle.read(upToCount: n - out.count), !more.isEmpty else { return nil }
            out.append(more)
        }
        return out
    }

    private func skip(_ n: Int) throws -> Bool {
        var left = n
        while left > 0 {
            guard let piece = try readExactly(min(left, 64 * 1024)) else { return false }
            left -= piece.count
        }
        return true
    }

    private static func string(_ bytes: Data) -> String {
        String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self)
    }

    /// Octal text, or base-256 when the first byte has its high bit set.
    static func number(_ field: Data) -> Int? {
        guard let first = field.first else { return nil }
        if first & 0x80 != 0 {
            guard first & 0x40 == 0 else { return nil } // negative
            var v = Int(first & 0x3f)
            for b in field.dropFirst() {
                guard v <= Int.max >> 8 else { return nil }
                v = v << 8 | Int(b)
            }
            return v
        }
        let text = string(field).trimmingCharacters(in: .whitespaces)
        return text.isEmpty ? 0 : Int(text, radix: 8)
    }

    private static func checksumOK(_ header: Data) -> Bool {
        guard let stored = number(header[148..<156]) else { return false }
        var sum = 0
        for (i, b) in header.enumerated() { sum += (148..<156).contains(i) ? 32 : Int(b) }
        return sum == stored
    }

    /// "<len> <key>=<value>\n" records.
    private static func parsePAX(_ data: Data) -> [String: String] {
        var out: [String: String] = [:]
        var rest = data[...]
        while let space = rest.firstIndex(of: 0x20), let len = Int(String(decoding: rest[..<space], as: UTF8.self)),
              len > 0, len <= rest.count {
            let record = rest.prefix(len)
            rest = rest.dropFirst(len)
            let kv = String(decoding: record[record.index(after: space)...].dropLast(), as: UTF8.self)
            if let eq = kv.firstIndex(of: "=") { out[String(kv[..<eq])] = String(kv[kv.index(after: eq)...]) }
        }
        return out
    }
}

enum TarError: Error {
    case damaged
    case truncated
}
