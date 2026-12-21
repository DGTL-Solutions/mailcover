import Foundation

/// An email as the phone shows it: headers decoded, the text and HTML bodies picked out of the MIME tree, attachments
/// listed. Built for reading, not for every corner of RFC 5322 and 2045: what can't be decoded is shown raw rather
/// than dropped.
struct Mail {
    struct Attachment: Identifiable {
        var id: Int
        var name: String
        var type: String
        var data: Data
    }

    var headers: [(name: String, value: String)] = []
    var text: String?
    var html: String?
    var attachments: [Attachment] = []

    func header(_ name: String) -> String? {
        headers.first { $0.name.caseInsensitiveCompare(name) == .orderedSame }?.value
    }

    var subject: String { header("Subject").map(Self.decodeWords) ?? "" }
    var from: String { header("From").map(Self.decodeWords) ?? "" }
    var to: String { header("To").map(Self.decodeWords) ?? "" }
    /// The pull alias the mail came to; the server writes it in (inside the encryption).
    var alias: String? { header("X-Mailcover-Alias")?.trimmingCharacters(in: .whitespaces) }
    var date: Date? { header("Date").flatMap(Self.parseDate) }

    /// "Anna Muster <anna@example.org>" gives "Anna Muster", a bare address stays an address.
    var sender: String { Self.displayName(from) }

    static func displayName(_ from: String) -> String {
        if let lt = from.firstIndex(of: "<") {
            let name = from[..<lt].trimmingCharacters(in: .whitespaces).trimmingCharacters(in: CharacterSet(charactersIn: "\""))
            if !name.isEmpty { return name }
            return String(from[from.index(after: lt)...].prefix { $0 != ">" })
        }
        return from.trimmingCharacters(in: .whitespaces)
    }

    // MARK: Parsing

    /// Only the headers: for the notification and the list, without decoding any body.
    static func parseHeaders(_ data: Data) -> Mail {
        var mail = Mail()
        mail.headers = split(data).headers
        return mail
    }

    static func parse(_ data: Data) -> Mail {
        var mail = Mail()
        let (headers, body) = split(data)
        mail.headers = headers
        var counter = 0
        walk(headers: headers, body: body, into: &mail, depth: 0, counter: &counter)
        return mail
    }

    private static func walk(headers: [(name: String, value: String)], body: Data, into mail: inout Mail, depth: Int,
                             counter: inout Int) {
        let field = { (n: String) in headers.first { $0.name.caseInsensitiveCompare(n) == .orderedSame }?.value }
        let (type, params) = contentType(field("Content-Type") ?? "text/plain")
        let disposition = field("Content-Disposition").map { contentType($0) }
        let encoding = field("Content-Transfer-Encoding")?.trimmingCharacters(in: .whitespaces).lowercased() ?? "7bit"

        if type.hasPrefix("multipart/"), depth < 12, let boundary = params["boundary"], !boundary.isEmpty {
            for part in parts(body, boundary: boundary) {
                let (h, b) = split(part)
                walk(headers: h, body: b, into: &mail, depth: depth + 1, counter: &counter)
            }
            return
        }
        let decoded = decode(body, encoding)
        let filename = disposition?.1["filename"] ?? params["name"]
        let isAttachment = disposition?.0 == "attachment" || (filename != nil && !type.hasPrefix("text/"))
        if !isAttachment, type == "text/plain", mail.text == nil {
            mail.text = string(decoded, charset: params["charset"])
        } else if !isAttachment, type == "text/html", mail.html == nil {
            mail.html = string(decoded, charset: params["charset"])
        } else if type == "message/rfc822", !isAttachment, depth < 12 {
            mail.attachments.append(.init(id: counter, name: "message.eml", type: type, data: decoded))
            counter += 1
        } else if isAttachment || !type.hasPrefix("text/") {
            mail.attachments.append(.init(id: counter, name: filename.map(decodeWords) ?? "attachment", type: type, data: decoded))
            counter += 1
        } else if mail.text == nil {
            mail.text = string(decoded, charset: params["charset"])
        }
    }

    /// Headers (unfolded) and body. Both CRLF and bare LF are accepted.
    static func split(_ data: Data) -> (headers: [(name: String, value: String)], body: Data) {
        var end = data.endIndex, bodyStart = data.endIndex
        var i = data.startIndex
        while i < data.endIndex {
            guard let nl = data[i...].firstIndex(of: 0x0A) else { break }
            let lineEnd = nl > i && data[nl - 1] == 0x0D ? nl - 1 : nl
            if lineEnd == i { // empty line
                end = i
                bodyStart = nl + 1
                break
            }
            i = nl + 1
        }
        if end == data.endIndex { bodyStart = data.endIndex }
        let text = latin1OrUTF8(data[data.startIndex..<end])
        var headers: [(name: String, value: String)] = []
        for raw in text.components(separatedBy: "\n") {
            let line = raw.hasSuffix("\r") ? String(raw.dropLast()) : raw
            if let first = line.first, first == " " || first == "\t", !headers.isEmpty {
                headers[headers.count - 1].value += " " + line.trimmingCharacters(in: .whitespaces)
            } else if let colon = line.firstIndex(of: ":") {
                headers.append((String(line[..<colon]).trimmingCharacters(in: .whitespaces),
                                String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)))
            }
        }
        return (headers, Data(data[bodyStart...]))
    }

    private static func parts(_ body: Data, boundary: String) -> [Data] {
        let delimiter = Data(("--" + boundary).utf8)
        var out: [Data] = []
        var start: Data.Index?
        var i = body.startIndex
        while i < body.endIndex {
            let nl = body[i...].firstIndex(of: 0x0A) ?? body.endIndex
            var line = body[i..<nl]
            if line.last == 0x0D { line = line.dropLast() }
            if line.starts(with: delimiter) {
                let after = line.dropFirst(delimiter.count)
                let closing = after.starts(with: Data("--".utf8))
                if closing || after.allSatisfy({ $0 == 0x20 || $0 == 0x09 }) {
                    if let s = start {
                        // The line break before the delimiter belongs to it
                        var e = i
                        if e > s, body[e - 1] == 0x0A { e -= 1 }
                        if e > s, body[e - 1] == 0x0D { e -= 1 }
                        out.append(Data(body[s..<e]))
                    }
                    if closing { return out }
                    start = min(nl + 1, body.endIndex)
                }
            }
            i = nl + 1
        }
        if let s = start, s < body.endIndex { out.append(Data(body[s...])) } // no closing delimiter
        return out
    }

    /// "text/plain; charset=utf-8; name=\"a b.pdf\"" → ("text/plain", ["charset": "utf-8", "name": "a b.pdf"]).
    /// RFC 2231 continuations and charsets (name*0*=…) are joined and decoded.
    static func contentType(_ value: String) -> (String, [String: String]) {
        var fields: [String] = []
        var current = "", quoted = false, escaped = false
        for c in value {
            if escaped { current.append(c); escaped = false; continue }
            if c == "\\" && quoted { escaped = true; continue }
            if c == "\"" { quoted.toggle(); continue }
            if c == ";" && !quoted { fields.append(current); current = ""; continue }
            current.append(c)
        }
        fields.append(current)
        let type = fields.first?.trimmingCharacters(in: .whitespaces).lowercased() ?? ""
        var params: [String: String] = [:]
        var continued: [String: [(Int, String, Bool)]] = [:]
        for f in fields.dropFirst() {
            guard let eq = f.firstIndex(of: "=") else { continue }
            var key = f[..<eq].trimmingCharacters(in: .whitespaces).lowercased()
            let val = f[f.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            let extended = key.hasSuffix("*")
            if extended { key.removeLast() }
            if let star = key.firstIndex(of: "*"), let n = Int(key[key.index(after: star)...]) {
                continued[String(key[..<star]), default: []].append((n, val, extended))
            } else {
                params[key] = extended ? rfc2231(val) : val
            }
        }
        for (key, pieces) in continued where params[key] == nil {
            let sorted = pieces.sorted { $0.0 < $1.0 }
            if sorted.contains(where: \.2) {
                // Percent-encoded pieces share the charset of the first
                let charset = sorted.first.flatMap { $0.2 ? $0.1.split(separator: "'", maxSplits: 2, omittingEmptySubsequences: false).first.map(String.init) : nil }
                var bytes = Data()
                for (i, (_, v, enc)) in sorted.enumerated() {
                    var piece = v
                    if i == 0, enc, let r = piece.range(of: "'", options: .backwards) { piece = String(piece[r.upperBound...]) }
                    bytes.append(enc ? percentDecoded(piece) : Data(piece.utf8))
                }
                params[key] = string(bytes, charset: charset)
            } else {
                params[key] = sorted.map(\.1).joined()
            }
        }
        return (type, params)
    }

    private static func rfc2231(_ value: String) -> String {
        let parts = value.split(separator: "'", maxSplits: 2, omittingEmptySubsequences: false)
        guard parts.count == 3 else { return value }
        return string(percentDecoded(String(parts[2])), charset: String(parts[0]))
    }

    private static func percentDecoded(_ s: String) -> Data {
        var out = Data()
        var bytes = Array(s.utf8)[...]
        while let b = bytes.first {
            bytes = bytes.dropFirst()
            if b == UInt8(ascii: "%"), bytes.count >= 2, let v = UInt8(String(decoding: bytes.prefix(2), as: UTF8.self), radix: 16) {
                out.append(v)
                bytes = bytes.dropFirst(2)
            } else {
                out.append(b)
            }
        }
        return out
    }

    // MARK: Decoding

    static func decode(_ body: Data, _ encoding: String) -> Data {
        switch encoding {
        case "base64":
            let clean = body.filter { !($0 == 0x0A || $0 == 0x0D || $0 == 0x20 || $0 == 0x09) }
            var text = String(decoding: clean, as: UTF8.self)
            if let eq = text.firstIndex(of: "=") { text = String(text[..<eq]) }
            text += String(repeating: "=", count: (4 - text.count % 4) % 4)
            return Data(base64Encoded: text) ?? body
        case "quoted-printable":
            return quotedPrintable(body, header: false)
        default:
            return body
        }
    }

    static func quotedPrintable(_ data: Data, header: Bool) -> Data {
        var out = Data()
        out.reserveCapacity(data.count)
        let bytes = [UInt8](data)
        var i = 0
        func hex(_ c: UInt8) -> UInt8? {
            switch c {
            case 0x30...0x39: c - 0x30
            case 0x41...0x46: c - 0x41 + 10
            case 0x61...0x66: c - 0x61 + 10
            default: nil
            }
        }
        while i < bytes.count {
            let c = bytes[i]
            if c == UInt8(ascii: "=") {
                // soft line break
                if i + 1 < bytes.count, bytes[i + 1] == 0x0A { i += 2; continue }
                if i + 2 < bytes.count, bytes[i + 1] == 0x0D, bytes[i + 2] == 0x0A { i += 3; continue }
                if i + 2 < bytes.count, let h = hex(bytes[i + 1]), let l = hex(bytes[i + 2]) {
                    out.append(h << 4 | l)
                    i += 3
                    continue
                }
            }
            if header, c == UInt8(ascii: "_") { out.append(0x20) } else { out.append(c) }
            i += 1
        }
        return out
    }

    /// Bytes in the named charset; UTF-8 when it is missing or unknown, Latin-1 when that fails too.
    static func string(_ data: Data, charset: String?) -> String {
        if let charset {
            let name = charset.trimmingCharacters(in: .whitespaces).lowercased()
            let cf = CFStringConvertIANACharSetNameToEncoding(name as CFString)
            if cf != kCFStringEncodingInvalidId,
               let s = String(data: data, encoding: String.Encoding(rawValue: CFStringConvertEncodingToNSStringEncoding(cf))) {
                return s
            }
        }
        return latin1OrUTF8(data)
    }

    static func latin1OrUTF8<D: DataProtocol>(_ data: D) -> String {
        String(bytes: data, encoding: .utf8) ?? String(bytes: data, encoding: .isoLatin1) ?? ""
    }

    /// RFC 2047 encoded words: =?utf-8?B?…?= and =?iso-8859-1?Q?…?=. Whitespace between two words is dropped.
    static func decodeWords(_ value: String) -> String {
        guard value.contains("=?") else { return value }
        let pattern = /=\?([^?\s]+)\?([BbQq])\?([^?\s]*)\?=/
        var out = ""
        var rest = Substring(value)
        var lastWasWord = false
        while let m = rest.firstMatch(of: pattern) {
            let between = rest[..<m.range.lowerBound]
            if !(lastWasWord && between.allSatisfy(\.isWhitespace)) { out += between }
            var charset = String(m.1)
            if let star = charset.firstIndex(of: "*") { charset = String(charset[..<star]) } // RFC 2231 language
            let bytes: Data
            if m.2.lowercased() == "b" {
                var t = String(m.3)
                t += String(repeating: "=", count: (4 - t.count % 4) % 4)
                bytes = Data(base64Encoded: t) ?? Data(m.3.utf8)
            } else {
                bytes = quotedPrintable(Data(m.3.utf8), header: true)
            }
            out += string(bytes, charset: charset)
            rest = rest[m.range.upperBound...]
            lastWasWord = true
        }
        return out + rest
    }

    static func parseDate(_ value: String) -> Date? {
        var v = value.trimmingCharacters(in: .whitespaces)
        if let paren = v.firstIndex(of: "(") { v = v[..<paren].trimmingCharacters(in: .whitespaces) }
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        for format in ["EEE, d MMM yyyy HH:mm:ss Z", "d MMM yyyy HH:mm:ss Z", "EEE, d MMM yyyy HH:mm Z", "EEE, d MMM yy HH:mm:ss Z"] {
            f.dateFormat = format
            if let d = f.date(from: v) { return d }
        }
        return nil
    }
}
