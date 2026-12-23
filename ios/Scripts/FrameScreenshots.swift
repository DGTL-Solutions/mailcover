// Puts a headline above each raw screenshot and writes them at Apple's size, without alpha.
//   xcrun swift Scripts/FrameScreenshots.swift RAW_DIR AppStore/screenshots
import AppKit

let captions: [String: [String]] = [
    "en-US": ["One address\nfor every shop", "A new alias\nin one tap", "Mail only your\ndevice can open", "No account.\nNo password."],
    "de-DE": ["Für jeden Shop\neine eigene Adresse", "Neuer Alias\nmit einem Tipp", "Mail, die nur dein\nGerät öffnen kann", "Kein Konto.\nKein Passwort."],
]
let raw = CommandLine.arguments[1], out = CommandLine.arguments[2]

for (locale, lines) in captions {
    for device in ["iphone", "ipad"] {
        try FileManager.default.createDirectory(atPath: "\(out)/\(locale)/\(device)", withIntermediateDirectories: true)
        for (i, line) in lines.enumerated() {
            let source = NSImage(contentsOfFile: "\(raw)/\(locale)/\(device)/\(i + 1).png")!.representations[0]
            let w = CGFloat(source.pixelsWide), h = CGFloat(source.pixelsHigh)
            let context = CGContext(data: nil, width: Int(w), height: Int(h), bitsPerComponent: 8, bytesPerRow: 0,
                                    space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue)!
            NSGraphicsContext.current = NSGraphicsContext(cgContext: context, flipped: false)
            // Every other one inverted, like the black and white website
            let dark = i % 2 == 1
            (dark ? NSColor.black : NSColor.white).setFill()
            CGRect(x: 0, y: 0, width: w, height: h).fill()

            let paragraph = NSMutableParagraphStyle()
            paragraph.alignment = .center
            paragraph.lineHeightMultiple = 0.98
            let size = w * (device == "iphone" ? 0.098 : 0.074)
            let text = NSAttributedString(string: line, attributes: [
                .font: NSFont.systemFont(ofSize: size, weight: .bold), .kern: -size * 0.02,
                .foregroundColor: dark ? NSColor.white : NSColor.black, .paragraphStyle: paragraph])
            let top = h * 0.05, height = size * 2.6
            text.draw(in: CGRect(x: w * 0.04, y: h - top - height, width: w * 0.92, height: height))

            let scale: CGFloat = device == "iphone" ? 0.84 : 0.88
            let frame = CGRect(x: w * (1 - scale) / 2, y: h - top - height - h * 0.02 - h * scale, width: w * scale, height: h * scale)
            let shape = NSBezierPath(roundedRect: frame, xRadius: w * (device == "iphone" ? 0.1 : 0.03), yRadius: w * (device == "iphone" ? 0.1 : 0.03))
            NSGraphicsContext.saveGraphicsState()
            shape.addClip()
            source.draw(in: frame)
            NSGraphicsContext.restoreGraphicsState()
            NSColor(white: dark ? 0.35 : 0.1, alpha: 1).setStroke()
            shape.lineWidth = w * 0.009
            shape.stroke()

            let image = NSBitmapImageRep(cgImage: context.makeImage()!)
            try image.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: "\(out)/\(locale)/\(device)/\(i + 1).png"))
        }
    }
}
