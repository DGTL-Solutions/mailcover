// Draws the app icon: xcrun swift Scripts/GenerateIcon.swift (from ios/)
// The mailcover ghost with the envelope's flap, white on black, as on the website. Own drawing, no SF Symbols (their license excludes app icons).
// No alpha channel: the App Store refuses one.
import AppKit

let size = 1024
let context = CGContext(data: nil, width: size, height: size, bitsPerComponent: 8, bytesPerRow: 0,
                        space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue)!
NSGraphicsContext.current = NSGraphicsContext(cgContext: context, flipped: false)
NSColor(srgbRed: 0.04, green: 0.04, blue: 0.05, alpha: 1).setFill()
NSRect(x: 0, y: 0, width: size, height: size).fill()

// The ghost from mailcover.de (viewBox 20×24), scaled and centred. The SVG's y runs down, AppKit's up.
let scale: CGFloat = 26, width = 20 * scale, height = 24 * scale
let ox = (CGFloat(size) - width) / 2, oy = (CGFloat(size) - height) / 2 - 10
func p(_ x: CGFloat, _ y: CGFloat) -> NSPoint { NSPoint(x: ox + x * scale, y: oy + (24 - y) * scale) }
let ghost = NSBezierPath()
ghost.move(to: p(3, 22))
ghost.line(to: p(3, 10))
ghost.appendArc(withCenter: p(10, 10), radius: 7 * scale, startAngle: 180, endAngle: 0, clockwise: true)
ghost.line(to: p(17, 22))
ghost.line(to: p(14.67, 20))
ghost.line(to: p(12.33, 22))
ghost.line(to: p(10, 20))
ghost.line(to: p(7.67, 22))
ghost.line(to: p(5.33, 20))
ghost.close()
ghost.lineWidth = 34
ghost.lineJoinStyle = .round
NSColor.white.setStroke()
ghost.stroke()
let flap = NSBezierPath()
flap.move(to: p(3.3, 10.8))
flap.line(to: p(10, 15.4))
flap.line(to: p(16.7, 10.8))
flap.lineWidth = 30
flap.lineJoinStyle = .round
flap.lineCapStyle = .round
flap.stroke()
NSColor.white.setFill()
for x in [7.35, 12.65] as [CGFloat] {
    let c = p(x, 7.85)
    NSBezierPath(ovalIn: NSRect(x: c.x - 26, y: c.y - 26, width: 52, height: 52)).fill()
}

NSGraphicsContext.current?.flushGraphics()
let png = NSBitmapImageRep(cgImage: context.makeImage()!).representation(using: .png, properties: [:])!
try! png.write(to: URL(fileURLWithPath: "Mailcover/Assets.xcassets/AppIcon.appiconset/icon.png"))
