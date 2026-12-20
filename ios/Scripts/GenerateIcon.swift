// Draws the app icon: xcrun swift Scripts/GenerateIcon.swift (from ios/)
// Own drawing, no SF Symbols (their license excludes app icons). No alpha channel: the App Store refuses one.
import AppKit

let size = 1024
let context = CGContext(data: nil, width: size, height: size, bitsPerComponent: 8, bytesPerRow: 0,
                        space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue)!
NSGraphicsContext.current = NSGraphicsContext(cgContext: context, flipped: false)
let full = NSRect(x: 0, y: 0, width: size, height: size)
NSGradient(colors: [NSColor(srgbRed: 0.06, green: 0.06, blue: 0.08, alpha: 1),
                    NSColor(srgbRed: 0.13, green: 0.13, blue: 0.16, alpha: 1)])!.draw(in: full, angle: 90)

// The envelope
let body = NSRect(x: 212, y: 300, width: 600, height: 424)
let envelope = NSBezierPath(roundedRect: body, xRadius: 56, yRadius: 56)
NSColor.white.setStroke()
envelope.lineWidth = 44
envelope.stroke()
let flap = NSBezierPath()
flap.move(to: NSPoint(x: body.minX + 40, y: body.maxY - 40))
flap.line(to: NSPoint(x: body.midX, y: body.midY - 10))
flap.line(to: NSPoint(x: body.maxX - 40, y: body.maxY - 40))
flap.lineWidth = 44
flap.lineCapStyle = .round
flap.lineJoinStyle = .round
flap.stroke()

// The green dot: delivered, and nothing else known
let green = NSColor(srgbRed: 0.247, green: 0.725, blue: 0.314, alpha: 1)
let dot = NSRect(x: body.maxX - 120, y: body.minY - 80, width: 200, height: 200)
NSColor(srgbRed: 0.09, green: 0.09, blue: 0.11, alpha: 1).setFill()
NSBezierPath(ovalIn: dot.insetBy(dx: -28, dy: -28)).fill()
green.setFill()
NSBezierPath(ovalIn: dot).fill()
let check = NSBezierPath()
check.move(to: NSPoint(x: dot.minX + 52, y: dot.midY + 2))
check.line(to: NSPoint(x: dot.minX + 88, y: dot.midY - 36))
check.line(to: NSPoint(x: dot.maxX - 48, y: dot.midY + 40))
check.lineWidth = 26
check.lineCapStyle = .round
check.lineJoinStyle = .round
NSColor.white.setStroke()
check.stroke()

NSGraphicsContext.current?.flushGraphics()
let png = NSBitmapImageRep(cgImage: context.makeImage()!).representation(using: .png, properties: [:])!
try! png.write(to: URL(fileURLWithPath: "Mailcover/Assets.xcassets/AppIcon.appiconset/icon.png"))
