import SwiftUI

/// The mailcover ghost, as on the website and the app icon: a rounded head, a wavy hem and an envelope's flap across
/// the body (viewBox 20×24).
struct GhostShape: Shape {
    func path(in rect: CGRect) -> Path {
        let sx = rect.width / 20, sy = rect.height / 24
        func p(_ x: Double, _ y: Double) -> CGPoint { CGPoint(x: rect.minX + x * sx, y: rect.minY + y * sy) }
        var path = Path()
        path.move(to: p(3, 22))
        path.addLine(to: p(3, 10))
        path.addArc(center: p(10, 10), radius: 7 * sx, startAngle: .degrees(180), endAngle: .degrees(0), clockwise: false)
        path.addLine(to: p(17, 22))
        path.addLine(to: p(14.67, 20))
        path.addLine(to: p(12.33, 22))
        path.addLine(to: p(10, 20))
        path.addLine(to: p(7.67, 22))
        path.addLine(to: p(5.33, 20))
        path.closeSubpath()
        // The flap
        path.move(to: p(3.3, 10.8))
        path.addLine(to: p(10, 15.4))
        path.addLine(to: p(16.7, 10.8))
        path.addEllipse(in: CGRect(origin: p(7.0, 7.5), size: CGSize(width: 0.7 * sx, height: 0.7 * sy)))
        path.addEllipse(in: CGRect(origin: p(12.3, 7.5), size: CGSize(width: 0.7 * sx, height: 0.7 * sy)))
        return path
    }
}
