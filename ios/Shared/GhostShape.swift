import SwiftUI

/// The website's ghost: a rounded head with a wavy hem (viewBox 20×24).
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
        path.addEllipse(in: CGRect(origin: p(7.2, 9.7), size: CGSize(width: 0.6 * sx, height: 0.6 * sy)))
        path.addEllipse(in: CGRect(origin: p(12.2, 9.7), size: CGSize(width: 0.6 * sx, height: 0.6 * sy)))
        return path
    }
}
