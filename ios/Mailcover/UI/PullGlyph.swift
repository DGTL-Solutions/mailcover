import SwiftUI

/// The pull sign: the mailcover ghost with an arrow down through its body, for the tab bar and the pull screens.
/// Drawn as a line, like SF Symbols, in the ghost's 20×24 grid.
struct PullGlyphShape: Shape {
    func path(in rect: CGRect) -> Path {
        let sx = rect.width / 20, sy = rect.height / 24
        func p(_ x: Double, _ y: Double) -> CGPoint { CGPoint(x: rect.minX + x * sx, y: rect.minY + y * sy) }
        var path = Path()
        // Head and wavy hem, as GhostShape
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
        // The arrow down
        path.move(to: p(10, 9.2))
        path.addLine(to: p(10, 16.6))
        path.move(to: p(6.9, 13.6))
        path.addLine(to: p(10, 16.7))
        path.addLine(to: p(13.1, 13.6))
        return path
    }
}

struct PullGlyph: View {
    var lineWidth: CGFloat = 1.7

    var body: some View {
        PullGlyphShape()
            .stroke(style: StrokeStyle(lineWidth: lineWidth, lineCap: .round, lineJoin: .round))
            .aspectRatio(20 / 24, contentMode: .fit)
    }

    /// For the tab bar, which takes an image: drawn once, tinted by the system like a symbol.
    @MainActor static let tabImage: UIImage = {
        let renderer = ImageRenderer(content: PullGlyph(lineWidth: 1.8).foregroundStyle(.black).frame(width: 22, height: 26)
            .padding(.horizontal, 1))
        renderer.scale = 3
        return (renderer.uiImage ?? UIImage()).withRenderingMode(.alwaysTemplate)
    }()
}
