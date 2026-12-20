import SwiftUI

/// The website's opening scene: a random alias rolls into place, a line grows down to your address, then the line
/// and the address drift away like smoke and a little ghost appears. Then again, with a new alias.
struct HeroView: View {
    var target = "you@example.com"
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var alias = "k3p7x2qvmd4l7wjt5n2bh6rcza"
    @State private var flowing = false
    @State private var arrived = false
    @State private var gone = false
    @State private var ghost = false
    @State private var drift: [CGSize] = []
    @State private var delays: [Double] = []

    private static let alphabet = Array("abcdefghijklmnopqrstuvwxyz234567")
    private static let segments = 8
    private var pieces: [String] { target.map(String.init) + ["✓"] }

    var body: some View {
        VStack(spacing: 8) {
            Text("\(alias)\(Text("@mailcover.de").foregroundStyle(.secondary))")
                .lineLimit(1)
                .minimumScaleFactor(0.6)
            VStack(spacing: 0) {
                ForEach(0..<Self.segments, id: \.self) { i in
                    Rectangle()
                        .frame(width: 1)
                        .opacity(flowing ? (gone ? 0 : 0.45) : 0)
                        .blur(radius: gone ? 4 : 0)
                        .offset(gone ? offset(i) : .zero)
                        .animation(gone ? .easeOut(duration: 0.9).delay(delay(i)) : .easeIn(duration: 0.06).delay(Double(i) * 0.06),
                                   value: gone || flowing)
                }
            }
            .frame(height: 32)
            ZStack {
                HStack(spacing: 0) {
                    ForEach(Array(pieces.enumerated()), id: \.offset) { i, piece in
                        Text(piece)
                            .foregroundStyle(piece == "✓" ? AnyShapeStyle(.green) : AnyShapeStyle(.primary))
                            .padding(.leading, piece == "✓" ? 6 : 0)
                            .opacity(gone ? 0 : 1)
                            .blur(radius: gone ? 4 : 0)
                            .offset(gone ? offset(Self.segments + i) : .zero)
                            .animation(.easeOut(duration: 0.8).delay(delay(Self.segments + i)), value: gone)
                    }
                }
                .lineLimit(1)
                .minimumScaleFactor(0.6)
                .opacity(arrived ? 1 : 0)
                .animation(.easeInOut(duration: 0.4).delay(arrived ? 0.5 : 0), value: arrived)
                GhostShape()
                    .stroke(.secondary, style: StrokeStyle(lineWidth: 1, lineJoin: .round))
                    .frame(width: 18, height: 22)
                    .opacity(ghost ? 0.9 : 0)
                    .offset(y: ghost ? -6 : 6)
                    .accessibilityHidden(true)
            }
        }
        .font(.system(.subheadline, design: .monospaced))
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("A random alias forwards to your real address")
        .task(id: target) { await run() }
    }

    private func offset(_ i: Int) -> CGSize { i < drift.count ? drift[i] : .zero }
    private func delay(_ i: Int) -> Double { i < delays.count ? delays[i] : 0 }

    private func run() async {
        guard !reduceMotion else {
            flowing = true
            arrived = true
            return
        }
        while !Task.isCancelled {
            var t = Transaction()
            t.disablesAnimations = true
            withTransaction(t) {
                flowing = false
                arrived = false
                gone = false
                ghost = false
            }
            // Roll: random letters settle into the final alias from the left, one every ~54 ms
            let final = Self.random(26)
            var frame = 0
            while true {
                frame += 1
                let done = max(0, Int(Double(frame - 6) / 1.2))
                alias = String(final.prefix(min(done, 26))) + Self.random(26 - min(done, 26))
                if done >= 26 { break }
                try? await Task.sleep(for: .milliseconds(45))
                if Task.isCancelled { return }
            }
            flowing = true
            arrived = true
            try? await Task.sleep(for: .seconds(1.5))
            let n = Self.segments + pieces.count
            drift = (0..<n).map { _ in CGSize(width: .random(in: -12...12), height: .random(in: -30 ... -8)) }
            delays = (0..<n).map { _ in .random(in: 0...0.5) }
            gone = true
            try? await Task.sleep(for: .seconds(0.8))
            withAnimation(.easeOut(duration: 0.4)) { ghost = true }
            try? await Task.sleep(for: .seconds(0.9))
            withAnimation(.easeIn(duration: 0.5)) { ghost = false }
            try? await Task.sleep(for: .seconds(1.0))
        }
    }

    private static func random(_ n: Int) -> String {
        String((0..<n).map { _ in alphabet[Int.random(in: 0..<32)] })
    }
}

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
