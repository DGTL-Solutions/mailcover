import CoreImage.CIFilterBuiltins
import MessageUI
import SwiftUI

/// A label and a value with a copy button.
struct CopyRow: View {
    var title: LocalizedStringKey
    var value: String
    var copy: String?
    var monospaced = false
    /// For secrets: this device only (no Universal Clipboard), cleared after two minutes.
    var secret = false
    @State private var copied = false

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.caption).foregroundStyle(.secondary)
                Text(value)
                    .font(monospaced ? .callout.monospaced() : .body)
                    .textSelection(.enabled)
            }
            Spacer()
            Button(copied ? "Copied" : "Copy", systemImage: copied ? "checkmark" : "doc.on.doc") {
                if secret {
                    UIPasteboard.general.setItems([[UIPasteboard.typeAutomatic: copy ?? value]],
                                                  options: [.localOnly: true, .expirationDate: Date.now.addingTimeInterval(120)])
                } else {
                    UIPasteboard.general.string = copy ?? value
                }
                copied = true
                Task {
                    try? await Task.sleep(for: .seconds(1.5))
                    copied = false
                }
            }
            .labelStyle(.iconOnly)
            .buttonStyle(.borderless)
            .contentTransition(.symbolEffect(.replace))
        }
    }
}

/// A QR code drawn by Core Image, sharp at any size.
struct QRCodeView: View {
    var text: String

    var body: some View {
        if let image = Self.render(text) {
            Image(uiImage: image)
                .interpolation(.none)
                .resizable()
                .scaledToFit()
                .padding(10)
                .background(.white, in: .rect(cornerRadius: 12))
                .accessibilityLabel("QR code for your wallet")
        }
    }

    static func render(_ text: String) -> UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage,
              let cg = CIContext().createCGImage(output, from: output.extent) else { return nil }
        return UIImage(cgImage: cg)
    }
}

/// Mail's compose sheet with recipient and subject filled in.
struct MailComposer: UIViewControllerRepresentable {
    var to: String
    var subject: String
    @Environment(\.dismiss) private var dismiss

    func makeUIViewController(context: Context) -> MFMailComposeViewController {
        let vc = MFMailComposeViewController()
        vc.setToRecipients([to])
        vc.setSubject(subject)
        vc.mailComposeDelegate = context.coordinator
        return vc
    }

    func updateUIViewController(_ vc: MFMailComposeViewController, context: Context) {}

    func makeCoordinator() -> Coordinator { Coordinator(dismiss: dismiss) }

    final class Coordinator: NSObject, MFMailComposeViewControllerDelegate {
        let dismiss: DismissAction
        init(dismiss: DismissAction) { self.dismiss = dismiss }

        func mailComposeController(_ controller: MFMailComposeViewController, didFinishWith result: MFMailComposeResult, error: Error?) {
            dismiss()
        }
    }
}

/// The website's black button: filled with the text colour, text in the background colour, so it reads in light and
/// dark mode alike.
struct MonoButtonStyle: ButtonStyle {
    var filled = true
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.body.weight(.semibold))
            .foregroundStyle(filled ? Color(.systemBackground) : Color.primary)
            .padding(.vertical, 14)
            .padding(.horizontal, 20)
            .frame(maxWidth: .infinity)
            .background {
                if filled {
                    Capsule().fill(Color.primary)
                } else {
                    Capsule().strokeBorder(Color.primary.opacity(0.25))
                }
            }
            .contentShape(.capsule)
            .opacity(isEnabled ? (configuration.isPressed ? 0.7 : 1) : 0.4)
    }
}

extension ButtonStyle where Self == MonoButtonStyle {
    static var mono: MonoButtonStyle { MonoButtonStyle() }
    static var monoOutline: MonoButtonStyle { MonoButtonStyle(filled: false) }
}
