import CoreTransferable
import SwiftUI
import UniformTypeIdentifiers
import WebKit

/// One pull mail. HTML is shown without loading anything from the internet: no tracking pixels, no remote images, no
/// scripts. Links open in Safari only when tapped.
struct MailView: View {
    @Environment(\.dismiss) private var dismiss
    var item: Inbox.Item
    @State private var mail: Mail?
    @State private var showHTML = true
    @State private var confirmDelete = false
    @State private var loaded = false

    var body: some View {
        Group {
            if let mail, let html = mail.html, showHTML {
                // The web view scrolls by itself: header above, attachments below
                VStack(alignment: .leading, spacing: 0) {
                    header.padding()
                    Divider()
                    HTMLView(html: html)
                    if !mail.attachments.isEmpty {
                        Divider()
                        attachments(mail.attachments).padding()
                    }
                }
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        header
                        Divider()
                        if let mail {
                            Text(mail.text ?? mail.html.map(Self.plain) ?? "")
                                .font(.body)
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                            if !mail.attachments.isEmpty { attachments(mail.attachments) }
                        } else if loaded {
                            ContentUnavailableView("This mail can't be opened", systemImage: "exclamationmark.triangle")
                        }
                    }
                    .padding()
                }
            }
        }
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if mail?.html != nil && mail?.text != nil {
                ToolbarItem(placement: .secondaryAction) {
                    Button(showHTML ? "Show as text" : "Show formatted", systemImage: showHTML ? "text.alignleft" : "doc.richtext") {
                        showHTML.toggle()
                    }
                }
            }
            ToolbarItem(placement: .secondaryAction) {
                ShareLink(item: Inbox.shared.file(item.id)) { Label("Share original (.eml)", systemImage: "square.and.arrow.up") }
            }
            ToolbarItem(placement: .primaryAction) {
                Button("Delete", systemImage: "trash", role: .destructive) { confirmDelete = true }
            }
        }
        .confirmationDialog("Delete this mail from this iPhone?", isPresented: $confirmDelete, titleVisibility: .visible) {
            Button("Delete", role: .destructive) {
                PullModel.shared.delete([item.id])
                dismiss()
            }
        } message: {
            Text("It is already gone from the server. This can't be undone.")
        }
        .onDisappear { AttachmentFile.clear() }
        .task {
            mail = PullModel.shared.open(item)
            loaded = true
        }
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(mail?.subject.isEmpty == false ? mail!.subject : (item.subject.isEmpty ? String(localized: "(no subject)") : item.subject))
                .font(.title3.weight(.semibold))
                .textSelection(.enabled)
            LabeledContent("From") { Text(mail?.from ?? item.from).textSelection(.enabled) }
            if !item.alias.isEmpty {
                LabeledContent("To") { Text(item.alias).font(.callout.monospaced()).lineLimit(1).truncationMode(.middle) }
            }
            LabeledContent("Received") { Text((mail?.date ?? item.received).formatted(date: .abbreviated, time: .shortened)) }
        }
        .font(.subheadline)
        .labeledContentStyle(MailHeaderStyle())
    }

    private func attachments(_ list: [Mail.Attachment]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Attachments").font(.headline)
            ForEach(list) { a in
                ShareLink(item: AttachmentFile(attachment: a), preview: SharePreview(a.name)) {
                    HStack {
                        Image(systemName: "paperclip")
                        Text(a.name).lineLimit(1).truncationMode(.middle)
                        Spacer()
                        Text(Int64(a.data.count), format: .byteCount(style: .file)).foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    /// HTML as plain text, for mails without a text part.
    static func plain(_ html: String) -> String {
        var s = html.replacingOccurrences(of: "(?is)<(script|style)[^>]*>.*?</\\1>", with: "", options: .regularExpression)
        s = s.replacingOccurrences(of: "(?i)<br\\s*/?>|</p>|</div>|</tr>|</h[1-6]>", with: "\n", options: .regularExpression)
        s = s.replacingOccurrences(of: "<[^>]+>", with: "", options: .regularExpression)
        for (entity, char) in ["&nbsp;": " ", "&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": "\"", "&#39;": "'"] {
            s = s.replacingOccurrences(of: entity, with: char)
        }
        return s.replacingOccurrences(of: "\n{3,}", with: "\n\n", options: .regularExpression)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

private struct MailHeaderStyle: LabeledContentStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            configuration.label.foregroundStyle(.secondary).frame(width: 72, alignment: .leading)
            configuration.content.frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

/// An attachment for the share sheet, under its own name.
struct AttachmentFile: Transferable {
    var attachment: Mail.Attachment

    /// Decrypted copies for the share sheet; emptied when the mail is closed and at launch.
    static let folder = URL.temporaryDirectory.appending(path: "attachments", directoryHint: .isDirectory)
    static func clear() { try? FileManager.default.removeItem(at: folder) }

    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(exportedContentType: .data) { file in
            let dir = AttachmentFile.folder.appending(path: UUID().uuidString, directoryHint: .isDirectory)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let name = file.attachment.name.replacingOccurrences(of: "/", with: "_")
            let url = dir.appending(path: name.isEmpty ? "attachment" : name)
            try file.attachment.data.write(to: url, options: .completeFileProtection)
            return SentTransferredFile(url)
        }
    }
}

/// The mail's HTML in a web view that loads nothing: JavaScript off, a content security policy that allows only
/// inline styles and embedded images, no website data kept, every navigation refused (links go to Safari).
private struct HTMLView: UIViewRepresentable {
    var html: String

    func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.defaultWebpagePreferences.allowsContentJavaScript = false
        config.preferences.javaScriptCanOpenWindowsAutomatically = false
        let view = WKWebView(frame: .zero, configuration: config)
        view.navigationDelegate = context.coordinator
        view.isOpaque = false
        view.backgroundColor = .clear
        view.scrollView.isScrollEnabled = true
        view.allowsLinkPreview = false // a preview would load the page
        context.coordinator.view = view
        // Blocks every request a mail could make, in addition to the policy in the page
        WKContentRuleListStore.default().compileContentRuleList(forIdentifier: "mailcover.block-all",
            encodedContentRuleList: #"[{"trigger":{"url-filter":".*"},"action":{"type":"block"}}]"#) { list, _ in
            if let list { view.configuration.userContentController.add(list) }
            context.coordinator.ready = true
            view.loadHTMLString(Self.page(html), baseURL: nil)
        }
        return view
    }

    func updateUIView(_ view: WKWebView, context: Context) {}

    func makeCoordinator() -> Coordinator { Coordinator() }

    static func page(_ html: String) -> String {
        """
        <meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:">
        <meta http-equiv="x-dns-prefetch-control" content="off">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <meta name="color-scheme" content="light only">
        <style>body{margin:0;font:-apple-system-body;-webkit-text-size-adjust:100%;word-wrap:break-word;background:#fff}img{max-width:100%;height:auto}</style>
        \(html)
        """
    }

    final class Coordinator: NSObject, WKNavigationDelegate {
        weak var view: WKWebView?
        var ready = false

        func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction) async -> WKNavigationActionPolicy {
            if action.navigationType == .linkActivated, let url = action.request.url,
               ["http", "https", "mailto", "tel"].contains(url.scheme?.lowercased() ?? "") {
                await UIApplication.shared.open(url)
                return .cancel
            }
            // Only the page itself, as loaded above
            return action.request.url?.absoluteString == "about:blank" && action.navigationType == .other ? .allow : .cancel
        }
    }
}
