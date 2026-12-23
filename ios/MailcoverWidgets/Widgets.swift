import AppIntents
import SwiftUI
import WidgetKit

@main
struct MailcoverWidgets: WidgetBundle {
    var body: some Widget {
        NewAliasWidget()
        NewAliasControl()
    }
}

// MARK: Control Center, Lock Screen and Action button

/// The button in Control Center (and on the Lock Screen, and for the Action button): opens mailcover with a new alias,
/// already copied.
struct NewAliasControl: ControlWidget {
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: "de.mailcover.control.new") {
            ControlWidgetButton(action: QuickAliasIntent()) {
                Label("New Alias", systemImage: "plus.circle")
            }
        }
        .displayName("New Alias")
        .description("Makes a mailcover alias and copies it.")
    }
}

// MARK: Home Screen and Lock Screen

struct AliasEntry: TimelineEntry {
    var date = Date.now
    var count = 0
    var recent: [Vault.Alias] = []
}

struct AliasProvider: TimelineProvider {
    func placeholder(in context: Context) -> AliasEntry {
        AliasEntry(count: 3, recent: [
            .init(address: "k3p7x2qvmd4l7wjt5n2bh6rcza@mailcover.de", label: "Bike shop", forwardsTo: "", created: .now),
            .init(address: "q2m5ztd7hx4wbn3ck6vrj2pl7a@mailcover.de", label: "Newsletter", forwardsTo: "", created: .now),
        ])
    }

    func getSnapshot(in context: Context, completion: @escaping (AliasEntry) -> Void) {
        completion(context.isPreview ? placeholder(in: context) : current())
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<AliasEntry>) -> Void) {
        // The app reloads the widgets whenever its list changes; nothing changes on its own.
        completion(Timeline(entries: [current()], policy: .never))
    }

    private func current() -> AliasEntry {
        let vault = Vault.load()
        return AliasEntry(count: vault.aliases.count, recent: Array(vault.aliases.prefix(3)))
    }
}

struct NewAliasWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "de.mailcover.widget", provider: AliasProvider()) { entry in
            AliasWidgetView(entry: entry)
                .containerBackground(for: .widget) { Color(.systemBackground) }
                .widgetURL(URL(string: "mailcover://new"))
        }
        .configurationDisplayName("mailcover")
        .description("A new alias in one tap, and your newest ones.")
        .supportedFamilies([.systemSmall, .systemMedium, .accessoryCircular, .accessoryRectangular])
    }
}

struct AliasWidgetView: View {
    @Environment(\.widgetFamily) private var family
    var entry: AliasEntry

    var body: some View {
        switch family {
        case .accessoryCircular:
            ZStack {
                AccessoryWidgetBackground()
                GhostShape()
                    .stroke(style: StrokeStyle(lineWidth: 1.6, lineJoin: .round))
                    .frame(width: 20, height: 24)
            }
            .widgetAccentable()
        case .accessoryRectangular:
            VStack(alignment: .leading, spacing: 2) {
                Text("mailcover").font(.headline).widgetAccentable()
                Text("New alias").font(.body)
                Text(entry.count == 1 ? "1 alias" : "\(entry.count) aliases").font(.caption).foregroundStyle(.secondary)
            }
        case .systemMedium:
            HStack(alignment: .top, spacing: 16) {
                small
                VStack(alignment: .leading, spacing: 8) {
                    if entry.recent.isEmpty {
                        Text("Your aliases show up here.").font(.caption).foregroundStyle(.secondary)
                    }
                    ForEach(entry.recent) { alias in
                        VStack(alignment: .leading, spacing: 0) {
                            Text(alias.label.isEmpty ? String(localized: "No label") : alias.label).font(.subheadline.weight(.medium)).lineLimit(1)
                            Text(alias.address).font(.caption2.monospaced()).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                        }
                    }
                    Spacer(minLength: 0)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        default:
            small
        }
    }

    private var small: some View {
        VStack(alignment: .leading) {
            HStack {
                GhostShape()
                    .stroke(style: StrokeStyle(lineWidth: 1.4, lineJoin: .round))
                    .frame(width: 20, height: 24)
                Spacer()
                Text("\(entry.count)").font(.title3.weight(.semibold)).contentTransition(.numericText())
            }
            Spacer()
            Text("mailcover").font(.caption).foregroundStyle(.secondary)
            Button(intent: QuickAliasIntent()) {
                Label("New alias", systemImage: "plus")
                    .font(.subheadline.weight(.semibold))
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .buttonBorderShape(.capsule)
            .tint(.primary)
        }
    }
}
