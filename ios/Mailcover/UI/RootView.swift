import SwiftUI

struct RootView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        Group {
            switch model.phase {
            case .starting:
                ProgressView()
            case .welcome:
                WelcomeView()
            case .ready:
                TabView {
                    Tab("Aliases", systemImage: "envelope.badge.shield.half.filled") { AliasesView() }
                    Tab("Account", systemImage: "person.crop.circle") { AccountView() }
                }
            }
        }
        .alert("Something went wrong", isPresented: Binding(get: { model.problem != nil }, set: { if !$0 { model.problem = nil } })) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(model.problem ?? "")
        }
    }
}
