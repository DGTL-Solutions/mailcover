import SwiftUI

struct RootView: View {
    @Environment(AppModel.self) private var model
    @Environment(Router.self) private var router

    var body: some View {
        @Bindable var model = model
        @Bindable var router = router
        Group {
            switch model.phase {
            case .starting:
                ProgressView()
            case .welcome:
                WelcomeView()
            case .ready:
                TabView(selection: $router.tab) {
                    Tab("Aliases", systemImage: "envelope.badge.shield.half.filled", value: Router.Tab.aliases) { AliasesView() }
                    Tab(value: Router.Tab.pull) {
                        PullView()
                    } label: {
                        Label { Text("Pull") } icon: { Image(uiImage: PullGlyph.tabImage) }
                    }
                    .badge(PullModel.shared.unread)
                    Tab("Account", systemImage: "person.crop.circle", value: Router.Tab.account) { AccountView() }
                }
            }
        }
        .sheet(isPresented: Binding(get: { router.quickNewAlias && model.phase == .ready }, set: { router.quickNewAlias = $0 })) {
            NewAliasView(quick: true)
        }
        .overlay(alignment: .bottom) {
            if let toast = router.toast {
                Text(toast)
                    .font(.subheadline)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                    .glassEffect()
                    .padding(.bottom, 90)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .animation(.spring, value: router.toast)
        .alert("Something went wrong", isPresented: Binding(get: { model.problem != nil }, set: { if !$0 { model.problem = nil } })) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(model.problem ?? "")
        }
    }
}
