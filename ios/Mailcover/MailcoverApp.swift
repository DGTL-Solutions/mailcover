import SwiftUI

@main
struct MailcoverApp: App {
    @UIApplicationDelegateAdaptor private var delegate: AppDelegate
    @State private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(model)
                .environment(Router.shared)
                .onOpenURL { Router.shared.open($0) }
                .task {
                    await model.refresh()
                    await Store.shared.start(model)
                }
        }
    }
}
