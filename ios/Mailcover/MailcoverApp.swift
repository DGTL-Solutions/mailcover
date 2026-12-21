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
                    AppDelegate.model = model
                    AttachmentFile.clear()
                    PullModel.shared.reload(model)
                    await model.refresh()
                    PullModel.shared.register()
                    await Store.shared.start(model)
                }
        }
    }
}
