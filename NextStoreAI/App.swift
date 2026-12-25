import SwiftUI

@main
struct NextStoreAIApp: App {
    @StateObject private var store = AppStore()
    @StateObject private var engine = ServerEngine()
    var body: some Scene {
        WindowGroup {
            TabView {
                DashboardView().tabItem { Label("Dashboard", systemImage: "gauge") }
                LibraryView().tabItem { Label("Library", systemImage: "shippingbox") }
                InstallView().tabItem { Label("Install", systemImage: "arrow.down.app") }
                LiveContainerView().tabItem { Label("LiveContainer", systemImage: "cube.box") }
                ServersView().tabItem { Label("Servers", systemImage: "server.rack") }
                AIView().tabItem { Label("AI", systemImage: "brain.head.profile") }
                CertificatesView().tabItem { Label("Certificates", systemImage: "checkmark.seal") }
                ActivityView().tabItem { Label("Activity", systemImage: "list.bullet.rectangle") }
                SettingsView().tabItem { Label("Settings", systemImage: "gearshape") }
            }
            .environmentObject(store)
            .environmentObject(engine)
            .preferredColorScheme(store.darkTheme ? .dark : .light)
        }
    }
}
