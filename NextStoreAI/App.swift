import SwiftUI

@main
struct NextStoreAIApp: App {
    @StateObject private var store = AppStore()
    @StateObject private var engine = ServerEngine()
    @Environment(\.scenePhase) private var scenePhase
    init() { BackgroundRefresh.register() }
    var body: some Scene {
        WindowGroup {
            TabView(selection: $store.selectedTab) {
                DashboardView().tabItem { Label("Dashboard", systemImage: "gauge") }.tag(0)
                LibraryView().tabItem { Label("Library", systemImage: "shippingbox") }.tag(1)
                InstallView().tabItem { Label("Install", systemImage: "arrow.down.app") }.tag(2)
                LiveContainerView().tabItem { Label("LiveContainer", systemImage: "cube.box") }.tag(3)
                ServersView().tabItem { Label("Servers", systemImage: "server.rack") }.tag(4)
                AIView().tabItem { Label("AI", systemImage: "brain.head.profile") }.tag(5)
                CertificatesView().tabItem { Label("Certificates", systemImage: "checkmark.seal") }.tag(6)
                ActivityView().tabItem { Label("Activity", systemImage: "list.bullet.rectangle") }.tag(7)
                SettingsView().tabItem { Label("Settings", systemImage: "gearshape") }.tag(8)
            }
            .onOpenURL { url in store.handleOpenURL(url) }
            .environmentObject(store)
            .environmentObject(engine)
            .preferredColorScheme(store.darkTheme ? .dark : .light)
            .onChange(of: scenePhase) { phase in
                if phase == .background && store.autoRefresh { BackgroundRefresh.schedule() }
            }
            .task { if store.autoRefresh { BackgroundRefresh.schedule() } }
        }
    }
}
