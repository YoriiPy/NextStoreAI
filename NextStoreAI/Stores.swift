import Foundation
import SwiftUI
import UserNotifications

@MainActor
final class AppStore: ObservableObject {
    @Published var library: [LibraryItem] = []
    @Published var tracked: [TrackedApp] = []
    @Published var activity: [ActivityEvent] = []
    @Published var hasCert = false
    @Published var selectedTab = 0
    @Published var pairingStatus = ""
    @AppStorage("autoProbe") var autoProbe = true
    @AppStorage("autoRefresh") var autoRefresh = true
    @AppStorage("notifyExpiry") var notifyExpiry = true
    @AppStorage("darkTheme") var darkTheme = true

    private var dir: URL { FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0] }
    var libraryDir: URL { dir.appendingPathComponent("Library", isDirectory: true) }

    init() {
        try? FileManager.default.createDirectory(at: libraryDir, withIntermediateDirectories: true)
        library = load("library.json") ?? []
        tracked = load("tracked.json") ?? []
        activity = load("activity.json") ?? []
        hasCert = CertStore.hasCert()
    }

    private func load<T: Decodable>(_ name: String) -> T? {
        guard let d = try? Data(contentsOf: dir.appendingPathComponent(name)) else { return nil }
        return try? JSONDecoder().decode(T.self, from: d)
    }
    private func save<T: Encodable>(_ v: T, _ name: String) {
        if let d = try? JSONEncoder().encode(v) {
            try? d.write(to: dir.appendingPathComponent(name), options: .atomic)
        }
    }
    func persist() {
        save(library, "library.json"); save(tracked, "tracked.json"); save(activity, "activity.json")
    }
    func log(_ title: String, _ detail: String, ok: Bool = true) {
        activity.insert(ActivityEvent(title: title, detail: detail, ok: ok), at: 0)
        if activity.count > 200 { activity = Array(activity.prefix(200)) }
        persist()
    }

    func importIPA(from url: URL, sourceURL: String = "") throws -> LibraryItem {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let info = try IPAInspector.inspect(url: url)
        var dest = libraryDir.appendingPathComponent(url.lastPathComponent)
        if FileManager.default.fileExists(atPath: dest.path) {
            dest = libraryDir.appendingPathComponent("\(UUID().uuidString.prefix(8))-\(url.lastPathComponent)")
        }
        try FileManager.default.copyItem(at: url, to: dest)
        let item = LibraryItem(fileName: dest.lastPathComponent, displayName: info.displayName,
            bundleID: info.bundleID, version: info.version, build: info.build, minOS: info.minOS,
            sizeBytes: info.sizeBytes, sha256: info.sha256, hasProfile: info.hasProvisioningProfile,
            hasCodeSignature: info.hasCodeSignature, iconData: info.iconData,
            frameworks: info.frameworks,
            warnings: info.warnings, sourceURL: sourceURL)
        library.insert(item, at: 0)
        log("IPA импортирован", "\(item.displayName) \(item.version) · \(formatBytes(item.sizeBytes))")
        persist()
        regenerateShortcuts()
        return item
    }

    func downloadIPA(from urlString: String) async throws -> LibraryItem {
        guard let url = URL(string: urlString), url.scheme == "https" else {
            throw NSError(domain: "NextStore", code: 1, userInfo: [NSLocalizedDescriptionKey: "Нужна https-ссылка на IPA"])
        }
        let (tmp, response) = try await URLSession.shared.download(from: url)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else {
            throw NSError(domain: "NextStore", code: 2, userInfo: [NSLocalizedDescriptionKey: "Сервер не отдал файл"])
        }
        let named = FileManager.default.temporaryDirectory.appendingPathComponent(url.lastPathComponent.isEmpty ? "app.ipa" : url.lastPathComponent)
        try? FileManager.default.removeItem(at: named)
        try FileManager.default.moveItem(at: tmp, to: named)
        return try importIPA(from: named, sourceURL: urlString)
    }

    // Share Sheet / Открыть в NextStore / onOpenURL file://.
    // Pairing импортируется сразу в Keychain, IPA уходит в библиотеку.
    func handleOpenURL(_ url: URL) {
        guard url.isFileURL else { return }
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let ext = url.pathExtension.lowercased()
        if ext == "ipa" {
            do { _ = try importIPA(from: url); selectedTab = 1 }
            catch let e { pairingStatus = "❌ IPA: \(e.localizedDescription)"; selectedTab = 2 }
            return
        }
        guard let data = try? Data(contentsOf: url) else {
            pairingStatus = "❌ Не удалось прочитать файл \(url.lastPathComponent)"
            selectedTab = 2
            return
        }
        pairingStatus = PairingStore.importData(data)
        log("Pairing через Поделиться", pairingStatus, ok: pairingStatus.hasPrefix("✅"))
        selectedTab = 2
    }

    func delete(_ item: LibraryItem) {
        try? FileManager.default.removeItem(at: libraryDir.appendingPathComponent(item.fileName))
        library.removeAll { $0.id == item.id }
        log("IPA удалён", item.displayName)
        persist()
        regenerateShortcuts()
    }

    // Автоматическая очередь ярлыков: пакет WebClip и .shortcut файлы
    // перегенерируются сами при каждом импорте/удалении IPA.
    var shortcutsDir: URL { dir.appendingPathComponent("Shortcuts", isDirectory: true) }
    var webClipURL: URL { shortcutsDir.appendingPathComponent("NextStoreAI-Shortcuts.mobileconfig") }
    func shortcutURL(_ item: LibraryItem) -> URL {
        shortcutsDir.appendingPathComponent("\(item.displayName).shortcut")
    }
    func regenerateShortcuts() {
        try? FileManager.default.createDirectory(at: shortcutsDir, withIntermediateDirectories: true)
        if library.isEmpty {
            try? FileManager.default.removeItem(at: webClipURL)
            return
        }
        if let data = try? ShortcutFactory.webClipProfile(items: library) {
            try? data.write(to: webClipURL, options: .atomic)
        }
        for item in library {
            if let data = try? ShortcutFactory.shortcutFile(item: item) {
                try? data.write(to: shortcutURL(item), options: .atomic)
            }
        }
    }

    func fileURL(_ item: LibraryItem) -> URL { libraryDir.appendingPathComponent(item.fileName) }

    func addTracked(name: String) {
        tracked.insert(TrackedApp(name: name, signedAt: Date()), at: 0)
        persist(); scheduleExpiryReminder(name: name)
        log("Трекер подписи", "\(name): 7 дней")
    }

    func scheduleExpiryReminder(name: String) {
        guard notifyExpiry else { return }
        let center = UNUserNotificationCenter.current()
        center.requestAuthorization(options: [.alert, .sound]) { granted, _ in
            guard granted else { return }
            // Напоминания за 24 часа и за 6 часов до конца 7-дневной подписи.
            for (suffix, seconds, text) in [
                ("24h", 6 * 86400.0, "осталось 24 часа"),
                ("6h", 6 * 86400.0 + 18 * 3600, "осталось 6 часов")
            ] {
                let content = UNMutableNotificationContent()
                content.title = "Подпись скоро истечёт"
                content.body = "\(name): \(text), продли через SideStore/AltStore/LiveContainer"
                content.sound = .default
                let trigger = UNTimeIntervalNotificationTrigger(timeInterval: seconds, repeats: false)
                center.add(UNNotificationRequest(identifier: "expiry-\(name)-\(suffix)",
                                                 content: content, trigger: trigger))
            }
                                                               }
    }
}

@MainActor
final class ServerEngine: ObservableObject {
    @Published var servers: [AniServer] = []
    @Published var stats: [String: ServerStats] = [:]
    @Published var probing = false
    @Published var status = "Список серверов не загружен"
    @Published var chosenAddress: String = UserDefaults.standard.string(forKey: "chosenAni") ?? ""
    @Published var manualOverride = UserDefaults.standard.bool(forKey: "manualAni")

    static let listURLs = [
        "https://servers.sidestore.io/servers.json",
        "https://raw.githubusercontent.com/SideStore/anisette-servers/main/servers.json"
    ]
    static let fallback: [AniServer] = [
        AniServer(name: "jkcoxson (mac)", address: "https://mac-ani.jkcoxson.com"),
        AniServer(name: "SideStore (new)", address: "https://new.ani.sidestore.io"),
        AniServer(name: "SideStore", address: "https://ani.sidestore.io"),
        AniServer(name: "jkcoxson (windows)", address: "https://ani.jkcoxson.com"),
        AniServer(name: "nythepegasus", address: "https://ani.npeg.us")
    ]
    private var statsURL: URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("ani-stats.json")
    }
    init() {
        if let d = try? Data(contentsOf: statsURL),
           let v = try? JSONDecoder().decode([String: ServerStats].self, from: d) { stats = v }
        if let custom = UserDefaults.standard.data(forKey: "customServers"),
           let v = try? JSONDecoder().decode([AniServer].self, from: custom) { servers = v }
    }
    var totalProbes: Int { stats.values.reduce(0) { $0 + $1.probes } }
    var ranked: [AniServer] {
        servers.sorted {
            ServerAI.score(server: $0, stats: stats[$0.address], totalProbes: totalProbes) >
            ServerAI.score(server: $1, stats: stats[$1.address], totalProbes: totalProbes)
        }
    }
    var best: AniServer? {
        if manualOverride, let m = servers.first(where: { $0.address == chosenAddress }) { return m }
        return ranked.first
    }
    var bestOK: Bool {
        guard let b = best, let st = stats[b.address] else { return false }
        return st.lastOK && ServerAI.identityScore(st.clientInfo) > 0
    }

    func fetchList() async {
        for s in Self.listURLs {
            guard let url = URL(string: s) else { continue }
            do {
                var req = URLRequest(url: url); req.timeoutInterval = 10
                let (data, resp) = try await URLSession.shared.data(for: req)
                guard (resp as? HTTPURLResponse)?.statusCode == 200 else { continue }
                let decoded = try JSONDecoder().decode(ServerListFile.self, from: data)
                let clean = decoded.servers.filter { $0.address.hasPrefix("https://") }
                if !clean.isEmpty {
                    let custom = servers.filter { c in !clean.contains(c) }
                    servers = clean + custom
                    status = "Загружено серверов: \(servers.count)"
                    return
                }
            } catch { continue }
        }
        if servers.isEmpty { servers = Self.fallback }
        status = "Список недоступен, запасной набор (\(servers.count))"
    }

    func probeAll() async {
        if servers.isEmpty { await fetchList() }
        probing = true; status = "ИИ проверяет серверы реальными запросами…"
        let list = servers
        await withTaskGroup(of: (String, ServerStats).self) { group in
            for server in list { group.addTask { (server.address, await ServerEngine.probe(server)) } }
            for await (address, fresh) in group { merge(address, fresh) }
        }
        probing = false
        if let d = try? JSONEncoder().encode(stats) { try? d.write(to: statsURL, options: .atomic) }
        if let b = best {
            if !manualOverride { choose(b) }
            status = "ИИ выбрал: \(b.name) — \(ServerAI.explain(server: b, stats: stats[b.address]))"
        }
    }

    private func merge(_ address: String, _ fresh: ServerStats) {
        var st = stats[address] ?? ServerStats()
        st.probes += 1
        if fresh.lastOK {
            st.successes += 1; st.clientInfo = fresh.clientInfo; st.userAgent = fresh.userAgent
            st.ewmaLatencyMs = st.ewmaLatencyMs == 0 ? fresh.ewmaLatencyMs : st.ewmaLatencyMs * 0.6 + fresh.ewmaLatencyMs * 0.4
        }
        st.lastOK = fresh.lastOK; st.lastError = fresh.lastError; st.lastProbe = Date()
        stats[address] = st
    }

    nonisolated static func probe(_ server: AniServer) async -> ServerStats {
        var st = ServerStats()
        let base = server.address.hasSuffix("/") ? String(server.address.dropLast()) : server.address
        guard let url = URL(string: base + "/v3/client_info") else { st.lastError = "плохой URL"; return st }
        var req = URLRequest(url: url); req.timeoutInterval = 6
        req.setValue("NextStoreAI/1.0", forHTTPHeaderField: "User-Agent")
        let start = Date()
        do {
            let (data, resp) = try await URLSession.shared.data(for: req)
            st.ewmaLatencyMs = Date().timeIntervalSince(start) * 1000
            let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
            guard code == 200 else { st.lastError = "HTTP \(code)"; return st }
            let json = try JSONSerialization.jsonObject(with: data) as? [String: Any]
            guard let ci = json?["client_info"] as? String, !ci.isEmpty else {
                st.lastError = "нет client_info"; return st
            }
            st.clientInfo = ci; st.userAgent = json?["user_agent"] as? String ?? ""; st.lastOK = true
            return st
        } catch { st.lastError = (error as NSError).localizedDescription; return st }
    }

    func choose(_ server: AniServer, manual: Bool = false) {
        chosenAddress = server.address
        manualOverride = manual
        UserDefaults.standard.set(server.address, forKey: "chosenAni")
        UserDefaults.standard.set(manual, forKey: "manualAni")
    }
    func addCustom(name: String, address: String) {
        let clean = address.trimmingCharacters(in: .whitespaces)
        guard clean.hasPrefix("https://"), !servers.contains(where: { $0.address == clean }) else { return }
        servers.append(AniServer(name: name.isEmpty ? clean : name, address: clean))
        if let d = try? JSONEncoder().encode(servers) {
            UserDefaults.standard.set(d, forKey: "customServers")
        }
    }
    func exportListData() -> Data {
        let chosen = servers.first { $0.address == chosenAddress } ?? best
        let enc = JSONEncoder(); enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        return (try? enc.encode(ServerListFile(servers: chosen.map { [$0] } ?? []))) ?? Data()
    }
}
