import Foundation

struct AniServer: Codable, Identifiable, Hashable {
    var name: String
    var address: String
    var id: String { address }
}
struct ServerListFile: Codable { var servers: [AniServer] }

struct ServerStats: Codable {
    var probes = 0
    var successes = 0
    var ewmaLatencyMs: Double = 0
    var lastOK = false
    var lastError = ""
    var clientInfo = ""
    var userAgent = ""
    var lastProbe: Date? = nil
    var successRate: Double { probes == 0 ? 0.5 : Double(successes) / Double(probes) }
}

enum ServerAI {
    static func identityScore(_ clientInfo: String) -> Double {
        let s = clientInfo.lowercased()
        var v = 0.0
        if s.contains("com.apple.akd") { v += 25 }
        if s.contains("mac os x") { v += 10 }
        if s.contains("windows") { v += 5 }
        if s.contains("com.apple.dt.xcode") { v -= 40 }
        if s.isEmpty { v -= 10 }
        return v
    }
    static func score(server: AniServer, stats: ServerStats?, totalProbes: Int) -> Double {
        guard let st = stats, st.probes > 0 else { return 30 }
        var v = st.successRate * 60
        if st.ewmaLatencyMs > 0 { v += max(0, 20 - log10(max(st.ewmaLatencyMs, 10)) * 6) }
        v += identityScore(st.clientInfo)
        if !st.lastOK { v -= 15 }
        if !server.address.lowercased().hasPrefix("https://") { v -= 20 }
        v += 8 * sqrt(log(Double(totalProbes + 2)) / Double(st.probes + 1))
        return v
    }
    static func explain(server: AniServer, stats: ServerStats?) -> String {
        guard let st = stats, st.probes > 0 else { return "ещё не проверялся" }
        var p = ["успех \(Int(st.successRate * 100))% (\(st.successes)/\(st.probes))"]
        if st.ewmaLatencyMs > 0 { p.append("~\(Int(st.ewmaLatencyMs)) мс") }
        if st.clientInfo.lowercased().contains("com.apple.dt.xcode") {
            p.append("⚠️ Xcode-идентичность, Apple её режет")
        } else if identityScore(st.clientInfo) > 0 { p.append("идентичность нормальная") }
        if !st.lastOK && !st.lastError.isEmpty { p.append("ошибка: \(st.lastError)") }
        return p.joined(separator: " · ")
    }
}

struct LibraryItem: Codable, Identifiable {
    var id = UUID()
    var fileName: String
    var displayName: String
    var bundleID: String
    var version: String
    var build: String
    var minOS: String
    var sizeBytes: Int64
    var sha256: String
    var hasProfile: Bool
    var hasCodeSignature: Bool
    var iconData: Data? = nil
    var frameworks: [String]
    var warnings: [String]
    var addedAt = Date()
    var sourceURL: String = ""
}

struct TrackedApp: Codable, Identifiable {
    var id = UUID()
    var name: String
    var signedAt: Date
    var daysLeft: Int {
        Int(ceil(signedAt.addingTimeInterval(7 * 86400).timeIntervalSinceNow / 86400))
    }
}

struct ActivityEvent: Codable, Identifiable {
    var id = UUID()
    var date = Date()
    var title: String
    var detail: String
    var ok: Bool
}

enum InstallRoute: String, CaseIterable {
    case liveContainer = "LiveContainer"
    case sideStore = "SideStore"
    case altStore = "AltStore"
    case manual = "Вручную"
}

struct InstallPlan {
    var route: InstallRoute
    var confidence: Int
    var reasons: [String]
    var risks: [String]
    var steps: [String]
}

enum PlannerAI {
    static func plan(item: LibraryItem?, hasCert: Bool, bestServerOK: Bool) -> InstallPlan {
        guard let item else {
            return InstallPlan(route: .manual, confidence: 40,
                reasons: ["IPA ещё не выбран"],
                risks: ["Без файла нельзя проверить совместимость"],
                steps: ["Импортируй IPA в Library", "ИИ проанализирует подпись и версию iOS"])
        }
        var reasons: [String] = []
        var risks: [String] = item.warnings
        if item.bundleID != "—" { reasons.append("Bundle ID определён: \(item.bundleID)") }
        if !item.frameworks.isEmpty { reasons.append("Frameworks внутри: \(item.frameworks.count)") }
        if hasCert {
            reasons.append("Сертификат .p12 импортирован и проверен локально")
            return InstallPlan(route: .liveContainer, confidence: 82, reasons: reasons,
                risks: risks + ["Гость LiveContainer без своих entitlements, расширений и remote push"],
                steps: ["Передать IPA в LiveContainer", "LiveContainer подпишет своим сертификатом (JIT-less)", "Проверить запуск гостя"])
        }
        if bestServerOK {
            reasons.append("Есть живой anisette-сервер с нормальной идентичностью")
            return InstallPlan(route: .sideStore, confidence: 74, reasons: reasons,
                risks: risks + ["SideStore может вылетать на входе, ИИ экспортирует один лучший сервер"],
                steps: ["Экспортировать servers.json из одного сервера", "В SideStore: On-Device Anisette OFF, выбрать сервер, Reset adi.pb", "Установить IPA через SideStore"])
        }
        risks.append("Нет сертификата и нет проверенного anisette-сервера")
        return InstallPlan(route: .liveContainer, confidence: 58, reasons: reasons,
            risks: risks,
            steps: ["Сначала проверь серверы во вкладке Servers", "Или импортируй .p12 в Certificates", "Затем передай IPA в LiveContainer"])
    }

    static func compareVersions(_ a: String, _ b: String) -> Int {
        let pa = a.split(separator: ".").map { Int($0) ?? 0 }
        let pb = b.split(separator: ".").map { Int($0) ?? 0 }
        for i in 0..<max(pa.count, pb.count) {
            let x = i < pa.count ? pa[i] : 0
            let y = i < pb.count ? pb[i] : 0
            if x != y { return x < y ? -1 : 1 }
        }
        return 0
    }
}

func formatBytes(_ n: Int64) -> String {
    ByteCountFormatter.string(fromByteCount: n, countStyle: .file)
}
