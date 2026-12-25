import Foundation

// Ярлыки гостевых приложений. Честный предел iOS: молча поставить иконки
// на домашний экран обычное приложение не может, такого API нет.
// Лучший легальный путь: ОДИН WebClip-профиль на всю библиотеку —
// одна установка в Настройках, дальше все иконки появляются сами.
// Альтернатива без профиля: готовый .shortcut на каждое приложение,
// добавление в 2 касания. Никакой имитации невозможного.
enum ShortcutFactory {
    static func launchURL(_ item: LibraryItem) -> String {
        let name = item.bundleID == "—" ? item.displayName : item.bundleID
        let enc = name.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? name
        return "livecontainer://livecontainer-launch?bundle-name=\(enc)"
    }

    // Один .mobileconfig со всеми WebClip-иконками библиотеки.
    static func webClipProfile(items: [LibraryItem]) throws -> Data {
        let clips: [[String: Any]] = items.map { item in
            var clip: [String: Any] = [
                "PayloadType": "com.apple.webClip.managed",
                "PayloadVersion": 1,
                "PayloadIdentifier": "com.gasan.nextstore.webclip.\(stableID(item))",
                "PayloadUUID": deterministicUUID("webclip-\(stableID(item))"),
                "PayloadDisplayName": item.displayName,
                "Label": item.displayName,
                "URL": launchURL(item),
                "IsRemovable": true,
                "FullScreen": false,
                "Precomposed": true,
                "IgnoreManifestScope": true
            ]
            if let icon = item.iconData, !icon.isEmpty { clip["Icon"] = icon }
            return clip
        }
        let profile: [String: Any] = [
            "PayloadType": "Configuration",
            "PayloadVersion": 1,
            "PayloadIdentifier": "com.gasan.nextstore.shortcuts",
            "PayloadUUID": deterministicUUID("nextstore-shortcuts-\(items.map(stableID).joined(separator: ","))"),
            "PayloadDisplayName": "NextStore AI — ярлыки приложений",
            "PayloadDescription": "Все ярлыки гостевых приложений одним профилем. Удаление профиля убирает все иконки сразу.",
            "PayloadOrganization": "NextStore AI",
            "PayloadRemovalDisallowed": false,
            "PayloadContent": clips
        ]
        return try PropertyListSerialization.data(fromPropertyList: profile, format: .xml, options: 0)
    }

    // Готовый .shortcut: действие Open URL на launch-адрес гостя.
    static func shortcutFile(item: LibraryItem) throws -> Data {
        let workflow: [String: Any] = [
            "WFWorkflowMinimumClientVersion": 900,
            "WFWorkflowMinimumClientVersionString": "900",
            "WFWorkflowIcon": [
                "WFWorkflowIconStartColor": 463140863,
                "WFWorkflowIconGlyphNumber": 59511
            ],
            "WFWorkflowImportQuestions": [Any](),
            "WFWorkflowTypes": ["NCWidget", "WatchKit"],
            "WFWorkflowInputContentItemClasses": [String](),
            "WFWorkflowHasOutputFallback": false,
            "WFWorkflowActions": [[
                "WFWorkflowActionIdentifier": "is.workflow.actions.openurl",
                "WFWorkflowActionParameters": ["WFInput": launchURL(item)]
            ]]
        ]
        return try PropertyListSerialization.data(fromPropertyList: workflow, format: .binary, options: 0)
    }

    static func stableID(_ item: LibraryItem) -> String {
        let base = item.bundleID == "—" ? item.displayName : item.bundleID
        return base.lowercased().unicodeScalars.map {
            CharacterSet.alphanumerics.contains($0) ? String($0) : "-"
        }.joined()
    }

    // Стабильный UUID из строки: повторная генерация того же пакета
    // не плодит дубли профилей, iOS видит тот же PayloadUUID.
    static func deterministicUUID(_ seed: String) -> String {
        var h1: UInt64 = 1469598103934665603
        var h2: UInt64 = 1099511628211
        for b in seed.utf8 {
            h1 = (h1 ^ UInt64(b)) &* 1099511628211
            h2 = (h2 &* 31) ^ UInt64(b)
        }
        let hex = String(format: "%016llx%016llx", h1, h2)
        let c = Array(hex)
        func part(_ r: Range<Int>) -> String { String(c[r]) }
        return "\(part(0..<8))-\(part(8..<12))-4\(part(13..<16))-a\(part(17..<20))-\(part(20..<32))".uppercased()
    }
}
