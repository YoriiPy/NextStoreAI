import Foundation
import Security

enum CertStore {
    private static let service = "com.gasan.nextstore.cert"
    private static let account = "p12"

    static func hasCert() -> Bool {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service, kSecAttrAccount as String: account,
            kSecReturnData as String: false]
        return SecItemCopyMatching(q as CFDictionary, nil) == errSecSuccess
    }

    // Validate password locally with Security.framework, then keep the .p12
    // only in Keychain (ThisDeviceOnly). Never sent anywhere.
    static func importP12(data: Data, password: String) throws {
        let opts: [String: Any] = [kSecImportExportPassphrase as String: password]
        var items: CFArray?
        let status = SecPKCS12Import(data as CFData, opts as CFDictionary, &items)
        guard status == errSecSuccess else {
            throw NSError(domain: "Cert", code: Int(status),
                userInfo: [NSLocalizedDescriptionKey: "Неверный пароль или битый .p12 (код \(status))"])
        }
        let base: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service, kSecAttrAccount as String: account]
        SecItemDelete(base as CFDictionary)
        var add = base
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let addStatus = SecItemAdd(add as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw NSError(domain: "Cert", code: Int(addStatus),
                userInfo: [NSLocalizedDescriptionKey: "Keychain отказал (код \(addStatus))"])
        }
    }

    static func delete() {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service, kSecAttrAccount as String: account]
        SecItemDelete(q as CFDictionary)
    }
}

struct SourceApp: Identifiable, Decodable {
    var name: String
    var bundleIdentifier: String?
    var developerName: String?
    var localizedDescription: String?
    var iconURL: String?
    var versions: [SourceVersion]?
    var version: String?
    var downloadURL: String?
    var id: String { (bundleIdentifier ?? name) + (latest?.version ?? version ?? "") }
    var latest: SourceVersion? { versions?.first }
    var url: String? { latest?.downloadURL ?? downloadURL }
    var ver: String { latest?.version ?? version ?? "—" }
}
struct SourceVersion: Decodable {
    var version: String
    var date: String?
    var downloadURL: String
    var size: Int64?
    var minOSVersion: String?
}
struct SourceFile: Decodable {
    var name: String?
    var identifier: String?
    var apps: [SourceApp]
}

enum Sources {
    static func fetch(_ urlString: String) async throws -> SourceFile {
        guard let url = URL(string: urlString), url.scheme == "https" else {
            throw NSError(domain: "Source", code: 1, userInfo: [NSLocalizedDescriptionKey: "Нужна https-ссылка на source.json"])
        }
        var req = URLRequest(url: url); req.timeoutInterval = 15
        let (data, resp) = try await URLSession.shared.data(for: req)
        guard (resp as? HTTPURLResponse)?.statusCode == 200 else {
            throw NSError(domain: "Source", code: 2, userInfo: [NSLocalizedDescriptionKey: "Источник не ответил 200"])
        }
        return try JSONDecoder().decode(SourceFile.self, from: data)
    }
}
