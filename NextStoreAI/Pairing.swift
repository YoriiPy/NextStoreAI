import Foundation
import Network
import Security

// Готовность к подписи Apple ID по модели SideStore.
// Полный стек: AltSign (GrandSlam SRP-6a + developer services) +
// anisette v3 provisioning + minimuxer + LocalDevVPN + pairing-файл.
// Компоненты AGPL-3.0, см. NOTICE.md. Здесь честная проверка условий:
// pairing-файл импортирован и валиден, LocalDevVPN отвечает,
// anisette-сервер живой. Саму подпись не имитируем.
enum PairingStore {
    private static let service = "com.gasan.nextstore.pairing"
    private static let account = "pairingfile"

    struct Info {
        var keys: [String]
        var hasHostCertificate: Bool
        var hasSystemBUID: Bool
        var valid: Bool { hasHostCertificate && hasSystemBUID }
    }

    static func inspect(_ data: Data) -> Info? {
        guard let plist = try? PropertyListSerialization.propertyList(from: data, format: nil),
              let dict = plist as? [String: Any] else { return nil }
        return Info(keys: dict.keys.sorted(),
                    hasHostCertificate: dict["HostCertificate"] != nil,
                    hasSystemBUID: dict["SystemBUID"] != nil)
    }

    static func save(_ data: Data) throws {
        let base: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service, kSecAttrAccount as String: account]
        SecItemDelete(base as CFDictionary)
        var add = base
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw NSError(domain: "Pairing", code: Int(status),
                userInfo: [NSLocalizedDescriptionKey: "Keychain отказал (код \(status))"])
        }
    }

    static func hasPairing() -> Bool {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service, kSecAttrAccount as String: account,
            kSecReturnData as String: false]
        return SecItemCopyMatching(q as CFDictionary, nil) == errSecSuccess
    }

    static func delete() {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service, kSecAttrAccount as String: account]
        SecItemDelete(q as CFDictionary)
    }
}

enum LocalDevVPNCheck {
    // LocalDevVPN поднимает loopback-туннель, lockdown слушает 10.7.0.1:62078.
    static func probe(timeout: TimeInterval = 3) async -> Bool {
        await withCheckedContinuation { cont in
            let conn = NWConnection(host: "10.7.0.1", port: 62078, using: .tcp)
            let lock = NSLock()
            var done = false
            func finish(_ ok: Bool) {
                lock.lock(); defer { lock.unlock() }
                guard !done else { return }
                done = true
                conn.cancel()
                cont.resume(returning: ok)
            }
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready: finish(true)
                case .failed, .cancelled: finish(false)
                default: break
                }
            }
            conn.start(queue: .global(qos: .utility))
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout) { finish(false) }
        }
    }
}
