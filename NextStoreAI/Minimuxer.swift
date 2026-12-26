import Foundation
import Network
import Security

// Минимальный клиент lockdown-протокола iOS поверх LocalDevVPN.
// Код написан для NextStore по публичному описанию протокола
// (libimobiledevice-документация формата); upstream-код minimuxer/
// SideStore не копировался.
//
// Протокол в одном абзаце: LocalDevVPN поднимает туннель, lockdown
// слушает 10.7.0.1:62078. Каждое сообщение — 4 байта длины payload
// в big-endian, затем XML plist-словарь. Команды этого цикла:
// QueryType, GetValue (ProductVersion, UniqueDeviceID), StartSession
// (HostID + SystemBUID из pairing-файла).
//
// ЧЕСТНАЯ СТЕНА этого цикла: на реальном устройстве StartSession
// отвечает EnableServiceSSL=true. Дальше весь разговор (StartService
// com.apple.mobile.installation_proxy, Browse/Install) обязан идти
// внутри TLS, где клиентский сертификат — HostCertificate +
// HostPrivateKey из pairing, а доверие строится на RootCertificate /
// DeviceCertificate из того же файла. В этом файле TLS не поднят:
// probe() детектит EnableServiceSSL и возвращает точную стену текстом.
// Установка не имитируется: installCommand/browseCommand — только
// билдеры plist-команд installation_proxy для следующего цикла,
// сами они ничего не отправляют.
//
// Pairing читается напрямую из Keychain тем же service/account, что
// пишет PairingStore (Pairing.swift данные наружу не отдаёт, а чужие
// файлы этот цикл не трогает). Значения HostID/SystemBUID/UDID в
// статусы и логи не попадают.

enum Minimuxer {
    static let host = "10.7.0.1"
    static let port: UInt16 = 62078
    private static let label = "NextStoreAI"
    /// Потолок одного lockdown-сообщения: plist-ответы маленькие,
    /// всё больше — битый фрейминг или не lockdown на том конце.
    private static let maxMessageLength = 16 * 1024 * 1024

    // MARK: - Публичный API

    /// Полная проверка цепочки до стены TLS:
    /// pairing в Keychain -> TCP до lockdown -> QueryType ->
    /// GetValue ProductVersion/UniqueDeviceID -> StartSession.
    /// Возвращает человеческий многострочный статус (plain, для UI).
    /// Ничего не устанавливает и не меняет на устройстве.
    static func probe(timeout: TimeInterval = 6) async -> String {
        guard let pairing = loadPairing() else {
            return "❌ Pairing не найден в Keychain или не читается как plist. "
                + "Импортируй pairing-файл (один раз по кабелю), без него lockdown сессию не начнёт."
        }
        var missing: [String] = []
        if pairing.hostID == nil { missing.append("HostID") }
        if pairing.systemBUID == nil { missing.append("SystemBUID") }
        guard missing.isEmpty, let hostID = pairing.hostID, let systemBUID = pairing.systemBUID else {
            return "❌ В pairing нет \(missing.joined(separator: ", ")) — StartSession невозможен. "
                + "Переимпортируй pairing-файл от этого устройства."
        }

        var lines: [String] = [
            "✅ Pairing в Keychain: HostID/SystemBUID есть"
                + (pairing.hasHostCertificate && pairing.hasHostPrivateKey
                    ? ", HostCertificate/HostPrivateKey для будущего TLS есть"
                    : ", ⚠️ HostCertificate/HostPrivateKey не хватает для будущего TLS"),
        ]
        let connection = LockdownConnection()
        defer { connection.cancel() }
        do {
            try await connection.connect(timeout: timeout)
        } catch {
            lines.append("❌ Lockdown \(host):\(port) не отвечает: \(error.localizedDescription). "
                + "Включи LocalDevVPN и повтори.")
            return lines.joined(separator: "\n")
        }
        lines.append("✅ LocalDevVPN: TCP до lockdown \(host):\(port) открыт")

        // QueryType — проверка, что на том конце именно lockdown.
        do {
            let response = try await exchange(connection, queryTypeCommand(), timeout: timeout)
            if let type = response["Type"] as? String {
                lines.append("✅ QueryType: \(type)")
            } else if let error = response["Error"] as? String {
                lines.append("⚠️ QueryType вернул Error: \(error)")
            } else {
                lines.append("⚠️ QueryType: ответ без Type/Error, ключи: \(response.keys.sorted().joined(separator: ", "))")
            }
        } catch {
            lines.append("❌ QueryType не прошёл: \(error.localizedDescription)")
            return lines.joined(separator: "\n")
        }

        // GetValue до сессии: ProductVersion/UniqueDeviceID lockdown
        // отдаёт и без StartSession. Ошибка здесь не фатальна — идём
        // дальше к сессии и честно показываем, что не получили.
        for key in ["ProductVersion", "UniqueDeviceID"] {
            do {
                let response = try await exchange(connection, getValueCommand(key: key), timeout: timeout)
                if let error = response["Error"] as? String {
                    lines.append("⚠️ GetValue \(key): Error \(error)")
                } else if key == "ProductVersion", let value = response["Value"] as? String {
                    lines.append("✅ ProductVersion: iOS \(value)")
                } else if response["Value"] != nil {
                    // UDID целиком в статус не печатаем.
                    lines.append("✅ \(key) получен")
                } else {
                    lines.append("⚠️ GetValue \(key): ответ без Value/Error")
                }
            } catch {
                lines.append("⚠️ GetValue \(key) не прошёл: \(error.localizedDescription)")
            }
        }

        // StartSession — точка, где упираемся в стену TLS.
        do {
            let response = try await exchange(
                connection,
                startSessionCommand(hostID: hostID, systemBUID: systemBUID),
                timeout: timeout)
            if let error = response["Error"] as? String {
                lines.append("❌ StartSession: Error \(error).\(sessionErrorHint(error))")
                return lines.joined(separator: "\n")
            }
            let hasSessionID = response["SessionID"] != nil
            let enableSSL = boolValue(response["EnableServiceSSL"])
            lines.append("✅ StartSession: SessionID \(hasSessionID ? "получен" : "не пришёл"), "
                + "EnableServiceSSL=\(enableSSL.map { $0 ? "true" : "false" } ?? "нет поля")")
            if enableSSL == true {
                lines.append("⛔ СТЕНА TLS: lockdown требует EnableServiceSSL. Следующий шаг — "
                    + "TLS с клиентским сертификатом из pairing (HostCertificate + HostPrivateKey, "
                    + "доверие RootCertificate/DeviceCertificate) поверх этого же соединения, "
                    + "и только потом StartService com.apple.mobile.installation_proxy. "
                    + "В этом цикле TLS не поднят, установка НЕ выполнялась и не имитируется.")
            } else {
                lines.append("ℹ️ Сессия без SSL. Следующий шаг — StartService "
                    + "com.apple.mobile.installation_proxy и команды Browse/Install; "
                    + "в этом цикле установка не выполнялась.")
            }
        } catch {
            lines.append("❌ StartSession не прошёл: \(error.localizedDescription)")
        }
        return lines.joined(separator: "\n")
    }

    /// Фрейминг lockdown: 4 байта длины (big-endian) + XML plist.
    /// Проверка в уме: frame(["Request": "QueryType"]) начинается с
    /// длины XML-части, parseFrame(frame(x)) == x.
    static func frame(_ dict: [String: Any]) throws -> Data {
        let plist = try PropertyListSerialization.data(
            fromPropertyList: dict, format: .xml, options: 0)
        var out = Data()
        let length = UInt32(plist.count)
        out.append(UInt8((length >> 24) & 0xFF))
        out.append(UInt8((length >> 16) & 0xFF))
        out.append(UInt8((length >> 8) & 0xFF))
        out.append(UInt8(length & 0xFF))
        out.append(plist)
        return out
    }

    /// Обратная операция к frame, для тестов и разбора ответов.
    /// Требует, чтобы длина в заголовке точно совпадала с payload.
    static func parseFrame(_ data: Data) throws -> [String: Any] {
        guard data.count >= 4 else { throw MinimuxerError.malformed("фрейм короче заголовка") }
        let length = data.prefix(4).reduce(0) { ($0 << 8) | Int($1) }
        guard length == data.count - 4 else {
            throw MinimuxerError.malformed("длина в заголовке \(length), payload \(data.count - 4)")
        }
        return try parsePlistDict(data.dropFirst(4))
    }

    /// Команда installation_proxy Install (только билдер, не отправляет).
    /// - Parameter ipaPath: путь IPA НА УСТРОЙСТВЕ после staging через
    ///   AFC (обычно /PublicStaging/<имя>.ipa), не путь в песочнице.
    /// - Parameter bundleId: CFBundleIdentifier устанавливаемого приложения.
    /// Проверка в уме: ключи ровно Command/PackagePath/ClientOptions,
    /// ClientOptions.PackageType == "Developer" (подпись dev-сертификатом).
    static func installCommand(ipaPath: String, bundleId: String) -> [String: Any] {
        [
            "Command": "Install",
            "PackagePath": ipaPath,
            "ClientOptions": [
                "PackageType": "Developer",
                "CFBundleIdentifier": bundleId,
            ],
        ]
    }

    /// Команда installation_proxy Browse (только билдер, не отправляет).
    /// applicationType: "User" — пользовательские, "Any" — все.
    static func browseCommand(applicationType: String = "User") -> [String: Any] {
        [
            "Command": "Browse",
            "ClientOptions": [
                "ApplicationType": applicationType,
                "ReturnAttributes": [
                    "CFBundleIdentifier",
                    "CFBundleDisplayName",
                    "CFBundleShortVersionString",
                    "CFBundleVersion",
                ],
            ],
        ]
    }

    /// Команда StartService для lockdown (только билдер).
    /// Отправлять её можно только внутри TLS-сессии после StartSession
    /// с EnableServiceSSL=true — см. стену в probe().
    static func startServiceCommand(
        service: String = "com.apple.mobile.installation_proxy"
    ) -> [String: Any] {
        ["Request": "StartService", "Service": service, "Label": label]
    }

    // MARK: - Билдеры lockdown-команд (внутренние: HostID не для UI)

    static func queryTypeCommand() -> [String: Any] {
        ["Request": "QueryType", "Label": label]
    }

    static func getValueCommand(key: String) -> [String: Any] {
        ["Request": "GetValue", "Key": key, "Label": label]
    }

    static func startSessionCommand(hostID: String, systemBUID: String) -> [String: Any] {
        ["Request": "StartSession", "HostID": hostID, "SystemBUID": systemBUID, "Label": label]
    }

    // MARK: - Pairing из Keychain

    private struct PairingFields {
        var hostID: String?
        var systemBUID: String?
        var hasHostCertificate: Bool
        var hasHostPrivateKey: Bool
        var hasRootCertificate: Bool
    }

    /// Тот же service/account, что пишет PairingStore.save в Pairing.swift.
    private static func loadPairing() -> PairingFields? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.gasan.nextstore.pairing",
            kSecAttrAccount as String: "pairingfile",
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data,
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil),
              let dict = plist as? [String: Any] else { return nil }
        func hasData(_ key: String) -> Bool {
            if let data = dict[key] as? Data { return !data.isEmpty }
            return dict[key] != nil
        }
        return PairingFields(
            hostID: dict["HostID"] as? String,
            systemBUID: dict["SystemBUID"] as? String,
            hasHostCertificate: hasData("HostCertificate"),
            hasHostPrivateKey: hasData("HostPrivateKey"),
            hasRootCertificate: hasData("RootCertificate"))
    }

    // MARK: - Обмен сообщениями

    private static func exchange(
        _ connection: LockdownConnection, _ command: [String: Any], timeout: TimeInterval
    ) async throws -> [String: Any] {
        try await connection.send(frame(command), timeout: timeout)
        let header = try await connection.receiveExact(4, timeout: timeout)
        let length = header.reduce(0) { ($0 << 8) | Int($1) }
        guard length > 0, length <= maxMessageLength else {
            throw MinimuxerError.malformed("длина ответа \(length) вне разумных границ")
        }
        let body = try await connection.receiveExact(length, timeout: timeout)
        return try parsePlistDict(body)
    }

    private static func parsePlistDict(_ data: Data) throws -> [String: Any] {
        guard let plist = try? PropertyListSerialization.propertyList(from: data, format: nil),
              let dict = plist as? [String: Any] else {
            throw MinimuxerError.malformed("ответ не plist-словарь")
        }
        return dict
    }

    private static func boolValue(_ value: Any?) -> Bool? {
        if let number = value as? NSNumber { return number.boolValue }
        return value as? Bool
    }

    private static func sessionErrorHint(_ error: String) -> String {
        switch error {
        case "InvalidHostID":
            return " Pairing, похоже, не от этого устройства — переимпортируй pairing-файл."
        case "PairingDialogResponsePending":
            return " Подтверди доверие на устройстве и повтори."
        case "PasswordProtected":
            return " Устройство заблокировано паролем — разблокируй и повтори."
        default:
            return ""
        }
    }
}

enum MinimuxerError: LocalizedError {
    case timeout(String)
    case closed
    case malformed(String)
    case network(String)

    var errorDescription: String? {
        switch self {
        case .timeout(let what): return "таймаут: \(what)"
        case .closed: return "соединение закрыто раньше времени"
        case .malformed(let what): return "битый ответ lockdown: \(what)"
        case .network(let what): return what
        }
    }
}

/// Одно TCP-соединение к lockdown с точными чтениями по фреймингу.
/// Все колбэки NWConnection и таймауты живут на одной serial-очереди,
/// поэтому состояние ниже не требует локов. Операции строго
/// последовательные: probe ждёт каждую перед следующей.
private final class LockdownConnection {
    private let connection: NWConnection
    private let queue = DispatchQueue(label: "com.gasan.nextstore.lockdown")

    private var connectContinuation: CheckedContinuation<Void, Error>?
    private var sendContinuation: CheckedContinuation<Void, Error>?
    private var receiveContinuation: CheckedContinuation<Data, Error>?
    private var receiveBuffer = Data()
    private var receiveTarget = 0
    private var timeoutWork: DispatchWorkItem?

    init() {
        // 62078 — валидный порт, rawValue не nil.
        connection = NWConnection(
            host: NWEndpoint.Host(Minimuxer.host),
            port: NWEndpoint.Port(rawValue: Minimuxer.port)!,
            using: .tcp)
    }

    deinit { connection.cancel() }

    func cancel() { connection.cancel() }

    func connect(timeout: TimeInterval) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            queue.async {
                self.connectContinuation = continuation
                self.connection.stateUpdateHandler = { [weak self] state in
                    guard let self else { return }
                    switch state {
                    case .ready:
                        self.finishConnect(.success(()))
                    case .failed(let error):
                        self.finishConnect(.failure(MinimuxerError.network(error.localizedDescription)))
                    case .cancelled:
                        self.finishConnect(.failure(MinimuxerError.closed))
                    default:
                        break // .waiting/.preparing — ждём ready или таймаут
                    }
                }
                self.connection.start(queue: self.queue)
                self.scheduleTimeout(timeout) { [weak self] in
                    self?.connection.cancel()
                    self?.finishConnect(.failure(MinimuxerError.timeout("подключение к lockdown")))
                }
            }
        }
    }

    func send(_ data: Data, timeout: TimeInterval) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            queue.async {
                self.sendContinuation = continuation
                self.connection.send(content: data, completion: .contentProcessed { [weak self] error in
                    guard let self else { return }
                    if let error {
                        self.finishSend(.failure(MinimuxerError.network(error.localizedDescription)))
                    } else {
                        self.finishSend(.success(()))
                    }
                })
                self.scheduleTimeout(timeout) { [weak self] in
                    self?.connection.cancel()
                    self?.finishSend(.failure(MinimuxerError.timeout("отправка команды lockdown")))
                }
            }
        }
    }

    /// Читает ровно count байт: NWConnection может отдавать кусками,
    /// а maximumLength=остаток гарантирует, что не съедим начало
    /// следующего фрейма.
    func receiveExact(_ count: Int, timeout: TimeInterval) async throws -> Data {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
            queue.async {
                self.receiveContinuation = continuation
                self.receiveBuffer = Data()
                self.receiveTarget = count
                self.scheduleTimeout(timeout) { [weak self] in
                    self?.connection.cancel()
                    self?.finishReceive(.failure(MinimuxerError.timeout("ответ lockdown")))
                }
                self.receiveStep()
            }
        }
    }

    // MARK: Внутреннее (только очередь queue)

    private func scheduleTimeout(_ timeout: TimeInterval, action: @escaping () -> Void) {
        timeoutWork?.cancel()
        let work = DispatchWorkItem(block: action)
        timeoutWork = work
        queue.asyncAfter(deadline: .now() + timeout, execute: work)
    }

    private func finishConnect(_ result: Result<Void, Error>) {
        guard let continuation = connectContinuation else { return }
        connectContinuation = nil
        timeoutWork?.cancel()
        connection.stateUpdateHandler = nil
        continuation.resume(with: result)
    }

    private func finishSend(_ result: Result<Void, Error>) {
        guard let continuation = sendContinuation else { return }
        sendContinuation = nil
        timeoutWork?.cancel()
        continuation.resume(with: result)
    }

    private func finishReceive(_ result: Result<Data, Error>) {
        guard let continuation = receiveContinuation else { return }
        receiveContinuation = nil
        timeoutWork?.cancel()
        continuation.resume(with: result)
    }

    private func receiveStep() {
        guard receiveContinuation != nil else { return }
        let remaining = receiveTarget - receiveBuffer.count
        guard remaining > 0 else {
            finishReceive(.success(receiveBuffer))
            return
        }
        connection.receive(minimumIncompleteLength: 1, maximumLength: remaining) {
            [weak self] data, _, isComplete, error in
            guard let self, self.receiveContinuation != nil else { return }
            if let error {
                self.finishReceive(.failure(MinimuxerError.network(error.localizedDescription)))
                return
            }
            if let data, !data.isEmpty {
                self.receiveBuffer.append(data)
            }
            if self.receiveBuffer.count >= self.receiveTarget {
                self.finishReceive(.success(self.receiveBuffer))
            } else if isComplete {
                self.finishReceive(.failure(MinimuxerError.closed))
            } else {
                self.receiveStep()
            }
        }
    }
}
