import Foundation
import Security

// Клиент Apple Developer Services по публичному протоколу QH65B2
// (тот же plist-протокол, которым пользуется Xcode). Код написан для
// NextStore по описанию протокола; upstream-код SideStore/AltSign не
// копировался.
//
// Поток подписи, в котором живёт этот файл:
//   1. GrandSlam-вход (другой цикл) даёт dsid + idmsToken.
//   2. DeveloperServices(dsid:idmsToken:anisetteHeaders:) — этот клиент.
//   3. listTeams() -> выбрать команду (у бесплатного Apple ID одна,
//      type "Individual", статус active).
//   4. generateCSR() -> submitDevelopmentCSR(teamId:csrPEM:)
//      -> сертификат разработки; приватный ключ из CSRBundle сохранить
//      в Keychain, он нужен для подписи и никуда не отправляется.
//   5. listDevices / addDevice(teamId:name:udid:) — зарегистрировать
//      это устройство (UDID берётся из pairing/lockdown).
//   6. addAppId(teamId:name:bundleId:) — App ID под bundle id приложения
//      (у бесплатной команды лимит 10 App ID, живут 7 дней).
//   7. downloadTeamProvisioningProfile(teamId:appIdId:) -> Data
//      (.mobileprovision, CMS-подписанный plist) для встраивания в IPA.
//
// Честные ограничения:
//   - QH65B2 обычно требует anisette-заголовки (X-Apple-I-MD и т.п.)
//     в дополнение к identity token. Они сюда не зашиты: вызывающий код
//     передаёт их в anisetteHeaders из anisette-цикла. Без них Apple
//     может ответить ошибкой авторизации — она честно пробросится.
//   - Токены не логируются и не сохраняются этим файлом.
//   - Ответы Apple парсятся терпимо (ключи местами плавают между
//     версиями Xcode), но результат не выдумывается: нет ожидаемого
//     поля — бросается DeveloperServicesError.malformedResponse.

// MARK: - Модели ответов

/// Команда разработчика из listTeams.
struct DeveloperTeam: Equatable {
    var teamId: String
    var name: String
    /// "Individual" у бесплатного Apple ID, "Company"/"Organization" у платного.
    var type: String?
    var status: String?
}

/// App ID из listAppIds / addAppId.
struct DeveloperAppId: Equatable {
    /// Внутренний id записи (нужен для provisioning profile), не bundle id.
    var appIdId: String
    /// Bundle identifier, например "com.gasan.nextstore.ABC123".
    var bundleId: String
    var name: String
    /// Team prefix (обычно равен teamId у бесплатной команды).
    var prefix: String?
}

/// Устройство из listDevices / addDevice.
struct DeveloperDevice: Equatable {
    var deviceId: String
    var name: String
    /// UDID устройства.
    var udid: String
    var platform: String?
    var status: String?
}

/// Результат submitDevelopmentCSR.
struct DevelopmentCertificate: Equatable {
    var certificateId: String?
    var serialNumber: String?
    /// DER сертификата (X.509), если Apple вернул его в ответе.
    /// Собирается в identity вместе с приватным ключом из CSRBundle.
    var certContent: Data?
    var name: String?
    var status: String?
}

/// Сгенерированный CSR вместе с парой ключей.
/// privateKey — секрет: хранить только в Keychain, не логировать,
/// не отправлять на сервер (на сервер уходит только csrPEM).
struct CSRBundle {
    var csrPEM: String
    var privateKey: SecKey
    var publicKey: SecKey

    /// Внешнее представление приватного ключа (PKCS#1 DER для RSA),
    /// чтобы вызывающий код мог положить его в Keychain.
    func privateKeyExternalRepresentation() throws -> Data {
        var error: Unmanaged<CFError>?
        guard let data = SecKeyCopyExternalRepresentation(privateKey, &error) as Data? else {
            throw DeveloperServicesError.keychainOrCrypto(
                cfErrorDescription(error, fallback: "SecKeyCopyExternalRepresentation отказал"))
        }
        return data
    }
}

enum DeveloperServicesError: LocalizedError {
    /// Apple вернул resultCode != 0. Тексты — resultString/userString как есть.
    case apple(resultCode: Int, resultString: String?, userString: String?)
    case http(statusCode: Int)
    case malformedResponse(String)
    case keychainOrCrypto(String)

    var errorDescription: String? {
        switch self {
        case .apple(let code, let result, let user):
            let text = [user, result].compactMap { $0 }.first { !$0.isEmpty }
            return "Apple Developer Services: \(text ?? "ошибка без описания") (resultCode \(code))"
        case .http(let status):
            return "Apple Developer Services: HTTP \(status)"
        case .malformedResponse(let what):
            return "Apple Developer Services: неожиданный ответ (\(what))"
        case .keychainOrCrypto(let what):
            return "Криптография CSR: \(what)"
        }
    }
}

// MARK: - Клиент QH65B2

final class DeveloperServices {
    /// Публичный clientId Xcode в протоколе QH65B2.
    static let clientId = "XABBG36SBA"
    static let xcodeVersion = "15.0 (15A240d)"
    private static let baseURL = "https://developerservices2.apple.com/services/QH65B2"

    private let dsid: String
    private let idmsToken: String
    private let anisetteHeaders: [String: String]
    private let session: URLSession

    /// - Parameters:
    ///   - dsid: DSID аккаунта из GrandSlam-входа (число строкой).
    ///   - idmsToken: idms token из того же входа. Секрет.
    ///   - anisetteHeaders: заголовки anisette (X-Apple-I-MD,
    ///     X-Apple-I-MD-M, X-Apple-I-MD-RINFO, X-Mme-Device-Id и т.п.),
    ///     если anisette-цикл их уже добыл. Могут быть пустыми — тогда
    ///     запрос уйдёт только с identity token и Apple сам решит.
    init(dsid: String, idmsToken: String,
         anisetteHeaders: [String: String] = [:],
         session: URLSession = .shared) {
        self.dsid = dsid
        self.idmsToken = idmsToken
        self.anisetteHeaders = anisetteHeaders
        self.session = session
    }

    // MARK: Публичные методы

    func listTeams() async throws -> [DeveloperTeam] {
        let response = try await perform(action: "listTeams", extra: [:])
        guard let raw = response["teams"] as? [[String: Any]] else {
            throw DeveloperServicesError.malformedResponse("нет массива teams")
        }
        return raw.compactMap { dict in
            guard let teamId = Self.string(dict["teamId"]) else { return nil }
            return DeveloperTeam(teamId: teamId,
                                 name: Self.string(dict["name"]) ?? "",
                                 type: Self.string(dict["type"]),
                                 status: Self.string(dict["status"]))
        }
    }

    func listAppIds(teamId: String) async throws -> [DeveloperAppId] {
        let response = try await perform(action: "listAppIds", extra: ["teamId": teamId])
        guard let raw = response["appIds"] as? [[String: Any]] else {
            throw DeveloperServicesError.malformedResponse("нет массива appIds")
        }
        return raw.compactMap(Self.parseAppId)
    }

    /// Регистрирует App ID. bundleId — полный, уже с суффиксом команды,
    /// если вызывающий код его добавляет (как делает AltStore).
    @discardableResult
    func addAppId(teamId: String, name: String, bundleId: String) async throws -> DeveloperAppId {
        let response = try await perform(action: "addAppId", extra: [
            "teamId": teamId,
            "name": name,
            "identifier": bundleId,
        ])
        guard let dict = response["appId"] as? [String: Any],
              let appId = Self.parseAppId(dict) else {
            throw DeveloperServicesError.malformedResponse("нет appId в ответе addAppId")
        }
        return appId
    }

    /// Скачивает provisioning profile для App ID.
    /// - Returns: сырой .mobileprovision (CMS), как вернул Apple.
    func downloadTeamProvisioningProfile(teamId: String, appIdId: String) async throws -> Data {
        let response = try await perform(action: "downloadTeamProvisioningProfile", extra: [
            "teamId": teamId,
            "appIdId": appIdId,
        ])
        guard let profile = response["provisioningProfile"] as? [String: Any] else {
            throw DeveloperServicesError.malformedResponse("нет provisioningProfile в ответе")
        }
        if let data = profile["encodedProfile"] as? Data, !data.isEmpty {
            return data
        }
        if let base64 = profile["encodedProfile"] as? String,
           let data = Data(base64Encoded: base64), !data.isEmpty {
            return data
        }
        throw DeveloperServicesError.malformedResponse("provisioningProfile без encodedProfile")
    }

    func listDevices(teamId: String) async throws -> [DeveloperDevice] {
        let response = try await perform(action: "listDevices", extra: ["teamId": teamId])
        guard let raw = response["devices"] as? [[String: Any]] else {
            throw DeveloperServicesError.malformedResponse("нет массива devices")
        }
        return raw.compactMap(Self.parseDevice)
    }

    @discardableResult
    func addDevice(teamId: String, name: String, udid: String) async throws -> DeveloperDevice {
        let response = try await perform(action: "addDevice", extra: [
            "teamId": teamId,
            "name": name,
            "deviceNumber": udid,
        ])
        guard let dict = response["device"] as? [String: Any],
              let device = Self.parseDevice(dict) else {
            throw DeveloperServicesError.malformedResponse("нет device в ответе addDevice")
        }
        return device
    }

    /// Отправляет CSR (PEM из generateCSR) и получает сертификат разработки.
    /// machineId/machineName Apple показывает в списке сертификатов;
    /// значения нейтральные и не идентифицируют устройство.
    @discardableResult
    func submitDevelopmentCSR(teamId: String, csrPEM: String) async throws -> DevelopmentCertificate {
        let response = try await perform(action: "submitDevelopmentCSR", extra: [
            "teamId": teamId,
            "csrContent": csrPEM,
            "machineId": UUID().uuidString,
            "machineName": "NextStore",
        ])
        guard let dict = response["certRequest"] as? [String: Any] else {
            throw DeveloperServicesError.malformedResponse("нет certRequest в ответе submitDevelopmentCSR")
        }
        var certContent = dict["certContent"] as? Data
        if certContent == nil, let base64 = dict["certContent"] as? String {
            certContent = Data(base64Encoded: base64)
        }
        return DevelopmentCertificate(
            certificateId: Self.string(dict["certificateId"]),
            serialNumber: Self.string(dict["serialNumber"]),
            certContent: certContent,
            name: Self.string(dict["name"]),
            status: Self.string(dict["status"]))
    }

    // MARK: Транспорт

    /// Один QH65B2-вызов: POST {base}/{action}.action?clientId=...,
    /// тело — XML plist, ответ — plist-словарь.
    /// Бросает .apple при resultCode != 0, .http при не-200.
    private func perform(action: String, extra: [String: Any]) async throws -> [String: Any] {
        guard let url = URL(string: "\(Self.baseURL)/\(action).action?clientId=\(Self.clientId)") else {
            throw DeveloperServicesError.malformedResponse("плохой URL действия \(action)")
        }
        var body: [String: Any] = [
            "clientId": Self.clientId,
            "protocolVersion": "QH65B2",
            "requestId": UUID().uuidString.uppercased(),
            "userLocale": ["en_US"],
        ]
        for (key, value) in extra { body[key] = value }

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.timeoutInterval = 30
        request.httpBody = try PropertyListSerialization.data(
            fromPropertyList: body, format: .xml, options: 0)
        // base64("dsid:idmsToken") — формат X-Apple-Identity-Token у Xcode.
        let identity = Data("\(dsid):\(idmsToken)".utf8).base64EncodedString()
        request.setValue(identity, forHTTPHeaderField: "X-Apple-Identity-Token")
        request.setValue("com.apple.gs.xcode.auth", forHTTPHeaderField: "X-Apple-App-Info")
        request.setValue(Self.xcodeVersion, forHTTPHeaderField: "X-Xcode-Version")
        request.setValue("text/x-xml-plist", forHTTPHeaderField: "Content-Type")
        request.setValue("text/x-xml-plist", forHTTPHeaderField: "Accept")
        for (field, value) in anisetteHeaders {
            request.setValue(value, forHTTPHeaderField: field)
        }

        let (data, response) = try await session.data(for: request)
        if let http = response as? HTTPURLResponse, http.statusCode != 200 {
            throw DeveloperServicesError.http(statusCode: http.statusCode)
        }
        guard let plist = try? PropertyListSerialization.propertyList(from: data, format: nil),
              let dict = plist as? [String: Any] else {
            throw DeveloperServicesError.malformedResponse("ответ \(action) не plist-словарь")
        }
        let resultCode = Self.int(dict["resultCode"]) ?? 0
        guard resultCode == 0 else {
            throw DeveloperServicesError.apple(
                resultCode: resultCode,
                resultString: Self.string(dict["resultString"]),
                userString: Self.string(dict["userString"]))
        }
        return dict
    }

    // MARK: Парсинг полей (Apple местами отдаёт числа строками и наоборот)

    private static func string(_ value: Any?) -> String? {
        switch value {
        case let s as String: return s
        case let n as NSNumber: return n.stringValue
        default: return nil
        }
    }

    private static func int(_ value: Any?) -> Int? {
        switch value {
        case let n as NSNumber: return n.intValue
        case let s as String: return Int(s)
        default: return nil
        }
    }

    private static func parseAppId(_ dict: [String: Any]) -> DeveloperAppId? {
        guard let appIdId = string(dict["appIdId"]),
              let bundleId = string(dict["identifier"]) else { return nil }
        return DeveloperAppId(appIdId: appIdId,
                              bundleId: bundleId,
                              name: string(dict["name"]) ?? "",
                              prefix: string(dict["prefix"]))
    }

    private static func parseDevice(_ dict: [String: Any]) -> DeveloperDevice? {
        guard let deviceId = string(dict["deviceId"]),
              let udid = string(dict["deviceNumber"]) else { return nil }
        return DeveloperDevice(deviceId: deviceId,
                               name: string(dict["name"]) ?? "",
                               udid: udid,
                               platform: string(dict["devicePlatform"]),
                               status: string(dict["status"]))
    }
}

// MARK: - CSR (PKCS#10, RSA-2048, SHA256withRSA)

extension DeveloperServices {
    /// Генерирует RSA-2048 пару и собирает PKCS#10 CSR вручную в DER:
    ///   CertificationRequest ::= SEQUENCE {
    ///     certificationRequestInfo, signatureAlgorithm, signature }
    ///   certificationRequestInfo ::= SEQUENCE {
    ///     version 0, subject CN=<commonName>,
    ///     subjectPublicKeyInfo, attributes [0] IMPLICIT (пустой) }
    /// Подпись — RSASSA-PKCS1-v1_5 с SHA-256 через SecKeyCreateSignature.
    /// Возвращает PEM и ключи; приватный ключ на сервер не уходит.
    static func generateCSR(commonName: String = "NextStore") throws -> CSRBundle {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048,
            kSecPrivateKeyAttrs as String: [kSecAttrIsPermanent as String: false],
        ]
        var error: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw DeveloperServicesError.keychainOrCrypto(
                cfErrorDescription(error, fallback: "SecKeyCreateRandomKey отказал"))
        }
        guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
            throw DeveloperServicesError.keychainOrCrypto("нет публичного ключа у сгенерированной пары")
        }
        // Для RSA внешнее представление публичного ключа на iOS — это
        // PKCS#1 RSAPublicKey (SEQUENCE modulus, exponent), а не SPKI.
        // SPKI собираем сами: SEQUENCE { algId rsaEncryption, BIT STRING }.
        var exportError: Unmanaged<CFError>?
        guard let pkcs1 = SecKeyCopyExternalRepresentation(publicKey, &exportError) as Data? else {
            throw DeveloperServicesError.keychainOrCrypto(
                cfErrorDescription(exportError, fallback: "экспорт публичного ключа отказал"))
        }
        let spki = DER.sequence([
            DER.sequence([DER.oid([1, 2, 840, 113549, 1, 1, 1]), DER.null]),
            DER.bitString(pkcs1),
        ])
        // subject: Name ::= SEQUENCE OF RelativeDistinguishedName,
        // RDN ::= SET OF SEQUENCE { OID commonName (2.5.4.3), UTF8String }.
        let subject = DER.sequence([
            DER.set([DER.sequence([DER.oid([2, 5, 4, 3]), DER.utf8String(commonName)])]),
        ])
        let requestInfo = DER.sequence([
            DER.integer(0),
            subject,
            spki,
            DER.tlv(tag: 0xA0, content: Data()), // attributes [0] IMPLICIT, пустой
        ])
        // signatureAlgorithm: sha256WithRSAEncryption (1.2.840.113549.1.1.11).
        let signatureAlgorithm = DER.sequence([
            DER.oid([1, 2, 840, 113549, 1, 1, 11]), DER.null,
        ])
        var signError: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(
                privateKey, .rsaSignatureMessagePKCS1v15SHA256,
                requestInfo as CFData, &signError) as Data? else {
            throw DeveloperServicesError.keychainOrCrypto(
                cfErrorDescription(signError, fallback: "SecKeyCreateSignature отказал"))
        }
        let csrDER = DER.sequence([requestInfo, signatureAlgorithm, DER.bitString(signature)])
        return CSRBundle(csrPEM: Self.pem(label: "CERTIFICATE REQUEST", der: csrDER),
                         privateKey: privateKey,
                         publicKey: publicKey)
    }

    private static func pem(label: String, der: Data) -> String {
        let base64 = der.base64EncodedString()
        var lines: [String] = []
        var index = base64.startIndex
        while index < base64.endIndex {
            let next = base64.index(index, offsetBy: 64, limitedBy: base64.endIndex) ?? base64.endIndex
            lines.append(String(base64[index..<next]))
            index = next
        }
        return "-----BEGIN \(label)-----\n"
            + lines.joined(separator: "\n")
            + "\n-----END \(label)-----\n"
    }
}

/// Текст CFError из Security-вызовов без NSError-бриджинга наугад.
private func cfErrorDescription(_ error: Unmanaged<CFError>?, fallback: String) -> String {
    guard let error = error?.takeRetainedValue() else { return fallback }
    return CFErrorCopyDescription(error) as String
}

/// Минимальный DER-кодировщик ровно под CSR выше. Не универсальный ASN.1.
private enum DER {
    static let null = Data([0x05, 0x00])

    static func tlv(tag: UInt8, content: Data) -> Data {
        var out = Data([tag])
        out.append(length(content.count))
        out.append(content)
        return out
    }

    static func length(_ count: Int) -> Data {
        if count < 0x80 { return Data([UInt8(count)]) }
        var bytes: [UInt8] = []
        var value = count
        while value > 0 {
            bytes.insert(UInt8(value & 0xFF), at: 0)
            value >>= 8
        }
        return Data([UInt8(0x80 | bytes.count)] + bytes)
    }

    static func sequence(_ parts: [Data]) -> Data {
        tlv(tag: 0x30, content: parts.reduce(Data(), +))
    }

    static func set(_ parts: [Data]) -> Data {
        tlv(tag: 0x31, content: parts.reduce(Data(), +))
    }

    /// Только маленькие неотрицательные значения (версия CSR = 0).
    static func integer(_ value: Int) -> Data {
        precondition(value >= 0 && value < 128, "DER.integer здесь только для версии CSR")
        return tlv(tag: 0x02, content: Data([UInt8(value)]))
    }

    static func utf8String(_ string: String) -> Data {
        tlv(tag: 0x0C, content: Data(string.utf8))
    }

    /// BIT STRING с нулём неиспользованных бит (подпись и SPKI-ключ).
    static func bitString(_ data: Data) -> Data {
        var content = Data([0x00])
        content.append(data)
        return tlv(tag: 0x03, content: content)
    }

    static func oid(_ arcs: [Int]) -> Data {
        precondition(arcs.count >= 2 && arcs[0] >= 0 && arcs[0] <= 2 && arcs[1] >= 0 && arcs[1] < 40)
        var content = Data([UInt8(arcs[0] * 40 + arcs[1])])
        for arc in arcs.dropFirst(2) {
            precondition(arc >= 0)
            if arc == 0 {
                content.append(0)
                continue
            }
            var encoded: [UInt8] = []
            var value = arc
            while value > 0 {
                encoded.insert(UInt8(value & 0x7F), at: 0)
                value >>= 7
            }
            for i in 0..<(encoded.count - 1) { encoded[i] |= 0x80 }
            content.append(contentsOf: encoded)
        }
        return tlv(tag: 0x06, content: content)
    }
}
