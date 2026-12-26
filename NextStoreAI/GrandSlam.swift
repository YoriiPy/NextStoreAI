import Foundation
import CommonCrypto
import CryptoKit
import Security

// GrandSlam (GSA) вход Apple ID: SRP-6a по RFC 5054, группа 2048 бит,
// SHA-256, PBKDF2-HMAC-SHA256. Написано для NextStore по публичному
// описанию протокола (поля GsService2 init/complete, s2k/s2k_fo, spd,
// trusteddevice/validate); код SideStore/AltSign не копировался.
//
// Потолок этого файла, честно:
// • anisette provisioning здесь нет: нужны уже сохранённые identifier/adi_pb
//   в UserDefaults (v3 get_headers) либо v1 anisette-сервер, отдающий
//   заголовки по GET /. Иначе — GSError.anisetteHeadersUnavailable.
// • 2FA — только trusted device (GET trusteddevice + GsService2/validate).
//   SMS-ветка secondaryAuth отдельным эндпоинтом не реализована.
// • Session хранит только dsid + idmsToken; PET и прочие токены из spd
//   наружу не отдаются. После validate для полноценной сессии вызывающий
//   код может повторить signIn.
// • Пароль не сохраняется, не логируется и на anisette-сервер не уходит:
//   Apple доказывается SRP-proof M1, а не сам пароль.

enum GrandSlam {

    // MARK: - Публичные типы

    struct Session: Equatable, Codable {
        var dsid: String
        var idmsToken: String
        init(dsid: String, idmsToken: String) {
            self.dsid = dsid
            self.idmsToken = idmsToken
        }
    }

    enum GSError: LocalizedError {
        case invalidInput(String)
        /// Anisette-заголовки получить не удалось: нет сохранённых
        /// identifier/adi_pb для v3, а v1 GET / не отдал MD/MD-M.
        case anisetteHeadersUnavailable(String)
        case network(String)
        case httpStatus(Int, String)
        case malformedResponse(String)
        /// Ответ Apple с Status.ec != 0 (em — текст Apple, если был).
        case appleError(code: Int, message: String?)
        case unsupportedProtocol(String)
        case invalidServerPublicKey
        case serverProofMismatch
        case decryptionFailed
        /// Пароль принят, нужен код с доверенного устройства. Session внутри
        /// передать в validateTwoFactor(code:session:anisetteServer:).
        /// Запрос кода уже отправлен best-effort; повтор — requestTwoFactorCode.
        case twoFactorRequired(Session)
        case invalidTwoFactorCode(String?)
        case keychain(OSStatus)
        case cryptoFailed(String)

        var errorDescription: String? {
            switch self {
            case .invalidInput(let why):
                return "Некорректные данные входа: \(why)"
            case .anisetteHeadersUnavailable(let why):
                return "Anisette-заголовки недоступны: \(why). Нужен provisioning (identifier/adi_pb) или рабочий v1 anisette-сервер."
            case .network(let why):
                return "Сеть: \(why)"
            case .httpStatus(let code, let where_):
                return "HTTP \(code) (\(where_))"
            case .malformedResponse(let why):
                return "Неожиданный ответ Apple: \(why)"
            case .appleError(let code, let message):
                if let message, !message.isEmpty { return "Apple отклонила вход (\(code)): \(message)" }
                return "Apple отклонила вход (код \(code))"
            case .unsupportedProtocol(let sp):
                return "Apple выбрала неподдерживаемый протокол пароля: \(sp)"
            case .invalidServerPublicKey:
                return "Apple прислала некорректный SRP-ключ B"
            case .serverProofMismatch:
                return "Proof сервера M2 не сошёлся: сессия не доверенная"
            case .decryptionFailed:
                return "Не удалось расшифровать spd из ответа Apple"
            case .twoFactorRequired:
                return "Нужен код подтверждения с доверенного устройства"
            case .invalidTwoFactorCode(let message):
                if let message, !message.isEmpty { return "Код не принят: \(message)" }
                return "Код подтверждения не принят"
            case .keychain(let status):
                return "Keychain отказал (код \(status))"
            case .cryptoFailed(let why):
                return "Криптография: \(why)"
            }
        }
    }

    // MARK: - Константы протокола

    private static let gsServiceURL = "https://gsa.apple.com/grandslam/GsService2"
    private static let validateURL = "https://gsa.apple.com/grandslam/GsService2/validate"
    private static let trustedDeviceURL = "https://gsa.apple.com/auth/verify/trusteddevice"
    private static let keychainService = "com.gasan.nextstore.grandslam"
    private static let keychainAccount = "session"

    // MARK: - Вывод пароля (s2k / s2k_fo) и PBKDF2

    /// PBKDF2-HMAC-SHA256 через CommonCrypto. Пароль здесь — уже байты
    /// (для GSA это SHA-256 от пароля или его hex), нули внутри допустимы.
    static func pbkdf2SHA256(password: Data, salt: Data, iterations: Int,
                             outputLength: Int = 32) throws -> Data {
        guard iterations > 0, outputLength > 0, !salt.isEmpty else {
            throw GSError.cryptoFailed("PBKDF2: пустые параметры")
        }
        // CCKeyDerivationPBKDF ждёт пароль как CChar; байты digest могут
        // содержать 0x00, поэтому передаём явную длину и bitPattern.
        let passwordChars: [CChar] = password.map { CChar(bitPattern: $0) }
        let saltBytes: [UInt8] = Array(salt)
        var derived = [UInt8](repeating: 0, count: outputLength)
        let status = passwordChars.withUnsafeBufferPointer { pw in
            saltBytes.withUnsafeBufferPointer { sl in
                derived.withUnsafeMutableBufferPointer { out in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        pw.baseAddress, passwordChars.count,
                        sl.baseAddress, saltBytes.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        UInt32(iterations),
                        out.baseAddress, outputLength)
                }
            }
        }
        guard status == kCCSuccess else {
            throw GSError.cryptoFailed("PBKDF2 не выполнился (код \(status))")
        }
        return Data(derived)
    }

    /// GSA-derivation: digest = SHA-256(password UTF-8);
    /// s2k — PBKDF2 от сырых 32 байт digest, s2k_fo — от lowercase hex
    /// digest (64 ASCII-байта). Результат — 32 байта P для SRP.
    static func derivePassword(_ password: String, salt: Data, iterations: Int,
                               protocolName: String) throws -> Data {
        guard (1...1_000_000).contains(iterations) else {
            throw GSError.malformedResponse("число итераций PBKDF2 вне диапазона: \(iterations)")
        }
        let digest = SRPClient.hash(.sha256, [Data(password.utf8)])
        let input: Data
        switch protocolName {
        case "s2k":
            input = digest
        case "s2k_fo":
            input = Data(digest.map { String(format: "%02x", $0) }.joined().utf8)
        default:
            throw GSError.unsupportedProtocol(protocolName)
        }
        return try pbkdf2SHA256(password: input, salt: salt, iterations: iterations, outputLength: 32)
    }

    // MARK: - SRP proof-ы (Apple-вариант RFC 5054)

    /// x без username: H(salt | H(":" | derived)). Username в x не входит,
    /// но разделитель ":" остаётся — так считает corecrypto noUsernameInX,
    /// и сервер ждёт именно это. Salt хэшируется сырыми байтами как пришёл.
    static func srpX(derivedPassword: Data, salt: Data) -> BigUInt {
        let inner = SRPClient.hash(.sha256, [Data(":".utf8), derivedPassword])
        return BigUInt(bigEndian: SRPClient.hash(.sha256, [salt, inner]))
    }

    /// K = H(PAD(S)), PAD — big-endian до длины N (256 байт).
    static func sessionKey(fromSecret secret: BigUInt,
                           group: SRPGroup = .grandSlam2048) -> Data {
        SRPClient.hash(.sha256, [group.pad(secret)])
    }

    /// M1 = H( (H(PAD(N)) xor H(PAD(g))) | H(username) | salt |
    ///         PAD(A) | PAD(B) | K )
    static func proofM1(username: String, salt: Data, aPublic: BigUInt,
                        bPublic: BigUInt, sessionKey: Data,
                        group: SRPGroup = .grandSlam2048) -> Data {
        let hashN = SRPClient.hash(.sha256, [group.pad(group.n)])
        let hashG = SRPClient.hash(.sha256, [group.pad(group.g)])
        var xor = Data(count: hashN.count)
        for i in 0..<hashN.count { xor[i] = hashN[i] ^ hashG[i] }
        return SRPClient.hash(.sha256, [
            xor,
            SRPClient.hash(.sha256, [Data(username.utf8)]),
            salt,
            group.pad(aPublic),
            group.pad(bPublic),
            sessionKey,
        ])
    }

    /// M2 = H(PAD(A) | M1 | K)
    static func proofM2(aPublic: BigUInt, m1: Data, sessionKey: Data,
                        group: SRPGroup = .grandSlam2048) -> Data {
        SRPClient.hash(.sha256, [group.pad(aPublic), m1, sessionKey])
    }

    // MARK: - Расшифровка spd (AES-256-CBC)

    private static func hmacSHA256(key: Data, label: String) -> Data {
        let mac = HMAC<SHA256>.authenticationCode(
            for: Data(label.utf8), using: SymmetricKey(data: key))
        return mac.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return Data() }
            return Data(bytes: base, count: raw.count)
        }
    }

    /// spd: ключ = HMAC-SHA256(K, "extra data key:"),
    /// IV = первые 16 байт HMAC-SHA256(K, "extra data iv:"),
    /// AES-256-CBC + PKCS7. Открытый текст — plist с adsid/GsIdmsToken.
    static func decryptServerProvidedData(_ spd: Data, sessionKey: Data) throws -> [String: Any] {
        let key = Array(hmacSHA256(key: sessionKey, label: "extra data key:"))
        let iv = Array(hmacSHA256(key: sessionKey, label: "extra data iv:").prefix(kCCBlockSizeAES128))
        guard key.count == kCCKeySizeAES256, iv.count == kCCBlockSizeAES128,
              !spd.isEmpty, spd.count % kCCBlockSizeAES128 == 0 else {
            throw GSError.decryptionFailed
        }
        let cipher: [UInt8] = Array(spd)
        var plain = [UInt8](repeating: 0, count: cipher.count + kCCBlockSizeAES128)
        var moved = 0
        let plainCount = plain.count
        let status = key.withUnsafeBufferPointer { k in
            iv.withUnsafeBufferPointer { v in
                cipher.withUnsafeBufferPointer { c in
                    plain.withUnsafeMutableBufferPointer { p in
                        CCCrypt(CCOperation(kCCDecrypt), CCAlgorithm(kCCAlgorithmAES),
                                CCOptions(kCCOptionPKCS7Padding),
                                k.baseAddress, key.count,
                                v.baseAddress,
                                c.baseAddress, cipher.count,
                                p.baseAddress, plainCount, &moved)
                    }
                }
            }
        }
        guard status == kCCSuccess, moved > 0, moved <= plain.count else {
            throw GSError.decryptionFailed
        }
        return try parsePlistDictionary(Data(plain.prefix(moved)), tolerant: true)
    }

    // MARK: - Anisette-заголовки

    private struct AnisetteBundle {
        var headers: [String: String] // как отдал сервер, ключи не переименованы
        var clientInfo: String?
        var userAgent: String?

        func value(_ canonical: String) -> String? {
            if let v = headers[canonical], !v.isEmpty { return v }
            for (k, v) in headers where k.lowercased() == canonical.lowercased() && !v.isEmpty {
                return v
            }
            return nil
        }
    }

    private static func normalizedBase(_ server: String) -> String? {
        var s = server.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return nil }
        if !s.contains("://") { s = "https://" + s }
        guard let url = URL(string: s), url.scheme == "https" || url.scheme == "http",
              url.host != nil else { return nil }
        return AnisetteV3.base(s)
    }

    private static func savedAnisetteIdentity() -> (identifier: String, adiPb: String)? {
        let defaults = UserDefaults.standard
        func stringValue(_ keys: [String]) -> String? {
            for key in keys {
                if let s = defaults.string(forKey: key), !s.isEmpty { return s }
                if let d = defaults.data(forKey: key), !d.isEmpty {
                    return d.base64EncodedString()
                }
            }
            return nil
        }
        guard let identifier = stringValue(
                ["identifier", "anisetteIdentifier", "anisette_identifier"]),
              let adiPb = stringValue(
                ["adi_pb", "adiPb", "anisetteAdiPb", "anisette_adi_pb"]) else {
            return nil
        }
        return (identifier, adiPb)
    }

    /// Свежие anisette-заголовки на каждый запрос к Apple: MD — одноразовый
    /// OTP, переиспользовать между init/complete/2FA нельзя.
    /// Порядок: v3 POST /v3/get_headers с сохранёнными identifier/adi_pb,
    /// иначе v1 GET / с JSON-заголовками, иначе честная ошибка.
    private static func fetchAnisette(server: String,
                                      clientInfo: AnisetteV3.ClientInfo?) async throws -> AnisetteBundle {
        guard let base = normalizedBase(server) else {
            throw GSError.anisetteHeadersUnavailable("плохой адрес anisette-сервера")
        }
        var failures: [String] = []

        if let identity = savedAnisetteIdentity() {
            do {
                var headers = try await postGetHeaders(base: base, identity: identity)
                enrichV3Headers(&headers, identifier: identity.identifier)
                if isUsable(headers) {
                    return AnisetteBundle(headers: headers,
                                          clientInfo: clientInfo?.clientInfo,
                                          userAgent: clientInfo?.userAgent)
                }
                failures.append("v3 get_headers не отдал X-Apple-I-MD/MD-M")
            } catch let error as GSError {
                failures.append(error.localizedDescription)
            } catch {
                failures.append("v3 get_headers: \(error.localizedDescription)")
            }
        } else {
            failures.append("в UserDefaults нет identifier/adi_pb для v3")
        }

        do {
            let headers = try await getV1Headers(base: base)
            if isUsable(headers) {
                let bundle = AnisetteBundle(headers: headers,
                                            clientInfo: clientInfo?.clientInfo,
                                            userAgent: clientInfo?.userAgent)
                return AnisetteBundle(
                    headers: headers,
                    clientInfo: bundle.clientInfo ?? bundle.value("X-MMe-Client-Info"),
                    userAgent: bundle.userAgent)
            }
            failures.append("v1 GET / не отдал X-Apple-I-MD/MD-M")
        } catch let error as GSError {
            failures.append(error.localizedDescription)
        } catch {
            failures.append("v1 GET /: \(error.localizedDescription)")
        }

        throw GSError.anisetteHeadersUnavailable(failures.joined(separator: "; "))
    }

    private static func isUsable(_ headers: [String: String]) -> Bool {
        let probe = AnisetteBundle(headers: headers, clientInfo: nil, userAgent: nil)
        return probe.value("X-Apple-I-MD") != nil && probe.value("X-Apple-I-MD-M") != nil
    }

    private static func postGetHeaders(base: String,
                                       identity: (identifier: String, adiPb: String)) async throws -> [String: String] {
        guard let url = URL(string: base + "/v3/get_headers") else {
            throw GSError.anisetteHeadersUnavailable("плохой URL get_headers")
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.timeoutInterval = 15
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.httpBody = try JSONSerialization.data(withJSONObject: [
            "identifier": identity.identifier,
            "adi_pb": identity.adiPb,
        ])
        let (data, response) = try await send(req, label: "anisette get_headers")
        guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
            throw GSError.httpStatus((response as? HTTPURLResponse)?.statusCode ?? -1,
                                     "anisette get_headers")
        }
        return try parseAnisetteJSON(data)
    }

    private static func getV1Headers(base: String) async throws -> [String: String] {
        guard let url = URL(string: base + "/") else {
            throw GSError.anisetteHeadersUnavailable("плохой URL anisette-сервера")
        }
        var req = URLRequest(url: url)
        req.timeoutInterval = 15
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        let (data, response) = try await send(req, label: "anisette v1")
        guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
            throw GSError.httpStatus((response as? HTTPURLResponse)?.statusCode ?? -1, "anisette v1")
        }
        return try parseAnisetteJSON(data)
    }

    /// JSON вида {"result":"Headers","X-Apple-I-MD":...} (v3) или плоский
    /// словарь заголовков (v1); иногда заголовки вложены в "headers".
    private static func parseAnisetteJSON(_ data: Data) throws -> [String: String] {
        guard let object = try? JSONSerialization.jsonObject(with: data),
              var dict = object as? [String: Any] else {
            throw GSError.anisetteHeadersUnavailable("anisette-сервер вернул не JSON-словарь")
        }
        if let result = dict["result"] as? String, result == "GetHeadersError" {
            let message = (dict["message"] as? String) ?? "без текста"
            throw GSError.anisetteHeadersUnavailable("get_headers: \(message)")
        }
        if let nested = dict["headers"] as? [String: Any] { dict = nested }
        var headers: [String: String] = [:]
        for (key, value) in dict {
            if key == "result" || key == "message" { continue }
            if let s = value as? String, !s.isEmpty {
                headers[key] = s
            } else if let n = value as? NSNumber {
                headers[key] = n.stringValue
            }
        }
        return headers
    }

    /// v3 get_headers отдаёт только MD/MD-M/RINFO. Остальное клиент считает
    /// сам из identifier: MD-LU = uppercase hex SHA-256(16 байт identifier),
    /// Device-Id = UUID из тех же байт, время/локаль — локальные.
    private static func enrichV3Headers(_ headers: inout [String: String], identifier: String) {
        let probe = AnisetteBundle(headers: headers, clientInfo: nil, userAgent: nil)
        if probe.value("X-Apple-I-MD-LU") == nil || probe.value("X-MMe-Device-Id") == nil,
           let raw = Data(base64Encoded: identifier), raw.count == 16 {
            if probe.value("X-Apple-I-MD-LU") == nil {
                headers["X-Apple-I-MD-LU"] = SRPClient.hash(.sha256, [raw])
                    .map { String(format: "%02X", $0) }.joined()
            }
            if probe.value("X-MMe-Device-Id") == nil {
                let hex = raw.map { String(format: "%02X", $0) }.joined()
                let idx = { (n: Int) in hex.index(hex.startIndex, offsetBy: n) }
                headers["X-MMe-Device-Id"] =
                    "\(hex[idx(0)..<idx(8)])-\(hex[idx(8)..<idx(12)])-\(hex[idx(12)..<idx(16)])-\(hex[idx(16)..<idx(20)])-\(hex[idx(20)..<idx(32)])"
            }
        }
        if probe.value("X-Apple-I-Client-Time") == nil {
            let fmt = DateFormatter()
            fmt.locale = Locale(identifier: "en_US_POSIX")
            fmt.timeZone = TimeZone(secondsFromGMT: 0)
            fmt.dateFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'"
            headers["X-Apple-I-Client-Time"] = fmt.string(from: Date())
        }
        if probe.value("X-Apple-I-TimeZone") == nil {
            headers["X-Apple-I-TimeZone"] =
                TimeZone.current.abbreviation() ?? TimeZone.current.identifier
        }
        if probe.value("X-Apple-Locale") == nil {
            headers["X-Apple-Locale"] = Locale.current.identifier
        }
        if probe.value("X-Apple-I-SRL-NO") == nil {
            headers["X-Apple-I-SRL-NO"] = "0"
        }
    }

    /// cpd: фиксированные флаги GSA + anisette-поля, которые Apple ждёт
    /// внутри тела. X-MMe-Client-Info в cpd не кладём: он идёт заголовком,
    /// расхождение идентичностей Apple отклоняет.
    private static func makeCPD(_ bundle: AnisetteBundle) -> [String: Any] {
        var cpd: [String: Any] = [
            "bootstrap": true,
            "icscrec": true,
            "pbe": false,
            "prkgen": true,
            "svct": "iCloud",
            "loc": bundle.value("X-Apple-Locale") ?? Locale.current.identifier,
        ]
        let wanted: Set<String> = [
            "x-apple-i-md", "x-apple-i-md-m", "x-apple-i-md-rinfo",
            "x-apple-i-md-lu", "x-mme-device-id",
            "x-apple-i-client-time", "x-apple-i-timezone",
            "x-apple-locale", "x-apple-i-srl-no",
        ]
        for (key, value) in bundle.headers where wanted.contains(key.lowercased()) {
            cpd[key] = value
        }
        return cpd
    }

    private static func applyAppleHeaders(_ req: inout URLRequest, bundle: AnisetteBundle) {
        if let ua = bundle.userAgent, !ua.isEmpty {
            req.setValue(ua, forHTTPHeaderField: "User-Agent")
        }
        if let info = bundle.clientInfo ?? bundle.value("X-MMe-Client-Info"), !info.isEmpty {
            req.setValue(info, forHTTPHeaderField: "X-MMe-Client-Info")
        }
        req.setValue("com.apple.gs.xcode.auth", forHTTPHeaderField: "X-Apple-App-Info")
        req.setValue("11.2 (11B41)", forHTTPHeaderField: "X-Xcode-Version")
        for name in ["X-Apple-I-MD", "X-Apple-I-MD-M", "X-Apple-I-MD-RINFO",
                     "X-Apple-I-MD-LU", "X-MMe-Device-Id", "X-Apple-I-Client-Time",
                     "X-Apple-I-TimeZone", "X-Apple-Locale", "X-Apple-I-SRL-NO"] {
            if let value = bundle.value(name) {
                req.setValue(value, forHTTPHeaderField: name)
            }
        }
        req.setValue(bundle.value("X-Apple-Locale") ?? Locale.current.identifier,
                     forHTTPHeaderField: "Loc")
    }

    // MARK: - Транспорт plist

    private static func send(_ req: URLRequest, label: String) async throws -> (Data, URLResponse) {
        do {
            return try await URLSession.shared.data(for: req)
        } catch let error as URLError {
            throw GSError.network("\(label): \(error.localizedDescription)")
        }
    }

    /// POST plist на GsService2, возвращает словарь Response.
    /// HTTP-статус сам по себе не приговор: Apple может вернуть 409 с
    /// plist-телом 2FA, поэтому сначала парсим тело.
    private static func postGsService(requestFields: [String: Any],
                                      bundle: AnisetteBundle,
                                      label: String) async throws -> [String: Any] {
        guard let url = URL(string: gsServiceURL) else {
            throw GSError.malformedResponse("плохой URL GsService2")
        }
        var fields = requestFields
        fields["cpd"] = makeCPD(bundle)
        let body: [String: Any] = [
            "Header": ["Version": "1.0.1"],
            "Request": fields,
        ]
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.timeoutInterval = 30
        req.setValue("text/x-xml-plist", forHTTPHeaderField: "Content-Type")
        req.setValue("*/*", forHTTPHeaderField: "Accept")
        applyAppleHeaders(&req, bundle: bundle)
        do {
            req.httpBody = try PropertyListSerialization.data(
                fromPropertyList: body, format: .xml, options: 0)
        } catch {
            throw GSError.malformedResponse("не собрался plist запроса \(label)")
        }
        let (data, response) = try await send(req, label: label)
        let httpCode = (response as? HTTPURLResponse)?.statusCode ?? -1
        if let root = try? parsePlistDictionary(data, tolerant: false),
           let inner = root["Response"] as? [String: Any] {
            return inner
        }
        if httpCode != 200 {
            throw GSError.httpStatus(httpCode, label)
        }
        throw GSError.malformedResponse("\(label): в ответе нет Response")
    }

    private static func parsePlistDictionary(_ data: Data, tolerant: Bool) throws -> [String: Any] {
        if let object = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
           let dict = object as? [String: Any] {
            return dict
        }
        guard tolerant, let text = String(data: data, encoding: .utf8) else {
            throw GSError.malformedResponse("тело ответа не plist-словарь")
        }
        // spd после расшифровки иногда приходит фрагментом <dict>…</dict>
        // без plist-пролога.
        if let start = text.range(of: "<dict>"),
           let end = text.range(of: "</dict>", options: .backwards) {
            let wrapped = """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0">\(text[start.lowerBound..<end.upperBound])</plist>
            """
            if let object = try? PropertyListSerialization.propertyList(
                from: Data(wrapped.utf8), options: [], format: nil),
               let dict = object as? [String: Any] {
                return dict
            }
        }
        throw GSError.malformedResponse("тело ответа не plist-словарь")
    }

    private struct StatusInfo {
        var ec: Int?
        var em: String?
        var au: String?
        var hsc: Int?
    }

    private static func statusInfo(_ response: [String: Any]) -> StatusInfo {
        let status = response["Status"] as? [String: Any] ?? [:]
        func intValue(_ key: String) -> Int? {
            if let n = status[key] as? NSNumber { return n.intValue }
            if let s = status[key] as? String { return Int(s) }
            return nil
        }
        return StatusInfo(ec: intValue("ec"),
                          em: status["em"] as? String,
                          au: status["au"] as? String,
                          hsc: intValue("hsc"))
    }

    private static func dataField(_ response: [String: Any], _ key: String) -> Data? {
        if let d = response[key] as? Data { return d }
        if let s = response[key] as? String { return Data(base64Encoded: s) }
        return nil
    }

    private static func stringField(_ dict: [String: Any], _ keys: [String]) -> String? {
        for key in keys {
            if let s = dict[key] as? String, !s.isEmpty { return s }
            if let n = dict[key] as? NSNumber { return n.stringValue }
        }
        return nil
    }

    private static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count { diff |= a[i] ^ b[i] }
        return diff == 0
    }

    // MARK: - Вход

    /// Полный SRP-вход. Успех без 2FA — Session (уже сохранена в Keychain).
    /// Нужна 2FA — бросает GSError.twoFactorRequired(session), код уже
    /// запрошен на доверенные устройства; дальше validateTwoFactor.
    static func signIn(email: String, password: String,
                       anisetteServer: String) async throws -> Session {
        let username = email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !username.isEmpty, !password.isEmpty else {
            throw GSError.invalidInput("пустой email или пароль")
        }
        let group = SRPGroup.grandSlam2048
        // client_info один на весь вход; заголовки MD — свежие на каждый POST.
        let clientInfo = try? await AnisetteV3.fetchClientInfo(server: anisetteServer)

        var aPrivate = SRPClient.randomPrivate()
        while aPrivate.isZero { aPrivate = SRPClient.randomPrivate() }
        let aPublic = group.g.modpow(aPrivate, modulus: group.n)
        guard !aPublic.isZero else { throw GSError.cryptoFailed("A == 0") }

        // init
        let initBundle = try await fetchAnisette(server: anisetteServer, clientInfo: clientInfo)
        let initResponse = try await postGsService(requestFields: [
            "o": "init",
            "u": username,
            "ps": ["s2k", "s2k_fo"],
            "A2k": group.pad(aPublic),
        ], bundle: initBundle, label: "GsService2 init")

        let initStatus = statusInfo(initResponse)
        if let ec = initStatus.ec, ec != 0 {
            throw GSError.appleError(code: ec, message: initStatus.em)
        }
        guard let sp = initResponse["sp"] as? String,
              let salt = dataField(initResponse, "s"), (1...128).contains(salt.count),
              let bData = dataField(initResponse, "B"), (1...group.byteCount).contains(bData.count),
              let cookie = initResponse["c"] else {
            throw GSError.malformedResponse("init: нет sp/s/B/c")
        }
        let iterations: Int
        if let n = initResponse["i"] as? NSNumber { iterations = n.intValue }
        else if let s = initResponse["i"] as? String, let v = Int(s) { iterations = v }
        else { throw GSError.malformedResponse("init: нет i") }

        let bPublic = BigUInt(bigEndian: bData)
        guard !bPublic.mod(group.n).isZero else { throw GSError.invalidServerPublicKey }

        // SRP-математика
        let derived = try derivePassword(password, salt: salt,
                                         iterations: iterations, protocolName: sp)
        let x = srpX(derivedPassword: derived, salt: salt)
        let k = SRPClient.k(group: group, hash: .sha256)
        let u = SRPClient.u(group: group, aPublic: aPublic, bPublic: bPublic, hash: .sha256)
        guard !u.isZero else { throw GSError.invalidServerPublicKey }
        let secret = SRPClient.sessionSecret(group: group, aPrivate: aPrivate,
                                             bPublic: bPublic, x: x, u: u, k: k)
        guard !secret.isZero else { throw GSError.invalidServerPublicKey }
        let key = sessionKey(fromSecret: secret, group: group)
        let m1 = proofM1(username: username, salt: salt, aPublic: aPublic,
                         bPublic: bPublic, sessionKey: key, group: group)

        // complete (свежий anisette OTP)
        let completeBundle = try await fetchAnisette(server: anisetteServer, clientInfo: clientInfo)
        let completeResponse = try await postGsService(requestFields: [
            "o": "complete",
            "u": username,
            "c": cookie,
            "M1": m1,
        ], bundle: completeBundle, label: "GsService2 complete")

        let status = statusInfo(completeResponse)
        let needsTwoFactor = status.au == "trustedDeviceSecondaryAuth"
            || status.au == "secondaryAuth" || status.hsc == 409
        if !needsTwoFactor, let ec = status.ec, ec != 0 {
            throw GSError.appleError(code: ec, message: status.em)
        }

        // M2 проверяем до того, как доверять spd.
        guard let m2 = dataField(completeResponse, "M2"), m2.count == 32 else {
            if let ec = status.ec, ec != 0 {
                throw GSError.appleError(code: ec, message: status.em)
            }
            throw GSError.malformedResponse("complete: нет M2")
        }
        let expectedM2 = proofM2(aPublic: aPublic, m1: m1, sessionKey: key, group: group)
        guard constantTimeEqual(m2, expectedM2) else { throw GSError.serverProofMismatch }

        guard let spd = dataField(completeResponse, "spd") else {
            throw GSError.malformedResponse("complete: нет spd")
        }
        let spdDict = try decryptServerProvidedData(spd, sessionKey: key)
        guard let dsid = stringField(spdDict, ["adsid", "dsid"]),
              let idmsToken = stringField(spdDict, ["GsIdmsToken"]) else {
            throw GSError.malformedResponse("spd: нет adsid/GsIdmsToken")
        }
        let session = Session(dsid: dsid, idmsToken: idmsToken)

        if needsTwoFactor {
            // Best-effort: даже если push не ушёл, session нельзя терять —
            // вызывающий код покажет ввод кода и сможет переотправить запрос
            // через requestTwoFactorCode.
            try? await requestTwoFactorCode(session: session, anisetteServer: anisetteServer)
            throw GSError.twoFactorRequired(session)
        }

        try storeSession(session)
        return session
    }

    // MARK: - 2FA trusted device

    private static func identityToken(_ session: Session) -> String {
        Data("\(session.dsid):\(session.idmsToken)".utf8).base64EncodedString()
    }

    /// GET trusteddevice: push с кодом на доверенные устройства.
    static func requestTwoFactorCode(session: Session,
                                     anisetteServer: String) async throws {
        let clientInfo = try? await AnisetteV3.fetchClientInfo(server: anisetteServer)
        let bundle = try await fetchAnisette(server: anisetteServer, clientInfo: clientInfo)
        guard let url = URL(string: trustedDeviceURL) else {
            throw GSError.malformedResponse("плохой URL trusteddevice")
        }
        var req = URLRequest(url: url)
        req.timeoutInterval = 30
        req.setValue("*/*", forHTTPHeaderField: "Accept")
        applyAppleHeaders(&req, bundle: bundle)
        req.setValue(identityToken(session), forHTTPHeaderField: "X-Apple-Identity-Token")
        let (_, response) = try await send(req, label: "trusteddevice")
        let code = (response as? HTTPURLResponse)?.statusCode ?? -1
        guard (200...299).contains(code) || code == 409 else {
            throw GSError.httpStatus(code, "trusteddevice")
        }
    }

    /// GET GsService2/validate с заголовком security-code.
    /// Успех: HTTP 200 и ec == 0, если ec присутствует. Session после
    /// успеха сохраняется в Keychain.
    static func validateTwoFactor(code: String, session: Session,
                                  anisetteServer: String) async throws {
        let trimmed = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.allSatisfy({ $0.isNumber }) else {
            throw GSError.invalidInput("код подтверждения должен быть цифрами")
        }
        let clientInfo = try? await AnisetteV3.fetchClientInfo(server: anisetteServer)
        let bundle = try await fetchAnisette(server: anisetteServer, clientInfo: clientInfo)
        guard let url = URL(string: validateURL) else {
            throw GSError.malformedResponse("плохой URL validate")
        }
        var req = URLRequest(url: url)
        req.timeoutInterval = 30
        req.setValue("text/x-xml-plist", forHTTPHeaderField: "Content-Type")
        req.setValue("*/*", forHTTPHeaderField: "Accept")
        applyAppleHeaders(&req, bundle: bundle)
        req.setValue(identityToken(session), forHTTPHeaderField: "X-Apple-Identity-Token")
        req.setValue(trimmed, forHTTPHeaderField: "security-code")
        let (data, response) = try await send(req, label: "GsService2 validate")
        let httpCode = (response as? HTTPURLResponse)?.statusCode ?? -1

        // Ответ — plist со Status.ec либо плоский ec; пустое тело при 200
        // тоже встречается и считается успехом.
        var ec: Int?
        var em: String?
        if let root = try? parsePlistDictionary(data, tolerant: false) {
            let inner = (root["Response"] as? [String: Any]) ?? root
            let status = statusInfo(inner)
            ec = status.ec
            em = status.em
            if ec == nil, let n = inner["ec"] as? NSNumber { ec = n.intValue }
            if em == nil { em = inner["em"] as? String }
        }
        if let ec, ec != 0 {
            throw GSError.invalidTwoFactorCode(em)
        }
        guard httpCode == 200 else {
            if httpCode == 401 || httpCode == 403 {
                throw GSError.invalidTwoFactorCode(em)
            }
            throw GSError.httpStatus(httpCode, "GsService2 validate")
        }
        try storeSession(session)
    }

    // MARK: - Keychain (только dsid/idmsToken, пароль сюда не попадает)

    private static func storeSession(_ session: Session) throws {
        let data: Data
        do {
            data = try JSONEncoder().encode(session)
        } catch {
            throw GSError.cryptoFailed("сессия не сериализовалась")
        }
        let base: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: keychainAccount,
        ]
        SecItemDelete(base as CFDictionary)
        var add = base
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw GSError.keychain(status) }
    }

    static func storedSession() -> Session? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: keychainAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data,
              let session = try? JSONDecoder().decode(Session.self, from: data),
              !session.dsid.isEmpty, !session.idmsToken.isEmpty else {
            return nil
        }
        return session
    }

    static func clearStoredSession() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: keychainAccount,
        ]
        SecItemDelete(query as CFDictionary)
    }
}
