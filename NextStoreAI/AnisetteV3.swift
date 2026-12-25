import Foundation

// Цикл форка SideStore, этап 2 из docs/RESEARCH-SIDESTORE.md:
// anisette v3 клиент. Протокол omnisette/SideStore (AGPL-3.0, NOTICE.md):
// GET /v3/client_info, WebSocket /v3/provisioning_session
// (GiveIdentifier, spim/cpim, ptm/tk, adi_pb), POST /v3/get_headers.
// Здесь реальная проверка обоих каналов выбранного сервера и парсер
// provisioning-сообщений. Полный provisioning (ответы spim/cpim через
// Apple) и GrandSlam — следующий этап AltSign; подпись не имитируется,
// пароль Apple ID anisette-серверу не отправляется.
enum AnisetteV3 {
    struct ClientInfo: Decodable {
        var clientInfo: String
        var userAgent: String?
        enum CodingKeys: String, CodingKey {
            case clientInfo = "client_info"
            case userAgent = "user_agent"
        }
    }

    // Первое provisioning-сообщение сервера: {"result": "GiveIdentifier"}
    // или {"GiveIdentifier": {...}} в зависимости от реализации.
    static func provisioningStep(_ data: Data) -> String? {
        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
        if let result = json["result"] as? String { return result }
        return json.keys.sorted().first
    }

    static func base(_ address: String) -> String {
        address.hasSuffix("/") ? String(address.dropLast()) : address
    }

    static func fetchClientInfo(server: String) async throws -> ClientInfo {
        guard let url = URL(string: base(server) + "/v3/client_info") else {
            throw URLError(.badURL)
        }
        var req = URLRequest(url: url); req.timeoutInterval = 8
        req.setValue("NextStoreAI/1.0.3", forHTTPHeaderField: "User-Agent")
        let (data, resp) = try await URLSession.shared.data(for: req)
        guard (resp as? HTTPURLResponse)?.statusCode == 200 else {
            throw URLError(.badServerResponse)
        }
        return try JSONDecoder().decode(ClientInfo.self, from: data)
    }

    // Открывает provisioning WebSocket и ждёт первый шаг сервера.
    // Возвращает имя шага (обычно GiveIdentifier) или бросает ошибку.
    static func firstProvisioningStep(server: String, timeout: TimeInterval = 8) async throws -> String {
        let https = base(server)
        guard https.hasPrefix("https://"),
              let url = URL(string: "wss://" + https.dropFirst("https://".count) + "/v3/provisioning_session")
        else { throw URLError(.badURL) }
        let task = URLSession.shared.webSocketTask(with: url)
        task.resume()
        defer { task.cancel(with: .goingAway, reason: nil) }
        return try await withThrowingTaskGroup(of: String.self) { group in
            group.addTask {
                let message = try await task.receive()
                switch message {
                case .data(let data):
                    return provisioningStep(data) ?? "неизвестный шаг"
                case .string(let text):
                    return provisioningStep(Data(text.utf8)) ?? "неизвестный шаг"
                @unknown default:
                    return "неизвестный шаг"
                }
            }
            group.addTask {
                try await Task.sleep(nanoseconds: UInt64(timeout * 1_000_000_000))
                throw URLError(.timedOut)
            }
            guard let first = try await group.next() else { throw URLError(.cannotConnectToHost) }
            group.cancelAll()
            return first
        }
    }

    // Полная проверка готовности: client_info + provisioning-канал.
    static func check(server: String) async -> String {
        do {
            let info = try await fetchClientInfo(server: server)
            let step = try await firstProvisioningStep(server: server)
            return "✅ anisette v3 жив: client_info получен, provisioning шаг «\(step)». Идентичность: \(info.clientInfo)"
        } catch {
            return "❌ anisette v3 не готов: \(error.localizedDescription). Выбери другой сервер во вкладке Servers."
        }
    }
}
