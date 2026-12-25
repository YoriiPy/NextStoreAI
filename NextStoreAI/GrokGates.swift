import Foundation
import CryptoKit

// Принципы аудита Grok 25.12.2026, перенесённые по смыслу:
// одно действие — один раз, неизвестный исход — needsHuman, не автоповтор.
enum GateState: String, Codable { case reserved, sending, sent, failed, needsHuman }

struct OperationGate {
    private(set) var states: [String: GateState] = [:]
    mutating func reserve(_ key: String) -> Bool {
        guard states[key] == nil else { return false }
        states[key] = .reserved; return true
    }
    mutating func beginSending(_ key: String) -> Bool {
        guard states[key] == .reserved else { return false }
        states[key] = .sending; return true
    }
    mutating func finish(_ key: String, provedOK: Bool, definiteReject: Bool) {
        guard states[key] == .sending else { return }
        states[key] = provedOK ? .sent : (definiteReject ? .failed : .needsHuman)
    }
    // Рестарт посреди sending: автоматически не повторять.
    mutating func recoverAfterRestart() {
        for (k, v) in states where v == .sending || v == .reserved { states[k] = .needsHuman }
    }
}

enum GrokGates {
    // Подтверждение живёт 300 с: на границе expire уже нельзя.
    static func confirmAllowed(createdAt: Int64, now: Int64, ttl: Int64 = 300) -> Bool {
        now >= createdAt && now < createdAt + ttl
    }
    // До скачивания IPA: исходник + копия при обработке + 1 ГБ запас.
    static func diskOK(freeBytes: Int64, fileBytes: Int64) -> Bool {
        freeBytes >= fileBytes * 2 + 1_073_741_824
    }
    // Паритет хэшем множества, не счётчиком: пропуск+дубль счётчик не ловит.
    static func canonicalHash(_ rows: [(id: String, status: String, amount: Int64)]) -> String {
        let text = rows.sorted { $0.id < $1.id }
            .map { "\($0.id)|\($0.status)|\($0.amount)\n" }.joined()
        return SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }
    // Секреты не в логи: маскируем токены, пароли, Authorization, Cookie.
    static func redact(_ line: String) -> String {
        var out = line
        for key in ["Authorization:", "Cookie:", "password=", "token=", "plk_"] {
            if let r = out.range(of: key, options: .caseInsensitive) {
                out = String(out[..<r.upperBound]) + " ***"
            }
        }
        return out
    }
    // Fallback вместо слепого ретрая: 403, нет качества, скорость ниже порога.
    static func shouldFallback(httpCode: Int, speedKBs: Double, fileMB: Double) -> Bool {
        httpCode == 403 || (fileMB > 8 && speedKBs < 200)
    }
}
