import SwiftUI

// Экран входа Apple ID первого цикла форка SideStore.
// Пароль живёт только в памяти экрана, очищается после проверки,
// никуда не отправляется и не сохраняется. Email запоминается локально.
struct AppleIDSignSection: View {
    @EnvironmentObject var engine: ServerEngine
    @AppStorage("appleIDEmail") private var email = ""
    @State private var password = ""
    @State private var twoFactor = ""
    @State private var status = ""
    @State private var busy = false

    var body: some View {
        Section("Вход Apple ID (форк SideStore, цикл 1)") {
            TextField("Apple ID (email)", text: $email)
                .textContentType(.username).autocorrectionDisabled()
                .keyboardType(.emailAddress)
            SecureField("Пароль Apple ID", text: $password)
                .textContentType(.password)
            TextField("Код двухфакторной проверки (если попросит Apple)", text: $twoFactor)
                .keyboardType(.numberPad)
            Button(busy ? "Проверяю…" : "Проверить готовность входа") {
                busy = true
                let mail = email.trimmingCharacters(in: .whitespaces)
                let pass = password
                Task {
                    status = await Self.check(email: mail, password: pass, engine: engine)
                    password = ""
                    busy = false
                }
            }
            .disabled(busy || email.isEmpty || password.isEmpty)
            if !status.isEmpty {
                Text(status).font(.subheadline)
            }
            Text("Пароль не сохраняется и не уходит на anisette-сервер: вход GrandSlam SRP-6a доказывает пароль математически. Цикл 1: SRP-ядро и гейты готовности. Транспорт к Apple, сертификат и установка через minimuxer — следующие циклы, подпись не имитируется.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    @MainActor
    static func check(email: String, password: String, engine: ServerEngine) async -> String {
        guard email.contains("@"), password.count >= 1 else {
            return "❌ Введи email Apple ID и пароль"
        }
        // Реальная SRP-математика на устройстве: приватный a и публичный A.
        let group = SRPGroup.grandSlam2048
        let a = SRPClient.randomPrivate()
        let aPublic = group.g.modpow(a, modulus: group.n)
        guard aPublic > BigUInt(1), aPublic < group.n else {
            return "❌ SRP-ядро дало неверный публичный ключ"
        }
        let vpn = await LocalDevVPNCheck.probe()
        let readiness = SigningReadiness(
            hasPairing: PairingStore.hasPairing(),
            vpnOK: vpn,
            anisetteOK: engine.bestOK,
            anisetteName: engine.best?.name ?? "")
        var lines = ["✅ SRP-6a ядро работает: публичный ключ A посчитан (2048 бит)"]
        lines += readiness.lines
        lines.append(readiness.readyForNextCycle
            ? "➡️ Все условия есть: следующий цикл включит сам вход к Apple"
            : "➡️ Закрой ❌ выше, затем следующий цикл включит сам вход к Apple")
        return lines.joined(separator: "\n")
    }
}
