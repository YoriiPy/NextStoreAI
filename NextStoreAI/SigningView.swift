import SwiftUI

// Форк SideStore, циклы 2–4: настоящий GrandSlam-вход, developer
// services и minimuxer-проба поверх LocalDevVPN. Работает и гостем в
// LiveContainer (сеть и Keychain гостя доступны), установка в систему
// упирается в TLS-сессию lockdown — честно показано в статусе minimuxer.
// Пароль только в памяти экрана, очищается после входа, не сохраняется.
struct AppleIDSignSection: View {
    @EnvironmentObject var engine: ServerEngine
    @AppStorage("appleIDEmail") private var email = ""
    @State private var password = ""
    @State private var twoFactor = ""
    @State private var status = ""
    @State private var busy = false
    @State private var pendingSession: GrandSlam.Session?

    private var server: String { engine.best?.address ?? "" }

    var body: some View {
        Section("Вход Apple ID (форк SideStore)") {
            TextField("Apple ID (email)", text: $email)
                .textContentType(.username).autocorrectionDisabled()
                .keyboardType(.emailAddress)
            SecureField("Пароль Apple ID", text: $password)
                .textContentType(.password)
            Button(busy ? "Вхожу…" : "Войти через GrandSlam") { signIn() }
                .disabled(busy || email.isEmpty || password.isEmpty || server.isEmpty)
            if pendingSession != nil {
                TextField("Код с доверенного устройства", text: $twoFactor)
                    .keyboardType(.numberPad)
                Button("Подтвердить код") { validate() }
                    .disabled(busy || twoFactor.count < 6)
            }
            Button("Команды разработчика (после входа)") { teams() }
                .disabled(busy || GrandSlam.storedSession() == nil)
            Button("Minimuxer: lockdown через LocalDevVPN") { probe() }
                .disabled(busy)
            if !status.isEmpty { Text(status).font(.subheadline) }
            Text("Сервер anisette выбирает ИИ во вкладке Servers: \(engine.best?.name ?? "не выбран"). Пароль не сохраняется и не уходит на anisette: GrandSlam SRP-6a доказывает его математически. Честно: без anisette provisioning (identifier/adi_pb) Apple может не пустить; TLS-сессия lockdown и сама установка IPA — следующий цикл, подпись не имитируется.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    private func signIn() {
        busy = true
        let mail = email.trimmingCharacters(in: .whitespaces)
        let pass = password, srv = server
        Task {
            do {
                _ = try await GrandSlam.signIn(email: mail, password: pass, anisetteServer: srv)
                status = "✅ Вход выполнен, сессия в Keychain. Дальше: команды разработчика."
            } catch GrandSlam.GSError.twoFactorRequired(let session) {
                pendingSession = session
                status = "📲 Пароль принят. Введи код с доверенного устройства."
            } catch {
                status = "❌ \(error.localizedDescription)"
            }
            password = ""; busy = false
        }
    }

    private func validate() {
        guard let session = pendingSession else { return }
        busy = true
        let code = twoFactor, srv = server
        Task {
            do {
                try await GrandSlam.validateTwoFactor(code: code, session: session, anisetteServer: srv)
                pendingSession = nil; twoFactor = ""
                status = "✅ Код принят. Нажми «Войти» ещё раз для полной сессии."
            } catch { status = "❌ \(error.localizedDescription)" }
            busy = false
        }
    }

    private func teams() {
        guard let session = GrandSlam.storedSession() else { return }
        busy = true
        Task {
            do {
                let dev = DeveloperServices(dsid: session.dsid, idmsToken: session.idmsToken)
                let teams = try await dev.listTeams()
                status = teams.isEmpty ? "Команд нет на аккаунте"
                    : "✅ Команды: " + teams.map { "\($0.name) (\($0.teamId))" }.joined(separator: ", ")
            } catch { status = "❌ \(error.localizedDescription)" }
            busy = false
        }
    }

    private func probe() {
        busy = true
        Task {
            status = await Minimuxer.probe()
            busy = false
        }
    }
}
