import SwiftUI
import UniformTypeIdentifiers

struct ServersView: View {
    @EnvironmentObject var engine: ServerEngine
    @EnvironmentObject var store: AppStore
    @State private var customName = ""
    @State private var customAddress = ""
    @State private var exportURL: URL? = nil
    var body: some View {
        NavigationStack {
            List {
                Section {
                    Text(engine.status).font(.subheadline)
                    Button(engine.probing ? "Проверяю…" : "ИИ: проверить все серверы") {
                        Task { await engine.probeAll(); store.log("Серверы проверены", engine.status) }
                    }.disabled(engine.probing)
                    Button("Экспорт servers.json (один лучший)") {
                        let url = FileManager.default.temporaryDirectory.appendingPathComponent("servers.json")
                        try? engine.exportListData().write(to: url)
                        exportURL = url
                    }
                    if let exportURL {
                        ShareLink(item: exportURL) { Label("Поделиться servers.json", systemImage: "square.and.arrow.up") }
                    }
                    Toggle("Ручной выбор сервера", isOn: $engine.manualOverride)
                }
                Section("Рейтинг ИИ") {
                    ForEach(engine.ranked) { server in
                        Button {
                            engine.choose(server, manual: true)
                        } label: {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack {
                                    Text(server.name).font(.headline).foregroundStyle(.primary)
                                    if server.address == engine.chosenAddress { Text("✅").font(.caption) }
                                    Spacer()
                                    Text(String(format: "%.0f", ServerAI.score(server: server, stats: engine.stats[server.address], totalProbes: engine.totalProbes)))
                                        .font(.caption.bold()).foregroundStyle(.secondary)
                                }
                                Text(server.address).font(.caption2).foregroundStyle(.secondary)
                                Text(ServerAI.explain(server: server, stats: engine.stats[server.address]))
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
                Section("Свой сервер") {
                    TextField("Имя", text: $customName)
                    TextField("https://ani.example.com", text: $customAddress).autocorrectionDisabled()
                    Button("Добавить") { engine.addCustom(name: customName, address: customAddress); customName = ""; customAddress = "" }
                }
                Section("Безопасность") {
                    Text("Anisette-сервер видит IP и идентификатор provisioning. Пароль Apple ID ему не отправляется. Не используй случайные серверы для Apple ID, отдельный Apple ID для сайдлоада безопаснее.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Servers")
            .task { if engine.servers.isEmpty { await engine.fetchList() } }
        }
    }
}

struct AIView: View {
    @EnvironmentObject var store: AppStore
    @EnvironmentObject var engine: ServerEngine
    var body: some View {
        NavigationStack {
            List {
                Section("ИИ-центр") {
                    Text("Локальный движок без чата ради чата: UCB-бандит серверов, планировщик маршрута установки, анализ IPA и диагностика. Решения объясняются, результат не имитируется.")
                        .font(.subheadline)
                }
                Section("Сейчас") {
                    Text(engine.status).font(.subheadline)
                    let plan = PlannerAI.plan(item: store.library.first, hasCert: store.hasCert, bestServerOK: engine.bestOK)
                    Text("Маршрут: \(plan.route.rawValue) · \(plan.confidence)%").font(.headline)
                    ForEach(plan.reasons, id: \.self) { Text("✅ \($0)").font(.subheadline) }
                    ForEach(plan.risks, id: \.self) { Text("⚠️ \($0)").font(.subheadline) }
                    ForEach(plan.steps, id: \.self) { Text("• \($0)").font(.subheadline) }
                }
                Section("Если SideStore вылетает на входе") {
                    Text("1. Settings → User Customizations → On-Device Anisette OFF").font(.subheadline)
                    Text("2. Полностью закрыть и открыть SideStore").font(.subheadline)
                    Text("3. Anisette Servers: выбрать лучший сервер из вкладки Servers").font(.subheadline)
                    Text("4. Reset adi.pb").font(.subheadline)
                    Text("5. Вход ещё раз. В поле списка серверов нужен servers.json, а не адрес anisette.").font(.subheadline)
                }
            }
            .navigationTitle("AI Assistant")
        }
    }
}

struct CertificatesView: View {
    @EnvironmentObject var store: AppStore
    @State private var importing = false
    @State private var password = ""
    @State private var pendingData: Data? = nil
    @State private var error = ""
    @State private var trackName = ""
    var body: some View {
        NavigationStack {
            List {
                Section("Сертификат .p12") {
                    Text(store.hasCert ? "✅ Импортирован, хранится только в Keychain этого устройства" : "Не импортирован")
                    Button("Импортировать .p12") { importing = true }
                    if pendingData != nil {
                        SecureField("Пароль .p12", text: $password)
                        Button("Проверить и сохранить в Keychain") {
                            do {
                                try CertStore.importP12(data: pendingData!, password: password)
                                store.hasCert = true; pendingData = nil; password = ""; error = ""
                                store.log("Сертификат импортирован", "Пароль проверен локально, .p12 в Keychain")
                            } catch let e { error = e.localizedDescription }
                        }
                    }
                    if store.hasCert {
                        Button("Удалить сертификат", role: .destructive) {
                            CertStore.delete(); store.hasCert = false
                        }
                    }
                    if !error.isEmpty { Text(error).foregroundStyle(.red).font(.caption) }
                    Text("Приватный ключ и пароль никогда не отправляются на серверы.").font(.caption).foregroundStyle(.secondary)
                }
                Section("Трекер подписи 7 дней") {
                    HStack {
                        TextField("Название приложения", text: $trackName)
                        Button("Сегодня") {
                            guard !trackName.isEmpty else { return }
                            store.addTracked(name: trackName); trackName = ""
                        }
                    }
                    ForEach(store.tracked) { app in
                        HStack {
                            Text(app.name)
                            Spacer()
                            Text(app.daysLeft > 0 ? "осталось \(app.daysLeft) дн." : "истекла")
                                .foregroundStyle(app.daysLeft <= 1 ? .red : .secondary)
                        }
                    }
                    .onDelete { idx in
                        idx.map { store.tracked[$0] }.forEach { t in store.tracked.removeAll { $0.id == t.id } }
                        store.persist()
                    }
                }
            }
            .navigationTitle("Certificates")
            .fileImporter(isPresented: $importing, allowedContentTypes: PickerTypes.p12) { result in
                if case .success(let url) = result {
                    let scoped = url.startAccessingSecurityScopedResource()
                    pendingData = try? Data(contentsOf: url)
                    if scoped { url.stopAccessingSecurityScopedResource() }
                }
            }
        }
    }
}

struct ActivityView: View {
    @EnvironmentObject var store: AppStore
    var body: some View {
        NavigationStack {
            List(store.activity) { e in
                VStack(alignment: .leading, spacing: 2) {
                    Text("\(e.ok ? "✅" : "❌") \(e.title)").font(.headline)
                    Text(e.detail).font(.subheadline).foregroundStyle(.secondary)
                    Text(e.date.formatted()).font(.caption2).foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Activity")
            .overlay { if store.activity.isEmpty { Text("Событий пока нет").foregroundStyle(.secondary) } }
        }
    }
}

struct SettingsView: View {
    @EnvironmentObject var store: AppStore
    var body: some View {
        NavigationStack {
            List {
                Section("Автоматизация") {
                    Toggle("Автопроверка серверов при запуске", isOn: $store.autoProbe)
                    Toggle("Фоновое обновление контента", isOn: $store.autoRefresh)
                    Toggle("Напоминания за 24 и 6 часов до конца подписи", isOn: $store.notifyExpiry)
                    Toggle("Тёмная тема", isOn: $store.darkTheme)
                    if let d = UserDefaults.standard.object(forKey: "lastBackgroundRun") as? Date {
                        LabeledContent("Последний фон", value: d.formatted())
                        Text(UserDefaults.standard.string(forKey: "lastBackgroundStatus") ?? "")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    Text("В фоне NextStore проверяет срок подписи и серверы, пересобирает ярлыки и уведомляет. Сама подпись в фоне невозможна: её делают LiveContainer/SideStore, нужно одно нажатие. BGAppRefresh ~30 секунд, ночная обработка — на зарядке и Wi-Fi, момент выбирает iOS.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Section("Честные ограничения iOS") {
                    Text("• Прямая установка IPA в систему из обычного приложения невозможна: только pairing + lockdown (SideStore/AltStore) или гости LiveContainer.").font(.subheadline)
                    Text("• Полная подпись Apple ID: GrandSlam SRP-6a, 2FA, developer services, anisette provisioning, minimuxer, pairing, LocalDevVPN. NextStore это не имитирует.").font(.subheadline)
                    Text("• Бесплатный аккаунт: 3 приложения, 10 App ID в неделю, подпись 7 дней.").font(.subheadline)
                    Text("• SideStore и LiveContainer: AGPL-3.0, их код не копировался, NextStore написан с нуля по публичным форматам.").font(.subheadline)
                }
                Section("О приложении") {
                    LabeledContent("Версия", value: Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.0.2")
                    LabeledContent("IPA в библиотеке", value: "\(store.library.count)")
                }
            }
            .navigationTitle("Settings")
        }
    }
}
