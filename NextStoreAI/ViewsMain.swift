import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct GlassCard<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View {
        content.padding(14).frame(maxWidth: .infinity, alignment: .leading)
            .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 20))
            .overlay(RoundedRectangle(cornerRadius: 20).stroke(.white.opacity(0.18)))
    }
}

struct DashboardView: View {
    @EnvironmentObject var store: AppStore
    @EnvironmentObject var engine: ServerEngine
    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 12) {
                    GlassCard {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("NextStore AI").font(.largeTitle.bold())
                            Text(engine.status).font(.subheadline).foregroundStyle(.secondary)
                            if let b = engine.best {
                                Text("Лучший сервер: \(b.name)").font(.headline)
                                Text(ServerAI.explain(server: b, stats: engine.stats[b.address]))
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                    HStack(spacing: 12) {
                        GlassCard { VStack { Text("\(store.library.count)").font(.title.bold()); Text("IPA в библиотеке").font(.caption) } }
                        GlassCard { VStack { Text(store.hasCert ? "Да" : "Нет").font(.title.bold()); Text("Сертификат .p12").font(.caption) } }
                    }
                    HStack(spacing: 12) {
                        GlassCard { VStack { Text("\(store.tracked.filter { $0.daysLeft <= 1 }.count)").font(.title.bold()); Text("Срочно обновить").font(.caption) } }
                        GlassCard { VStack { Text(engine.bestOK ? "OK" : "—").font(.title.bold()); Text("Anisette живой").font(.caption) } }
                    }
                    GlassCard {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Рекомендация ИИ").font(.headline)
                            let plan = PlannerAI.plan(item: store.library.first, hasCert: store.hasCert, bestServerOK: engine.bestOK)
                            Text("Маршрут: \(plan.route.rawValue) · уверенность \(plan.confidence)%")
                            ForEach(plan.steps, id: \.self) { Text("• \($0)").font(.subheadline) }
                        }
                    }
                    if let e = store.activity.first {
                        GlassCard { VStack(alignment: .leading) {
                            Text("Последнее событие").font(.headline)
                            Text(e.title); Text(e.detail).font(.caption).foregroundStyle(.secondary)
                        } }
                    }
                }.padding()
            }
            .navigationTitle("Dashboard")
            .task { if store.autoProbe && engine.servers.isEmpty { await engine.probeAll() } }
        }
    }
}

struct LibraryView: View {
    @EnvironmentObject var store: AppStore
    @State private var importing = false
    @State private var urlText = ""
    @State private var error = ""
    @State private var busy = false
    var body: some View {
        NavigationStack {
            List {
                Section("Импорт") {
                    Button("Импортировать IPA из Файлов") { importing = true }
                    HStack {
                        TextField("https://…/app.ipa", text: $urlText).autocorrectionDisabled()
                        Button(busy ? "…" : "Скачать") {
                            busy = true
                            Task {
                                do { _ = try await store.downloadIPA(from: urlText) }
                                catch let e { error = e.localizedDescription }
                                busy = false
                            }
                        }
                    }
                    if !error.isEmpty { Text(error).foregroundStyle(.red).font(.caption) }
                }
                Section("Библиотека (\(store.library.count))") {
                    ForEach(store.library) { item in
                        NavigationLink {
                            IPADetailView(item: item)
                        } label: {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.displayName).font(.headline)
                                Text("\(item.bundleID) · v\(item.version) (\(item.build)) · iOS \(item.minOS)+")
                                    .font(.caption).foregroundStyle(.secondary)
                                Text(formatBytes(item.sizeBytes)).font(.caption2).foregroundStyle(.secondary)
                            }
                        }
                    }
                    .onDelete { idx in idx.map { store.library[$0] }.forEach(store.delete) }
                }
            }
            .navigationTitle("IPA Library")
            .fileImporter(isPresented: $importing, allowedContentTypes: PickerTypes.ipa) { result in
                if case .success(let url) = result {
                    do { _ = try store.importIPA(from: url) }
                    catch let e { error = e.localizedDescription }
                }
            }
        }
    }
}

struct IPADetailView: View {
    @EnvironmentObject var store: AppStore
    @EnvironmentObject var engine: ServerEngine
    var item: LibraryItem
    var body: some View {
        List {
            Section("Приложение") {
                LabeledContent("Имя", value: item.displayName)
                LabeledContent("Bundle ID", value: item.bundleID)
                LabeledContent("Версия", value: "\(item.version) (\(item.build))")
                LabeledContent("Минимальная iOS", value: item.minOS)
                LabeledContent("Размер", value: formatBytes(item.sizeBytes))
                LabeledContent("Профиль подписи", value: item.hasProfile ? "есть" : "нет")
                LabeledContent("CodeSignature", value: item.hasCodeSignature ? "есть" : "нет")
                Text("SHA-256: \(item.sha256)").font(.caption2).textSelection(.enabled)
            }
            if !item.frameworks.isEmpty {
                Section("Frameworks") { ForEach(item.frameworks, id: \.self) { Text($0).font(.caption) } }
            }
            if !item.warnings.isEmpty {
                Section("Предупреждения ИИ") {
                    ForEach(item.warnings, id: \.self) { Text("⚠️ \($0)").font(.subheadline) }
                }
            }
            Section("План установки ИИ") {
                let plan = PlannerAI.plan(item: item, hasCert: store.hasCert, bestServerOK: engine.bestOK)
                Text("\(plan.route.rawValue) · \(plan.confidence)%").font(.headline)
                ForEach(plan.reasons, id: \.self) { Text("✅ \($0)").font(.subheadline) }
                ForEach(plan.risks, id: \.self) { Text("⚠️ \($0)").font(.subheadline) }
                ForEach(plan.steps, id: \.self) { Text("• \($0)").font(.subheadline) }
            }
            Section("Действия") {
                ShareLink(item: store.fileURL(item)) { Label("Передать IPA (LiveContainer / SideStore)", systemImage: "square.and.arrow.up") }
                ShareLink(item: store.webClipURL) { Label("Ярлыки всех приложений одним пакетом", systemImage: "square.grid.3x3.fill") }
                ShareLink(item: store.shortcutURL(item)) { Label("Shortcut этого приложения", systemImage: "bolt.fill") }
                Button("Отметить подписанным сегодня (трекер 7 дней)") { store.addTracked(name: item.displayName) }
            }
        }
        .navigationTitle(item.displayName)
    }
}

struct InstallView: View {
    @EnvironmentObject var store: AppStore
    @EnvironmentObject var engine: ServerEngine
    @State private var sourceURL = ""
    @State private var source: SourceFile? = nil
    @State private var error = ""
    @State private var importingPairing = false
    @State private var pairingInfo = ""
    @State private var vpnStatus = "не проверялся"
    @State private var anisetteStatus = ""
    var body: some View {
        NavigationStack {
            List {
                Section("Источник AltStore / SideStore") {
                    TextField("https://…/source.json", text: $sourceURL).autocorrectionDisabled()
                    Button("Загрузить источник") {
                        Task {
                            do { source = try await Sources.fetch(sourceURL); error = "" }
                            catch let e { error = e.localizedDescription }
                        }
                    }
                    if !error.isEmpty { Text(error).foregroundStyle(.red).font(.caption) }
                }
                if let source {
                    Section(source.name ?? "Приложения") {
                        ForEach(source.apps) { app in
                            VStack(alignment: .leading, spacing: 4) {
                                Text(app.name).font(.headline)
                                Text("v\(app.ver) · \(app.bundleIdentifier ?? "")").font(.caption).foregroundStyle(.secondary)
                                if let u = app.url {
                                    HStack {
                                        Button("В библиотеку") {
                                            Task {
                                                do { _ = try await store.downloadIPA(from: u) }
                                                catch let e { error = e.localizedDescription }
                                            }
                                        }
                                        if let lc = URL(string: "livecontainer://install?url=\(u.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? u)") {
                                            Link("В LiveContainer", destination: lc)
                                        }
                                    }.font(.subheadline)
                                }
                            }
                        }
                    }
                }
                Section("Готовность подписи Apple ID (модель SideStore)") {
                    Text(PairingStore.hasPairing() ? "✅ Pairing-файл в Keychain" : "❌ Pairing-файл не импортирован")
                    if !store.pairingStatus.isEmpty { Text(store.pairingStatus).font(.caption).foregroundStyle(.secondary) }
                    if !pairingInfo.isEmpty { Text(pairingInfo).font(.caption).foregroundStyle(.secondary) }
                    Button("Импортировать pairing-файл") { importingPairing = true }
                    Button("Вставить pairing из буфера") {
                        if let text = UIPasteboard.general.string {
                            store.pairingStatus = PairingStore.importText(text)
                            store.log("Pairing из буфера", store.pairingStatus, ok: store.pairingStatus.hasPrefix("✅"))
                        } else {
                            store.pairingStatus = "❌ Буфер пуст: скопируй текст pairing-файла (XML-plist или base64)"
                        }
                    }
                    Text("Если файл серый в picker: Файлы → долгое нажатие на pairing → Поделиться → NextStore AI (Открыть в). Или скопируй содержимое файла текстом и нажми Вставить из буфера.")
                        .font(.caption).foregroundStyle(.secondary)
                    Text("Pairing делается один раз по кабелю (iLoader/AltServer), дальше без ПК. Файл хранится только в Keychain.")
                        .font(.caption).foregroundStyle(.secondary)
                    HStack {
                        Text("LocalDevVPN: \(vpnStatus)")
                        Spacer()
                        Button("Проверить") {
                            vpnStatus = "проверяю…"
                            Task { vpnStatus = await LocalDevVPNCheck.probe() ? "✅ отвечает 10.7.0.1:62078" : "❌ не отвечает, включи LocalDevVPN" }
                        }
                    }
                    Text(engine.bestOK ? "✅ Anisette-сервер живой: \(engine.best?.name ?? "")" : "❌ Anisette не проверен, вкладка Servers")
                    Button("Проверить anisette v3 provisioning") {
                        anisetteStatus = "проверяю…"
                        Task {
                            if let best = engine.best {
                                anisetteStatus = await AnisetteV3.check(server: best.address)
                            } else { anisetteStatus = "❌ Сначала проверь серверы во вкладке Servers" }
                        }
                    }
                    if !anisetteStatus.isEmpty { Text(anisetteStatus).font(.caption).foregroundStyle(.secondary) }
                    Text("Стек SideStore: AltSign GrandSlam + anisette v3 + minimuxer + LocalDevVPN, AGPL-3.0, источник в NOTICE.md. NextStore проверяет условия и не имитирует подпись.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                AppleIDSignSection()
                Section("Честно о подписи") {
                    Text("Форк SideStore (AGPL-3.0): цикл 1 — SRP-ядро входа Apple ID, ИИ серверов, гейты pairing/VPN/anisette. Сама подпись и установка в систему включаются следующими циклами (GrandSlam-транспорт, developer services, minimuxer) и не имитируются. Пока работает маршрут LiveContainer гостем.")
                        .font(.subheadline)
                }
            }
            .navigationTitle("Install & Sign")
            .fileImporter(isPresented: $importingPairing, allowedContentTypes: PickerTypes.pairing) { result in
                if case .success(let url) = result {
                    let scoped = url.startAccessingSecurityScopedResource()
                    defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                    if let data = try? Data(contentsOf: url) {
                        store.pairingStatus = PairingStore.importData(data)
                        store.log("Pairing импортирован", store.pairingStatus, ok: store.pairingStatus.hasPrefix("✅"))
                    } else { pairingInfo = "Не удалось прочитать файл" }
                }
            }
        }
    }
}

struct LiveContainerView: View {
    @EnvironmentObject var store: AppStore
    var body: some View {
        NavigationStack {
            List {
                Section("Состояние") {
                    Text("LiveContainer подписывает гостей своим сертификатом в JIT-less режиме или обходит codesign при JIT. NextStore передаёт IPA через Share Sheet / livecontainer://install.")
                        .font(.subheadline)
                    if let lc = URL(string: "livecontainer://") {
                        Link("Открыть LiveContainer", destination: lc)
                    }
                }
                Section("Диагностика") {
                    Text("• Гость без своих entitlements").font(.subheadline)
                    Text("• Расширения гостя не регистрируются").font(.subheadline)
                    Text("• Remote push гостям не работает").font(.subheadline)
                    Text("• Контейнеры гостей не изолированы друг от друга").font(.subheadline)
                    Text("• Разрешения общие на всех гостей").font(.subheadline)
                }
                Section("IPA из библиотеки") {
                    ForEach(store.library) { item in
                        ShareLink(item: store.fileURL(item)) { Text("Передать \(item.displayName)") }
                    }
                    if store.library.isEmpty { Text("Библиотека пуста").foregroundStyle(.secondary) }
                }
                Section("Ярлыки на домашний экран") {
                    Text("iOS не даёт молча ставить иконки. NextStore сам собирает пакет: один профиль на все приложения, одна установка в Настройках — все иконки появляются сами. Новые IPA попадают в пакет автоматически.")
                        .font(.subheadline)
                    if store.library.isEmpty {
                        Text("Сначала импортируй IPA в Library").foregroundStyle(.secondary)
                    } else {
                        ShareLink(item: store.webClipURL) {
                            Label("Все ярлыки одним разом (\(store.library.count))", systemImage: "square.grid.3x3.fill")
                        }
                        Text("Открой файл, затем Настройки → Профиль загружен → Установить. Удаление профиля убирает все иконки сразу.")
                            .font(.caption).foregroundStyle(.secondary)
                        ForEach(store.library) { item in
                            ShareLink(item: store.shortcutURL(item)) {
                                Label("Shortcut без профиля: \(item.displayName)", systemImage: "bolt.fill")
                            }
                        }
                        Text("Shortcut добавляется в 2 касания, иконку и имя на домашнем экране ставит пользователь — полной автоматики iOS там не даёт.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    Button("Пересобрать пакет ярлыков") { store.regenerateShortcuts() }
                }
            }
            .navigationTitle("LiveContainer")
        }
    }
}
