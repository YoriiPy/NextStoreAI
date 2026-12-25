import Foundation
import BackgroundTasks
import UserNotifications

// Фоновое обновление контента. Честный предел iOS:
// BGAppRefresh даёт ~30 секунд, BGProcessingTask — минуты на зарядке и Wi-Fi,
// момент запуска выбирает система, гарантии нет.
// Сама подпись в фоне невозможна: её делают LiveContainer/SideStore/AltStore,
// им нужен pairing + lockdown и часто действие пользователя.
// NextStore в фоне: проверяет срок подписи и серверы, пересобирает пакет
// ярлыков, готовит всё к продлению и уведомляет, когда нужно одно нажатие.
enum BackgroundRefresh {
    static let refreshID = "com.gasan.nextstore.refresh"
    static let processingID = "com.gasan.nextstore.processing"

    static func register() {
        BGTaskScheduler.shared.register(forTaskWithIdentifier: refreshID, using: nil) { task in
            handle(task, processing: false)
        }
        BGTaskScheduler.shared.register(forTaskWithIdentifier: processingID, using: nil) { task in
            handle(task, processing: true)
        }
    }

    static func schedule() {
        let refresh = BGAppRefreshTaskRequest(identifier: refreshID)
        refresh.earliestBeginDate = Date(timeIntervalSinceNow: 4 * 3600)
        try? BGTaskScheduler.shared.submit(refresh)

        let processing = BGProcessingTaskRequest(identifier: processingID)
        processing.requiresNetworkConnectivity = true
        processing.requiresExternalPower = true
        // Ночное окно: система сама выберет момент на зарядке.
        processing.earliestBeginDate = nextNight()
        try? BGTaskScheduler.shared.submit(processing)
    }

    private static func nextNight() -> Date {
        var cal = Calendar.current
        cal.timeZone = .current
        var comps = cal.dateComponents([.year, .month, .day], from: Date())
        comps.hour = 3; comps.minute = 0
        var date = cal.date(from: comps) ?? Date(timeIntervalSinceNow: 8 * 3600)
        if date <= Date() { date = cal.date(byAdding: .day, value: 1, to: date) ?? date }
        return date
    }

    private static func handle(_ task: BGTask, processing: Bool) {
        schedule() // следующий цикл ставим сразу, до работы
        let work = Task { @MainActor in
            let store = AppStore()
            let engine = ServerEngine()
            await engine.probeAll()
            store.regenerateShortcuts()
            let urgent = store.tracked.filter { $0.daysLeft <= 1 }
            let soon = store.tracked.filter { $0.daysLeft == 2 }
            if !urgent.isEmpty {
                notify(title: "Подпись истекает",
                       body: urgent.map(\.name).joined(separator: ", ")
                           + ": открой NextStore, продление в одно нажатие через LiveContainer/SideStore")
            } else if processing && !soon.isEmpty {
                notify(title: "Скоро продление подписи",
                       body: soon.map(\.name).joined(separator: ", ") + ": осталось около суток")
            }
            UserDefaults.standard.set(Date(), forKey: "lastBackgroundRun")
            UserDefaults.standard.set(engine.status, forKey: "lastBackgroundStatus")
            store.log(processing ? "Фоновая обработка" : "Фоновое обновление",
                      "\(engine.status) · срочно: \(urgent.count)")
            task.setTaskCompleted(success: true)
        }
        task.expirationHandler = {
            work.cancel()
            task.setTaskCompleted(success: false)
        }
    }

    private static func notify(title: String, body: String) {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        let req = UNNotificationRequest(identifier: "bg-\(title)-\(Int(Date().timeIntervalSince1970 / 3600))",
                                        content: content, trigger: nil)
        UNUserNotificationCenter.current().add(req)
    }
}
