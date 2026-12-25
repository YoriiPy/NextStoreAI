# NextStore AI

Clean-room аналог-помощник SideStore с ИИ-центром. Переименование и развитие
SideAI Store v0.1.0 в полноценную платформу управления IPA.

Код SideStore и LiveContainer (AGPL-3.0) не копировался. Использованы только
публичные форматы: `servers.json`, anisette v3 `/v3/client_info`, формат
источников AltStore, `livecontainer://install`.

## Исследование

- SideStore (AGPL-3.0): форк AltStore без AltServer. GrandSlam вход Apple ID,
  anisette, minimuxer (lockdown muxer внутри песочницы iOS), EM Proxy /
  LocalDevVPN loopback, pairing-файл, подпись личным сертификатом.
  Слабые места: вылеты входа при мёртвых anisette-серверах и Xcode-идентичности,
  ручная настройка серверов, путаница servers.json vs адрес сервера.
- AltStore: AltServer на ПК, источники source.json (apps, versions,
  downloadURL), подпись Apple ID, обновление каждые 7 дней на free аккаунте.
- LiveContainer (AGPL-3.0): лаунчер гостей без установки в систему, один
  App ID, JIT-less подпись сертификатом хоста через Security.framework,
  при JIT codesign обходится. Ограничения: entitlements гостя не применяются,
  расширения не регистрируются, remote push нет, контейнеры гостей не
  изолированы, разрешения общие.

## Что реально работает (v1.0.0)

- 9 вкладок: Dashboard, Library, Install & Sign, LiveContainer, Servers,
  AI Assistant, Certificates, Activity, Settings. Liquid Glass карточки,
  тёмная/светлая тема.
- ИИ серверов: официальный список, реальный GET /v3/client_info каждому,
  EWMA скорости, доля успехов, UCB-бандит, штраф Xcode-идентичности,
  история, ручной выбор, свои серверы, экспорт servers.json из одного лучшего.
- IPA Library: импорт из Файлов, скачивание по https, инспектор ZIP
  (bundle id, версия, min iOS, профиль, CodeSignature, frameworks,
  расширения, SHA-256, предупреждения), удаление, детали.
- ИИ-планировщик маршрута: LiveContainer / SideStore / вручную с причинами,
  рисками, шагами и уверенностью. Результат не имитируется.
- Install & Sign: источники AltStore/SideStore, приложения и версии,
  скачивание в библиотеку, передача в LiveContainer.
- LiveContainer: передача IPA, диагностика ограничений, открытие приложения.
- Certificates: импорт .p12, проверка пароля локально Security.framework,
  хранение только Keychain ThisDeviceOnly, трекер подписи 7 дней,
  локальное напоминание за день.
- Activity: журнал операций. Settings: автопроверка, напоминания, тема,
  честные ограничения.
- Тесты: скоринг серверов, сравнение версий, маршруты планировщика,
  штраф Xcode-идентичности.

## Честные ограничения iOS

- Полной подписи Apple ID внутри нет и не имитируется. Настоящий путь:
  GrandSlam SRP-6a + 2FA, developer services, anisette provisioning,
  minimuxer, pairing, LocalDevVPN. Это годы работы команды SideStore.
- Реальную подпись делают LiveContainer (JIT-less, своим сертификатом),
  SideStore/AltStore (личным сертификатом через pairing + lockdown).
  NextStore готовит IPA, выбирает сервер и маршрут, передаёт файл.
- Прямая установка IPA в систему из обычного приложения невозможна.
- Гости LiveContainer без своих entitlements, расширений и remote push,
  контейнеры не изолированы. Обойти изнутри нельзя.
- Free аккаунт: 3 приложения, 10 App ID в неделю, подпись 7 дней.
- Anisette-сервер видит IP и идентификатор provisioning. Пароль Apple ID
  ему не отправляется. Отдельный Apple ID для сайдлоада безопаснее.
- Приватные ключи и пароли не отправляются сторонним серверам.

## Сборка

GitHub Actions (macos-26, XcodeGen) собирает unsigned IPA и публикует релиз
v1.0.0. Установка: AltStore / SideStore / LiveContainer со своей подписью.

## Лицензия

MIT, свой код. SideStore и LiveContainer — AGPL-3.0, их код не использован.
