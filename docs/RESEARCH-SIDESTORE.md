# Исследование: форк SideStore и подпись Apple ID

Дата: 25.12.2026. Источники: SideStore/SideStore, SideStore/minimuxer,
SideStore/AltSign, LiveContainer/LiveContainer, CONTRIBUTING SideStore,
документация anisette v3 (omnisette), лимиты free Personal Team.

## Лицензии
SideStore, AltStore, AltSign, minimuxer, LiveContainer — AGPL-3.0.
Форк разрешён при: исходники открыты, NOTICE с источником, изменения
помечены, весь продукт под AGPL-3.0. Roxas и idevice — MIT.
См. NOTICE.md в корне.

## Как устроен SideStore
- AltStore target: почти весь функционал, источники, обновление приложений.
- AltSign: GrandSlam вход (SRP-6a, 2048-bit RFC5054, SHA-256, PBKDF2),
  2FA, developer services: team, устройство, сертификат, App ID,
  provisioning profile, подпись IPA личным сертификатом.
- Anisette v3: GET /v3/client_info, WebSocket /v3/provisioning_session
  (GiveIdentifier, spim/cpim, ptm/tk, adi_pb), POST /v3/get_headers.
  Identity хранится локально, пароль Apple ID серверу не уходит,
  сервер видит IP и provisioning-идентификатор.
- minimuxer (Rust): lockdown muxer в песочнице, реплика usbmuxd.
- em_proxy + LocalDevVPN (WireGuard из App Store): loopback-туннель,
  lockdown 10.7.0.1:62078, установка подписанного IPA без ПК.
- Pairing-файл: один раз по кабелю (iLoader/AltServer/SideServer),
  дальше untethered. UDID устройства вшивается в Info.plist при установке.
- Сборка форка: clone --recurse-submodules, CodeSigning.xcconfig,
  prebuilt minimuxer/em_proxy из Actions, make build fakesign ipa,
  BUNDLE_ID_SUFFIX. CocoaPods может понадобиться.

## Лимиты free Apple ID
3 приложения на устройстве (сам стор занимает слот), 10 App ID в неделю
(расширение = отдельный App ID), профиль 7 дней, 3 устройства.
Платный аккаунт: профиль до года, без лимита 3 приложений.

## LiveContainer
Гости без установки, лимиты 3/10 не применяются, несколько версий и
контейнеров. JIT: codesign обойдён. JIT-less: ZSign переподписывает гостя
сертификатом хоста, сертификат экспортируется из SideStore/AltStore.
Ограничения: entitlements гостя не применяются, разрешения общие,
контейнеры не изолированы, расширения не регистрируются, remote push
не работает. Есть сборка LiveContainer+SideStore в одном IPA.

## План NextStore циклами
1. Готово: ИИ серверов, библиотека IPA, ярлыки WebClip/Shortcuts,
   фоновое обновление, pairing-импорт, проверка LocalDevVPN, NOTICE.
2. Дальше: anisette v3 provisioning клиент (WebSocket, adi_pb в Keychain),
   GrandSlam SRP вход через AltSign как AGPL-зависимость,
   developer services (team/device/cert/AppID/profile),
   minimuxer как зависимость, установка через lockdown.
3. Каждый этап: сборка в Actions, тесты, честный статус в приложении.
   Подпись не имитируется до реального результата на устройстве Гасана.
