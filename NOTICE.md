# NOTICE — источники и лицензии

NextStore AI развивается как форк/интеграция экосистемы SideStore.
Чужой код не выдаётся за свой. Исходники открыты: https://github.com/YoriiPy/NextStoreAI

## Upstream

- **SideStore** — https://github.com/SideStore/SideStore — AGPL-3.0.
  Форк AltStore без AltServer: GrandSlam вход Apple ID, anisette,
  minimuxer, LocalDevVPN, подпись личным сертификатом.
- **AltStore** — https://github.com/altstoreio/AltStore — AGPL-3.0 (Riley Testut).
- **AltSign** (SideStore fork) — https://github.com/SideStore/AltSign — AGPL-3.0.
  GrandSlam SRP-6a, developer services, подпись IPA.
- **minimuxer** — https://github.com/SideStore/minimuxer — AGPL-3.0.
  Lockdown muxer внутри песочницы iOS, пара с LocalDevVPN.
- **LiveContainer** — https://github.com/LiveContainer/LiveContainer — AGPL-3.0.
  Гостевые приложения без установки, JIT-less подпись сертификатом хоста.
- **Roxas** — MIT. **idevice** — MIT.

## Условия

При включении кода AGPL-3.0 компонентов весь NextStore AI распространяется
под AGPL-3.0: исходники открыты, NOTICE сохраняется, изменения помечаются.
До включения upstream-кода текущий код NextStore написан с нуля по публичным
форматам (servers.json, anisette v3 /v3/client_info, source.json,
livecontainer://), что честно отмечено в README и в приложении.
