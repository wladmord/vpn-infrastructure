# CHANGELOG

Все значимые изменения в этом репозитории документируются здесь.
Формат версий — семантический: `MAJOR.MINOR.PATCH`.

- **MAJOR** — ломающие изменения схемы (переезд компонентов, смена форматов конфигов).
- **MINOR** — новая функциональность, обратно совместимая.
- **PATCH** — исправления, документация, мелкие доработки.

Текущая версия дублируется в файле `VERSION`.
Живые серверы обновляются под контролем версии: перед применением изменений
смотри сюда, чтобы понимать, что именно меняется и где откатываться.

## [1.2.0] — 2026-12-23

### Добавлено
- `docs/amneziawg-migration.md` — плейбук миграции туннелей main↔exit на
  AmneziaWG (обфускация WireGuard) с сохранением архитектуры wg-balance.
- `wg-balance/wg-balance.service.d/pin-port.conf` — drop-in юнита wg-balance:
  после рестарта сервиса восстанавливает `ListenPort` из всех конфигов
  `exits.d/*.conf` (wg-balance сам ListenPort из конфига не читает).
- `wireguard/wg-quick-awg-override.conf` — drop-in юнита `wg-quick@`, чтобы
  после перезагрузки exit-ноды интерфейсы поднимались через awg-quick
  (системный `/usr/bin/wg-quick` не умеет парсить awg-параметры Jc/Jmin/Jmax/S1–S4/H1–H4).

### Изменено (на живых серверах, вне репо)
- Оба туннеля (vpn1, vpn2) переведены на AmneziaWG со своими наборами
  junk-параметров. Параметры обфускации — секреты, хранятся только в конфигах
  на серверах (`/etc/wireguard/` на exit, `/etc/wg-balance/exits.d/` на main),
  в репозиторий не коммитятся.
- Направление инициации развёрнуто: exit-ноды сами стучатся на main
  (Endpoint на exit → зафиксированный ListenPort на main). Причина:
  провайдерская фильтрация флоу у aeza — входящий UDP на exit-ноды режется,
  исходящий с них проходит. См. плейбук.

## [1.1.0] — 2026-12-21

### Исправлено
- Шаблон провижининга нового exit-сервера (`REMOTE_INSTALL_SCRIPT` в
  `wg-telegram-bot/bot.py` и `wg-vk-bot/vpn_core.py`): при `FORWARD DROP` на
  exit (docker/amnezia-образы) трафик клиентов ронялся. Добавлен helper
  `/usr/local/sbin/wg-forward-fix`, вызываемый из PostUp/PostDown, который
  гарантированно вставляет ACCEPT-правила в DOCKER-USER (или FORWARD).

## [1.0.0] — 2026-12-20

- Исходное состояние репозитория: wg-balance, wg-easy, боты (telegram/vk),
  мониторы, duckdns, backup, net-guard, apt-upgrade, wg-restore.
