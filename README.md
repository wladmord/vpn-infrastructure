# VPN-инфраструктура

Главный VPN-сервер (wg-easy для клиентов) + балансировщик туннелей к зарубежным
серверам-выходам + Telegram-бот управления.

Все IP и домены в документации — примеры (`*.example.com`, `203.0.113.x`,
`198.51.100.x`, `test1`/`test2`). Внешний IP главного сервера обозначен как
`XX.XX.XX.XX` («внешний IP адрес сервера») — подставь свой реальный.

## Архитектура

```
                        ┌──────────────────────────────┐
                        │  vpn-main.example.com        │
                        │  (главный, XX.XX.XX.XX *)    │
                        │                              │
 клиенты WireGuard ────►│  wg-easy (docker)            │
 (телефоны, роутеры)    │    клиенты 10.8.0.x          │
                        │        │ SNAT 10.42.42.0/24   │
                        │  wg-balance (балансировщик)  │
                        │    ├─ туннель wg0 ──────────────► vpn1.example.com  (203.0.113.11)
                        │    └─ туннель onedash ─────────► vpn2.example.com  (203.0.113.12)
                        │                              │
                        │  vpn-telegram-bot (управление│
                        └──────────────────────────────┘

\* `XX.XX.XX.XX` — внешний IP адрес сервера (пример; в реальном конфиге —
   домен или IP главного сервера). `203.0.113.11/12` — примеры адресов
   зарубежных выходов.
```

- **Главный сервер** — принимает клиентов WireGuard (wg-easy, контейнер).
  Весь клиентский трафик равномерно распределяется по туннелям к зарубежным
  выходам; если выход падает, нагрузка полностью уходит на живые.
- **Выходы** — чистые зарубежные серверы с WireGuard и NAT
  (пример: `vpn1.example.com`, `vpn2.example.com`).

## Компоненты

| Каталог | Назначение |
|---|---|
| `wg-balance/` | Балансировщик: policy routing, fwmark, health-check туннелей, динамические выходы |
| `wg-telegram-bot/` | Telegram-бот: клиенты, QR/конфиги, туннели, закрепления, установка новых серверов, восстановление из бэкапа |
| `wg-vk-bot/` | VK-бот (Bots Long Poll): тот же функционал, что у Telegram-бота; `vk_bot.py` + общий `vpn_core.py` |
| `wg-telegram-monitor/`, `wg-vk-monitor/` | Oneshot-проверки здоровья выходов по systemd-таймеру с алертами в чат |
| `wg-restore/` | Восстановление серверов из ночного бэкапа (`vpn-restore.sh`, `secrets.env.example`) |
| `net-guard/` | Сторож дефолтного маршрута: авто-лечение eth0 при молчаливой потере маршрута |
| `apt-upgrade/` | Ночное обновление пакетов по таймеру (04:00 локального времени) + принудительная перезагрузка |
| `scripts/` | Хелперы деплоя и SSH (пароль только через переменную окружения) |

## Адресация (пример)

- клиенты wg-easy: `10.8.0.0/24` (+ ULA `fdcc:ad94:bacf:61a3::/64`);
- клиентский трафик на хосте: `10.42.42.0/24` (мост к контейнеру wg-easy);
- адреса туннелей: `10.8.0.2/32`, `10.8.0.3/32`, … + `fdcc:ad94:bacf:61a4::cafe:N/128`;
- важно: у нового туннеля адреса не должны пересекаться с существующими
  туннелями и клиентами (бот подбирает их сам).

## Установка (главный сервер, Debian/Ubuntu)

1. **wg-easy** — по официальной документации (docker). Endpoint у клиентов —
   домен главного сервера, порт 51820/udp.
2. **Балансировщик**:
   ```bash
   mkdir -p /usr/local/lib/wg-balance /etc/wg-balance/exits.d /run/wg-balance
   cp wg-balance/balance.py /usr/local/lib/wg-balance/ && chmod 755 /usr/local/lib/wg-balance/balance.py
   cp wg-balance/exits.ini /etc/wg-balance/   # правишь host/config под свои выходы
   cp wg-balance/wg-balance.service /etc/systemd/system/
   systemctl enable --now wg-balance
   ```
3. **Telegram-бот**:
   ```bash
   mkdir -p /usr/local/lib/vpn-telegram-bot /etc/vpn-telegram-bot
   cp wg-telegram-bot/bot.py /usr/local/lib/vpn-telegram-bot/
   cp -r wg-telegram-bot/vendor /usr/local/lib/vpn-telegram-bot/
   cp wg-telegram-bot/vpn-telegram-bot.service /etc/systemd/system/
   cat > /etc/vpn-telegram-bot/secrets.env <<'EOF'
   TELEGRAM_BOT_TOKEN=...
   TELEGRAM_CHAT_ID=...
   WG_EASY_URL=http://127.0.0.1:51821
   WG_EASY_PASSWORD=...
   EOF
   chmod 600 /etc/vpn-telegram-bot/secrets.env
   systemctl enable --now vpn-telegram-bot
   ```

## Telegram-бот

- **📋 Клиенты** — список, создание, включение/отключение, удаление,
  выгрузка `.conf` и QR-кода (PNG).
- **🚇 Туннели** — статус выходов и какой клиент через какой туннель идёт
  (по живой выборке трафика).
- **🚇 Туннель** (в карточке клиента) — закрепление клиента за приоритетным
  туннелем; при недоступности туннеля клиент автоматически уходит на живой.
  Действует на новые соединения (установленные сессии сохраняют туннель до
  переподключения).
- **📤 Загрузить туннель** — прислать wg-quick `.conf` как документ; файл
  попадает в `/etc/wg-balance/exits.d/` и включается в балансировку за
  ~10–20 секунд. Имя файла = имя интерфейса; обязателен `Endpoint = host:port`;
  опционально `# label = Имя`. Максимум 5 выходов. Удаление файла убирает туннель.
- **🛠 Новый сервер** — мастер установки WireGuard на свежий сервер по SSH
  (IP/домен, логин, пароль — сообщение удаляется из чата): ставит пакет,
  генерирует ключи, включает форвардинг/NAT, создаёт туннель с
  непересекающимися адресами. IPv6 на новом сервере необязателен: если его нет,
  туннель будет v4-only (балансировщик не будет слать через него IPv6-трафик).
  В конце — на выбор: получить `.conf` файлом или сразу включить в балансировку.

## Маршрутизация (кратко)

- mangle PREROUTING: SNAT-маппинг клиентов (`10.8.0.X → 10.42.42.(128+X)`
  внутри контейнера wg-easy) → хост видит каждого клиента отдельно;
- fwmark на соединение + round-robin по живым выходам, таблицы
  маршрутизации 200+ (v4) / 201+ (v6), приоритеты ip rule 45+/90+;
- недоступный выход: его таблица перенацеливается на живой (failover
  закреплённых клиентов без смены меток);
- Telegram-трафик самого хоста (bot API) идёт через туннели с SNAT
  (цепочка `WG-BALANCE-TG-SNAT`), балансируясь вместе с клиентами.

## VK-бот

Те же функции, что у Telegram-бота, но через Bots Long Poll группы VK:
клиенты, конфиги/QR, туннели и закрепления, загрузка `.conf` документом,
мастер «Новый сервер», перезагрузка серверов, восстановление из бэкапа.
Транспортно-независимая логика (API wg-easy, SSH-провижининг, iptables-
учёт, статус балансировщика) — в `vpn_core.py`. Секреты — только в
`/etc/vpn-vk-bot/secrets.env` (0600): `VK_GROUP_TOKEN`, `VK_PEER_ID`,
`VK_GROUP_ID`, `WG_EASY_PASSWORD`, при необходимости `EXIT_SSH_PASSWORD[_SLUG]`.

## Мониторы выходов (`wg-telegram-monitor/`, `wg-vk-monitor/`)

Oneshot-сервисы по systemd-таймеру: читают `/run/wg-balance/status.json`,
при смене состояния выходов шлют алерт в чат. Требуют свой `secrets.env`
с токенами (0600). Обновления пакетов происходят ночью по таймеру
(`apt-upgrade/`, 04:00 локального времени) с перезагрузкой после — ночных
«молчаливых» сюрпризов от `unattended-upgrades` больше нет.

## Восстановление из бэкапа (`wg-restore/`)

Ночной бэкап конфигурации всех серверов с домашнего сервера (rsync-пулл по
SSH в `/data/Backup_vpn_server/<домен>/<YYYY-MM-DD>` + симлинк `latest`,
ротация 30 дней). Кнопка ♻️ в обоих ботах: выбор сервера → подтверждение →
`vpn-restore.sh <домен> [дата|latest]` через `systemd-run` (скрипт переживает
перезапуск ботов). Перед перезаписью текущее состояние цели сохраняется в
`/root/restore-backup-<время>` на самой цели; WireGuard-интерфейсы при этом
не трогаются. Итоговый отчёт пишется в `/run/vpn-restore-last-report.txt`,
оба бота доставляют его при старте. Секреты (`wg-restore/secrets.env`,
0600): пароль пользователя домашнего сервера для rsync и root-пароли выходов.

## net-guard

Сторож дефолтного маршрута главного сервера (systemd-таймер раз в 30 с):
проверяет `default via <gw> dev eth0`, наличие внешнего адреса на eth0 и
пинг шлюза. При сбое сам делает `systemctl restart systemd-networkd` →
`netplan apply` → `systemctl restart wg-balance` и шлёт уведомление в
Telegram через токен бота. Лог: `/var/log/net-guard.log`. Появился после
инцидентов, когда ночные автообновления (`unattended-upgrades` + needrestart)
перезапускали `systemd-networkd`, и eth0 молча теряла IPv4-маршрут до
ручной перезагрузки. `unattended-upgrades` отключён; вместо него обновления
идут по ночному таймеру `apt-upgrade/` с принудительной перезагрузкой —
чистый ребут снимает проблему целиком. net-guard остаётся подстраховкой
на случай любых других потерь маршрута.

## Ночное обновление пакетов (`apt-upgrade/`)

systemd-таймер `vpn-apt-upgrade.timer` (04:00 локального времени сервера,
`Persistent=true` — пропущенный запуск догоняет при загрузке) запускает
oneshot-сервис: `apt-get update && apt-get -y upgrade` (без интерактивных
вопросов, старые конфиги сохраняются), `autoremove`/`autoclean`, затем
принудительная перезагрузка. Если apt зависнет — сервис убьёт его по
таймауту 40 минут, и перезагрузка состоится в любом случае. Ход обновлений
пишется в `/var/log/vpn-apt-upgrade.log`. После ребута wg-balance, боты,
мониторы и net-guard поднимаются сами по своим автозагрузкам.

Установка:
```bash
cp apt-upgrade/vpn-apt-upgrade.sh /usr/local/sbin/ && chmod 755 /usr/local/sbin/vpn-apt-upgrade.sh
cp apt-upgrade/vpn-apt-upgrade.{service,timer} /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now vpn-apt-upgrade.timer
```

## Деплой после правок

```bash
SSH_PASSWORD='<пароль>' python3 scripts/deploy-balance.py vpn-main.example.com
SSH_PASSWORD='<пароль>' python3 scripts/deploy-bot.py vpn-main.example.com
```
