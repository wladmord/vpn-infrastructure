# VPN-инфраструктура: балансировщик WireGuard-выходов + Telegram-мониторинг

Приватный репозиторий с конфигурацией главного VPN-сервера (95.181.213.69).

## Архитектура

1. **Сервер `vpn` — главный.** Принимает клиентов (wg-easy, подсеть 10.42.42.0/24,
   порт UDP 51820, панель управления TCP 51821).
2. **`vpn1` и `vpn2` — зарубежные выходы** (задаются доменами
   `wladmord-test1.duckdns.org` и `wladmord-test2.duckdns.org`, а не IP-адресами).
3. Оба туннеля подняты одновременно. Клиентский трафик распределяется **50/50 по
   соединениям** (механизм fwmark/connmark в iptables, не ECMP — ядро Linux
   некорректно балансирует device-only маршруты).
4. Если один выход недоступен — весь трафик автоматически переключается на второй.
   Если оба недоступны — трафик блокируется (blackhole), утечки через прямой
   выход нет.

Старая схема active/standby (wg-failover + wg-panel) **удалена**. Её бэкап и
скрипт отката — в каталоге `backup-wg-failover/`.

## Состав

### `wg-balance/` — балансировщик выходов
- `balance.py` — сервис балансировки: каждые 10 секунд проверяет оба выхода
  (DNS + handshake WireGuard + HTTPS через интерфейс), управляет маршрутами
  (таблицы 200/201/202, приоритеты правил ip rule 89–98) и метками iptables
  (цепочки WG-BALANCE-V4/V6, маркировка 0x2/0x3, служебная маркировка 0x1).
  Состояние пишется в `/run/wg-balance/status.json`.
- `exits.ini` — настройки: пороги падения/восстановления, подсети клиентов,
  таблицы маршрутизации, описания выходов (домены, конфиги, метки).
- `wg-balance.service` — юнит systemd (Type=simple, Restart=always).

Ключевые правила маршрутизации (устанавливаются скриптом):
| pref | правило | назначение |
|------|---------|------------|
| 50 | `from 95.181.213.69 lookup main` | ответы сервисов хоста — напрямую |
| 89 | `from 10.42.42.1 lookup main` | трафик шлюза подсети клиентов |
| 90/91 | `fwmark 0x2/0x3 → таблицы выходов` | балансировка по меткам |
| 97 | `fwmark 0x1 lookup main` | служебный трафик (ответы wg-easy: 51820/51821) |
| 98 | `from 10.42.42.0/24 → таблица первого выхода` | fallback клиентского трафика |
| 190/191 | `from <IP туннеля> → check-таблицы` | маршруты проверок балансировщика |

> Важно: правило pref 97 (fwmark 0x1) обязано стоять **выше** pref 98 —
> иначе ответы контейнера wg-easy (10.42.42.42) уходят в туннели, и клиенты
> не могут установить соединение. Этот кейс был реальным инцидентом.

### `wg-telegram-monitor/` — мониторинг и уведомления
- `monitor.py` — раз в 30 секунд (таймер) проверяет оба выхода независимо от
  балансировщика (DNS, интерфейс, handshake < 180 с, HTTPS через туннель),
  сравнивает со статусом балансировщика и шлёт в Telegram: падение/восстановление
  выхода, смену режима маршрутизации (balanced → single → none), отсутствие
  данных балансировщика. Неотправленные сообщения складываются в очередь
  (sqlite) и досылаются при восстановлении связи.
- `exits.ini` — список выходов и порог неисправности.
- `vpn-telegram-setup` — интерактивная настройка (token и chat ID вводятся
  скрыто, сохраняются в `/etc/vpn-telegram-monitor/secrets.env` с правами 0600).
- `vpn-telegram-monitor.service`, `.timer` — юниты systemd.

### `wg-telegram-bot/` — бот управления клиентами
- `bot.py` — Telegram-бот (только стандартная библиотека Python) для
  управления клиентами wg-easy без входа в панель: список клиентов с
  индикатором вкл/выкл, создание клиента (по имени из чата), выгрузка
  конфигурации (.conf) и QR-кода, включение/отключение, удаление,
  просмотр статуса балансировщика. Работает через wg-easy v15 API
  (`/api/auth/password`, `/api/client`, …) с session-cookie и ре-логином
  при 401. Доступ ограничен одним chat ID из secrets.env.
  Клиент Bot API использует постоянные HTTPS-соединения (два: отдельное
  для long-poll getUpdates и для отправки, с блокировкой) — роут до
  api.telegram.org нестабилен, повторное TLS-рукопожатие давало задержки
  до ~20 с. Ответ на callback-кнопку уходит в фоновом потоке, чтобы не
  задерживать ответ пользователю.
- `vpn-telegram-bot.service` — юнит systemd (Restart=always, TimeoutStopSec=45
  — остановка ждёт завершения long-poll).

Секреты (`/etc/vpn-telegram-bot/secrets.env`, 0600): TELEGRAM_BOT_TOKEN,
TELEGRAM_CHAT_ID, WG_EASY_PASSWORD (пароль администратора wg-easy).

### `wireguard/` — конфиги туннелей главного сервера
- `wg0.conf` — туннель к vpn1 (`wladmord-test1.duckdns.org`).
- `pool/onedash.conf` — туннель к vpn2 (`wladmord-test2.duckdns.org`).

В обоих: `Table = off` (wg-quick не добавляет маршруты — ими управляет
балансировщик). **Приватные ключи вырезаны**, на сервере хранятся в исходниках.

### `scripts/`
- `wg-balance-rollback` — экстренный откат: останавливает балансировщик,
  поднимает туннели через wg-quick со старыми настройками, запускает
  `backup-wg-failover/RESTORE.sh`.

### `docs/server-state.txt`
Дамп актуального состояния: правила `ip rule`, таблицы маршрутизации,
`iptables-save` — эталон для сверки после изменений.

### `backup-wg-failover/`
Полный бэкап старой схемы active/standby (сделан 2026-11-13 перед установкой
балансировщика): wg-failover (сервис + скрипт), исходные конфиги туннелей,
`RESTORE.sh` для возврата к active/standby.

## Установка (при развёртывании с нуля)

```bash
# 1. Балансировщик
install -D -m755 wg-balance/balance.py /usr/local/lib/wg-balance/balance.py
install -D -m644 wg-balance/exits.ini /etc/wg-balance/exits.ini
install -D -m644 wg-balance/wg-balance.service /etc/systemd/system/wg-balance.service
systemctl daemon-reload && systemctl enable --now wg-balance.service

# 2. Telegram-мониторинг
install -D -m755 wg-telegram-monitor/monitor.py /usr/local/lib/vpn-telegram-monitor/monitor.py
install -D -m644 wg-telegram-monitor/exits.ini /etc/vpn-telegram-monitor/exits.ini
install -D -m644 wg-telegram-monitor/vpn-telegram-monitor.service /etc/systemd/system/
install -D -m644 wg-telegram-monitor/vpn-telegram-monitor.timer /etc/systemd/system/
install -D -m755 wg-telegram-monitor/vpn-telegram-setup /usr/local/sbin/vpn-telegram-setup
systemctl daemon-reload && systemctl enable --now vpn-telegram-monitor.timer
/usr/local/sbin/vpn-telegram-setup   # ввод token и chat ID

# 3. Telegram-бот управления клиентами
install -D -m755 wg-telegram-bot/bot.py /usr/local/lib/vpn-telegram-bot/bot.py
install -D -m644 wg-telegram-bot/vpn-telegram-bot.service /etc/systemd/system/
mkdir -p /etc/vpn-telegram-bot && chmod 700 /etc/vpn-telegram-bot
# secrets.env (0600): TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID, WG_EASY_PASSWORD
systemctl daemon-reload && systemctl enable --now vpn-telegram-bot.service
```

## Эксплуатация

- Статус балансировщика: `cat /run/wg-balance/status.json` или
  `systemctl status wg-balance`.
- Журналы: `journalctl -u wg-balance -f`, `journalctl -u vpn-telegram-monitor -f`,
  `journalctl -u vpn-telegram-bot -f`.
- Проверка API wg-easy от имени бота: `python3 /usr/local/lib/vpn-telegram-bot/bot.py --selftest`
  (создаёт и удаляет тестового клиента).
- Откат к старой схеме: `scripts/wg-balance-rollback`.

## Безопасность

- Пароли, токены Telegram и приватные ключи WireGuard **не хранятся** в
  репозитории — только на сервере (secrets.env — права 0600).
- Публичные ключи и IP-адреса считаются публичной информацией.
