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
| `backup/` | Ночной бэкап всех серверов на домашний сервер (запускается там: `backup.sh` + `backup.conf.example`) |
| `duckdns/` | Автоматизация смены IP: выходы сами обновляют свою DNS-запись, главный синхронизирует endpoint туннелей |
| `traffic/` | Счётчик трафика: интерфейсы главного, клиенты wg-easy, выходы; просмотр через ботов |
| `net-guard/` | Сторож дефолтного маршрута: авто-лечение eth0 при молчаливой потере маршрута |
| `tproxy/` | Telegram WEB Proxy (Amnezia: mtproto-proxy + tproxy-server + Caddy) на 443/tcp; исходящий трафик балансируется wg-balance |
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

Главное меню — постоянные кнопки под полем ввода (reply keyboard, как в VK):
видны всегда, нажатие присылает текст и обрабатывается как команда.
Контекстные действия (карточка клиента, подтверждения, закрепления) —
инлайн-кнопки под конкретным сообщением.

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
- **📊 Трафик** — статистика: общий трафик главного сервера, по клиентам
  wg-easy и по зарубежным выходам (сегодня / за 30 дней). Данные собирает
  `traffic/`, хранятся в sqlite (`/var/lib/vpn-traffic/traffic.db`), кнопки
  навигации ведут в детализацию по клиентам и выходам.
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
- Диагностика «мёртвого» выхода: если handshake WG уходит, а на внешнем
  интерфейсе выхода (tcpdump) ничего не приходит — трафик режется на
  границе сети провайдера выхода (так было с Aeza 15.12.2026: блокировали
  весь UDP/TCP с IP главного сервера, ICMP проходил). Со стороны сервера
  это не лечится: ждать снятия блока или менять IP/провайдера выхода.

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
ротация 30 дней, см. `backup/`). Кнопка ♻️ в обоих ботах: выбор сервера →
подтверждение → `vpn-restore.sh <домен> [дата|latest]` через `systemd-run`
(скрипт переживает перезапуск ботов). Перед перезаписью текущее состояние
цели сохраняется в `/root/restore-backup-<время>` на самой цели;
WireGuard-интерфейсы при этом не трогаются. Итоговый отчёт пишется в
`/run/vpn-restore-last-report.txt`, оба бота доставляют его при старте.
Секреты (`wg-restore/secrets.env`, 0600): пароль пользователя домашнего
сервера для rsync и root-пароли выходов.

Бэкап главного покрывает всё для переноса на новый сервер с другим IP:
wireguard, wg-balance, wg-panel, секреты и код ботов/мониторов, systemd-юниты,
letsencrypt, /etc/docker (база клиентов wg-easy!), cron.d, sysctl.d,
duckdns, vpn-traffic, vpn-restore, /usr/local/lib и /usr/local/sbin.
`/etc/netplan` намеренно не бэкапится: старый IP убил бы сеть на новом
сервере — netplan настраивается вручную с новым IP до восстановления.

Восстановление главного на новый сервер: чистый Ubuntu → netplan с новым IP →
положить `secrets.env` из снапшота → `vpn-restore.sh <домен-главного>` →
переключить DNS-записи главного на новый IP (туннели к выходам сами
подхватятся по доменам, см. `duckdns/`). Клиентские конфиги менять не нужно:
они ходят на домен главного.

## Ночной бэкап (`backup/`)

Запускается cron-ом на домашнем сервере (01:00) и по очереди тянет
конфиги по SSH. Ссылка `latest` переключается только если хотя бы один путь
сервера успешно забэкаплен — пустой снапшот не затирает последний рабочий.
Пароли — в `backup.conf` (600) на домашнем сервере, в репозиторий не
попадают (`backup.conf.example`).

## Смена IP у провайдера (`duckdns/`)

Ручное обновление DNS больше не нужно:

- каждый выход раз в 5 минут сам пушит свой текущий IP в свою duckdns-запись
  (`duckdns-selfupdate.sh` + cron, токен — в `/etc/duckdns/secrets.env`, 0600);
- главный раз в 2 минуты сравнивает endpoint каждого туннеля с DNS и при
  расхождении делает `wg set <if> peer <pub> endpoint <new-ip>:<port>`
  (`vpn-sync-endpoints.sh`); endpoint в конфигах туннелей — доменные.

## Счётчик трафика (`traffic/`)

Сбор раз в 5 минут (cron): внешний интерфейс + wg0 главного, per-client
через `wg show wg0 transfer` с маппингом имён из БД wg-easy, выходы — по SSH
(прямой, с fallback на SSH-jump через доступный сервер, если прямой ход
режется провайдером). Дельты хранятся в sqlite (`/var/lib/vpn-traffic/
traffic.db`), отрицательные дельты (ребут) clamp-ятся в 0, ротация 95 дней.
Список выходов с root-паролями — `/etc/vpn-traffic/exits.json` (600),
шаблон — `traffic/exits.json.example`. Просмотр: кнопка 📊 Трафик в обоих
ботах (сводка → по клиентам / по выходам).

## Telegram WEB Proxy (`tproxy/`)

Прокси для мессенджера (Amnezia TProxy): внутри контейнера крутятся
mtproto-proxy (backend 127.0.0.1:2398), tproxy-server (carrier_mode https)
и Caddy (TLS на 443/tcp). Клиенту в Telegram добавляется ссылка вида
`tg://webproxy?server=<домен>&secret=<secret>` (порт всегда 443; ручной
ввод: Host + Secret, тип «WEB Proxy»). Обязательно: домен, указывающий на
главный сервер, свободный порт 443/tcp; порт 80 может быть занят nginx —
Caddy возьмёт сертификат через TLS-ALPN-01.

Установка (файлы `tproxy/` уже санитизированы — подставить реальные
secret/hostname/IP):

```bash
mkdir -p /etc/docker/containers/tproxy
cp -r tproxy/build /etc/docker/containers/tproxy/ && cp -r tproxy/data /etc/docker/containers/tproxy/
# data/secret: openssl rand -hex 16; data/proxy-secret — от продвинутой
# установки Amnezia; hostname в data/{config.json,tproxy-meta,Caddyfile,site}
# и EXTERNAL_IP при запуске — реальные значения сервера.
docker network create --subnet 172.30.0.0/24 tproxy-net
cd /etc/docker/containers/tproxy/build && docker build -t amnezia-tproxy-main:latest .
docker run -d --name amnezia-tproxy --restart always \
  -e EXTERNAL_IP=XX.XX.XX.XX -p 443:443 \
  -v /etc/docker/containers/tproxy/data:/data \
  --network tproxy-net --ip 172.30.0.2 \
  amnezia-tproxy-main:latest
```

Исходящий трафик контейнера в сети Telegram балансируется wg-balance:
`balance.py` помечает форвардные пакеты из `TPROXY_SUBNET` (172.30.0.0/24)
в mangle PREROUTING тем же случайным fwmark, что и хостовый Telegram-трафик,
и SNAT-ит их в адрес активного туннеля (цепочка `WG-BALANCE-TG-SNAT`).
Менять порт/секрет после установки нельзя — сломается выданная ссылка.

Важно: на сервере с клиентским VPN conntrack-таблица должна быть большой —
иначе при всплесках переподключений (`nf_conntrack: table full`) начинают
дропаться новые соединения, включая DNS, и балансировщик флапает:

```bash
echo 'net.netfilter.nf_conntrack_max=262144' > /etc/sysctl.d/99-conntrack.conf
sysctl -p /etc/sysctl.d/99-conntrack.conf
```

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

## Ежедневная перезагрузка

Каскад ночных ребутов (cron, `/etc/cron.d` входит в бэкап): главный ~04:20,
выходы со сдвигом (~04:30/~04:40 МСК) — чтобы перезагрузки не совпадали и
балансировщик успел переключить клиентов на живой выход. Плюс ночное
обновление пакетов (`apt-upgrade/`) с перезагрузкой после.

## Деплой после правок

```bash
SSH_PASSWORD='<пароль>' python3 scripts/deploy-balance.py vpn-main.example.com
SSH_PASSWORD='<пароль>' python3 scripts/deploy-bot.py vpn-main.example.com
```
