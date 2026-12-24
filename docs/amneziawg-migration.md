# Миграция туннелей main↔exit на AmneziaWG

Плейбук актуален для версии 1.2.0. Все адреса/домены в примерах — санитизированные
(`XX.XX.XX.XX`, `vpnN.example.com`); на живых серверах подставляются реальные.

## Зачем

Провайдеры exit-нод умеют вычислять «голый» WireGuard и режут UDP-флоу между
главным и exit-серверами (фиксировалось: блокировка всех новых флоу в одном или
обоих направлениях, ICMP и ранее установленный флоу при этом живут).
AmneziaWG — форк WireGuard с обфускацией (junk-пакеты с рандомными заголовками,
Jc/Jmin/Jmax/S1–S4/H1–H4). Паттерн трафика перестаёт распознаваться как WG.
Архитектура (wg-balance, ключи, IP туннелей, PSK) не меняется.

Два устойчивых вывода из инцидентов:

1. **Exit-нода должна инициировать туннель.** На одном провайдере входящий UDP
   на exit режется полностью, исходящий проходит. Ответы main возвращаются
   внутри установленного флоу (фильтр stateful).
2. **Порт main-стороны фиксируется.** wg-balance поднимает интерфейсы wg-quick'ом
   со случайным портом; если exit стучится на конкретный порт — порт надо пинить.

## Установка (обе стороны туннеля)

Ubuntu 24.04 (noble) — пакет называется `amneziawg` (PPA `ppa:amnezia/ppa):

```sh
add-apt-repository -y ppa:amnezia/ppa
apt-get update -qq
apt-get install -y amneziawg
modprobe amneziawg          # модуль ядра; без него awg-quick упадёт
ln -sf /usr/bin/awg /usr/local/bin/wg
ln -sf /usr/bin/awg-quick /usr/local/bin/wg-quick
mkdir -p /etc/amnezia
ln -sfn /etc/wireguard /etc/amnezia/amneziawg
```

Симлинки в `/usr/local/bin` нужны, чтобы wg-balance (`wg-quick up/down`) и
ручные `wg`/`wg show` работали без правки кода. Внимание: юнит `wg-quick@` в
загрузке вызывает системный `/usr/bin/wg-quick` (plain wireguard), который
**не парсит awg-параметры** — примени drop-in `wireguard/wg-quick-awg-override.conf`,
иначе после перезагрузки exit-ноды интерфейс не поднимется.

## Параметры обфускации

Генерируются один раз на туннель (одинаковые на обеих сторонах), секретны:

```
Jc  — число junk-пакетов в начале сессии (2–8)
Jmin/Jmax — размер junk-пакетов (Jmin 20–45, Jmax = Jmin+25…60)
S1–S4 — размеры init-junk-пакетов (четыре разных значения 25–200, по возрастанию)
H1–H4 — magic-заголовки (случайные u32, не равные 1,2,3,4)
```

В `[Interface]` обеих сторон. Менять — только синхронно на двух сторонах,
иначе туннель молча не поднимется.

## Конфигурация

Exit-нода (`/etc/wireguard/vpnN.example.com.conf`):

```
[Interface]
...
ListenPort = <exit-порт>
<awg-параметры>
[Peer]
PublicKey = <main-side peer>
PresharedKey = ...
Endpoint = XX.XX.XX.XX:<main-пин-порт>     # exit инициирует
AllowedIPs = <main tunnel-ip>/32
PersistentKeepalive = 25
```

Main-сторона (`/etc/wg-balance/exits.d/vpnN.example.com.conf`):

```
[Interface]
...
ListenPort = <main-пин-порт>
<awg-параметры>
[Peer]
PublicKey = <exit peer>
PresharedKey = ...
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 0
Endpoint = vpnN.example.com:<exit-порт>    # ОБЯЗАТЕЛЬНО: без строки Endpoint
                                           # wg-balance пропускает конфиг
```

Порты не должны пересекаться между туннелями и не заняты на main
(например, 51820 занят docker-proxy wg-easy — `ss -ulpn | grep <порт>`).

## Порядок миграции (туннель переживает смену, клиенты — нет)

1. Бэкап: `cp -a /etc/wireguard /etc/wireguard.bak-awg` (exit),
   `cp -a /etc/wg-balance/exits.d /etc/wg-balance/exits.d.bak-awg` (main).
2. Установить пакеты и drop-in'ы на обеих сторонах.
3. Записать новые конфиги (awg-параметры, роли) на обеих сторонах.
4. На exit: `ip link del <iface>` (старый интерфейс создан модулем wireguard,
   awg-quick его не остановит) → `wg-quick up /etc/wireguard/<conf>`.
5. На main: `ip link del <iface>` → `systemctl restart wg-balance` (drop-in
   pin-port.conf восстановит ListenPort).
6. Проверка на main:
   `wg show <iface> | grep -E 'listening|handshake|transfer'`,
   `curl -4 --interface <iface> https://api.ipify.org` (вернёт IP exit-ноды),
   `cat /run/wg-balance/status.json` (exit healthy, route_mode balanced).

## Откат

Бэкапы из п.1: вернуть конфиги, `ip link del <iface>`, поднять заново.
Симлинки и пакет amneziawg не мешают plain WireGuard (awg без junk-параметров
полностью совместим с WG).

## Подводные камни (проверено в бою)

- `wg set <iface> listen-port <p>` — единственный способ сменить порт
  существующего интерфейса; awg-quick/wg-balance сами этого не делают.
- balance.py не поднимает интерфейс, если в конфиге нет строки Endpoint —
  даже если инициирует exit.
- awg-quick ищет конфиги по короткому имени в `/etc/amnezia/amneziawg/`;
  с путями из `/etc/wireguard` и `/etc/wg-balance/exits.d/` передавай
  абсолютный путь.
- После `systemctl restart wg-balance` интерфейсы НЕ пересоздаются, если уже
  существуют — ошибки конфига проявятся только после `ip link del`.
- `awg-quick` ищет конфиг по короткому имени интерфейса в
  `/etc/amnezia/amneziawg/`, а юнит `wg-quick@` вызывается с `%i` — без
  симлинка `/etc/amnezia/amneziawg → /etc/wireguard` после перезагрузки
  exit-ноды интерфейс не поднимется (юнит падает с «does not exist»).
  Проверено на ребуте 24.12.2026.
- fail2ban на main банит IP за частые SSH-подключения: минимум сессий,
  пауза 45+ секунд между подключениями.
