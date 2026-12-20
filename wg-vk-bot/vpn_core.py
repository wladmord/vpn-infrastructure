#!/usr/bin/env python3
"""Общее ядро управления VPN для ботов (транспорт-независимая часть).

Содержит: wg-easy API, загрузку/проверку wg-quick конфигов, подбор адресов
и SSH-провижининг новых серверов-выходов, закрепления клиентов, выборку
трафика по туннелям, генерацию QR. Используется vk_bot.py (и позже—
Telegram-ботом).

QR использует вендоризованные чисто-Python пакеты из каталога vendor/
рядом с этим файлом (qrcode + pypng), внешних зависимостей системы нет.
"""
import configparser
import http.client
import http.cookiejar
import json
import os
import random
import re
import secrets as pysecrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

# Вендоризованные чисто-Python пакеты (qrcode, pypng) для генерации QR.
_VENDOR = Path(__file__).resolve().parent / 'vendor'
if _VENDOR.is_dir():
    sys.path.insert(0, str(_VENDOR))

EXITS_INI = Path('/etc/wg-balance/exits.ini')
EXITS_D = Path('/etc/wg-balance/exits.d')
PINS_FILE = Path('/etc/wg-balance/pins.ini')
BALANCE_STATUS = Path('/run/wg-balance/status.json')
MAX_EXITS = 5
ACCOUNT_CHAINS = (
    ('iptables', 'WG-ACCOUNT-V4', 'ipv4Address'),
)
MAP_BASE = 128  # клиент 10.8.0.X виден на хосте как 10.42.42.(128+X), X=2..127

# Порт туннеля на выходе: случайный из диапазона (не должен совпадать
# с портами других туннелей — см. used_tunnel_ports/pick_tunnel_port).
TUNNEL_PORT_RANGE = (20000, 60999)
V6_PREFIX = 'fdcc:ad94:bacf:61a4::cafe:'

# Установочный скрипт для нового сервера-выхода (Debian/Ubuntu).
# Токены __SLUG__/__TUNIP__/__TUNV6__/__PORT__/__MAINPUB__/__PSK__/
# __MAINTUNIP__/__MAINTUNV6__ подставляются в render_remote_script.
# Протокол результата: строка "WGINSTALL_OK <pubkey> <defif> <has_v6>"
# либо "WGINSTALL_ERR <причина>" + ненулевой exit code.
REMOTE_INSTALL_SCRIPT = r'''set -u
export DEBIAN_FRONTEND=noninteractive
if ! command -v apt-get >/dev/null 2>&1; then
  echo "WGINSTALL_ERR на сервере нет apt-get — нужен Debian/Ubuntu"
  exit 10
fi
if ! command -v wg >/dev/null 2>&1; then
  apt-get update -y >/dev/null 2>&1 || { echo "WGINSTALL_ERR apt update не удался"; exit 11; }
  apt-get install -y wireguard >/dev/null 2>&1 || { echo "WGINSTALL_ERR установка wireguard не удалась"; exit 12; }
fi
DEFIF="$(ip route show default | awk 'NR==1{print $5}')"
[ -n "$DEFIF" ] || { echo "WGINSTALL_ERR нет маршрута по умолчанию"; exit 13; }
HAS_V6=0
ip -6 route show default 2>/dev/null | grep -q . && HAS_V6=1
V6ADDR=""
V6ALLOW=""
V6FWD=""
if [ "$HAS_V6" = "1" ]; then
  V6ADDR=", __TUNV6__/128"
  V6ALLOW=", __MAINTUNV6__/128"
  V6FWD="net.ipv6.conf.all.forwarding=1"
fi
umask 077
mkdir -p /etc/wireguard
wg genkey | tee /etc/wireguard/__SLUG__.key | wg pubkey > /etc/wireguard/__SLUG__.pub
REM_PRIV="$(cat /etc/wireguard/__SLUG__.key)"
REM_PUB="$(cat /etc/wireguard/__SLUG__.pub)"
cat > /etc/wireguard/__SLUG__.conf <<EOF
[Interface]
Table = off
PrivateKey = $REM_PRIV
Address = __TUNIP__/32$V6ADDR
MTU = 1420
ListenPort = __PORT__
PostUp = ip route replace __MAINTUNIP__/32 dev %i; iptables -t nat -C POSTROUTING -s 10.8.0.0/24 -o $DEFIF -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o $DEFIF -j MASQUERADE; if ip -6 route show default >/dev/null 2>&1; then ip -6 route replace __MAINTUNV6__/128 dev %i; ip6tables -t nat -C POSTROUTING -s fdcc:ad94:bacf:61a4::/64 -o $DEFIF -j MASQUERADE 2>/dev/null || ip6tables -t nat -A POSTROUTING -s fdcc:ad94:bacf:61a4::/64 -o $DEFIF -j MASQUERADE; fi; /usr/local/sbin/wg-forward-fix %i up
PostDown = ip route del __MAINTUNIP__/32 dev %i 2>/dev/null; iptables -t nat -D POSTROUTING -s 10.8.0.0/24 -o $DEFIF -j MASQUERADE 2>/dev/null; ip -6 route del __MAINTUNV6__/128 dev %i 2>/dev/null; ip6tables -t nat -D POSTROUTING -s fdcc:ad94:bacf:61a4::/64 -o $DEFIF -j MASQUERADE 2>/dev/null; /usr/local/sbin/wg-forward-fix %i down; true

[Peer]
PublicKey = __MAINPUB__
PresharedKey = __PSK__
AllowedIPs = __MAINTUNIP__/32$V6ALLOW
PersistentKeepalive = 25
EOF
chmod 600 /etc/wireguard/__SLUG__.conf
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || { echo "WGINSTALL_ERR не удалось включить ip_forward"; exit 14; }
printf 'net.ipv4.ip_forward=1\n%s\n' "$V6FWD" > /etc/sysctl.d/99-wg-balance.conf
# conntrack: без этого лимита переполнение таблицы даёт волновые потери
# пакетов (DNS/проверки падают вразнобой). modules-load — чтобы модуль
# загрузился ДО применения sysctl при загрузке, иначе значение теряется.
printf 'net.netfilter.nf_conntrack_max = 262144\n' > /etc/sysctl.d/99-conntrack.conf
echo nf_conntrack > /etc/modules-load.d/nf_conntrack.conf
sysctl -w net.netfilter.nf_conntrack_max=262144 >/dev/null 2>&1 || true
if [ "$HAS_V6" = "1" ]; then
  sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1 || true
fi
iptables -t nat -C POSTROUTING -s 10.8.0.0/24 -o "$DEFIF" -j MASQUERADE 2>/dev/null || \
  iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o "$DEFIF" -j MASQUERADE
if [ "$HAS_V6" = "1" ]; then
  ip6tables -t nat -C POSTROUTING -s fdcc:ad94:bacf:61a4::/64 -o "$DEFIF" -j MASQUERADE 2>/dev/null || \
    ip6tables -t nat -A POSTROUTING -s fdcc:ad94:bacf:61a4::/64 -o "$DEFIF" -j MASQUERADE || true
fi
# Форвард через туннель: на docker/amnezia-образах политика FORWARD DROP —
# без этих правил туннель поднимается, а клиентский трафик наружу не идёт.
# Вызов из PostUp/PostDown wg-quick: правила живут, пока поднят интерфейс.
mkdir -p /usr/local/sbin
cat > /usr/local/sbin/wg-forward-fix <<'EOS'
#!/bin/sh
# $1 = интерфейс, $2 = up|down. Всегда exit 0: ошибка PostUp роняет wg-quick.
IFACE="$1"
MODE="$2"
apply_bin() {
  bin="$1"
  command -v "$bin" >/dev/null 2>&1 || return 0
  "$bin" -S FORWARD 2>/dev/null | grep -q -- '-P FORWARD DROP' || return 0
  if "$bin" -S FORWARD 2>/dev/null | grep -q -- '-j DOCKER-USER'; then
    chain=DOCKER-USER
    "$bin" -S "$chain" >/dev/null 2>&1 || "$bin" -N "$chain" 2>/dev/null || return 0
  else
    chain=FORWARD
  fi
  if [ "$MODE" = "down" ]; then
    while "$bin" -C "$chain" -i "$IFACE" -j ACCEPT 2>/dev/null; do
      "$bin" -D "$chain" -i "$IFACE" -j ACCEPT 2>/dev/null || break
    done
    while "$bin" -C "$chain" -o "$IFACE" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null; do
      "$bin" -D "$chain" -o "$IFACE" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || break
    done
  else
    "$bin" -C "$chain" -i "$IFACE" -j ACCEPT 2>/dev/null || "$bin" -A "$chain" -i "$IFACE" -j ACCEPT
    "$bin" -C "$chain" -o "$IFACE" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || "$bin" -A "$chain" -o "$IFACE" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  fi
  return 0
}
apply_bin iptables
apply_bin ip6tables
exit 0
EOS
chmod 0755 /usr/local/sbin/wg-forward-fix
systemctl enable --now wg-quick@__SLUG__ >/dev/null 2>&1 || { echo "WGINSTALL_ERR не удалось запустить wg-quick@__SLUG__: $(journalctl -u wg-quick@__SLUG__ -n 3 --no-pager 2>/dev/null | grep -v '^--' | tail -1)"; exit 15; }
sleep 1
ip link show dev __SLUG__ >/dev/null 2>&1 || { echo "WGINSTALL_ERR интерфейс __SLUG__ не поднялся: $(journalctl -u wg-quick@__SLUG__ -n 3 --no-pager 2>/dev/null | grep -v '^--' | tail -1)"; exit 16; }
echo "WGINSTALL_OK $REM_PUB $DEFIF $HAS_V6"
'''


def log(message):
    print(time.strftime('[%Y-%m-%d %H:%M:%S]'), message, flush=True)


def load_secrets(path):
    values = {}
    for raw_line in Path(path).read_text(encoding='utf-8').splitlines():
        line = raw_line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, value = line.split('=', 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def config_qr_png(text):
    'QR-код конфигурации WireGuard в PNG — сканируется камерой из приложения.'
    import io
    import qrcode
    qr = qrcode.QRCode(border=2, error_correction=qrcode.constants.ERROR_CORRECT_M)
    qr.add_data(text)
    qr.make(fit=True)
    image = qr.make_image(image_factory=qrcode.image.pure.PyPNGImage)
    buffer = io.BytesIO()
    image.save(buffer)
    return buffer.getvalue()


# ---------------------------------------------------------------- wg-easy API

class WgEasyApi:
    def __init__(self, base_url, password):
        self.base_url = base_url.rstrip('/')
        self.password = password
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookies)
        )
        self.logged_in = False

    def _request(self, method, path, data=None, raw=False):
        url = self.base_url + path
        body = None
        headers = {}
        if data is not None:
            body = json.dumps(data).encode('utf-8')
            headers['Content-Type'] = 'application/json'
        request = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=20) as response:
                payload = response.read()
                if raw:
                    return response.status, payload
                return response.status, json.loads(payload.decode('utf-8'))
        except urllib.error.HTTPError as exc:
            payload = exc.read()
            if exc.code == 401 and not raw:
                return exc.code, {'error': payload.decode('utf-8', 'replace')[:200]}
            if raw:
                return exc.code, payload
            try:
                return exc.code, json.loads(payload.decode('utf-8'))
            except Exception:
                return exc.code, {'error': payload.decode('utf-8', 'replace')[:200]}

    def login(self):
        status, _ = self._request('POST', '/api/auth/password', {
            'username': 'admin',
            'password': self.password,
            'remember': True,
        })
        self.logged_in = status == 200
        return self.logged_in

    def ensure_login(self):
        if not self.logged_in:
            return self.login()
        return True

    def list_clients(self):
        if not self.ensure_login():
            return None
        status, data = self._request('GET', '/api/client')
        if status == 401:
            self.logged_in = False
            if not self.login():
                return None
            status, data = self._request('GET', '/api/client')
        if status != 200 or not isinstance(data, list):
            log(f'list_clients failed: HTTP {status} {data}')
            return None
        return data

    def create_client(self, name):
        if not self.ensure_login():
            return None
        status, data = self._request('POST', '/api/client', {'name': name, 'expiresAt': None})
        if status == 401:
            self.logged_in = False
            self.login()
            status, data = self._request('POST', '/api/client', {'name': name, 'expiresAt': None})
        if status != 200:
            log(f'create_client failed: HTTP {status} {data}')
            return None
        return data.get('clientId')

    def get_configuration(self, client_id):
        status, payload = self._request('GET', f'/api/client/{client_id}/configuration', raw=True)
        if status != 200:
            return None
        return payload

    def get_qrcode(self, client_id):
        status, payload = self._request('GET', f'/api/client/{client_id}/qrcode.svg', raw=True)
        if status != 200:
            return None
        return payload

    def set_enabled(self, client_id, enabled):
        action = 'enable' if enabled else 'disable'
        status, _ = self._request('POST', f'/api/client/{client_id}/{action}')
        return status == 200

    def delete_client(self, client_id):
        status, _ = self._request('DELETE', f'/api/client/{client_id}')
        return status == 200


# ------------------------------------------------------------------ туннели

def read_status():
    try:
        return json.loads(BALANCE_STATUS.read_text(encoding='utf-8'))
    except Exception:
        return None


def existing_exit_slugs():
    'Слуги статических ([exit:*] в exits.ini) и динамических (exits.d) выходов.'
    slugs = set()
    try:
        for line in EXITS_INI.read_text(encoding='utf-8').splitlines():
            line = line.strip()
            if line.lower().startswith('[exit:'):
                slugs.add(line[6:-1].strip())
    except OSError:
        pass
    if EXITS_D.is_dir():
        slugs.update(conf.stem for conf in EXITS_D.glob('*.conf'))
    return slugs


def validate_conf(data):
    'Проверяет wg-quick конфиг; (ok, error, host, label). Содержимое наружу не возвращаем.'
    section = None
    keys = {'interface': set(), 'peer': set()}
    host = None
    label = None
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        return False, 'файл не в UTF-8', None, None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith('#'):
            comment = line.lstrip('#').strip()
            if comment.lower().startswith('label') and '=' in comment:
                label = comment.split('=', 1)[1].strip() or None
            continue
        if line.startswith('[') and line.endswith(']'):
            section = line[1:-1].strip().lower()
            continue
        if '=' not in line or section not in keys:
            continue
        key, _, value = line.partition('=')
        keys[section].add(key.strip().lower())
        if section == 'peer' and key.strip().lower() == 'endpoint':
            candidate = value.rsplit(':', 1)[0].strip().strip('[]')
            host = candidate or None
    missing = (['[Interface].' + k for k in {'privatekey', 'address'} - keys['interface']]
               + ['[Peer].' + k for k in {'publickey', 'allowedips'} - keys['peer']])
    if missing:
        return False, 'не хватает полей: ' + ', '.join(missing), None, None
    if not host:
        return False, 'в [Peer] обязателен Endpoint = host:port', None, None
    return True, None, host, label


def save_tunnel_conf(slug, data):
    'Атомарно кладёт конфиг в exits.d; (path, None) или (None, error).'
    target = EXITS_D / f'{slug}.conf'
    try:
        EXITS_D.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as handle:
            handle.write(data)
        return target, None
    except FileExistsError:
        return None, f'файл «{slug}.conf» уже существует в exits.d'
    except OSError as exc:
        log(f'conf save error: {exc}')
        return None, f'не удалось сохранить: {exc}'


# ------------------------------------------------------------ сервера (выходы)

def list_servers():
    'Список серверов-выходов из статуса балансировщика: slug, label, host, healthy.'
    data = read_status()
    if not data:
        return []
    return [
        {
            'slug': entry.get('slug', ''),
            'label': entry.get('label', ''),
            'host': entry.get('host', ''),
            'healthy': bool(entry.get('healthy')),
        }
        for entry in data.get('exits', [])
    ]


def delete_server(slug):
    """Убирает сервер-выход из балансировки: секция [exit:slug] вырезается из
    exits.ini (либо удаляется exits.d/<slug>.conf для динамических выходов),
    конфиг туннеля бэкапится в /root/deleted-<slug>-<дата>.conf. Балансировщик
    замечает изменение за ~10-20 с и сам гасит интерфейс; клиенты переходят
    на оставшиеся выходы. Сам VPS при этом не трогаем. Возвращает (ok, error)."""
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,14}', slug or ''):
        return False, f'некорректное имя сервера: {slug!r}'
    slugs = existing_exit_slugs()
    if slug not in slugs:
        return False, f'сервер «{slug}» не найден в конфигурации'
    if len(slugs) <= 1:
        return False, 'это последний сервер — после удаления VPN полностью встанет'
    config_path = None
    try:
        dynamic = EXITS_D / f'{slug}.conf'
        if dynamic.exists():
            config_path = dynamic
            dynamic.unlink()
        else:
            parser = configparser.ConfigParser(interpolation=None)
            parser.read(EXITS_INI, encoding='utf-8')
            section = f'exit:{slug}'
            if not parser.has_section(section):
                return False, f'секция [{section}] не найдена в exits.ini'
            config = parser.get(section, 'config', fallback='').strip()
            if config:
                config_path = Path(config)
            parser.remove_section(section)
            tmp = EXITS_INI.with_suffix('.tmp')
            with tmp.open('w', encoding='utf-8') as handle:
                parser.write(handle)
            os.replace(tmp, EXITS_INI)
    except OSError as exc:
        return False, f'не удалось обновить конфигурацию балансировщика: {exc}'
    if config_path is not None and Path(config_path).exists():
        stamp = time.strftime('%Y%m%d-%H%M%S')
        backup = Path(f'/root/deleted-{slug}-{stamp}.conf')
        try:
            shutil.copy2(str(config_path), str(backup))
            Path(config_path).unlink()
        except OSError as exc:
            return False, (f'балансировщик обновлён, но не удалось убрать '
                           f'{config_path}: {exc}')
    # снимаем закрепления клиентов на удалённый выход
    try:
        parser = configparser.ConfigParser(interpolation=None)
        parser.optionxform = str
        if PINS_FILE.exists():
            parser.read(PINS_FILE, encoding='utf-8')
            if parser.has_section('pins'):
                pins = {ip: s for ip, s in parser.items('pins')
                        if s.strip() != slug}
                write_pins(pins)
    except OSError as exc:
        log(f'pins cleanup after server delete failed: {exc}')
    log(f'server deleted: {slug}')
    return True, None


# ------------------------------------------------------------ закрепления

def write_pins(pins):
    lines = ['[pins]'] + [f'{ip} = {slug}' for ip, slug in sorted(pins.items())]
    tmp = PINS_FILE.with_suffix('.tmp')
    tmp.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    os.replace(tmp, PINS_FILE)


def client_octet(addr):
    'Последний октет адреса клиента (id в пуле wg-easy).'
    addr = (addr or '').split('/')[0]
    try:
        return int(addr.rsplit('.', 1)[1])
    except (ValueError, IndexError):
        return 0


def mapped_ip(addr):
    'Хост-видимый адрес клиента через SNAT-маппинг; None если вне диапазона.'
    octet = client_octet(addr)
    if 2 <= octet <= 127:
        return f'10.42.42.{MAP_BASE + octet}'
    return None


def sh(args, timeout=20):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except Exception as exc:
        log(f'sh error: {args}: {exc}')
        return None


def ensure_accounting(clients, exits):
    'Счётчики host-side: сколько пакетов каждый клиент отправил в какой туннель.'
    for command, chain, addr_key in ACCOUNT_CHAINS:
        sh([command, '-t', 'mangle', '-N', chain])
        sh([command, '-t', 'mangle', '-F', chain])
        for client in clients:
            mapped = mapped_ip(client.get(addr_key))
            if not mapped:
                continue
            for exit_info in exits:
                sh([command, '-t', 'mangle', '-A', chain,
                    '-s', mapped, '-o', exit_info['slug'],
                    '-m', 'mark', '--mark', exit_info['fwmark'],
                    '-j', 'RETURN'])
        jump = ['POSTROUTING', '-j', chain]
        while True:
            result = sh([command, '-t', 'mangle', '-D'] + jump)
            if result is None or result.returncode != 0:
                break
        sh([command, '-t', 'mangle', '-I', 'POSTROUTING', '1'] + jump[1:])


def sample_accounting(clients, exits):
    'Два замера счётчиков с интервалом: дельта = текущий туннель клиента.'
    ensure_accounting(clients, exits)

    def read_counters():
        counters = {}
        pattern = re.compile(r'^\s*(\d+)\s+\d+\s+RETURN\s+\S+\s+\S+\s+\S+\s+(\S+)\s+(\S+)\s+\S+.*?mark match (0x[0-9a-fA-F]+)')
        for command, chain, _ in ACCOUNT_CHAINS:
            result = sh([command, '-t', 'mangle', '-L', chain, '-n', '-v', '-x'])
            if result is None or result.returncode != 0:
                continue
            for line in (result.stdout or '').splitlines():
                match = pattern.match(line)
                if not match:
                    continue
                pkts = int(match.group(1))
                out_iface = match.group(2)
                source = match.group(3)
                counters.setdefault(source, {})[out_iface] = pkts
        return counters

    first = read_counters()
    time.sleep(3)
    second = read_counters()
    return {ip: {iface: pkts - first.get(ip, {}).get(iface, 0)
                 for iface, pkts in ifaces.items()}
            for ip, ifaces in second.items()}


def ensure_snat_map(wg):
    'Per-client SNAT внутри контейнера wg-easy: каждый клиент виден на хосте своим адресом.'
    clients = wg.list_clients()
    if not clients:
        return
    lines = [
        'iptables -t nat -N WG-SNATMAP 2>/dev/null',
        'iptables -t nat -F WG-SNATMAP',
    ]
    for client in clients:
        addr = (client.get('ipv4Address') or '').split('/')[0]
        mapped = mapped_ip(addr)
        if not addr or not mapped:
            continue
        lines.append(f'iptables -t nat -A WG-SNATMAP -s {addr} '
                     f'-j SNAT --to-source {mapped}')
    # Прыжок ВЫШЕ штатного MASQUERADE wg-easy (он остаётся запасным
    # для клиентов вне диапазона маппинга).
    lines.append('while iptables -t nat -C POSTROUTING -j WG-SNATMAP 2>/dev/null; do '
                 'iptables -t nat -D POSTROUTING -j WG-SNATMAP; done')
    lines.append('iptables -t nat -I POSTROUTING 1 -j WG-SNATMAP')
    result = sh(['docker', 'exec', 'wg-easy', 'sh', '-c', '; '.join(lines)], timeout=30)
    if result is not None and result.returncode != 0:
        log(f'snat map failed: {result.stderr.strip()[:200]}')


# ------------------------------------------------------------- провижининг

def valid_host(host):
    if re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}', host):
        return all(0 <= int(part) <= 255 for part in host.split('.'))
    return bool(re.fullmatch(
        r'(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
        r'(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*', host))


def derive_slug(host):
    'Имя интерфейса из домена/подписи хоста; уникально среди существующих выходов.'
    base = host.split('.')[0].lower() if '.' in host else host.lower()
    slug = re.sub(r'[^a-z0-9-]+', '-', base).strip('-') or 'srv'
    slug = slug[:15].rstrip('-') or 'srv'
    existing = existing_exit_slugs()
    if slug not in existing:
        return slug
    for i in range(2, 10):
        candidate = f'{slug[:13]}{i}'
        if candidate not in existing:
            return candidate
    raise RuntimeError('no free slug')


def used_octets(wg):
    'Занятые октеты 10.8.0.x: клиенты wg-easy + адреса существующих туннелей.'
    used = set()
    for client in (wg.list_clients() or []):
        octet = client_octet(client.get('ipv4Address'))
        if octet:
            used.add(octet)
    status = read_status()
    if status:
        for exit_info in status.get('exits', []):
            for addr in exit_info.get('ipv4_tunnel_addresses', []):
                octet = client_octet(addr)
                if octet:
                    used.add(octet)
    return used


def pick_octets(used):
    'Пара (main, remote) случайных свободных октетов для нового туннеля.'
    free = [octet for octet in range(2, 250) if octet not in used]
    if len(free) < 2:
        raise RuntimeError('no free tunnel octets')
    main = random.choice(free)
    free.remove(main)
    remote = random.choice(free)
    return main, remote


def used_tunnel_ports():
    'Порты ListenPort/Endpoint, уже занятые существующими туннелями.'
    ports = set()
    for conf in EXITS_D.glob('*.conf'):
        try:
            for line in conf.read_text(encoding='utf-8').splitlines():
                key, _, value = line.partition('=')
                key = key.strip().lower()
                value = value.strip()
                if key == 'listenport' and value.isdigit():
                    ports.add(int(value))
                elif key == 'endpoint' and ':' in value:
                    port = value.rsplit(':', 1)[1].strip()
                    if port.isdigit():
                        ports.add(int(port))
        except OSError:
            continue
    try:
        for line in EXITS_INI.read_text(encoding='utf-8').splitlines():
            if line.strip().lower().startswith('port') and '=' in line:
                port = line.split('=', 1)[1].strip()
                if port.isdigit():
                    ports.add(int(port))
    except OSError:
        pass
    return ports


def pick_tunnel_port():
    'Случайный UDP-порт туннеля, не занятый другими туннелями.'
    used = used_tunnel_ports()
    for _ in range(100):
        port = random.randint(*TUNNEL_PORT_RANGE)
        if port not in used:
            return port
    raise RuntimeError('no free tunnel port')


def render_main_conf(slug, main_octet, host, port, priv, remote_pub, psk,
                     has_v6=True):
    'Конфиг главной стороны туннеля (кладётся в exits.d).'
    marker = '' if has_v6 else '# ipv6 = off\n'
    v6_addr = f', {V6_PREFIX}{main_octet}/128' if has_v6 else ''
    v6_allow = ', ::/0' if has_v6 else ''
    return (
        f'{marker}'
        f'[Interface]\n'
        f'Table = off\n'
        f'PrivateKey = {priv}\n'
        f'Address = 10.8.0.{main_octet}/32{v6_addr}\n'
        f'MTU = 1420\n'
        f'DNS = 1.1.1.1, 2606:4700:4700::1111\n'
        f'\n'
        f'[Peer]\n'
        f'PublicKey = {remote_pub}\n'
        f'PresharedKey = {psk}\n'
        f'AllowedIPs = 0.0.0.0/0{v6_allow}\n'
        f'PersistentKeepalive = 0\n'
        f'Endpoint = {host}:{port}\n'
    ).encode('utf-8')


def render_remote_script(slug, remote_octet, main_octet, port, main_pub, psk):
    'Установочный скрипт для нового сервера (Debian/Ubuntu).'
    return REMOTE_INSTALL_SCRIPT.replace('__SLUG__', slug) \
        .replace('__TUNIP__', f'10.8.0.{remote_octet}') \
        .replace('__TUNV6__', f'{V6_PREFIX}{remote_octet}') \
        .replace('__PORT__', str(port)) \
        .replace('__MAINPUB__', main_pub) \
        .replace('__PSK__', psk) \
        .replace('__MAINTUNIP__', f'10.8.0.{main_octet}') \
        .replace('__MAINTUNV6__', f'{V6_PREFIX}{main_octet}')


def ssh_install(host, login, password, script):
    'Запуск скрипта на удалённом сервере; (exit_status, output).'
    try:
        import paramiko
    except ImportError:
        raise RuntimeError('paramiko не установлен на сервере vpn')
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(hostname=host, port=22, username=login, password=password,
                   timeout=15, banner_timeout=20, auth_timeout=20,
                   look_for_keys=False, allow_agent=False)
    try:
        command = 'bash -s' if login == 'root' else 'sudo -S -p "" bash -s'
        channel = client.get_transport().open_session()
        channel.settimeout(360)
        channel.exec_command(command)
        channel.sendall(password.encode() + b'\n' + script.encode())
        channel.shutdown_write()
        output = b''
        while True:
            chunk = channel.recv(65536)
            if not chunk:
                break
            output += chunk
        return channel.recv_exit_status(), output.decode('utf-8', 'replace')
    finally:
        client.close()


def gen_keys():
    'Тройка (priv, pub, psk) для нового туннеля.'
    priv = subprocess.run(['wg', 'genkey'], capture_output=True, text=True,
                          timeout=10).stdout.strip()
    pub = subprocess.run(['wg', 'pubkey'], input=priv, capture_output=True,
                         text=True, timeout=10).stdout.strip()
    psk = subprocess.run(['wg', 'genpsk'], capture_output=True, text=True,
                         timeout=10).stdout.strip()
    return priv, pub, psk
