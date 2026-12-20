#!/usr/bin/env python3
"""Telegram-бот управления VPN-клиентами (wg-easy v15 API).

Меню: список клиентов, создание конфигов, выгрузка .conf/QR,
включение/отключение, удаление. Доступ только для chat_id из secrets.env.

Основа — стандартная библиотека Python (http.client/urllib). Генерация QR
использует вендоризованные чисто-Python пакеты из каталога vendor/
(qrcode + pypng), внешних зависимостей системы нет.
"""
import http.client
import http.cookiejar
import json
import os
import random
import re
import secrets as pysecrets
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import configparser
from pathlib import Path

SECRETS = Path('/etc/vpn-telegram-bot/secrets.env')
STATE_DIR = Path('/run/vpn-telegram-bot')
WG_EASY_URL = 'http://127.0.0.1:51821'
BALANCE_STATUS = Path('/run/wg-balance/status.json')
PINS_FILE = Path('/etc/wg-balance/pins.ini')
EXITS_INI = Path('/etc/wg-balance/exits.ini')
EXITS_D = Path('/etc/wg-balance/exits.d')
MAX_EXITS = 5
ACCOUNT_CHAINS = (
    ('iptables', 'WG-ACCOUNT-V4', 'ipv4Address'),
)
MAP_BASE = 128  # клиент 10.8.0.X виден на хосте как 10.42.42.(128+X), X=2..127
STOP = False

# Вендоризованные чисто-Python пакеты (qrcode, pypng) для генерации QR.
sys.path.insert(0, str(Path(__file__).resolve().parent / 'vendor'))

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

EMOJI_ON = '🟢'
EMOJI_OFF = '🔴'


def log(message):
    print(time.strftime('[%Y-%m-%d %H:%M:%S]'), message, flush=True)


def load_secrets():
    values = {}
    for raw_line in SECRETS.read_text(encoding='utf-8').splitlines():
        line = raw_line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, value = line.split('=', 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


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


# ---------------------------------------------------------------- Telegram API

class TelegramApi:
    """Клиент Bot API с постоянным HTTPS-соединением.

    Роут до api.telegram.org нестабилен (наблюдались задержки до ~20 с
    на установление TLS). Держим одно постоянное соединение, при разрыве
    или ошибке — переподключение и один повтор.
    """

    def __init__(self, token):
        self.path_prefix = f'/bot{token}'
        # Раздельные соединения: getUpdates держит длинный поллинг,
        # поэтому фоновые answerCallbackQuery не должны с ним пересекаться.
        self._poll_conn = None
        self._api_conn = None
        self._api_lock = threading.Lock()

    def _connection(self, which):
        attr = '_poll_conn' if which == 'poll' else '_api_conn'
        conn = getattr(self, attr)
        if conn is None:
            # У поллинг-соединения таймаут чуть больше длины long-poll,
            # чтобы при остановке сервиса цикл успел заметить STOP
            # и завершиться в пределах TimeoutStopSec.
            timeout = 35 if which == 'poll' else 40
            conn = http.client.HTTPSConnection('api.telegram.org', 443, timeout=timeout)
            setattr(self, attr, conn)
        return conn

    def _drop(self, which):
        attr = '_poll_conn' if which == 'poll' else '_api_conn'
        conn = getattr(self, attr)
        try:
            if conn is not None:
                conn.close()
        except Exception:
            pass
        setattr(self, attr, None)

    def _request(self, name, path, body=None, headers=None, which='api', raw=False):
        for attempt in (1, 2):
            try:
                if which == 'api':
                    self._api_lock.acquire()
                try:
                    conn = self._connection(which)
                    conn.request('POST' if body is not None else 'GET', path,
                                 body=body, headers=headers or {})
                    response = conn.getresponse()
                    payload = response.read()
                finally:
                    if which == 'api':
                        self._api_lock.release()
                if response.status != 200:
                    raise RuntimeError(f'HTTP {response.status}: {payload[:200]!r}')
                if raw:
                    return payload
                return json.loads(payload.decode('utf-8'))
            except Exception as exc:
                self._drop(which)
                if attempt == 2:
                    raise
                log(f'{name}: transient error ({exc}); reconnecting')
                time.sleep(1)

    def _post(self, method, fields):
        data = urllib.parse.urlencode(fields).encode('utf-8')
        return self._request(method, f'{self.path_prefix}/{method}', body=data,
                             headers={'Content-Type': 'application/x-www-form-urlencoded'})

    def get_updates(self, offset, timeout=25):
        path = f'{self.path_prefix}/getUpdates?offset={offset}&timeout={timeout}'
        try:
            return self._request('getUpdates', path, which='poll')
        except Exception as exc:
            log(f'getUpdates error: {exc}')
            time.sleep(5)
            return None

    def get_file(self, file_id):
        'file_path документа; None при ошибке Bot API.'
        try:
            result = self._request('getFile',
                                   f'{self.path_prefix}/getFile?file_id={urllib.parse.quote(file_id)}')
            if result.get('ok'):
                return result['result'].get('file_path')
            log(f'getFile NOT ok: {result}')
        except Exception as exc:
            log(f'getFile error: {exc}')
        return None

    def download_file(self, file_path):
        'Сырые байты файла по file_path из getFile.'
        # Скачивание идёт ОТДЕЛЬНЫМ свежим соединением (не через общий
        # persistent-коннект): большие бинарные ответы через общий коннект
        # периодически ловили HTTP 404 от промежуточного прокси провайдера.
        for attempt in (1, 2, 3):
            conn = None
            try:
                conn = http.client.HTTPSConnection('api.telegram.org', 443, timeout=45)
                conn.request('GET', f'{self.path_prefix}/file/{file_path}')
                response = conn.getresponse()
                payload = response.read()
                if response.status != 200:
                    raise RuntimeError(f'HTTP {response.status}')
                return payload
            except Exception as exc:
                log(f'downloadFile attempt {attempt}: {exc}')
                if attempt == 3:
                    raise
                time.sleep(2)
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass

    def send_message(self, chat_id, text, reply_markup=None):
        fields = {'chat_id': chat_id, 'text': text}
        if reply_markup is not None:
            fields['reply_markup'] = json.dumps(reply_markup, ensure_ascii=False)
        try:
            result = self._post('sendMessage', fields)
            if not result.get('ok'):
                log(f'sendMessage NOT ok: {result}')
        except Exception as exc:
            log(f'sendMessage error: {exc}')

    def answer_callback(self, callback_id, text=None):
        fields = {'callback_query_id': callback_id}
        if text:
            fields['text'] = text
        try:
            self._post('answerCallbackQuery', fields)
        except Exception as exc:
            log(f'answerCallback error: {exc}')

    def delete_message(self, chat_id, message_id):
        try:
            self._post('deleteMessage', {'chat_id': chat_id, 'message_id': message_id})
        except Exception as exc:
            log(f'deleteMessage error: {exc}')

    def send_document(self, chat_id, filename, content, caption=None):
        boundary = '----wgvpn' + pysecrets.token_hex(8)
        parts = []
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="chat_id"\r\n\r\n{chat_id}\r\n'.encode())
        if caption:
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="caption"\r\n\r\n{caption}\r\n'.encode())
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="document"; filename="{filename}"\r\n'
            f'Content-Type: application/octet-stream\r\n\r\n'.encode()
        )
        parts.append(content)
        parts.append(f'\r\n--{boundary}--\r\n'.encode())
        try:
            return self._request('sendDocument', f'{self.path_prefix}/sendDocument',
                                 body=b''.join(parts),
                                 headers={'Content-Type': f'multipart/form-data; boundary={boundary}'})
        except Exception as exc:
            log(f'sendDocument error: {exc}')
            return None

    def send_photo(self, chat_id, filename, content, caption=None):
        boundary = '----wgvpn' + pysecrets.token_hex(8)
        parts = []
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="chat_id"\r\n\r\n{chat_id}\r\n'.encode())
        if caption:
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="caption"\r\n\r\n{caption}\r\n'.encode())
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="photo"; filename="{filename}"\r\n'
            f'Content-Type: image/png\r\n\r\n'.encode()
        )
        parts.append(content)
        parts.append(f'\r\n--{boundary}--\r\n'.encode())
        try:
            return self._request('sendPhoto', f'{self.path_prefix}/sendPhoto',
                                 body=b''.join(parts),
                                 headers={'Content-Type': f'multipart/form-data; boundary={boundary}'})
        except Exception as exc:
            log(f'sendPhoto error: {exc}')
            return None

class Bot:
    def __init__(self):
        secrets = load_secrets()
        self.chat_id = secrets['TELEGRAM_CHAT_ID'].strip()
        self.tg = TelegramApi(secrets['TELEGRAM_BOT_TOKEN'].strip())
        self.wg = WgEasyApi(secrets.get('WG_EASY_URL', WG_EASY_URL),
                            secrets['WG_EASY_PASSWORD'])
        self.awaiting_name = False
        self.awaiting_conf = False
        self.wizard = None       # мастер установки WireGuard на новый сервер
        self.provision = None    # результат провижининга (slug, host, conf)
        self.exit_login = secrets.get('EXIT_SSH_LOGIN', 'root')
        self.exit_password = secrets.get('EXIT_SSH_PASSWORD', '')
        self.exit_passwords = {
            key.rsplit('_', 1)[-1].lower(): value
            for key, value in secrets.items()
            if key.startswith('EXIT_SSH_PASSWORD_') and value}

    # ---- keyboards
    @staticmethod
    def main_menu():
        'Постоянная клавиатура главного меню: кнопки закреплены под полем ввода и видны всегда (как в VK). Нажатие присылает текст сообщением — см. MENU_ACTIONS в handle_message.'
        return {
            'keyboard': [
                [{'text': '📋 Клиенты'}, {'text': '➕ Новый клиент'}],
                [{'text': '🌐 Статус выходов'}, {'text': '🚇 Туннели'}],
                [{'text': '📊 Трафик'}],
                [{'text': '📤 Загрузить туннель'}],
                [{'text': '🖥 Сервера'}],
                [{'text': '🔄 Перезагрузка'}, {'text': '♻️ Восстановление'}],
            ],
            'resize_keyboard': True,
        }

    # ---- восстановление из бэкапа
    RESTORE_MAIN_DOMAIN = 'test0.duckdns.org'
    RESTORE_SOURCE_LABEL = '💾 Домашний сервер'
    RESTORE_REPORT = Path('/run/vpn-restore-last-report.txt')

    def restore_domains(self):
        """Бэкапится только главный сервер (выходы настраиваются заново)."""
        return {'main': self.RESTORE_MAIN_DOMAIN}

    def show_restore_menu(self):
        rows = [[{'text': '🖥 Главный сервер',
                  'callback_data': f"restoreask:main"}]]
        rows.append([{'text': '⬅️ В меню', 'callback_data': 'menu:root'}])
        self.tg.send_message(
            self.chat_id,
            '♻️ Восстановление сервера из бэкапа.\n\n'
            'Бэкапится только главный сервер (клиенты, панель, боты, '
            'балансировщик). Будет восстановлен последний ночной снапшот. '
            'Текущее состояние перед перезаписью сохраняется в '
            '/root/restore-backup-<время> на самой цели.',
            reply_markup={'inline_keyboard': rows})

    def ask_restore(self, slug):
        domains = self.restore_domains()
        domain = domains.get(slug)
        if not domain:
            self.tg.send_message(self.chat_id, '❌ Сервер не найден в конфигурации.')
            return
        self.tg.send_message(
            self.chat_id,
            f'Восстановить «{domain}»?\nИсточник: {self.RESTORE_SOURCE_LABEL}',
            reply_markup={'inline_keyboard': [[
                {'text': '⚠️ Да, восстановить', 'callback_data': f'restorego:{slug}'},
                {'text': 'Отмена', 'callback_data': 'menu:root'},
            ]]})

    def do_restore(self, slug):
        domains = self.restore_domains()
        domain = domains.get(slug)
        if not domain:
            self.tg.send_message(self.chat_id, '❌ Сервер не найден в конфигурации.')
            return
        self.tg.send_message(
            self.chat_id,
            f'♻️ Восстановление «{domain}» запущено. Обычно занимает 1–3 минуты.\n'
            'Если восстанавливается главный сервер, боты перезапустятся — '
            'итоговый отчёт придёт сразу после их возвращения.')
        threading.Thread(target=self._restore_worker, args=(slug, domain),
                         daemon=True).start()

    def _restore_worker(self, slug, domain):
        # Запуск через systemd-run: скрипт живёт в отдельном юните и
        # переживает перезапуск ботов (для цели main они перезапускаются
        # внутри скрипта). Отчёт пишет сам скрипт в RESTORE_REPORT.
        unit = f'vpn-restore-{int(time.time())}'
        try:
            subprocess.run(
                ['systemd-run', '--collect', '--wait', f'--unit={unit}',
                 '/usr/local/sbin/vpn-restore.sh', domain, 'latest'],
                capture_output=True, text=True, timeout=1200)
        except Exception as exc:
            log(f'restore run failed: {exc}')
            return
        # Если мы выжили (цель — не главный сервер), доставляем отчёт сразу.
        # Для главного сервера этот поток погибает вместе с ботом — отчёт
        # дочитается при старте (send_pending_restore_report).
        self._deliver_restore_report(delayed_cleanup=True)

    def _deliver_restore_report(self, delayed_cleanup=False):
        """Отправить отчёт из файла, если он свежий. Удаление — с задержкой,
        чтобы второй бот успел тоже его прочитать."""
        try:
            if not self.RESTORE_REPORT.exists():
                return
            age = time.time() - self.RESTORE_REPORT.stat().st_mtime
            if age > 1800:
                self.RESTORE_REPORT.unlink()
                return
            report = self.RESTORE_REPORT.read_text(encoding='utf-8')
            self.tg.send_message(self.chat_id, report, reply_markup=self.main_menu())
            if delayed_cleanup:
                threading.Timer(120, self._cleanup_restore_report).start()
        except Exception as exc:
            log(f'restore report send failed: {exc}')

    def _cleanup_restore_report(self):
        try:
            if self.RESTORE_REPORT.exists():
                self.RESTORE_REPORT.unlink()
        except Exception as exc:
            log(f'restore report cleanup failed: {exc}')

    def send_pending_restore_report(self):
        # cleanup с задержкой: второй бот тоже стартует и должен успеть
        # прочитать файл, чтобы его чат получил отчёт.
        self._deliver_restore_report(delayed_cleanup=True)

    def clients_keyboard(self, clients):
        rows = []
        for client in clients:
            mark = EMOJI_ON if client.get('enabled') else EMOJI_OFF
            rows.append([{
                'text': f"{mark} {client['name']}",
                'callback_data': f"client:{client['id']}",
            }])
        rows.append([{'text': '⬅️ В меню', 'callback_data': 'menu:root'}])
        return {'inline_keyboard': rows}

    @staticmethod
    def client_keyboard(client):
        mark = EMOJI_ON if client.get('enabled') else EMOJI_OFF
        toggle = {'text': '🔌 Отключить' if client.get('enabled') else '✅ Включить',
                  'callback_data': f"toggle:{client['id']}"}
        return {'inline_keyboard': [
            [{'text': '📄 Скачать конфиг', 'callback_data': f"config:{client['id']}"},
             {'text': '📷 QR-код', 'callback_data': f"qr:{client['id']}"}],
            [{'text': '🚇 Туннель', 'callback_data': f"tunnel:{client['id']}"},
             toggle],
            [{'text': '🗑 Удалить', 'callback_data': f"delask:{client['id']}"}],
            [{'text': '⬅️ К списку', 'callback_data': 'menu:clients'}],
        ]}

    # ---- tunnels
    @staticmethod
    def sh(args, timeout=20):
        try:
            return subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        except Exception as exc:
            log(f'sh error: {args}: {exc}')
            return None

    def read_status(self):
        try:
            return json.loads(BALANCE_STATUS.read_text(encoding='utf-8'))
        except Exception:
            return None

    @staticmethod
    def write_pins(pins):
        lines = ['[pins]'] + [f'{ip} = {slug}' for ip, slug in sorted(pins.items())]
        tmp = PINS_FILE.with_suffix('.tmp')
        tmp.write_text('\n'.join(lines) + '\n', encoding='utf-8')
        os.replace(tmp, PINS_FILE)

    @staticmethod
    def client_octet(addr):
        'Последний октет адреса клиента (id в пуле wg-easy).'
        addr = (addr or '').split('/')[0]
        try:
            return int(addr.rsplit('.', 1)[1])
        except (ValueError, IndexError):
            return 0

    @classmethod
    def mapped_ip(cls, addr):
        'Хост-видимый адрес клиента через SNAT-маппинг; None если вне диапазона.'
        octet = cls.client_octet(addr)
        if 2 <= octet <= 127:
            return f'10.42.42.{MAP_BASE + octet}'
        return None

    def ensure_accounting(self, clients, exits):
        'Счётчики host-side: сколько пакетов каждый клиент отправил в какой туннель.'
        for command, chain, addr_key in ACCOUNT_CHAINS:
            self.sh([command, '-t', 'mangle', '-N', chain])
            self.sh([command, '-t', 'mangle', '-F', chain])
            for client in clients:
                mapped = self.mapped_ip(client.get(addr_key))
                if not mapped:
                    continue
                for exit_info in exits:
                    self.sh([command, '-t', 'mangle', '-A', chain,
                             '-s', mapped, '-o', exit_info['slug'],
                             '-m', 'mark', '--mark', exit_info['fwmark'],
                             '-j', 'RETURN'])
            jump = ['POSTROUTING', '-j', chain]
            while True:
                result = self.sh([command, '-t', 'mangle', '-D'] + jump)
                if result is None or result.returncode != 0:
                    break
            self.sh([command, '-t', 'mangle', '-I', 'POSTROUTING', '1'] + jump[1:])

    def sample_accounting(self, clients, exits):
        'Два замера счётчиков с интервалом: дельта = текущий туннель клиента.'
        self.ensure_accounting(clients, exits)

        def read_counters():
            counters = {}
            pattern = re.compile(r'^\s*(\d+)\s+\d+\s+RETURN\s+\S+\s+\S+\s+\S+\s+(\S+)\s+(\S+)\s+\S+.*?mark match (0x[0-9a-fA-F]+)')
            for command, chain, _ in ACCOUNT_CHAINS:
                result = self.sh([command, '-t', 'mangle', '-L', chain, '-n', '-v', '-x'])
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

    def ensure_snat_map(self):
        'Per-client SNAT внутри контейнера wg-easy: каждый клиент виден на хосте своим адресом.'
        clients = self.wg.list_clients()
        if not clients:
            return
        lines = [
            'iptables -t nat -N WG-SNATMAP 2>/dev/null',
            'iptables -t nat -F WG-SNATMAP',
        ]
        for client in clients:
            addr = (client.get('ipv4Address') or '').split('/')[0]
            mapped = self.mapped_ip(addr)
            if not addr or not mapped:
                continue
            lines.append(f'iptables -t nat -A WG-SNATMAP -s {addr} '
                         f'-j SNAT --to-source {mapped}')
        # Прыжок ВЫШЕ штатного MASQUERADE wg-easy (он остаётся запасным
        # для клиентов вне диапазона маппинга).
        lines.append('while iptables -t nat -C POSTROUTING -j WG-SNATMAP 2>/dev/null; do '
                     'iptables -t nat -D POSTROUTING -j WG-SNATMAP; done')
        lines.append('iptables -t nat -I POSTROUTING 1 -j WG-SNATMAP')
        result = self.sh(['docker', 'exec', 'wg-easy', 'sh', '-c', '; '.join(lines)], timeout=30)
        if result is not None and result.returncode != 0:
            log(f'snat map failed: {result.stderr.strip()[:200]}')

    def maintenance_loop(self):
        'Фоновая поддержка SNAT-маппинга клиентов.'
        while not STOP:
            try:
                self.ensure_snat_map()
            except Exception as exc:
                log(f'snat map maintenance error: {exc}')
            time.sleep(60)

    def tunnels_keyboard(self):
        return {'inline_keyboard': [[
            {'text': '♻️ Обновить', 'callback_data': 'menu:tunnels'},
            {'text': '📤 Загрузить туннель', 'callback_data': 'tunnels:upload'},
        ], [
            {'text': '➕ Как добавить туннель', 'callback_data': 'tunnels:howto'},
            {'text': '⬅️ В меню', 'callback_data': 'menu:root'},
        ]]}

    def show_tunnels(self):
        status = self.read_status()
        clients = self.wg.list_clients()
        if status is None or not clients:
            self.tg.send_message(self.chat_id,
                                 '❌ Статус балансировщика или список клиентов недоступен.',
                                 reply_markup=self.tunnels_keyboard())
            return
        exits = status['exits']
        pins = status.get('pins', {})
        deltas = self.sample_accounting(clients, exits)
        lines = [f"🚇 Туннели — режим: {status['route_mode']}", '']
        for exit_info in exits:
            icon = '🟢' if exit_info['healthy'] else '🔴'
            lines.append(f"{icon} {exit_info['label']} ({exit_info['slug']}) — {exit_info['reason']}")
        lines.append('')
        lines.append('Клиенты (по активному трафику):')
        for client in clients:
            mapped = self.mapped_ip(client.get('ipv4Address'))
            pin = pins.get(mapped)
            pin_label = next((e['label'] for e in exits if e['slug'] == pin), None)
            traffic = deltas.get(mapped, {})
            total = sum(traffic.values())
            if total <= 0:
                route = 'нет трафика'
            else:
                best = max(traffic, key=traffic.get)
                route = next((e['label'] for e in exits if e['slug'] == best), best)
            lock = f"🔒→{pin_label} " if pin_label else ''
            icon = '🟢' if client.get('enabled') else '🔴'
            lines.append(f"{icon} {lock}{client['name']} — {route}")
        self.tg.send_message(self.chat_id, '\n'.join(lines), reply_markup=self.tunnels_keyboard())

    def show_tunnel_menu(self, client_id):
        clients = self.wg.list_clients() or []
        client = next((c for c in clients if c['id'] == client_id), None)
        if client is None:
            self.tg.send_message(self.chat_id, 'Клиент не найден.')
            return
        status = self.read_status()
        exits = status['exits'] if status else []
        pins = status.get('pins', {}) if status else {}
        addr = self.mapped_ip(client.get('ipv4Address'))
        if not addr:
            self.tg.send_message(self.chat_id, '❌ Для этого клиента нет адреса маппинга.')
            return
        current = pins.get(addr)
        current_label = next((e['label'] for e in exits if e['slug'] == current), None)
        text = (f"🚇 *{client['name']}*\n"
                f"Сейчас: {'🔒 ' + current_label if current_label else 'авто (равномерно по туннелям)'}\n\n"
                f"Закрепление применяется к новым подключениям; при недоступности "
                f"приоритетного туннеля клиент автоматически переходит на живой.")
        rows = [[{'text': ('✅ ' if not current else '') + 'Авто (равномерно)',
                  'callback_data': f'tset:{client_id}:auto'}]]
        for exit_info in exits:
            selected = current == exit_info['slug']
            icon = '🟢' if exit_info['healthy'] else '🔴'
            rows.append([{'text': f"{'✅ ' if selected else ''}{icon} {exit_info['label']}",
                          'callback_data': f"tset:{client_id}:{exit_info['slug']}"}])
        rows.append([{'text': '⬅️ К клиенту', 'callback_data': f'client:{client_id}'}])
        self.tg.send_message(self.chat_id, text, reply_markup={'inline_keyboard': rows})

    def set_tunnel(self, client_id, slug):
        clients = self.wg.list_clients() or []
        client = next((c for c in clients if c['id'] == client_id), None)
        if client is None:
            self.tg.send_message(self.chat_id, 'Клиент не найден.')
            return
        status = self.read_status()
        exits = status['exits'] if status else []
        pins = dict(status.get('pins', {})) if status else {}
        addr = self.mapped_ip(client.get('ipv4Address'))
        if not addr:
            self.tg.send_message(self.chat_id, '❌ Для этого клиента нет адреса маппинга.')
            return
        if slug == 'auto':
            pins.pop(addr, None)
        elif not any(e['slug'] == slug for e in exits):
            self.tg.send_message(self.chat_id, '❌ Такого туннеля нет.')
            return
        else:
            pins[addr] = slug
        try:
            self.write_pins(pins)
        except Exception as exc:
            self.tg.send_message(self.chat_id, f'❌ Не удалось сохранить закрепление: {exc}')
            return
        label = next((e['label'] for e in exits if e['slug'] == pins.get(addr)), None)
        log(f'pin set: {client["name"]} ({addr}) -> {pins.get(addr, "auto")}')
        self.tg.send_message(self.chat_id,
                             f"{'🔒 Закреплён' if label else '🔓 Авто режим'}: {client['name']}"
                             + (f" → {label}" if label else ''),
                             reply_markup={'inline_keyboard': [[
                                 {'text': '⬅️ К клиенту', 'callback_data': f'client:{client_id}'},
                             ]]})

    def show_tunnels_howto(self):
        self.tg.send_message(
            self.chat_id,
            '➕ Добавление туннеля:\n\n'
            'Простой способ: «📤 Загрузить туннель» в меню 🚇 Туннели — пришли '
            '.conf файл как документ.\n\n'
            'Либо вручную на сервере: положи wg-quick конфиг в\n'
            '`/etc/wg-balance/exits.d/<имя>.conf`\n'
            'Имя файла = имя интерфейса. В конфиге обязателен `Endpoint = host:port` '
            '— по нему проверяется здоровье туннеля.\n'
            'Опционально первой строкой: `# label = Мой туннель`.\n'
            'Балансировщик подхватит его сам за ~10–20 секунд и включит в '
            'равномерное распределение. Удали файл — туннель уберётся.\n\n'
            'Максимум 5 туннелей.',
            reply_markup=self.tunnels_keyboard())

    # ---- загрузка туннеля через Telegram
    def start_tunnel_upload(self):
        self.awaiting_conf = True
        self.awaiting_name = False
        self.tg.send_message(
            self.chat_id,
            '📤 Пришли конфиг туннеля (.conf) как документ: перетащи файл в чат '
            'или прикрепи через скрепку (не фото и не текст).\n\n'
            'Требования: секции [Interface] (PrivateKey, Address) и '
            '[Peer] (PublicKey, AllowedIPs, Endpoint = host:port). Имя файла '
            'без .conf станет именем туннеля (латиница/цифры/дефис, до 15 символов).\n'
            'Отправь /cancel для отмены.',
            reply_markup=self.tunnels_keyboard())

    @staticmethod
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

    @staticmethod
    def list_servers():
        'Список серверов-выходов из статуса балансировщика: slug, label, host, healthy.'
        try:
            data = json.loads(BALANCE_STATUS.read_text(encoding='utf-8'))
        except Exception:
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

    @classmethod
    def remove_exit(cls, slug):
        """Убирает сервер-выход из балансировки: секция [exit:slug] вырезается из
        exits.ini (либо удаляется exits.d/<slug>.conf для динамических выходов),
        конфиг туннеля бэкапится в /root/deleted-<slug>-<дата>.conf. Балансировщик
        замечает изменение за ~10-20 с и сам гасит интерфейс; клиенты переходят
        на оставшиеся выходы. Сам VPS при этом не трогаем. (ok, error)."""
        if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,14}', slug or ''):
            return False, f'некорректное имя сервера: {slug!r}'
        slugs = cls.existing_exit_slugs()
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
                    cls.write_pins(pins)
        except OSError as exc:
            log(f'pins cleanup after server delete failed: {exc}')
        log(f'server deleted: {slug}')
        return True, None

    @staticmethod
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

    def process_conf_document(self, document):
        file_name = document.get('file_name') or ''
        if not file_name.lower().endswith('.conf'):
            self.tg.send_message(self.chat_id,
                                 '❌ Нужен файл с расширением .conf. Попробуй ещё раз '
                                 'или /cancel.')
            return
        slug = file_name[:-5].strip().lower()
        if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,14}', slug):
            self.tg.send_message(
                self.chat_id,
                '❌ Имя файла не подходит как имя интерфейса: только латиница в '
                'нижнем регистре, цифры, дефис и подчёркивание, от 1 до 15 символов, '
                'начиная с буквы/цифры. Переименуй файл и попробуй снова.')
            return
        if slug in self.existing_exit_slugs():
            self.tg.send_message(self.chat_id,
                                 f'❌ Туннель «{slug}» уже существует. Пришли файл '
                                 f'с другим именем или /cancel.')
            return
        if len(self.existing_exit_slugs()) >= MAX_EXITS:
            self.tg.send_message(self.chat_id,
                                 f'❌ Достигнут лимит: максимум {MAX_EXITS} туннелей.')
            return
        data = None
        file_path = None
        for attempt in (1, 2):
            file_path = self.tg.get_file(document.get('file_id', ''))
            if not file_path:
                self.tg.send_message(self.chat_id,
                                     '❌ Не удалось получить файл у Telegram. Попробуй ещё раз.')
                return
            try:
                data = self.tg.download_file(file_path)
                break
            except Exception as exc:
                log(f'conf download error (attempt {attempt}): {exc}')
                if attempt == 1:
                    # file_path мог протухнуть: берём свежий и повторяем
                    continue
                self.tg.send_message(self.chat_id,
                                     '❌ Ошибка скачивания файла. Попробуй ещё раз.')
                return
        if data is None:
            return
        if len(data) > 64 * 1024:
            self.tg.send_message(self.chat_id, '❌ Файл подозрительно большой для .conf.')
            return
        ok, error, host, label = self.validate_conf(data)
        if not ok:
            self.tg.send_message(self.chat_id, f'❌ Конфиг не прошёл проверку: {error}.')
            return
        target = EXITS_D / f'{slug}.conf'
        try:
            EXITS_D.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'wb') as handle:
                handle.write(data)
        except FileExistsError:
            self.tg.send_message(self.chat_id,
                                 f'❌ Файл «{slug}.conf» уже появился на сервере. /cancel')
            return
        except OSError as exc:
            log(f'conf save error: {exc}')
            self.tg.send_message(self.chat_id, f'❌ Не удалось сохранить файл: {exc}')
            return
        self.awaiting_conf = False
        log(f'tunnel uploaded via telegram: {slug} (endpoint {host})')
        self.tg.send_message(
            self.chat_id,
            f"✅ Туннель «{slug}» принят (endpoint {host}"
            + (f", метка «{label}»" if label else '')
            + "). Балансировщик подхватит его за ~10–20 секунд и включит в "
              "равномерное распределение. Проверь статус кнопкой ♻️ Обновить.",
            reply_markup=self.tunnels_keyboard())

    # ---- провижининг WireGuard на новый сервер
    # Порт туннеля на выходе: случайный из диапазона, не пересекается
    # с портами других туннелей (used_tunnel_ports/pick_tunnel_port).
    TUNNEL_PORT_RANGE = (20000, 60999)
    V6_PREFIX = 'fdcc:ad94:bacf:61a4::cafe:'

    def start_newserver(self):
        self.wizard = {'step': 'host', 'host': None, 'login': None}
        self.awaiting_conf = False
        self.awaiting_name = False
        self.tg.send_message(
            self.chat_id,
            '🛠 Установка WireGuard на новый сервер.\n\n'
            'Шаг 1/3: пришли IP-адрес или доменное имя сервера. '
            'Порт UDP подбирается случайно (20000–60999) — диапазон '
            'должен быть доступен снаружи. '
            '«отмена» — прервать.',
            reply_markup=self.main_menu())

    def handle_wizard(self, text, message_id=None):
        wizard = self.wizard
        step = wizard['step']
        if step == 'host':
            host = text.lower().strip()
            if text.lower() in ('отмена', '/cancel'):
                self.wizard = None
                self.tg.send_message(self.chat_id, 'Отменено.', reply_markup=self.main_menu())
                return
            if not self.valid_host(host):
                self.tg.send_message(self.chat_id,
                                     '❌ Это не похоже на IP или домен. Попробуй ещё раз:')
                return
            wizard['host'] = host
            wizard['step'] = 'login'
            self.tg.send_message(self.chat_id, 'Шаг 2/3: логин для SSH (root или sudo-пользователь):')
        elif step == 'login':
            if not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', text):
                self.tg.send_message(self.chat_id,
                                     '❌ Логин может содержать только латиницу в нижнем '
                                     'регистре, цифры, дефис и подчёркивание:')
                return
            wizard['login'] = text
            wizard['step'] = 'password'
            self.tg.send_message(self.chat_id,
                                 'Шаг 3/3: пароль для SSH. Сообщение будет удалено из чата '
                                 'сразу после прочтения, пароль никуда не сохраняется. '
                                 'После настройки пароль рекомендуется сменить.')
        elif step == 'password':
            if message_id:
                self.tg.delete_message(self.chat_id, message_id)
            host, login, password = wizard['host'], wizard['login'], text
            self.wizard = None
            self.provision_server(host, login, password)

    @staticmethod
    def valid_host(host):
        if re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}', host):
            return all(0 <= int(part) <= 255 for part in host.split('.'))
        return bool(re.fullmatch(
            r'(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
            r'(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*', host))

    @classmethod
    def derive_slug(cls, host):
        'Имя интерфейса из домена/подписи хоста; уникально среди существующих выходов.'
        base = host.split('.')[0].lower() if '.' in host else host.lower()
        slug = re.sub(r'[^a-z0-9-]+', '-', base).strip('-') or 'srv'
        slug = slug[:15].rstrip('-') or 'srv'
        existing = cls.existing_exit_slugs()
        if slug not in existing:
            return slug
        for i in range(2, 10):
            candidate = f'{slug[:13]}{i}'
            if candidate not in existing:
                return candidate
        raise RuntimeError('no free slug')

    def used_octets(self):
        'Занятые октеты 10.8.0.x: клиенты wg-easy + адреса существующих туннелей.'
        used = set()
        for client in (self.wg.list_clients() or []):
            octet = self.client_octet(client.get('ipv4Address'))
            if octet:
                used.add(octet)
        status = self.read_status()
        if status:
            for exit_info in status.get('exits', []):
                for addr in exit_info.get('ipv4_tunnel_addresses', []):
                    octet = self.client_octet(addr)
                    if octet:
                        used.add(octet)
        return used

    @staticmethod
    def pick_octets(used):
        'Пара (main, remote) случайных свободных октетов для нового туннеля.'
        free = [octet for octet in range(2, 250) if octet not in used]
        if len(free) < 2:
            raise RuntimeError('no free tunnel octets')
        main = random.choice(free)
        free.remove(main)
        remote = random.choice(free)
        return main, remote

    @staticmethod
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

    @classmethod
    def pick_tunnel_port(cls):
        'Случайный UDP-порт туннеля, не занятый другими туннелями.'
        used = cls.used_tunnel_ports()
        for _ in range(100):
            port = random.randint(*cls.TUNNEL_PORT_RANGE)
            if port not in used:
                return port
        raise RuntimeError('no free tunnel port')

    @classmethod
    def render_main_conf(cls, slug, main_octet, host, port, priv, remote_pub, psk,
                         has_v6=True):
        'Конфиг главной стороны туннеля (кладётся в exits.d).'
        marker = '' if has_v6 else '# ipv6 = off\n'
        v6_addr = f', {cls.V6_PREFIX}{main_octet}/128' if has_v6 else ''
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

    @classmethod
    def render_remote_script(cls, slug, remote_octet, main_octet, port, main_pub, psk):
        'Установочный скрипт для нового сервера (Debian/Ubuntu).'
        return REMOTE_INSTALL_SCRIPT.replace('__SLUG__', slug) \
            .replace('__TUNIP__', f'10.8.0.{remote_octet}') \
            .replace('__TUNV6__', f'{cls.V6_PREFIX}{remote_octet}') \
            .replace('__PORT__', str(port)) \
            .replace('__MAINPUB__', main_pub) \
            .replace('__PSK__', psk) \
            .replace('__MAINTUNIP__', f'10.8.0.{main_octet}') \
            .replace('__MAINTUNV6__', f'{cls.V6_PREFIX}{main_octet}')

    @staticmethod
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

    def provision_server(self, host, login, password):
        'Полный цикл: SSH-установка на новый сервер + генерация конфига главной стороны.'
        self.tg.send_message(self.chat_id,
                             f'🛠 Подключаюсь к {host} и устанавливаю WireGuard… '
                             f'Это займёт 1–3 минуты.')
        try:
            slug = self.derive_slug(host)
            main_octet, remote_octet = self.pick_octets(self.used_octets())
            port = self.pick_tunnel_port()
            priv = subprocess.run(['wg', 'genkey'], capture_output=True, text=True,
                                  timeout=10).stdout.strip()
            pub = subprocess.run(['wg', 'pubkey'], input=priv, capture_output=True,
                                 text=True, timeout=10).stdout.strip()
            psk = subprocess.run(['wg', 'genpsk'], capture_output=True, text=True,
                                 timeout=10).stdout.strip()
        except Exception as exc:
            log(f'provision prepare/keygen failed: {exc}')
            self.tg.send_message(self.chat_id, f'❌ Не удалось подготовить параметры: {exc}')
            return
        script = self.render_remote_script(slug, remote_octet, main_octet, port, pub, psk)
        try:
            status, output = self.ssh_install(host, login, password, script)
        except Exception as exc:
            log(f'ssh install failed: {type(exc).__name__}: {exc}')
            reason = ('неверный логин или пароль' if 'Authentication' in type(exc).__name__
                      else 'сервер не отвечает по SSH (порт 22, сеть, фаервол)')
            self.tg.send_message(self.chat_id,
                                 f'❌ Не удалось подключиться к {host}: {reason}.')
            return
        remote_pub = None
        has_v6 = None
        for line in output.splitlines():
            if line.startswith('WGINSTALL_OK '):
                parts = line.split()
                remote_pub = parts[1] if len(parts) > 1 else None
                has_v6 = parts[3] if len(parts) > 3 else None
        if status != 0 or not remote_pub:
            reason = next((l[len('WGINSTALL_ERR '):] for l in output.splitlines()
                           if l.startswith('WGINSTALL_ERR ')), f'exit={status}')
            log(f'remote install failed: {reason}')
            self.tg.send_message(self.chat_id,
                                 f'❌ Установка на {host} не удалась: {reason}')
            return
        log(f'provisioned {host}: slug={slug} main=10.8.0.{main_octet} '
            f'remote=10.8.0.{remote_octet} port={port} has_v6={has_v6}')
        v6_on = has_v6 == '1'
        conf = self.render_main_conf(slug, main_octet, host, port, priv, remote_pub,
                                     psk, has_v6=v6_on)
        self.provision = {'slug': slug, 'host': host, 'conf': conf}
        v6_note = '' if v6_on else '\n⚠️ На сервере нет IPv6 — туннель будет IPv4-only, балансировщик сам не будет слать через него IPv6-трафик.'
        self.tg.send_message(
            self.chat_id,
            f'✅ Готово! На {host} WireGuard установлен и настроен.\n'
            f'Туннель «{slug}»: главная сторона 10.8.0.{main_octet}, '
            f'удалённая 10.8.0.{remote_octet}.{v6_note}\n\n'
            f'Конфиг главной стороны готов. Что с ним сделать?',
            reply_markup={'inline_keyboard': [[
                {'text': '📄 Получить .conf файл', 'callback_data': 'srv:file'},
            ], [
                {'text': '⚡ Сразу в балансировку', 'callback_data': 'srv:add'},
            ], [
                {'text': '⬅️ В меню', 'callback_data': 'menu:root'},
            ]]})

    def provision_send_file(self):
        provision = self.provision
        if provision is None:
            self.tg.send_message(self.chat_id, 'Нет готового конфига — сначала пройди «🛠 Новый сервер».')
            return
        self.tg.send_document(self.chat_id, f"{provision['slug']}.conf",
                              provision['conf'],
                              caption=f"Конфиг главной стороны туннеля {provision['slug']}. "
                                      f"Загрузи его через 🚇 Туннели → 📤, когда будешь готов.")
        self.provision = None

    def provision_add(self):
        provision = self.provision
        if provision is None:
            self.tg.send_message(self.chat_id, 'Нет готового конфига — сначала пройди «🛠 Новый сервер».')
            return
        slug = provision['slug']
        target = EXITS_D / f'{slug}.conf'
        try:
            EXITS_D.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'wb') as handle:
                handle.write(provision['conf'])
        except FileExistsError:
            self.tg.send_message(self.chat_id,
                                 f'❌ Файл «{slug}.conf» уже существует в exits.d.')
            return
        except OSError as exc:
            log(f'provision add error: {exc}')
            self.tg.send_message(self.chat_id, f'❌ Не удалось сохранить: {exc}')
            return
        self.provision = None
        log(f'provisioned tunnel added to balancing: {slug}')
        self.tg.send_message(self.chat_id,
                             f'⚡ Туннель «{slug}» добавлен в балансировку. '
                             f'Проверяю статус через ~25 секунд…')
        threading.Thread(target=self.verify_added_tunnel, args=(slug,),
                         daemon=True).start()

    def verify_added_tunnel(self, slug):
        time.sleep(25)
        status = self.read_status()
        exit_info = next((e for e in (status or {}).get('exits', [])
                          if e['slug'] == slug), None)
        if exit_info is None:
            self.tg.send_message(self.chat_id,
                                 f'⚠️ Туннель «{slug}» ещё не появился в статусе '
                                 f'балансировщика. Проверь, что файл на месте: '
                                 f'/etc/wg-balance/exits.d/{slug}.conf')
        elif exit_info['healthy']:
            self.tg.send_message(self.chat_id,
                                 f"✅ Туннель «{slug}» в балансировке и здоров "
                                 f"({exit_info['reason']}).")
        else:
            self.tg.send_message(self.chat_id,
                                 f"⚠️ Туннель «{slug}» добавлен, но пока нездоров: "
                                 f"{exit_info['reason']}. Проверь, что UDP-порт туннеля открыт "
                                 f"снаружи (фаервол хостера).")

    # ---- handlers
    def start_new_client(self):
        self.awaiting_name = True
        self.awaiting_conf = False
        self.tg.send_message(self.chat_id, 'Введи имя нового клиента (латиница/цифры/дефис):')

    def handle_start(self):
        self.wizard = None
        self.tg.send_message(
            self.chat_id,
            'Управление VPN-клиентами.\nВыбери действие:',
            reply_markup=self.main_menu(),
        )

    def show_clients(self):
        clients = self.wg.list_clients()
        log(f'show_clients: got {len(clients) if clients is not None else None} clients')
        if clients is None:
            self.tg.send_message(self.chat_id, '❌ Не удалось получить список клиентов (панель недоступна?).')
            return
        if not clients:
            self.tg.send_message(self.chat_id, 'Клиентов пока нет.', reply_markup=self.main_menu())
            return
        lines = [f"{'🟢' if c.get('enabled') else '🔴'} {c['name']} — `{c['ipv4Address']}`" for c in clients]
        self.tg.send_message(self.chat_id, 'Клиенты (нажми для действий):\n' + '\n'.join(lines),
                             reply_markup=self.clients_keyboard(clients))

    # ---- сервера (выходы): просмотр, удаление, добавление
    def show_servers(self):
        servers = self.list_servers()
        if not servers:
            self.tg.send_message(
                self.chat_id,
                '❌ Нет данных балансировщика — список серверов недоступен.',
                reply_markup=self.main_menu())
            return
        lines = ['🖥 Сервера — выбери сервер:']
        rows = []
        for index, server in enumerate(servers, 1):
            mark = EMOJI_ON if server['healthy'] else EMOJI_OFF
            host = server['host'] or server['slug']
            lines.append(f"{index}. {mark} {server['label']} — {host}")
            rows.append([{
                'text': f"{index}. {mark} {server['label']}"[:30],
                'callback_data': f"server:{server['slug']}",
            }])
        rows.append([{'text': '➕ Новый сервер', 'callback_data': 'servers:add'}])
        rows.append([{'text': '⬅️ В меню', 'callback_data': 'menu:root'}])
        self.tg.send_message(self.chat_id, '\n'.join(lines),
                             reply_markup={'inline_keyboard': rows})

    def show_server(self, slug):
        servers = self.list_servers()
        server = next((s for s in servers if s['slug'] == slug), None)
        if server is None:
            self.tg.send_message(
                self.chat_id, 'Сервер не найден (возможно, уже удалён).',
                reply_markup={'inline_keyboard': [
                    [{'text': '⬅️ К серверам', 'callback_data': 'menu:servers'}],
                    [{'text': '⬅️ В меню', 'callback_data': 'menu:root'}],
                ]})
            return
        mark = EMOJI_ON if server['healthy'] else EMOJI_OFF
        self.tg.send_message(
            self.chat_id,
            f"🖥 *{server['label']}*\nТуннель: `{server['slug']}`\n"
            f"Endpoint: `{server['host'] or '—'}`\n"
            f"Статус: {mark} {'работает' if server['healthy'] else 'не отвечает'}",
            reply_markup={'inline_keyboard': [
                [{'text': '🗑 Удалить сервер', 'callback_data': f'srvdelask:{slug}'}],
                [{'text': '➕ Новый сервер', 'callback_data': 'servers:add'}],
                [{'text': '⬅️ К серверам', 'callback_data': 'menu:servers'}],
            ]})

    def ask_delete_server(self, slug):
        servers = self.list_servers()
        server = next((s for s in servers if s['slug'] == slug), None)
        label = server['label'] if server else slug
        self.tg.send_message(
            self.chat_id,
            f'Точно удалить сервер «{label}»?\n\n'
            'Конфиг туннеля будет сохранён в /root/ (deleted-<slug>-<дата>.conf), '
            'сервер пропадёт из балансировки за ~20 секунд, клиенты перейдут на '
            'оставшиеся выходы. Сам VPS при этом не удаляется.',
            reply_markup={'inline_keyboard': [
                [{'text': '⚠️ Да, удалить', 'callback_data': f'srvdel:{slug}'}],
                [{'text': 'Отмена', 'callback_data': f'server:{slug}'}],
            ]})

    def delete_server(self, slug):
        ok, error = self.remove_exit(slug)
        if not ok:
            if 'не найден в конфигурации' in error and any(
                    e.get('slug') == slug for e in self.list_servers()):
                self.tg.send_message(
                    self.chat_id,
                    f'🗑 Сервер «{slug}» уже удалён — балансировщик сейчас '
                    'применяет изменение. Список обновится через ~20 секунд.')
                return
            self.tg.send_message(self.chat_id, f'❌ {error}.')
            return
        self.tg.send_message(
            self.chat_id,
            f'🗑 Сервер «{slug}» удалён из балансировки. Балансировщик применит '
            'изменение за ~20 секунд, интерфейс будет погашен.',
            reply_markup={'inline_keyboard': [
                [{'text': '🖥 К серверам', 'callback_data': 'menu:servers'}],
                [{'text': '⬅️ В меню', 'callback_data': 'menu:root'}],
            ]})

    def show_status(self):
        status_file = Path('/run/wg-balance/status.json')
        try:
            data = json.loads(status_file.read_text(encoding='utf-8'))
        except Exception:
            self.tg.send_message(self.chat_id, '❌ Нет данных балансировщика.')
            return
        mode = {'balanced': 'балансировка 50/50', 'single': 'аварийный режим', 'none': 'ОБА ВЫХОДА ЛЕЖАТ'}.get(
            data.get('route_mode'), data.get('route_mode'))
        lines = [f'Режим: {mode}']
        for exit_info in data.get('exits', []):
            mark = EMOJI_ON if exit_info.get('healthy') else EMOJI_OFF
            lines.append(f"{mark} {exit_info['label']} — {exit_info['host']}")
        self.tg.send_message(self.chat_id, '\n'.join(lines), reply_markup=self.main_menu())

    def show_client(self, client_id):
        clients = self.wg.list_clients()
        if not clients:
            self.tg.send_message(self.chat_id, '❌ Список клиентов недоступен.')
            return
        client = next((c for c in clients if c['id'] == client_id), None)
        if client is None:
            self.tg.send_message(self.chat_id, 'Клиент не найден (возможно, удалён).', reply_markup=self.main_menu())
            return
        mark = EMOJI_ON if client.get('enabled') else EMOJI_OFF
        text = (f"{mark} *{client['name']}*\n"
                f"IPv4: `{client['ipv4Address']}`\n"
                f"IPv6: `{client['ipv6Address']}`\n"
                f"Публичный ключ:\n`{client['publicKey']}`")
        self.tg.send_message(self.chat_id, text, reply_markup=self.client_keyboard(client))

    def send_config(self, client_id):
        clients = self.wg.list_clients() or []
        client = next((c for c in clients if c['id'] == client_id), None)
        if client is None:
            self.tg.send_message(self.chat_id, 'Клиент не найден.')
            return
        content = self.wg.get_configuration(client_id)
        if content is None:
            self.tg.send_message(self.chat_id, '❌ Не удалось получить конфиг.')
            return
        safe_name = ''.join(ch if ch.isalnum() or ch in '-_' else '_' for ch in client['name'])
        self.tg.send_document(self.chat_id, f"{safe_name}.conf", content,
                              caption=f'Конфиг клиента {client["name"]}')

    def send_qr(self, client_id):
        clients = self.wg.list_clients() or []
        client = next((c for c in clients if c['id'] == client_id), None)
        if client is None:
            self.tg.send_message(self.chat_id, 'Клиент не найден.')
            return
        config = self.wg.get_configuration(client_id)
        if config is None:
            self.tg.send_message(self.chat_id, '❌ Не удалось получить конфиг для QR.')
            return
        safe_name = ''.join(ch if ch.isalnum() or ch in '-_' else '_' for ch in client['name'])
        caption = f'QR клиента {client["name"]} (сканируй в WireGuard)'
        try:
            png = config_qr_png(config.decode('utf-8', 'replace'))
        except Exception as exc:
            log(f'QR PNG failed ({exc}); fallback to SVG document')
            svg = self.wg.get_qrcode(client_id)
            if svg is None:
                self.tg.send_message(self.chat_id, '❌ Не удалось построить QR.')
                return
            self.tg.send_document(self.chat_id, f'{safe_name}-qr.svg', svg, caption=caption)
            return
        self.tg.send_photo(self.chat_id, f'{safe_name}-qr.png', png, caption=caption)

    def toggle_client(self, client_id):
        clients = self.wg.list_clients() or []
        client = next((c for c in clients if c['id'] == client_id), None)
        if client is None:
            self.tg.send_message(self.chat_id, 'Клиент не найден.')
            return
        new_state = not client.get('enabled')
        if self.wg.set_enabled(client_id, new_state):
            self.tg.send_message(self.chat_id,
                                 f'{"✅ Включён" if new_state else "🔌 Отключён"}: {client["name"]}',
                                 reply_markup=self.client_keyboard({**client, 'enabled': new_state}))
        else:
            self.tg.send_message(self.chat_id, '❌ Не удалось изменить состояние.')

    def ask_delete(self, client_id):
        keyboard = {'inline_keyboard': [[
            {'text': '⚠️ Да, удалить', 'callback_data': f'del:{client_id}'},
            {'text': 'Отмена', 'callback_data': f'client:{client_id}'},
        ]]}
        self.tg.send_message(self.chat_id, 'Точно удалить клиента? Действие необратимо.', reply_markup=keyboard)

    def delete_client(self, client_id):
        if self.wg.delete_client(client_id):
            self.tg.send_message(self.chat_id, '🗑 Клиент удалён.', reply_markup=self.main_menu())
        else:
            self.tg.send_message(self.chat_id, '❌ Не удалось удалить клиента.')

    def create_client_flow(self, name):
        name = name.strip()
        if not (1 <= len(name) <= 64):
            self.tg.send_message(self.chat_id, 'Имя должно быть от 1 до 64 символов. Попробуй ещё раз:')
            return
        client_id = self.wg.create_client(name)
        if client_id is None:
            self.tg.send_message(self.chat_id, '❌ Не удалось создать клиента.', reply_markup=self.main_menu())
            return
        self.tg.send_message(self.chat_id, f'✅ Клиент «{name}» создан (id {client_id}). Отправляю конфиг…')
        self.send_config(client_id)
        self.send_qr(client_id)

    # ---- dispatch
    # ---- перезагрузка серверов
    def show_reboot_menu(self):
        rows = [[{'text': '🖥 Главный сервер', 'callback_data': 'rebootask:main'}]]
        status = self.read_status()
        if status:
            for exit_info in status.get('exits', []):
                rows.append([{
                    'text': f"🖥 {exit_info['label']}",
                    'callback_data': f"rebootask:{exit_info['slug']}",
                }])
        rows.append([{'text': '⬅️ В меню', 'callback_data': 'menu:root'}])
        self.tg.send_message(
            self.chat_id,
            '🔄 Перезагрузка сервера — выбери, какой:\n\n'
            '⚠️ Главный: весь VPN, панель и боты будут недоступны ~1 минуту.\n'
            '⚠️ Выход: клиенты автоматически перейдут на живой туннель.',
            reply_markup={'inline_keyboard': rows})

    def ask_reboot(self, target):
        name = 'Главный сервер'
        if target != 'main':
            status = self.read_status()
            name = next((e['label'] for e in (status or {}).get('exits', [])
                         if e['slug'] == target), target)
        self.tg.send_message(
            self.chat_id, f'Перезагрузить «{name}»? Действие начнётся сразу.',
            reply_markup={'inline_keyboard': [[
                {'text': '⚠️ Да, перезагрузить', 'callback_data': f'rebootgo:{target}'},
                {'text': 'Отмена', 'callback_data': 'menu:root'},
            ]]})

    def do_reboot(self, target):
        if target == 'main':
            self.tg.send_message(
                self.chat_id, '🔄 Перезагружаю главный сервер. Всё поднимется само '
                              'через ~1 минуту, боты вернутся в чат.')
            log('main server reboot requested via telegram bot')
            subprocess.Popen('nohup bash -c "sleep 4; reboot" >/dev/null 2>&1 &',
                             shell=True)
            return
        password = self.exit_passwords.get(target) or self.exit_password
        if not password:
            self.tg.send_message(
                self.chat_id, '❌ Не заданы SSH-доступы к этому серверу: добавь '
                              f'EXIT_SSH_PASSWORD_{target.upper().replace("-", "_")} '
                              'в /etc/vpn-telegram-bot/secrets.env.')
            return
        status = self.read_status()
        host = next((e['host'] for e in (status or {}).get('exits', [])
                     if e['slug'] == target), None)
        if not host:
            self.tg.send_message(self.chat_id, '❌ Сервер не найден в конфигурации выходов.')
            return
        try:
            import paramiko
            ssh = paramiko.SSHClient()
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            ssh.connect(host, 22, self.exit_login, password,
                        timeout=15, banner_timeout=15, auth_timeout=15)
            ssh.exec_command('nohup bash -c "sleep 2; reboot" '
                             '>/dev/null 2>&1 &')
            ssh.close()
        except Exception as exc:
            log(f'reboot {target} failed: {exc}')
            self.tg.send_message(self.chat_id, f'❌ Не удалось подключиться к {host}: {exc}')
            return
        log(f'reboot sent (telegram): {target} ({host})')
        self.tg.send_message(
            self.chat_id,
            f'🔄 Команда перезагрузки отправлена: «{target}» ({host}).\n'
            'Балансировщик уже переключил клиентов на живой выход; сервер '
            'вернётся примерно через минуту. Проверь «🌐 Статус выходов».',
            reply_markup=self.main_menu())

    # ---- трафик
    def show_traffic(self):
        sys.path.insert(0, '/usr/local/lib/vpn-traffic')
        import traffic
        self.tg.send_message(
            self.chat_id, traffic.render_summary(),
            reply_markup={'inline_keyboard': [
                [{'text': '👥 По клиентам', 'callback_data': 'traf:clients'},
                 {'text': '🖥 По серверам', 'callback_data': 'traf:exits'}],
                [{'text': '⬅️ Меню', 'callback_data': 'menu:root'}],
            ]})

    def show_traffic_clients(self):
        sys.path.insert(0, '/usr/local/lib/vpn-traffic')
        import traffic
        self.tg.send_message(
            self.chat_id, traffic.render_clients(),
            reply_markup={'inline_keyboard': [
                [{'text': '🖥 По серверам', 'callback_data': 'traf:exits'}],
                [{'text': '📊 Общий', 'callback_data': 'menu:traffic'},
                 {'text': '⬅️ Меню', 'callback_data': 'menu:root'}],
            ]})

    def show_traffic_exits(self):
        sys.path.insert(0, '/usr/local/lib/vpn-traffic')
        import traffic
        self.tg.send_message(
            self.chat_id, traffic.render_exits(),
            reply_markup={'inline_keyboard': [
                [{'text': '👥 По клиентам', 'callback_data': 'traf:clients'}],
                [{'text': '📊 Общий', 'callback_data': 'menu:traffic'},
                 {'text': '⬅️ Меню', 'callback_data': 'menu:root'}],
            ]})

    def handle_callback(self, callback):
        callback_id = callback['id']
        data = callback.get('data', '')
        log(f'callback: {data}')
        if data == 'menu:root':
            self.handle_start()
        elif data == 'menu:traffic':
            self.show_traffic()
        elif data == 'traf:clients':
            self.show_traffic_clients()
        elif data == 'traf:exits':
            self.show_traffic_exits()
        elif data == 'menu:clients':
            self.show_clients()
        elif data == 'menu:status':
            self.show_status()
        elif data == 'menu:tunnels':
            self.show_tunnels()
        elif data == 'tunnels:howto':
            self.show_tunnels_howto()
        elif data == 'tunnels:upload':
            self.start_tunnel_upload()
        elif data == 'menu:servers':
            self.show_servers()
        elif data == 'servers:add':
            self.start_newserver()
        elif data.startswith('server:'):
            self.show_server(data.split(':', 1)[1])
        elif data.startswith('srvdelask:'):
            self.ask_delete_server(data.split(':', 1)[1])
        elif data.startswith('srvdel:'):
            self.delete_server(data.split(':', 1)[1])
        elif data == 'menu:reboot':
            self.show_reboot_menu()
        elif data == 'menu:restore':
            self.show_restore_menu()
        elif data.startswith('restoreask:'):
            self.ask_restore(data.split(':', 1)[1])
        elif data.startswith('restorego:'):
            self.do_restore(data.split(':', 1)[1])
        elif data.startswith('rebootask:'):
            self.ask_reboot(data.split(':', 1)[1])
        elif data.startswith('rebootgo:'):
            self.do_reboot(data.split(':', 1)[1])
        elif data == 'srv:file':
            self.provision_send_file()
        elif data == 'srv:add':
            self.provision_add()
        elif data.startswith('tunnel:'):
            self.show_tunnel_menu(int(data.split(':', 1)[1]))
        elif data.startswith('tset:'):
            _, client_id, slug = data.split(':', 2)
            self.set_tunnel(int(client_id), slug)
        elif data == 'menu:new':
            self.start_new_client()
        elif data.startswith('client:'):
            self.show_client(int(data.split(':', 1)[1]))
        elif data.startswith('config:'):
            self.send_config(int(data.split(':', 1)[1]))
        elif data.startswith('qr:'):
            self.send_qr(int(data.split(':', 1)[1]))
        elif data.startswith('toggle:'):
            self.toggle_client(int(data.split(':', 1)[1]))
        elif data.startswith('delask:'):
            self.ask_delete(int(data.split(':', 1)[1]))
        elif data.startswith('del:'):
            self.delete_client(int(data.split(':', 1)[1]))
        # Ответ на колбэк (снятие "часика" на кнопке) — в фоне, чтобы
        # медленный answerCallbackQuery не задерживал ответ пользователю.
        threading.Thread(target=self.tg.answer_callback, args=(callback_id,),
                         daemon=True).start()

    def handle_message(self, message):
        text = (message.get('text') or '').strip()
        if self.wizard is not None:
            if text:
                self.handle_wizard(text, message.get('message_id'))
            else:
                self.tg.send_message(self.chat_id, 'Жду текстовый ответ или «отмена».')
            return
        if self.awaiting_conf:
            document = message.get('document')
            if document is not None:
                self.process_conf_document(document)
            elif text.lower() in ('/cancel', 'отмена'):
                self.awaiting_conf = False
                self.tg.send_message(self.chat_id, 'Загрузка туннеля отменена.',
                                     reply_markup=self.tunnels_keyboard())
            else:
                self.tg.send_message(self.chat_id,
                                     'Жду файл .conf (документ) или /cancel.')
            return
        if self.awaiting_name:
            self.awaiting_name = False
            self.create_client_flow(text)
            return
        if text in ('/start', '/menu', 'меню', 'Меню'):
            self.handle_start()
            return
        # Постоянные кнопки главного меню (reply keyboard) присылают свой текст.
        if text == '➕ Новый клиент':
            self.start_new_client()
            return
        menu_actions = {
            '📋 Клиенты': self.show_clients,
            '🌐 Статус выходов': self.show_status,
            '🚇 Туннели': self.show_tunnels,
            '📊 Трафик': self.show_traffic,
            '📤 Загрузить туннель': self.start_tunnel_upload,
            '🖥 Сервера': self.show_servers,
            '🔄 Перезагрузка': self.show_reboot_menu,
            '♻️ Восстановление': self.show_restore_menu,
        }
        if text in menu_actions:
            menu_actions[text]()
        else:
            self.handle_start()

    def run(self):
        if not self.wg.login():
            log('ERROR: cannot login to wg-easy API')
            sys.exit(1)
        log(f'logged in to wg-easy; bot ready for chat {self.chat_id}')
        self.send_pending_restore_report()
        threading.Thread(target=self.maintenance_loop, daemon=True).start()
        offset = 0
        while not STOP:
            updates = self.tg.get_updates(offset)
            if not updates or not updates.get('ok'):
                continue
            for update in updates['result']:
                offset = update['update_id'] + 1
                message = update.get('message')
                if message and str(message.get('chat', {}).get('id')) == self.chat_id:
                    self.handle_message(message)
                callback = update.get('callback_query')
                if callback and str(callback.get('message', {}).get('chat', {}).get('id')) == self.chat_id:
                    self.handle_callback(callback)


def handle_signal(signum, frame):
    global STOP
    STOP = True


def self_test():
    good = b'''# label = selftest tunnel
[Interface]
PrivateKey = x
Address = 10.9.0.2/32

[Peer]
PublicKey = y
AllowedIPs = 0.0.0.0/0
Endpoint = example.org:51820
'''
    ok, error, host, label = Bot.validate_conf(good)
    assert ok and host == 'example.org' and label == 'selftest tunnel', f'validate good: {error}'
    ok, error, *_ = Bot.validate_conf(good.replace(b'Endpoint = example.org:51820', b''))
    assert not ok, 'validate must reject missing endpoint'
    ok, error, *_ = Bot.validate_conf(good.replace(b'PrivateKey = x', b''))
    assert not ok, 'validate must reject missing privatekey'
    ok, error, *_ = Bot.validate_conf(b'\xff\xfe\x00')
    assert not ok, 'validate must reject non-utf8'
    assert not Bot.existing_exit_slugs() is None
    # --- провижининг: чистые функции
    assert Bot.valid_host('vpn3.example.com')
    assert Bot.valid_host('203.0.113.10')
    assert not Bot.valid_host('bad..host')
    assert not Bot.valid_host('256.1.1.1')
    assert Bot.derive_slug('vpn3.example.com') == 'vpn3'
    assert re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,14}', Bot.derive_slug('203.0.113.10'))
    main_o, remote_o = Bot.pick_octets({2, 3, 4, 7})
    assert main_o not in {2, 3, 4, 7} and remote_o not in {2, 3, 4, 7} \
        and main_o != remote_o, (main_o, remote_o)
    port = Bot.pick_tunnel_port()
    assert 20000 <= port <= 60999
    conf = Bot.render_main_conf('test3', 5, 'host.example.org', port, 'priv', 'pub', 'psk')
    assert f'Endpoint = host.example.org:{port}'.encode() in conf
    assert b'Address = 10.8.0.5/32, fdcc:ad94:bacf:61a4::cafe:5/128' in conf
    script = Bot.render_remote_script('test3', 6, 5, port, 'pub', 'psk')
    assert 'WGINSTALL_OK' in script and '__SLUG__' not in script
    assert 'Address = 10.8.0.6/32$V6ADDR' in script
    assert f'ListenPort = {port}' in script
    assert 'wg-forward-fix %i up' in script and 'wg-forward-fix %i down' in script
    conf4 = Bot.render_main_conf('t', 5, 'h', 'p', 'u', 'k', has_v6=False)
    assert b'# ipv6 = off' in conf4 and b'::cafe:5' not in conf4
    assert b'AllowedIPs = 0.0.0.0/0\n' in conf4
    secrets = load_secrets()
    wg = WgEasyApi(secrets.get('WG_EASY_URL', WG_EASY_URL), secrets['WG_EASY_PASSWORD'])
    assert wg.login(), 'login failed'
    clients = wg.list_clients()
    assert clients is not None, 'list failed'
    log(f'selftest: login OK, clients={len(clients)}')
    name = f'selftest_{int(time.time())}'
    client_id = wg.create_client(name)
    assert client_id, 'create failed'
    log(f'selftest: created id={client_id}')
    cfg = wg.get_configuration(client_id)
    assert cfg and b'[Interface]' in cfg, 'configuration failed'
    png = config_qr_png(cfg.decode('utf-8', 'replace'))
    assert png.startswith(b'\x89PNG'), 'qr png failed'
    assert b'Endpoint = ' in cfg, 'endpoint missing'
    assert wg.set_enabled(client_id, False), 'disable failed'
    assert wg.set_enabled(client_id, True), 'enable failed'
    assert wg.delete_client(client_id), 'delete failed'
    log('selftest: OK')


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--selftest':
        self_test()
        sys.exit(0)
    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)
    try:
        Bot().run()
    except Exception as exc:
        log(f'ERROR: {exc}')
        sys.exit(1)
