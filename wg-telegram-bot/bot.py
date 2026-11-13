#!/usr/bin/env python3
"""Telegram-бот управления VPN-клиентами (wg-easy v15 API).

Меню: список клиентов, создание конфигов, выгрузка .conf/QR,
включение/отключение, удаление. Доступ только для chat_id из secrets.env.

Только стандартная библиотека Python (http.client/urllib) — без внешних зависимостей.
"""
import http.client
import http.cookiejar
import json
import secrets as pysecrets
import signal
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

SECRETS = Path('/etc/vpn-telegram-bot/secrets.env')
STATE_DIR = Path('/run/vpn-telegram-bot')
WG_EASY_URL = 'http://127.0.0.1:51821'
STOP = False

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
        self.base = base_url.rstrip('/')
        self.password = password
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookies)
        )

    def _request(self, method, path, body=None):
        url = f'{self.base}{path}'
        data = None
        headers = {}
        if body is not None:
            data = json.dumps(body).encode('utf-8')
            headers['Content-Type'] = 'application/json'
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=15) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()
        except Exception as exc:
            log(f'wg-easy {method} {path} error: {exc}')
            return None, None

    def login(self):
        status, _ = self._request('POST', '/api/auth/password', {
            'username': 'admin',
            'password': self.password,
            'remember': True,
        })
        return status == 200

    def ensure_login(self):
        status, _ = self._request('GET', '/api/client')
        if status == 401:
            log('wg-easy session expired, re-login')
            return self.login()
        return status == 200

    def list_clients(self):
        if not self.ensure_login():
            return None
        status, body = self._request('GET', '/api/client')
        if status == 200:
            return json.loads(body.decode('utf-8'))
        log(f'list_clients failed: HTTP {status}')
        return None

    def create_client(self, name):
        if not self.ensure_login():
            return None
        status, body = self._request('POST', '/api/client', {
            'name': name,
            'expiresAt': None,
        })
        if status == 200:
            client = json.loads(body.decode('utf-8'))
            return client.get('id')
        log(f'create_client failed: HTTP {status} {body!r}')
        return None

    def get_configuration(self, client_id):
        status, body = self._request('GET', f'/api/client/{client_id}/configuration')
        return body if status == 200 else None

    def get_qrcode(self, client_id):
        status, body = self._request('GET', f'/api/client/{client_id}/qrcode.svg')
        return body if status == 200 else None

    def set_enabled(self, client_id, enabled):
        action = 'enable' if enabled else 'disable'
        status, _ = self._request('POST', f'/api/client/{client_id}/{action}')
        return status == 200

    def delete_client(self, client_id):
        status, _ = self._request('DELETE', f'/api/client/{client_id}')
        return status == 200


# --------------------------------------------------------------- Telegram API

class TelegramApi:
    """Клиент Bot API с постоянным HTTPS-соединением.

    Роут до api.telegram.org нестабилен (наблюдались задержки до ~20 с
    на установление TLS). Держим постоянные соединения, при разрыве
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

    def _request(self, name, path, body=None, headers=None, which='api'):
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


# ---------------------------------------------------------------- bot logic

class Bot:
    def __init__(self):
        secrets = load_secrets()
        self.chat_id = secrets['TELEGRAM_CHAT_ID']
        self.tg = TelegramApi(secrets['TELEGRAM_BOT_TOKEN'])
        self.wg = WgEasyApi(secrets.get('WG_EASY_URL', WG_EASY_URL),
                            secrets['WG_EASY_PASSWORD'])
        self.awaiting_name = False

    # ------- keyboards
    def main_menu(self):
        return {
            'inline_keyboard': [
                [{'text': 'Клиенты', 'callback_data': 'menu:clients'}],
                [{'text': 'Статус балансировщика', 'callback_data': 'menu:status'}],
                [{'text': 'Новый клиент', 'callback_data': 'menu:new'}],
            ]
        }

    def clients_keyboard(self, clients):
        rows = []
        for client in sorted(clients, key=lambda c: c.get('name', '')):
            mark = EMOJI_ON if client.get('enabled') else EMOJI_OFF
            rows.append([{
                'text': f"{mark} {client['name']}",
                'callback_data': f"client:{client['id']}",
            }])
        rows.append([{'text': '« В меню', 'callback_data': 'menu:root'}])
        return {'inline_keyboard': rows}

    def client_keyboard(self, client):
        toggle = 'Отключить' if client.get('enabled') else 'Включить'
        return {'inline_keyboard': [
            [{'text': 'Конфиг (.conf)', 'callback_data': f"config:{client['id']}"},
             {'text': 'QR-код', 'callback_data': f"qr:{client['id']}"}],
            [{'text': toggle, 'callback_data': f"toggle:{client['id']}"}],
            [{'text': 'Удалить', 'callback_data': f"delask:{client['id']}"}],
            [{'text': '« К списку клиентов', 'callback_data': 'menu:clients'}],
        ]}

    # ------- menu actions
    def handle_start(self):
        self.awaiting_name = False
        self.tg.send_message(
            self.chat_id,
            'Управление VPN-клиентами wg-easy. Выбери действие:',
            reply_markup=self.main_menu(),
        )

    def show_clients(self):
        clients = self.wg.list_clients()
        if clients is None:
            self.tg.send_message(self.chat_id, 'Не удалось получить список клиентов.')
            return
        online = sum(1 for c in clients if c.get('enabled'))
        log(f'show_clients: got {len(clients)} clients')
        self.tg.send_message(
            self.chat_id,
            f'Клиентов: {len(clients)} (включено: {online}). Выбери для деталей:',
            reply_markup=self.clients_keyboard(clients),
        )

    def show_status(self):
        try:
            status = json.loads(Path('/run/wg-balance/status.json').read_text())
        except Exception as exc:
            self.tg.send_message(self.chat_id, f'Статус балансировщика недоступен: {exc}')
            return
        mode = status.get('route_mode', '?')
        mode_text = {'balanced': 'Оба выхода, нагрузка 50/50',
                     'single': 'Работает один выход',
                     'none': 'Оба выхода недоступны (трафик заблокирован)'}.get(mode, mode)
        lines = [f'Режим: {mode_text}']
        for name, info in sorted(status.get('exits', {}).items()):
            state = 'OK' if info.get('healthy') else 'НЕДОСТУПЕН'
            lines.append(f"• {name}: {state}")
        self.tg.send_message(self.chat_id, '\n'.join(lines))

    def show_client(self, client_id):
        clients = self.wg.list_clients()
        if not clients:
            self.tg.send_message(self.chat_id, 'Не удалось получить данные клиента.')
            return
        client = next((c for c in clients if c.get('id') == client_id), None)
        if not client:
            self.tg.send_message(self.chat_id, 'Клиент не найден.')
            return
        state = 'включен' if client.get('enabled') else 'отключен'
        self.tg.send_message(
            self.chat_id,
            f"{client['name']}\nСостояние: {state}",
            reply_markup=self.client_keyboard(client),
        )

    def send_config(self, client_id):
        clients = self.wg.list_clients() or []
        client = next((c for c in clients if c.get('id') == client_id), {})
        config = self.wg.get_configuration(client_id)
        if not config:
            self.tg.send_message(self.chat_id, 'Не удалось получить конфигурацию.')
            return
        self.tg.send_document(
            self.chat_id,
            f"{client.get('name', client_id)}.conf",
            config,
            caption=f'Конфигурация {client.get("name", "")}',
        )

    def send_qr(self, client_id):
        clients = self.wg.list_clients() or []
        client = next((c for c in clients if c.get('id') == client_id), {})
        svg = self.wg.get_qrcode(client_id)
        if not svg:
            self.tg.send_message(self.chat_id, 'Не удалось получить QR-код.')
            return
        self.tg.send_document(
            self.chat_id,
            f"{client.get('name', client_id)}.svg",
            svg,
            caption=f'QR-код {client.get("name", "")} (SVG, отсканировать можно напрямую из Telegram)',
        )

    def toggle_client(self, client_id):
        clients = self.wg.list_clients() or []
        client = next((c for c in clients if c.get('id') == client_id), None)
        if not client:
            self.tg.send_message(self.chat_id, 'Клиент не найден.')
            return
        new_state = not client.get('enabled')
        if self.wg.set_enabled(client_id, new_state):
            state = 'включен' if new_state else 'отключен'
            self.tg.send_message(
                self.chat_id, f"{client['name']}: {state}",
                reply_markup=self.client_keyboard({**client, 'enabled': new_state}),
            )
        else:
            self.tg.send_message(self.chat_id, 'Не удалось изменить состояние клиента.')

    def ask_delete(self, client_id):
        clients = self.wg.list_clients() or []
        client = next((c for c in clients if c.get('id') == client_id), None)
        if not client:
            self.tg.send_message(self.chat_id, 'Клиент не найден.')
            return
        self.tg.send_message(
            self.chat_id,
            f"Удалить клиента {client['name']}? Это действие необратимо.",
            reply_markup={'inline_keyboard': [[
                {'text': 'Да, удалить', 'callback_data': f'del:{client_id}'},
                {'text': 'Отмена', 'callback_data': f'client:{client_id}'},
            ]]},
        )

    def delete_client(self, client_id):
        clients = self.wg.list_clients() or []
        client = next((c for c in clients if c.get('id') == client_id), {})
        if self.wg.delete_client(client_id):
            self.tg.send_message(self.chat_id, f"Клиент {client.get('name', client_id)} удалён.")
            self.show_clients()
        else:
            self.tg.send_message(self.chat_id, 'Не удалось удалить клиента.')

    # ------- client creation flow
    def create_client_flow(self, name):
        self.awaiting_name = False
        name = name.strip()
        if not name or len(name) > 64:
            self.tg.send_message(self.chat_id, 'Некорректное имя, попробуй ещё раз:')
            self.awaiting_name = True
            return
        client_id = self.wg.create_client(name)
        if not client_id:
            self.tg.send_message(self.chat_id, 'Не удалось создать клиента.')
            return
        self.tg.send_message(self.chat_id, f'Клиент «{name}» создан.')
        config = self.wg.get_configuration(client_id)
        if config:
            self.tg.send_document(self.chat_id, f'{name}.conf', config,
                                  caption=f'Конфигурация {name}')
        else:
            self.tg.send_message(self.chat_id, 'Клиент создан, но конфигурацию получить не удалось.')

    # ------- update dispatch
    def handle_callback(self, callback):
        callback_id = callback['id']
        data = callback.get('data', '')
        log(f'callback: {data}')
        if data == 'menu:root':
            self.handle_start()
        elif data == 'menu:clients':
            self.show_clients()
        elif data == 'menu:status':
            self.show_status()
        elif data == 'menu:new':
            self.awaiting_name = True
            self.tg.send_message(self.chat_id, 'Введи имя нового клиента (латиница/цифры/дефис):')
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
        text = message.get('text', '')
        if not text:
            return
        if text.startswith('/start'):
            self.handle_start()
        elif self.awaiting_name:
            self.create_client_flow(text)

    def run(self):
        if not self.wg.login():
            log('ERROR: cannot login to wg-easy API')
            sys.exit(1)
        log(f'logged in to wg-easy; bot ready for chat {self.chat_id}')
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
    qr = wg.get_qrcode(client_id)
    assert qr and b'<svg' in qr, 'qrcode failed'
    assert wg.set_enabled(client_id, False), 'disable failed'
    assert wg.set_enabled(client_id, True), 'enable failed'
    assert wg.delete_client(client_id), 'delete failed'
    log('selftest: ALL OK')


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
