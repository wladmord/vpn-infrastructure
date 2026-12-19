#!/usr/bin/env python3
"""VK-бот управления VPN-клиентами (Bots Long Poll, групповой токен).

Транспорт-независимая логика — в vpn_core.py. VK API доступен напрямую
с IP главного сервера; его трафик НЕ заворачивается в туннели
(балансировщик маркирует только сети Telegram).

Особенности VK по сравнению с Telegram:
- события приходят через Bots Long Poll (groups.getLongPollServer),
  публичный endpoint не нужен;
- callback-кнопки в long poll не работают — меню на текстовых кнопках
  (payload у текстовой кнопки приходит в сообщении);
- файлы (.conf/QR) принимаются/отправляются как документы;
- удаление чужого сообщения (пароль) в личном диалоге с сообществом
  не гарантируется — после провижининга пароль рекомендуется сменить.
"""
import json
import re
import signal
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

import vpn_core as core

SECRETS = Path('/etc/vpn-vk-bot/secrets.env')
API_VERSION = '5.199'
LONGPOLL_WAIT = 25
STOP = False

EMOJI_ON = '🟢'
EMOJI_OFF = '🔴'


# ------------------------------------------------------------------ VK API

class VkApi:
    def __init__(self, token):
        self.token = token

    def _request(self, method, **params):
        params = {k: v for k, v in params.items() if v is not None}
        params['access_token'] = self.token
        params['v'] = API_VERSION
        data = urllib.parse.urlencode(params).encode('utf-8')
        request = urllib.request.Request(
            f'https://api.vk.com/method/{method}', data=data,
            headers={'Content-Type': 'application/x-www-form-urlencoded'})
        for attempt in (1, 2):
            try:
                with urllib.request.urlopen(request, timeout=30) as response:
                    payload = json.loads(response.read().decode('utf-8'))
                if 'error' in payload:
                    error = payload['error']
                    raise RuntimeError(
                        f"VK API error {error.get('error_code')}: "
                        f"{error.get('error_msg')}")
                return payload.get('response')
            except Exception:
                if attempt == 2:
                    raise
                time.sleep(2)

    # ---- long poll
    def get_longpoll_server(self, group_id):
        response = self._request('groups.getLongPollServer', group_id=group_id)
        return response['server'], response['key'], response['ts']

    def poll(self, server, key, ts):
        query = urllib.parse.urlencode({
            'act': 'a_check', 'key': key, 'ts': ts, 'wait': LONGPOLL_WAIT})
        url = f'{server}?{query}'
        with urllib.request.urlopen(url, timeout=LONGPOLL_WAIT + 10) as response:
            return json.loads(response.read().decode('utf-8'))

    # ---- messages
    def send_message(self, peer_id, text, keyboard=None):
        params = {
            'peer_id': peer_id,
            'message': text,
            'random_id': 0,
        }
        if keyboard is not None:
            params['keyboard'] = json.dumps(keyboard, ensure_ascii=False)
        self._request('messages.send', **params)

    def delete_message(self, peer_id, message_id):
        try:
            self._request('messages.delete', peer_id=peer_id,
                          message_ids=message_id, delete_for_all=1)
        except Exception as exc:
            core.log(f'deleteMessage error: {exc}')

    def send_document(self, peer_id, filename, content, caption=None):
        upload = self._request('docs.getMessagesUploadServer',
                               type='doc', peer_id=peer_id)
        boundary = '----wgvpn' + core.pysecrets.token_hex(8)
        head = (f'--{boundary}\r\nContent-Disposition: form-data; '
                f'name="file"; filename="{filename}"\r\n'
                f'Content-Type: application/octet-stream\r\n\r\n').encode()
        tail = f'\r\n--{boundary}--\r\n'.encode()
        request = urllib.request.Request(
            upload['upload_url'], data=head + content + tail,
            headers={'Content-Type': f'multipart/form-data; boundary={boundary}'})
        with urllib.request.urlopen(request, timeout=30) as response:
            uploaded = json.loads(response.read().decode('utf-8'))
        saved = self._request('docs.save', file=uploaded['file'],
                              title=filename)
        doc = saved[0] if isinstance(saved, list) else saved
        doc = doc.get('doc', doc)
        owner, doc_id = doc['owner_id'], doc['id']
        attachment = f'doc{owner}_{doc_id}'
        if doc.get('access_key'):
            attachment += f'_{doc["access_key"]}'
        params = {
            'peer_id': peer_id,
            'random_id': 0,
            'attachment': attachment,
        }
        if caption:
            params['message'] = caption
        self._request('messages.send', **params)


# --------------------------------------------------------------------- бот

def kb(*rows):
    'Клавиатура из текстовых кнопок; каждый элемент — (label, cmd).'
    return {
        'one_time': False,
        'buttons': [
            [{'action': {'type': 'text', 'label': label,
                         'payload': json.dumps({'cmd': cmd})}}]
            for label, cmd in rows
        ],
    }


def numpad():
    return {
        'one_time': False,
        'buttons': [
            [{'action': {'type': 'text', 'label': str(n),
                         'payload': json.dumps({'cmd': f'num:{n}'})}}
             for n in row]
            for row in ((1, 2, 3), (4, 5, 6), (7, 8, 9), (0,))
        ],
    }


def grid_kb(pairs, per_row=4, footer=None):
    'Сетка: несколько кнопок в ряду; pairs — (label, cmd), footer — (label, cmd).'
    buttons = []
    for i in range(0, len(pairs), per_row):
        buttons.append([
            {'action': {'type': 'text', 'label': label,
                        'payload': json.dumps({'cmd': cmd})}}
            for label, cmd in pairs[i:i + per_row]
        ])
    if footer:
        buttons.append([{'action': {'type': 'text', 'label': footer[0],
                                    'payload': json.dumps({'cmd': footer[1]})}}])
    return {'one_time': False, 'buttons': buttons}


class Bot:
    def __init__(self):
        secrets = core.load_secrets(SECRETS)
        self.peer_id = abs(int(secrets['VK_PEER_ID']))
        self.group_id = int(secrets['VK_GROUP_ID'])
        self.vk = VkApi(secrets['VK_GROUP_TOKEN'])
        self.wg = core.WgEasyApi(secrets.get('WG_EASY_URL', 'http://127.0.0.1:51821'),
                                 secrets['WG_EASY_PASSWORD'])
        self.wizard = None       # мастер установки WireGuard на новый сервер
        self.provision = None    # результат провижининга (slug, host, conf)
        self.awaiting_conf = False
        self.awaiting_name = False
        self.choice = None       # {'kind': 'client'|'pin', 'items': [...], ...}
        self.exit_login = secrets.get('EXIT_SSH_LOGIN', 'root')
        self.exit_password = secrets.get('EXIT_SSH_PASSWORD', '')
        self.exit_passwords = {
            key.rsplit('_', 1)[-1].lower(): value
            for key, value in secrets.items()
            if key.startswith('EXIT_SSH_PASSWORD_') and value}

    # ---- keyboards / menus
    @staticmethod
    def main_menu():
        return grid_kb([('📋 Клиенты', 'clients'), ('🌐 Статус выходов', 'status'),
                        ('🚇 Туннели', 'tunnels'), ('📊 Трафик', 'traffic'),
                        ('📤 Загрузить туннель', 'upload'), ('🖥 Сервера', 'servers'),
                        ('🔄 Перезагрузка', 'reboot'),
                        ('♻️ Восстановление', 'restore')],
                       2)

    # ---- helpers
    def send(self, text, keyboard=None):
        self.vk.send_message(self.peer_id, text, keyboard)

    def exit_label(self, exits, slug):
        return next((e['label'] for e in exits if e['slug'] == slug), slug)

    # ---- клиенты
    # ---- трафик
    def show_traffic(self):
        sys.path.insert(0, '/usr/local/lib/vpn-traffic')
        import traffic
        self.send(traffic.render_summary(),
                  grid_kb([('👥 По клиентам', 'traf_clients'),
                           ('🖥 По серверам', 'traf_exits')], 2,
                          footer=('⬅️ Меню', 'menu')))

    def show_traffic_clients(self):
        sys.path.insert(0, '/usr/local/lib/vpn-traffic')
        import traffic
        self.send(traffic.render_clients(),
                  grid_kb([('🖥 По серверам', 'traf_exits')], 1,
                          footer=('📊 Общий', 'traffic')))

    def show_traffic_exits(self):
        sys.path.insert(0, '/usr/local/lib/vpn-traffic')
        import traffic
        self.send(traffic.render_exits(),
                  grid_kb([('👥 По клиентам', 'traf_clients')], 1,
                          footer=('📊 Общий', 'traffic')))

    def show_clients(self):
        clients = self.wg.list_clients()
        if clients is None:
            self.send('❌ Не удалось получить список клиентов (панель недоступна?).')
            return
        if not clients:
            self.send('Клиентов пока нет.', self.main_menu())
            return
        self.choice = {'kind': 'client', 'items': clients}
        lines = ['📋 Клиенты — выбери клиента:']
        for index, client in enumerate(clients, 1):
            mark = EMOJI_ON if client.get('enabled') else EMOJI_OFF
            lines.append(f"{index}. {mark} {client['name']} — {client['ipv4Address']}")
        if len(clients) <= 16:
            pairs = []
            for index, client in enumerate(clients, 1):
                mark = EMOJI_ON if client.get('enabled') else EMOJI_OFF
                pairs.append((f"{index}.{mark}{client['name']}"[:12],
                              f"client:{client['id']}"))
            self.send('\n'.join(lines),
                      grid_kb(pairs, 4, footer=('⬅️ Меню', 'menu')))
        else:
            lines[0] = '📋 Клиенты — ответь цифрой:'
            self.send('\n'.join(lines), numpad())

    def show_client(self, client_id):
        clients = self.wg.list_clients() or []
        client = next((c for c in clients if c['id'] == client_id), None)
        if client is None:
            self.send('Клиент не найден (возможно, удалён).', self.main_menu())
            return
        mark = EMOJI_ON if client.get('enabled') else EMOJI_OFF
        toggle = ('🔌 Отключить' if client.get('enabled') else '✅ Включить')
        self.send(
            f"{mark} {client['name']}\nIPv4: {client['ipv4Address']}\n"
            f"IPv6: {client['ipv6Address']}\nПубличный ключ:\n{client['publicKey']}",
            kb(('⬅️ К списку', 'clients'),
               ('📄 Скачать конфиг', f'config:{client_id}'),
               ('📷 QR-код', f'qr:{client_id}'),
               ('🚇 Туннель', f'tunnel:{client_id}'),
               (toggle, f'toggle:{client_id}'),
               ('🗑 Удалить', f'delask:{client_id}')))

    def resolve_choice(self, index):
        choice = self.choice
        if not choice or not (1 <= index <= len(choice['items'])):
            self.send('Нет такого номера. Попробуй ещё раз.')
            return
        item = choice['items'][index - 1]
        if choice['kind'] == 'client':
            self.show_client(item['id'])
        elif choice['kind'] == 'pin':
            self.set_pin(choice['client_id'], item['slug'])

    # ---- туннели
    def show_tunnels(self):
        status = core.read_status()
        clients = self.wg.list_clients()
        if status is None or not clients:
            self.send('❌ Статус балансировщика или список клиентов недоступен.')
            return
        exits = status['exits']
        pins = status.get('pins', {})
        deltas = core.sample_accounting(clients, exits)
        mode = {'balanced': 'балансировка (все выходы)',
                'single': 'аварийный режим', 'none': 'ОБА ВЫХОДА ЛЕЖАТ'}.get(
            status.get('route_mode'), status.get('route_mode'))
        lines = [f'🚇 Туннели — режим: {mode}', '']
        for exit_info in exits:
            icon = EMOJI_ON if exit_info['healthy'] else EMOJI_OFF
            lines.append(f"{icon} {exit_info['label']} ({exit_info['slug']}) — "
                         f"{exit_info['reason']}")
        lines.append('')
        lines.append('Клиенты (по активному трафику):')
        for client in clients:
            mapped = core.mapped_ip(client.get('ipv4Address'))
            pin = pins.get(mapped)
            pin_label = self.exit_label(exits, pin) if pin else None
            traffic = deltas.get(mapped, {})
            total = sum(traffic.values())
            if total <= 0:
                route = 'нет трафика'
            else:
                best = max(traffic, key=traffic.get)
                route = self.exit_label(exits, best)
            lock = f'🔒→{pin_label} ' if pin_label else ''
            mark = EMOJI_ON if client.get('enabled') else EMOJI_OFF
            lines.append(f"{mark} {lock}{client['name']} — {route}")
        self.send('\n'.join(lines), self.main_menu())

    def show_tunnel_menu(self, client_id):
        clients = self.wg.list_clients() or []
        client = next((c for c in clients if c['id'] == client_id), None)
        if client is None:
            self.send('Клиент не найден.')
            return
        status = core.read_status()
        exits = status['exits'] if status else []
        pins = status.get('pins', {}) if status else {}
        addr = core.mapped_ip(client.get('ipv4Address'))
        if not addr:
            self.send('❌ Для этого клиента нет адреса маппинга.')
            return
        current = pins.get(addr)
        current_label = self.exit_label(exits, current) if current else None
        self.send(
            f"🚇 {client['name']}\n"
            f"Сейчас: {'🔒 ' + current_label if current_label else 'авто'}\n\n"
            f"Закрепление применяется к новым подключениям; при недоступности "
            f"приоритетного туннеля клиент автоматически переходит на живой.\n\n"
            f"Ответь цифрой выхода (0 — авто):",
            kb(('0 — Авто (равномерно)', f'pin:{client_id}:auto'),
               *((f"{i + 1} — {'🟢 ' if e['healthy'] else '🔴 '}{e['label']}",
                  f'pin:{client_id}:{e["slug"]}') for i, e in enumerate(exits)),
               ('⬅️ К клиенту', f'client:{client_id}')))

    def set_pin(self, client_id, slug):
        clients = self.wg.list_clients() or []
        client = next((c for c in clients if c['id'] == client_id), None)
        if client is None:
            self.send('Клиент не найден.')
            return
        status = core.read_status()
        exits = status['exits'] if status else []
        pins = dict(status.get('pins', {})) if status else {}
        addr = core.mapped_ip(client.get('ipv4Address'))
        if not addr:
            self.send('❌ Для этого клиента нет адреса маппинга.')
            return
        if slug == 'auto':
            pins.pop(addr, None)
        elif not any(e['slug'] == slug for e in exits):
            self.send('❌ Такого туннеля нет.')
            return
        else:
            pins[addr] = slug
        try:
            core.write_pins(pins)
        except Exception as exc:
            self.send(f'❌ Не удалось сохранить закрепление: {exc}')
            return
        label = self.exit_label(exits, pins.get(addr))
        core.log(f'pin set (vk): {client["name"]} ({addr}) -> {pins.get(addr, "auto")}')
        self.send(f"{'🔒 Закреплён' if label else '🔓 Авто режим'}: {client['name']}"
                  + (f' → {label}' if label else ''),
                  kb(('⬅️ К клиенту', f'client:{client_id}')))

    # ---- загрузка туннеля документом
    def start_upload(self):
        self.awaiting_conf = True
        self.send(
            '📤 Пришли конфиг туннеля (.conf) документом (скрепка → Документ).\n\n'
            'Требования: секции [Interface] (PrivateKey, Address) и '
            '[Peer] (PublicKey, AllowedIPs, Endpoint = host:port). Имя файла '
            'без .conf станет именем туннеля (латиница/цифры/дефис, до 15 символов).\n'
            'Отправь «отмена» для отмены.',
            self.main_menu())

    def process_conf_document(self, document):
        title = (document.get('title') or '').strip()
        if not title.lower().endswith('.conf'):
            self.send('❌ Нужен файл с расширением .conf. Попробуй ещё раз или «отмена».')
            return
        slug = title[:-5].strip().lower()
        if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,14}', slug):
            self.send('❌ Имя файла не подходит как имя интерфейса: только латиница '
                      'в нижнем регистре, цифры, дефис и подчёркивание, от 1 до 15 '
                      'символов, начиная с буквы/цифры. Переименуй файл.')
            return
        if slug in core.existing_exit_slugs():
            self.send(f'❌ Туннель «{slug}» уже существует. Пришли файл с другим именем.')
            return
        if len(core.existing_exit_slugs()) >= core.MAX_EXITS:
            self.send(f'❌ Достигнут лимит: максимум {core.MAX_EXITS} туннелей.')
            return
        url = document.get('url')
        if not url:
            self.send('❌ VK не дал ссылку на файл. Попробуй ещё раз.')
            return
        try:
            with urllib.request.urlopen(url, timeout=30) as response:
                data = response.read()
        except Exception as exc:
            core.log(f'vk conf download error: {exc}')
            self.send('❌ Ошибка скачивания файла. Попробуй ещё раз.')
            return
        if len(data) > 64 * 1024:
            self.send('❌ Файл подозрительно большой для .conf.')
            return
        ok, error, host, label = core.validate_conf(data)
        if not ok:
            self.send(f'❌ Конфиг не прошёл проверку: {error}.')
            return
        target, error = core.save_tunnel_conf(slug, data)
        if error:
            self.send(f'❌ {error}.')
            return
        self.awaiting_conf = False
        core.log(f'tunnel uploaded via vk: {slug} (endpoint {host})')
        self.send(f"✅ Туннель «{slug}» принят (endpoint {host}"
                  + (f", метка «{label}»" if label else '')
                  + "). Балансировщик подхватит его за ~10–20 секунд и включит в "
                    "равномерное распределение. Проверь статус кнопкой «🌐 Статус выходов».",
                  self.main_menu())

    # ---- провижининг нового сервера
    def start_newserver(self):
        self.wizard = {'step': 'host', 'host': None, 'login': None}
        self.awaiting_conf = False
        self.send(
            '🛠 Установка WireGuard на новый сервер.\n\n'
            'Шаг 1/3: пришли IP-адрес или доменное имя сервера '
            '(порт фиксирован — 51820/udp, должен быть открыт).\n'
            '«отмена» — прервать.',
            self.main_menu())

    def handle_wizard(self, text, message_id=None):
        wizard = self.wizard
        step = wizard['step']
        if text.lower() in ('отмена', '/cancel'):
            self.wizard = None
            self.send('Отменено.', self.main_menu())
            return
        if step == 'host':
            host = text.lower().strip()
            if not core.valid_host(host):
                self.send('❌ Это не похоже на IP или домен. Попробуй ещё раз:')
                return
            wizard['host'] = host
            wizard['step'] = 'login'
            self.send('Шаг 2/3: логин для SSH (root или sudo-пользователь):')
        elif step == 'login':
            if not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', text):
                self.send('❌ Логин может содержать только латиницу в нижнем '
                          'регистре, цифры, дефис и подчёркивание:')
                return
            wizard['login'] = text
            wizard['step'] = 'password'
            self.send('Шаг 3/3: пароль для SSH. Внимание: VK не гарантирует '
                      'удаление этого сообщения из чата — после настройки '
                      'пароль рекомендуется сменить.')
        elif step == 'password':
            if message_id:
                self.vk.delete_message(self.peer_id, message_id)
            host, login, password = wizard['host'], wizard['login'], text
            self.wizard = None
            self.provision_server(host, login, password)

    def provision_server(self, host, login, password):
        self.send(f'🛠 Подключаюсь к {host} и устанавливаю WireGuard… '
                  f'Это займёт 1–3 минуты.')
        try:
            slug = core.derive_slug(host)
            main_octet, remote_octet = core.pick_octets(core.used_octets(self.wg))
            priv, pub, psk = core.gen_keys()
        except Exception as exc:
            core.log(f'provision prepare failed: {exc}')
            self.send(f'❌ Не удалось подготовить параметры: {exc}')
            return
        script = core.render_remote_script(slug, remote_octet, main_octet, pub, psk)
        try:
            status, output = core.ssh_install(host, login, password, script)
        except Exception as exc:
            core.log(f'ssh install failed: {type(exc).__name__}: {exc}')
            reason = ('неверный логин или пароль' if 'Authentication' in type(exc).__name__
                      else 'сервер не отвечает по SSH (порт 22, сеть, фаервол)')
            self.send(f'❌ Не удалось подключиться к {host}: {reason}.')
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
            core.log(f'remote install failed: {reason}')
            self.send(f'❌ Установка на {host} не удалась: {reason}')
            return
        core.log(f'provisioned {host}: slug={slug} main=10.8.0.{main_octet} '
                 f'remote=10.8.0.{remote_octet} has_v6={has_v6}')
        v6_on = has_v6 == '1'
        conf = core.render_main_conf(slug, main_octet, host, priv, remote_pub,
                                     psk, has_v6=v6_on)
        self.provision = {'slug': slug, 'host': host, 'conf': conf}
        v6_note = '' if v6_on else ('\n⚠️ На сервере нет IPv6 — туннель будет '
                                    'IPv4-only, балансировщик не будет слать '
                                    'через него IPv6-трафик.')
        self.send(f'✅ Готово! На {host} WireGuard установлен и настроен.\n'
                  f'Туннель «{slug}»: главная сторона 10.8.0.{main_octet}, '
                  f'удалённая 10.8.0.{remote_octet}.{v6_note}\n\n'
                  f'⚠️ Сообщение с паролем могло остаться в истории чата — '
                  f'рекомендуется сменить пароль на сервере.\n\n'
                  f'Конфиг главной стороны готов. Что с ним сделать?',
                  kb(('📄 Получить .conf файл', 'srv:file'),
                     ('⚡ Сразу в балансировку', 'srv:add'),
                     ('⬅️ В меню', 'menu')))

    def provision_send_file(self):
        provision = self.provision
        if provision is None:
            self.send('Нет готового конфига — сначала пройди «🛠 Новый сервер».')
            return
        self.vk.send_document(self.peer_id, f"{provision['slug']}.conf",
                              provision['conf'],
                              caption=f"Конфиг главной стороны туннеля "
                                      f"{provision['slug']}.")
        self.provision = None

    def provision_add(self):
        provision = self.provision
        if provision is None:
            self.send('Нет готового конфига — сначала пройди «🛠 Новый сервер».')
            return
        slug = provision['slug']
        target, error = core.save_tunnel_conf(slug, provision['conf'])
        if error:
            self.send(f'❌ {error}.')
            return
        self.provision = None
        core.log(f'provisioned tunnel added to balancing (vk): {slug}')
        self.send(f'⚡ Туннель «{slug}» добавлен в балансировку. '
                  f'Проверь статус кнопкой «🌐 Статус выходов» через ~25 секунд.',
                  self.main_menu())

    # ---- сервера (выходы): просмотр, удаление, добавление
    def show_servers(self):
        servers = core.list_servers()
        if not servers:
            self.send('❌ Нет данных балансировщика — список серверов недоступен.',
                      self.main_menu())
            return
        lines = ['🖥 Сервера — выбери сервер:']
        pairs = []
        for index, server in enumerate(servers, 1):
            mark = EMOJI_ON if server['healthy'] else EMOJI_OFF
            host = server['host'] or server['slug']
            lines.append(f"{index}. {mark} {server['label']} — {host}")
            pairs.append((f"{index}.{mark}{server['label']}"[:12],
                          f"server:{server['slug']}"))
        pairs.append(('➕ Новый сервер', 'srvadd'))
        self.send('\n'.join(lines), grid_kb(pairs, 2, footer=('⬅️ Меню', 'menu')))

    def show_server(self, slug):
        servers = core.list_servers()
        server = next((s for s in servers if s['slug'] == slug), None)
        if server is None:
            self.send('Сервер не найден (возможно, уже удалён).',
                      kb(('🖥 К серверам', 'servers'), ('⬅️ Меню', 'menu')))
            return
        mark = EMOJI_ON if server['healthy'] else EMOJI_OFF
        self.send(
            f"🖥 {server['label']}\nТуннель: {server['slug']}\n"
            f"Endpoint: {server['host'] or '—'}\n"
            f"Статус: {mark} {'работает' if server['healthy'] else 'не отвечает'}",
            kb(('🗑 Удалить сервер', f'srvdelask:{slug}'),
               ('➕ Новый сервер', 'srvadd'),
               ('⬅️ К серверам', 'servers')))

    def ask_delete_server(self, slug):
        servers = core.list_servers()
        server = next((s for s in servers if s['slug'] == slug), None)
        label = server['label'] if server else slug
        self.send(
            f'Точно удалить сервер «{label}»?\n\n'
            'Конфиг туннеля будет сохранён в /root/ (deleted-<slug>-<дата>.conf), '
            'сервер пропадёт из балансировки за ~20 секунд, клиенты перейдут на '
            'оставшиеся выходы. Сам VPS при этом не удаляется.',
            kb(('⚠️ Да, удалить', f'srvdel:{slug}'),
               ('Отмена', f'server:{slug}')))

    def delete_server(self, slug):
        ok, error = core.delete_server(slug)
        if not ok:
            if 'не найден в конфигурации' in error and any(
                    e.get('slug') == slug for e in core.list_servers()):
                self.send(f'🗑 Сервер «{slug}» уже удалён — балансировщик сейчас '
                          'применяет изменение. Список обновится через ~20 секунд.')
                return
            self.send(f'❌ {error}.')
            return
        self.send(f'🗑 Сервер «{slug}» удалён из балансировки. Балансировщик '
                  'применит изменение за ~20 секунд, интерфейс будет погашен.',
                  kb(('🖥 К серверам', 'servers'), ('⬅️ Меню', 'menu')))

    # ---- статус
    def show_status(self):
        data = core.read_status()
        if data is None:
            self.send('❌ Нет данных балансировщика.')
            return
        mode = {'balanced': 'балансировка (все выходы)',
                'single': 'аварийный режим', 'none': 'ОБА ВЫХОДА ЛЕЖАТ'}.get(
            data.get('route_mode'), data.get('route_mode'))
        lines = [f'Режим: {mode}']
        for exit_info in data.get('exits', []):
            mark = EMOJI_ON if exit_info.get('healthy') else EMOJI_OFF
            lines.append(f"{mark} {exit_info['label']} — {exit_info['host']}")
        self.send('\n'.join(lines), self.main_menu())

    # ---- перезагрузка серверов
    def show_reboot_menu(self):
        pairs = [('🖥 Главный сервер', 'rebootask:main')]
        status = core.read_status()
        if status:
            for exit_info in status.get('exits', []):
                pairs.append((f"🖥 {exit_info['label']}"[:32],
                              f"rebootask:{exit_info['slug']}"))
        pairs.append(('⬅️ Меню', 'menu'))
        self.send('🔄 Перезагрузка сервера — выбери, какой:\n\n'
                  '⚠️ Главный: весь VPN, панель и этот бот будут недоступны ~1 минуту.\n'
                  '⚠️ Выход: клиенты автоматически перейдут на живой туннель.',
                  grid_kb(pairs, 2))

    def ask_reboot(self, target):
        name = 'Главный сервер'
        if target != 'main':
            status = core.read_status()
            name = next((e['label'] for e in (status or {}).get('exits', [])
                         if e['slug'] == target), target)
        self.send(f'Перезагрузить «{name}»? Действие начнётся сразу.',
                  kb(('⚠️ Да, перезагрузить', f'rebootgo:{target}'),
                     ('Отмена', 'menu')))

    def do_reboot(self, target):
        if target == 'main':
            self.send('🔄 Перезагружаю главный сервер. Всё поднимется само '
                      'через ~1 минуту, бот вернётся в этот чат.')
            core.log('main server reboot requested via vk bot')
            subprocess.Popen('nohup bash -c "sleep 4; reboot" >/dev/null 2>&1 &',
                             shell=True)
            return
        password = self.exit_passwords.get(target) or self.exit_password
        if not password:
            self.send('❌ Не заданы SSH-доступы к этому серверу: добавь '
                      f'EXIT_SSH_PASSWORD_{target.upper().replace("-", "_")} '
                      'в /etc/vpn-vk-bot/secrets.env.')
            return
        status = core.read_status()
        host = next((e['host'] for e in (status or {}).get('exits', [])
                     if e['slug'] == target), None)
        if not host:
            self.send('❌ Сервер не найден в конфигурации выходов.')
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
            core.log(f'reboot {target} failed: {exc}')
            self.send(f'❌ Не удалось подключиться к {host}: {exc}')
            return
        core.log(f'reboot sent (vk): {target} ({host})')
        self.send(f'🔄 Команда перезагрузки отправлена: «{target}» ({host}).\n'
                  'Балансировщик уже переключил клиентов на живой выход; сервер '
                  'вернётся примерно через минуту. Проверь «🌐 Статус выходов».',
                  self.main_menu())

    # ---- восстановление из бэкапа
    RESTORE_MAIN_DOMAIN = 'test0.duckdns.org'
    RESTORE_SOURCE_LABEL = '💾 Домашний сервер'
    RESTORE_REPORT = Path('/run/vpn-restore-last-report.txt')

    def restore_domains(self):
        """Домен каждого сервера: главный + выходы из статуса балансировщика."""
        domains = {'main': self.RESTORE_MAIN_DOMAIN}
        status = core.read_status()
        for exit_info in (status or {}).get('exits', []):
            if exit_info.get('host'):
                domains[exit_info['slug']] = exit_info['host']
        return domains

    def show_restore_menu(self):
        domains = self.restore_domains()
        pairs = [('🖥 Главный сервер', 'restoreask:main')]
        status = core.read_status()
        if status:
            for exit_info in status.get('exits', []):
                pairs.append((f"🖥 {exit_info['label']}"[:32],
                              f"restoreask:{exit_info['slug']}"))
        pairs.append(('⬅️ Меню', 'menu'))
        self.send('♻️ Восстановление сервера из бэкапа — выбери, какой:\n\n'
                  'Будет восстановлен последний ночной снапшот. Текущее '
                  'состояние цели перед перезаписью сохраняется в '
                  '/root/restore-backup-<время> на самой цели.',
                  grid_kb(pairs, 2))

    def ask_restore(self, slug):
        domains = self.restore_domains()
        domain = domains.get(slug)
        if not domain:
            self.send('❌ Сервер не найден в конфигурации.')
            return
        self.send(f'Восстановить «{domain}»?\n'
                  f'Источник: {self.RESTORE_SOURCE_LABEL}',
                  kb(('⚠️ Да, восстановить', f'restorego:{slug}'),
                     ('Отмена', 'menu')))

    def do_restore(self, slug):
        domains = self.restore_domains()
        domain = domains.get(slug)
        if not domain:
            self.send('❌ Сервер не найден в конфигурации.')
            return
        self.send(f'♻️ Восстановление «{domain}» запущено. Обычно занимает '
                  '1–3 минуты.\nЕсли восстанавливается главный сервер, боты '
                  'перезапустятся — итоговый отчёт придёт сразу после их '
                  'возвращения.')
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
            core.log(f'restore run failed: {exc}')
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
            self.send(report, self.main_menu())
            if delayed_cleanup:
                threading.Timer(120, self._cleanup_restore_report).start()
        except Exception as exc:
            core.log(f'restore report send failed: {exc}')

    def _cleanup_restore_report(self):
        try:
            if self.RESTORE_REPORT.exists():
                self.RESTORE_REPORT.unlink()
        except Exception as exc:
            core.log(f'restore report cleanup failed: {exc}')

    def send_pending_restore_report(self):
        # cleanup с задержкой: второй бот тоже стартует и должен успеть
        # прочитать файл, чтобы его чат получил отчёт.
        self._deliver_restore_report(delayed_cleanup=True)

    # ---- действия с клиентом
    def send_config(self, client_id):
        client = next((c for c in (self.wg.list_clients() or [])
                       if c['id'] == client_id), None)
        if client is None:
            self.send('Клиент не найден.')
            return
        content = self.wg.get_configuration(client_id)
        if content is None:
            self.send('❌ Не удалось получить конфиг.')
            return
        safe_name = ''.join(ch if ch.isalnum() or ch in '-_' else '_'
                            for ch in client['name'])
        self.vk.send_document(self.peer_id, f'{safe_name}.conf', content,
                              caption=f'Конфиг клиента {client["name"]}')

    def send_qr(self, client_id):
        client = next((c for c in (self.wg.list_clients() or [])
                       if c['id'] == client_id), None)
        if client is None:
            self.send('Клиент не найден.')
            return
        config = self.wg.get_configuration(client_id)
        if config is None:
            self.send('❌ Не удалось получить конфиг для QR.')
            return
        safe_name = ''.join(ch if ch.isalnum() or ch in '-_' else '_'
                            for ch in client['name'])
        try:
            png = core.config_qr_png(config.decode('utf-8', 'replace'))
        except Exception as exc:
            core.log(f'QR PNG failed ({exc}); fallback to SVG')
            svg = self.wg.get_qrcode(client_id)
            if svg is None:
                self.send('❌ Не удалось построить QR.')
                return
            self.vk.send_document(self.peer_id, f'{safe_name}-qr.svg', svg,
                                  caption=f'QR клиента {client["name"]}')
            return
        self.vk.send_document(self.peer_id, f'{safe_name}-qr.png', png,
                              caption=f'QR клиента {client["name"]} '
                                      f'(сканируй в WireGuard)')

    def toggle_client(self, client_id):
        clients = self.wg.list_clients() or []
        client = next((c for c in clients if c['id'] == client_id), None)
        if client is None:
            self.send('Клиент не найден.')
            return
        new_state = not client.get('enabled')
        if self.wg.set_enabled(client_id, new_state):
            self.send(f'{"✅ Включён" if new_state else "🔌 Отключён"}: '
                      f'{client["name"]}',
                      kb(('⬅️ К клиенту', f'client:{client_id}')))
        else:
            self.send('❌ Не удалось изменить состояние.')

    def ask_delete(self, client_id):
        self.send('Точно удалить клиента? Действие необратимо.',
                  kb(('⚠️ Да, удалить', f'del:{client_id}'),
                     ('Отмена', f'client:{client_id}')))

    def delete_client(self, client_id):
        if self.wg.delete_client(client_id):
            self.send('🗑 Клиент удалён.', self.main_menu())
        else:
            self.send('❌ Не удалось удалить клиента.')

    def create_client_flow(self, name):
        name = name.strip()
        if not (1 <= len(name) <= 64):
            self.send('Имя должно быть от 1 до 64 символов. Попробуй ещё раз:')
            return
        client_id = self.wg.create_client(name)
        if client_id is None:
            self.send('❌ Не удалось создать клиента.', self.main_menu())
            return
        self.awaiting_name = False
        self.send(f'✅ Клиент «{name}» создан. Отправляю конфиг…')
        self.send_config(client_id)
        self.send_qr(client_id)

    # ---- dispatch
    def handle_command(self, cmd, message):
        if cmd.startswith('num:'):
            self.resolve_choice(int(cmd.split(':')[1]))
            return
        if cmd == 'menu':
            self.send('Управление VPN-клиентами.\nВыбери действие:', self.main_menu())
        elif cmd == 'clients':
            self.show_clients()
        elif cmd == 'status':
            self.show_status()
        elif cmd == 'tunnels':
            self.show_tunnels()
        elif cmd == 'traffic':
            self.show_traffic()
        elif cmd == 'traf_clients':
            self.show_traffic_clients()
        elif cmd == 'traf_exits':
            self.show_traffic_exits()
        elif cmd == 'upload':
            self.start_upload()
        elif cmd == 'servers':
            self.show_servers()
        elif cmd == 'srvadd':
            self.start_newserver()
        elif cmd.startswith('server:'):
            self.show_server(cmd.split(':', 1)[1])
        elif cmd.startswith('srvdelask:'):
            self.ask_delete_server(cmd.split(':', 1)[1])
        elif cmd.startswith('srvdel:'):
            self.delete_server(cmd.split(':', 1)[1])
        elif cmd == 'reboot':
            self.show_reboot_menu()
        elif cmd == 'restore':
            self.show_restore_menu()
        elif cmd.startswith('restoreask:'):
            self.ask_restore(cmd.split(':', 1)[1])
        elif cmd.startswith('restorego:'):
            self.do_restore(cmd.split(':', 1)[1])
        elif cmd.startswith('rebootask:'):
            self.ask_reboot(cmd.split(':', 1)[1])
        elif cmd.startswith('rebootgo:'):
            self.do_reboot(cmd.split(':', 1)[1])
        elif cmd == 'newclient':
            self.awaiting_name = True
            self.send('Введи имя нового клиента (латиница/цифры/дефис):')
        elif cmd == 'srv:file':
            self.provision_send_file()
        elif cmd == 'srv:add':
            self.provision_add()
        elif cmd.startswith('client:'):
            self.show_client(int(cmd.split(':', 1)[1]))
        elif cmd.startswith('config:'):
            self.send_config(int(cmd.split(':', 1)[1]))
        elif cmd.startswith('qr:'):
            self.send_qr(int(cmd.split(':', 1)[1]))
        elif cmd.startswith('tunnel:'):
            self.show_tunnel_menu(int(cmd.split(':', 1)[1]))
        elif cmd.startswith('pin:'):
            _, client_id, slug = cmd.split(':', 2)
            self.set_pin(int(client_id), slug)
        elif cmd.startswith('toggle:'):
            self.toggle_client(int(cmd.split(':', 1)[1]))
        elif cmd.startswith('delask:'):
            self.ask_delete(int(cmd.split(':', 1)[1]))
        elif cmd.startswith('del:'):
            self.delete_client(int(cmd.split(':', 1)[1]))

    def handle_message(self, message):
        text = (message.get('text') or '').strip()
        if self.wizard is not None:
            if text:
                self.handle_wizard(text, message.get('id'))
            else:
                self.send('Жду текстовый ответ или «отмена».')
            return
        payload = message.get('payload')
        if payload:
            try:
                cmd = json.loads(payload).get('cmd', '')
            except Exception:
                cmd = ''
            if cmd:
                self.handle_command(cmd, message)
                return
        if self.awaiting_conf:
            if text.lower() in ('отмена', '/cancel'):
                self.awaiting_conf = False
                self.send('Загрузка туннеля отменена.', self.main_menu())
                return
            for attachment in message.get('attachments') or []:
                if attachment.get('type') == 'doc':
                    self.process_conf_document(attachment['doc'])
                    return
            self.send('Жду файл .conf (документ) или «отмена».')
            return
        if self.awaiting_name:
            self.create_client_flow(text)
            return
        if text and text[0].isdigit() and self.choice is not None \
                and text.isdigit():
            self.resolve_choice(int(text))
            return
        if text.lower() in ('/start', 'начать', 'меню', 'menu'):
            self.handle_command('menu', message)
        else:
            self.handle_command('menu', message)

    def maintenance_loop(self):
        while not STOP:
            try:
                core.ensure_snat_map(self.wg)
            except Exception as exc:
                core.log(f'snat map maintenance error: {exc}')
            time.sleep(60)

    def run(self):
        if not self.wg.login():
            core.log('ERROR: cannot login to wg-easy API')
            sys.exit(1)
        core.log(f'logged in to wg-easy; vk bot ready for peer {self.peer_id}')
        self.send_pending_restore_report()
        threading.Thread(target=self.maintenance_loop, daemon=True).start()
        server = key = ts = None
        while not STOP:
            try:
                if server is None:
                    server, key, ts = self.vk.get_longpoll_server(self.group_id)
                packet = self.vk.poll(server, key, ts)
                failed = packet.get('failed')
                if failed == 1:
                    ts = packet.get('ts', ts)
                    continue
                if failed in (2, 3):
                    server = key = None
                    continue
                ts = packet.get('ts', ts)
                for update in packet.get('updates') or []:
                    if update.get('type') != 'message_new':
                        continue
                    message = update.get('object', {}).get('message', {})
                    if message.get('out'):
                        continue
                    core.log(f'incoming message from peer '
                             f'{message.get("peer_id")}: '
                             f'{str(message.get("text"))[:60]!r}')
                    if abs(int(message.get('peer_id') or 0)) != abs(self.peer_id):
                        continue
                    try:
                        self.handle_message(message)
                    except Exception as exc:
                        core.log(f'handle message error: {exc}')
            except Exception as exc:
                core.log(f'longpoll error: {exc}')
                server = key = None
                time.sleep(5)


def handle_signal(signum, frame):
    global STOP
    STOP = True


def self_test():
    'Без сети: клавиатуры, разбор payload, команды.'
    keyboard = Bot.main_menu()
    assert keyboard['one_time'] is False
    labels = [b['action']['label'] for row in keyboard['buttons'] for b in row]
    assert len(labels) == 8, labels
    payload = json.loads(keyboard['buttons'][0][0]['action']['payload'])
    assert payload['cmd'] == 'clients'
    pad = numpad()
    assert len(pad['buttons']) == 4
    digits = [json.loads(b['action']['payload'])['cmd']
              for row in pad['buttons'] for b in row]
    assert digits == [f'num:{n}' for n in (1, 2, 3, 4, 5, 6, 7, 8, 9, 0)], digits
    core.log('selftest: OK')


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--selftest':
        self_test()
        sys.exit(0)
    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)
    try:
        Bot().run()
    except Exception as exc:
        core.log(f'ERROR: {exc}')
        sys.exit(1)
