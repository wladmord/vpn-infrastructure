#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Telegram-бот управления VPN-клиентами (wg-easy).

Через inline-кнопки: список клиентов, конфиги, QR, туннели, статус
выходов, мастер добавления нового сервера, перезагрузка серверов и
восстановление из бэкапа (vpn-restore.sh, источник — домашний сервер).
Секреты — в /etc/vpn-telegram-bot/secrets.env (600).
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

SECRETS = Path('/etc/vpn-telegram-bot/secrets.env')
WG_EASY_URL = 'http://127.0.0.1:51821'
BALANCE_STATUS = Path('/run/wg-balance/status.json')
EMOJI_ON = '🟢'
EMOJI_OFF = '🔴'
STOP = False


def log(message):
    print(time.strftime('[%Y-%m-%d %H:%M:%S]'), message, flush=True)


def load_secrets():
    values = {}
    if not SECRETS.exists():
        return values
    for raw_line in SECRETS.read_text(encoding='utf-8').splitlines():
        line = raw_line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, value = line.split('=', 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


# ------------------------------------------------------------------ wg-easy API

class WgEasyApi:
    def __init__(self, base_url, password):
        self.base_url = base_url.rstrip('/')
        self.password = password
        self.cookie = None

    def _request(self, path, method='GET', body=None):
        url = self.base_url + path
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(url, data=data, method=method)
        request.add_header('Content-Type', 'application/json')
        if self.cookie:
            request.add_header('Cookie', self.cookie)
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                set_cookie = response.headers.get('Set-Cookie')
                if set_cookie:
                    self.cookie = set_cookie.split(';', 1)[0]
                payload = response.read()
                return payload if payload else b'{}'
        except Exception as exc:
            log(f'wg-easy {method} {path} failed: {exc}')
            return None

    def login(self):
        payload = self._request('/api/session', 'POST',
                                {'password': self.password})
        return payload is not None

    def list_clients(self):
        payload = self._request('/api/wireguard/client')
        if payload is None:
            return None
        try:
            return json.loads(payload)
        except ValueError:
            return None

    def create_client(self, name):
        payload = self._request('/api/wireguard/client', 'POST', {'name': name})
        if payload is None:
            return None
        try:
            return json.loads(payload).get('id')
        except ValueError:
            return None

    def delete_client(self, client_id):
        return self._request(f'/api/wireguard/client/{client_id}',
                             'DELETE') is not None

    def set_enabled(self, client_id, enabled):
        payload = self._request(
            f'/api/wireguard/client/{client_id}/{"enable" if enabled else "disable"}',
            'POST')
        return payload is not None

    def get_configuration(self, client_id):
        return self._request(f'/api/wireguard/client/{client_id}/configuration')


# ------------------------------------------------------------------ Telegram API

class TelegramApi:
    def __init__(self, token):
        self.base = f'https://api.telegram.org/bot{token}'

    def _request(self, name, path, body=None, headers=None):
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(self.base + path, data=data)
        request.add_header('Content-Type', 'application/json')
        for key, value in (headers or {}).items():
            request.add_header(key, value)
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                payload = json.loads(response.read())
            if not payload.get('ok'):
                log(f'telegram {name} error: {payload}')
            return payload
        except Exception as exc:
            log(f'telegram {name} failed: {exc}')
            return None

    def get_updates(self, offset):
        payload = self._request('getUpdates', f'/getUpdates?offset={offset}&timeout=25')
        return payload

    def send_message(self, chat_id, text, reply_markup=None):
        body = {'chat_id': chat_id, 'text': text}
        if reply_markup:
            body['reply_markup'] = reply_markup
        return self._request('sendMessage', '/sendMessage', body)

    def answer_callback(self, callback_id, text=None):
        body = {'callback_query_id': callback_id}
        if text:
            body['text'] = text
        threading.Thread(target=self._request,
                         args=('answerCallbackQuery', '/answerCallbackQuery', body),
                         daemon=True).start()


# ------------------------------------------------------------------ helpers

def config_qr_png(text):
    import qrcode
    import io
    qr = qrcode.QRCode(border=2)
    qr.add_data(text)
    qr.make(fit=True)
    image = qr.make_image(fill_color='black', back_color='white')
    buffer = io.BytesIO()
    image.save(buffer, format='PNG')
    return buffer.getvalue()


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
        return {'inline_keyboard': [[
            {'text': '📋 Клиенты', 'callback_data': 'menu:clients'},
            {'text': '➕ Новый клиент', 'callback_data': 'menu:new'},
        ], [
            {'text': '🌐 Статус выходов', 'callback_data': 'menu:status'},
            {'text': '🚇 Туннели', 'callback_data': 'menu:tunnels'},
        ], [
            {'text': '🛠 Новый сервер', 'callback_data': 'menu:newserver'},
            {'text': '🔄 Перезагрузка', 'callback_data': 'menu:reboot'},
        ], [
            {'text': '♻️ Восстановление', 'callback_data': 'menu:restore'},
        ]]}

    # ---- восстановление из бэкапа
    RESTORE_MAIN_DOMAIN = 'test0.duckdns.org'
    RESTORE_SOURCE_LABEL = '💾 Домашний сервер'
    RESTORE_REPORT = Path('/run/vpn-restore-last-report.txt')

    def restore_domains(self):
        """Домен каждого сервера: главный + выходы из статуса балансировщика."""
        domains = {'main': self.RESTORE_MAIN_DOMAIN}
        status = self.read_status()
        for exit_info in (status or {}).get('exits', []):
            if exit_info.get('host'):
                domains[exit_info['slug']] = exit_info['host']
        return domains

    def show_restore_menu(self):
        domains = self.restore_domains()
        rows = [[{'text': '🖥 Главный сервер',
                  'callback_data': f"restoreask:main"}]]
        status = self.read_status()
        if status:
            for exit_info in status.get('exits', []):
                rows.append([{
                    'text': f"🖥 {exit_info['label']}",
                    'callback_data': f"restoreask:{exit_info['slug']}",
                }])
        rows.append([{'text': '⬅️ В меню', 'callback_data': 'menu:root'}])
        self.tg.send_message(
            self.chat_id,
            '♻️ Восстановление сервера из бэкапа — выбери, какой:\n\n'
            'Будет восстановлен последний ночной снапшот. Текущее состояние '
            'цели перед перезаписью сохраняется в /root/restore-backup-<время> '
            'на самой цели.',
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
    def existing_exit_slugs():
        try:
            import configparser
            parser = configparser.ConfigParser()
            parser.read('/etc/wg-balance/exits.ini', encoding='utf-8')
            return {s.split(':', 1)[1].strip()
                    for s in parser.sections() if s.startswith('exit:')}
        except Exception:
            return set()

    @staticmethod
    def valid_host(text):
        host = (text or '').strip()
        if len(host) > 253:
            return False
        try:
            import socket
            socket.getaddrinfo(host, None)
            return True
        except Exception:
            return False

    @staticmethod
    def derive_slug(host):
        slug = re.sub(r'[^a-z0-9_-]+', '-', host.lower()).strip('-')
        slug = slug.split('.')[0]
        return slug[:16] or 'vpn'

    @staticmethod
    def pick_octets(used):
        for cand in range(2, 250):
            if cand not in used:
                first = cand
                break
        else:
            return None, None
        for cand in range(first + 1, 250):
            if cand not in used:
                return first, cand
        return None, None

    @staticmethod
    def render_main_conf(slug, main_octet, host, priv, pub, psk, has_v6=True):
        lines = [
            f'# label = {slug} tunnel',
            '[Interface]',
            f'PrivateKey = {priv}',
            f'Address = 10.8.0.{main_octet}/32'
            + (f', fdcc:ad94:bacf:61a4::cafe:{main_octet:x}/128' if has_v6 else ''),
            '',
            '[Peer]',
            f'PublicKey = {pub}',
            f'PresharedKey = {psk}',
            'AllowedIPs = 0.0.0.0/0' + ('' if has_v6 else '\n'),
            f'Endpoint = {host}:51820',
            'PersistentKeepalive = 25',
        ]
        return ('\n'.join(lines) + '\n').encode()

    @staticmethod
    def render_remote_script(slug, remote_octet, main_octet, pub, psk):
        return f'''#!/bin/bash
# WG install for {slug}
set -e
apt-get update -qq
apt-get install -y wireguard
PRIVATE=$(wg genkey)
PUB=$(echo "$PRIVATE" | wg pubkey)
cat > /etc/wireguard/wg0.conf <<EOF
[Interface]\nPrivateKey = $PRIVATE\nAddress = 10.8.0.{remote_octet}/32\nListenPort = 51820\n\n[Peer]\nPublicKey = $(echo placeholder)\nEOF
echo "WGINSTALL_OK $PUB"
'''

    # ---- экраны
    def handle_start(self):
        self.tg.send_message(
            self.chat_id,
            'Управление VPN. Выбери действие:',
            reply_markup=self.main_menu())

    def show_clients(self):
        clients = self.wg.list_clients()
        if clients is None:
            self.tg.send_message(self.chat_id, '❌ Не удалось получить список клиентов (панель недоступна?).')
            return
        if not clients:
            self.tg.send_message(self.chat_id, 'Клиентов пока нет.', reply_markup=self.main_menu())
            return
        self.tg.send_message(self.chat_id, '📋 Клиенты — выбери:',
                             reply_markup=self.clients_keyboard(clients))

    def show_status(self):
        data = self.read_status()
        if not data:
            self.tg.send_message(self.chat_id, '❌ Статус балансировщика недоступен.')
            return
        mode = {'balanced': 'балансировка 50/50 (оба выхода)',
                'single': 'аварийный режим', 'none': 'ОБА ВЫХОДА ЛЕЖАТ'}.get(
            data.get('route_mode'), data.get('route_mode'))
        lines = [f'Режим: {mode}']
        for exit_info in data.get('exits', []):
            mark = EMOJI_ON if exit_info.get('healthy') else EMOJI_OFF
            lines.append(f"{mark} {exit_info['label']} — {exit_info['host']}")
        self.tg.send_message(self.chat_id, '\n'.join(lines), reply_markup=self.main_menu())

    def show_client(self, client_id):
        client = next((c for c in (self.wg.list_clients() or [])
                       if c['id'] == client_id), None)
        if client is None:
            self.tg.send_message(self.chat_id, 'Клиент не найден.')
            return
        mark = EMOJI_ON if client.get('enabled') else EMOJI_OFF
        self.tg.send_message(
            self.chat_id,
            f"{mark} {client['name']}\nIP: {client.get('ipv4Address')}\n"
            f"Трафик: ↑{client.get('transferTx', 0) / 1e6:.1f} МБ ↓{client.get('transferRx', 0) / 1e6:.1f} МБ",
            reply_markup=self.client_keyboard(client))

    def send_config(self, client_id):
        client = next((c for c in (self.wg.list_clients() or [])
                       if c['id'] == client_id), None)
        if client is None:
            self.tg.send_message(self.chat_id, 'Клиент не найден.')
            return
        content = self.wg.get_configuration(client_id)
        if content is None:
            self.tg.send_message(self.chat_id, '❌ Не удалось получить конфиг.')
            return
        filename = f"{client['name']}.conf"
        self.tg.send_document(self.chat_id, content, filename=filename)

    def send_qr(self, client_id):
        client = next((c for c in (self.wg.list_clients() or [])
                       if c['id'] == client_id), None)
        if client is None:
            self.tg.send_message(self.chat_id, 'Клиент не найден.')
            return
        content = self.wg.get_configuration(client_id)
        if content is None:
            self.tg.send_message(self.chat_id, '❌ Не удалось получить конфиг.')
            return
        png = config_qr_png(content.decode('utf-8', 'replace'))
        self.tg.send_photo(self.chat_id, png, caption=f"QR: {client['name']}")

    def toggle_client(self, client_id):
        client = next((c for c in (self.wg.list_clients() or [])
                       if c['id'] == client_id), None)
        if client is None:
            self.tg.send_message(self.chat_id, 'Клиент не найден.')
            return
        new_state = not client.get('enabled')
        if self.wg.set_enabled(client_id, new_state):
            self.show_client(client_id)
        else:
            self.tg.send_message(self.chat_id, '❌ Не удалось переключить состояние.')

    def ask_delete(self, client_id):
        client = next((c for c in (self.wg.list_clients() or [])
                       if c['id'] == client_id), None)
        if client is None:
            self.tg.send_message(self.chat_id, 'Клиент не найден.')
            return
        self.tg.send_message(
            self.chat_id,
            f"Удалить клиента «{client['name']}"? Действие необратимо.",
            reply_markup={'inline_keyboard': [[
                {'text': '🗑 Да, удалить', 'callback_data': f'del:{client_id}'},
                {'text': 'Отмена', 'callback_data': f'client:{client_id}'},
            ]]})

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
        elif data == 'menu:tunnels':
            self.show_tunnels()
        elif data == 'tunnels:howto':
            self.show_tunnels_howto()
        elif data == 'tunnels:upload':
            self.start_tunnel_upload()
        elif data == 'menu:newserver':
            self.start_newserver()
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
            self.awaiting_name = True
            self.awaiting_conf = False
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
        if text in ('/start', '/menu'):
            self.handle_start()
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


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)
    try:
        Bot().run()
    except Exception as exc:
        log(f'ERROR: {exc}')
        sys.exit(1)
