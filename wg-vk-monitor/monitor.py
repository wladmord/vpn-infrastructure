#!/usr/bin/env python3
"""VK-уведомления о состоянии VPN-выходов и балансировщика.

Аналог vpn-telegram-monitor: systemd-таймер гоняет цикл каждые 30 секунд,
проверки те же (DNS, интерфейс, HTTPS через туннель, handshake), состояние
и очередь — в sqlite. Транспорт — VK messages.send (групповой токен),
peer_id чата из secrets.env.
"""
import configparser
import json
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

CONFIG = Path('/etc/vpn-vk-monitor/exits.ini')
SECRETS = Path('/etc/vpn-vk-monitor/secrets.env')
DB_DIR = Path('/var/lib/vpn-vk-monitor')
DB = DB_DIR / 'monitor.sqlite'
BALANCER_STATUS = Path('/run/wg-balance/status.json')
API_VERSION = '5.199'


def log(message):
    print(time.strftime('[%Y-%m-%d %H:%M:%S]'), message, flush=True)


def run(command, timeout=20):
    try:
        return subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
    except Exception as exc:
        return subprocess.CompletedProcess(command, 127, '', str(exc))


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


def read_balancer_status():
    """Читает состояние балансировщика. Возвращает None, если файла нет."""
    try:
        return json.loads(BALANCER_STATUS.read_text(encoding='utf-8'))
    except Exception:
        return None


def parse_config():
    parser = configparser.ConfigParser()
    if not CONFIG.exists():
        raise FileNotFoundError(f'Config not found: {CONFIG}')
    parser.read(CONFIG, encoding='utf-8')
    threshold = parser.getint('monitor', 'failure_threshold', fallback=2)
    exits = []
    for section in parser.sections():
        if not section.startswith('exit:'):
            continue
        slug = section.split(':', 1)[1].strip()
        exits.append({
            'slug': slug,
            'label': parser.get(section, 'label', fallback=slug),
            'host': parser.get(section, 'host', fallback=''),
        })
    if not exits:
        raise ValueError(f'No [exit:...] sections found in {CONFIG}')
    return threshold, exits


def resolve_host(host):
    if not host:
        return False
    try:
        socket.getaddrinfo(host, None)
        return True
    except socket.gaierror:
        return False


def interface_exists(interface):
    result = run(['wg', 'show', 'interfaces'], timeout=10)
    return result.returncode == 0 and interface in result.stdout.split()


def handshake_age(interface):
    result = run(['wg', 'show', interface, 'latest-handshakes'], timeout=10)
    if result.returncode != 0:
        return None
    latest = 0
    for line in result.stdout.splitlines():
        parts = line.split()
        for value in parts[1:]:
            try:
                candidate = int(value)
            except ValueError:
                continue
            if candidate > 0:
                latest = max(latest, candidate)
    if latest <= 0:
        return None
    return max(0, int(time.time() - latest))


def check_https_via_interface(interface):
    # Отдельные TCP-соединения через бюджетные выходы периодически
    # теряются (короткие всплески потерь 5-15%). Однократная проверка
    # давала ложные срабатывания и спам уведомлений. Пробуем до 3 раз.
    for attempt in range(3):
        result = run([
            'curl', '-4', '--interface', interface,
            '--connect-timeout', '3', '--max-time', '8',
            '-fsS', 'https://api.ipify.org'
        ], timeout=12)
        if result.returncode == 0 and result.stdout.strip():
            return True
        if attempt < 2:
            time.sleep(2)
    return False


def profile_state(exit_info):
    slug = exit_info['slug']
    host = exit_info['host']
    state = {
        'slug': slug,
        'label': exit_info['label'],
        'host': host,
        'dns': resolve_host(host),
        'interface_exists': interface_exists(slug),
        'https': False,
        'handshake_age': None,
    }
    if state['interface_exists']:
        state['https'] = check_https_via_interface(slug)
        state['handshake_age'] = handshake_age(slug)
    handshake_fresh = state['handshake_age'] is not None and state['handshake_age'] < 180
    state['healthy'] = bool(state['dns'] and state['interface_exists'] and state['https'] and handshake_fresh)
    return state


def open_db():
    DB_DIR.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(DB))
    con.execute("CREATE TABLE IF NOT EXISTS queue (id INTEGER PRIMARY KEY AUTOINCREMENT, message TEXT NOT NULL, created_at REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, last_attempt REAL)")
    con.execute("CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    con.commit()
    return con


def get_state(con, key, default=None):
    row = con.execute('SELECT value FROM state WHERE key = ?', (key,)).fetchone()
    return row[0] if row else default


def set_state(con, key, value):
    con.execute("INSERT INTO state(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, str(value)))
    con.commit()


def queue_message(con, message):
    con.execute('INSERT INTO queue(message, created_at) VALUES(?, ?)', (message, time.time()))
    con.commit()


def send_vk(token, peer_id, text):
    data = urllib.parse.urlencode({
        'peer_id': peer_id,
        'message': text,
        'random_id': 0,
        'access_token': token,
        'v': API_VERSION,
    }).encode('utf-8')
    request = urllib.request.Request(
        'https://api.vk.com/method/messages.send',
        data=data,
        headers={'Content-Type': 'application/x-www-form-urlencoded'})
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            payload = json.loads(response.read().decode('utf-8'))
        if 'error' in payload:
            log(f'VK API error {payload["error"].get("error_code")}: '
                f'{payload["error"].get("error_msg")}')
            return False
        return True
    except Exception as exc:
        log(f'VK send failed: {exc}')
        return False


def flush_queue(con):
    secrets = load_secrets()
    token = secrets.get('VK_GROUP_TOKEN', '').strip()
    peer_raw = secrets.get('VK_PEER_ID', '').strip()
    if not token or not peer_raw:
        pending = con.execute('SELECT COUNT(*) FROM queue').fetchone()[0]
        log(f'VK credentials are not configured; queued messages: {pending}')
        return False
    peer_id = abs(int(peer_raw))

    rows = con.execute('SELECT id, message, attempts FROM queue ORDER BY id LIMIT 10').fetchall()
    for row_id, message, attempts in rows:
        if send_vk(token, peer_id, message):
            con.execute('DELETE FROM queue WHERE id = ?', (row_id,))
            log(f'VK message sent; queue id={row_id}')
        else:
            con.execute('UPDATE queue SET attempts = ?, last_attempt = ? WHERE id = ?', (attempts + 1, time.time(), row_id))
            log(f'VK message kept in queue; queue id={row_id}')
        con.commit()
    return True


def fmt_details(state):
    details = []
    if not state['dns']:
        details.append('DNS')
    if not state['interface_exists']:
        details.append('интерфейс отсутствует')
    else:
        if not state['https']:
            details.append('HTTPS через туннель')
        if state['handshake_age'] is None:
            details.append('handshake отсутствует')
        elif state['handshake_age'] >= 180:
            details.append(f'handshake {state["handshake_age"]} сек назад')
    return ', '.join(details) if details else 'нет деталей'


def run_cycle():
    threshold, exits = parse_config()
    balancer = read_balancer_status()
    con = open_db()

    # Собственная проверка каждого выхода (независимо от балансировщика)
    states = {}
    for exit_info in exits:
        state = profile_state(exit_info)
        states[state['slug']] = state

    # Данные балансировщика: mode и его вид здоровья выходов
    balancer_mode = balancer.get('route_mode') if balancer else None
    balancer_route = balancer.get('route', []) if balancer else []
    balancer_health = {}
    if balancer:
        for entry in balancer.get('exits', []):
            balancer_health[entry.get('slug')] = bool(entry.get('healthy'))

    mode_label = {
        'balanced': 'балансировка 50/50 (оба выхода)',
        'single': f'аварийный режим, выход: {", ".join(balancer_route) or "?"}',
        'none': 'НЕТ ДОСТУПНЫХ ВЫХОДОВ (трафик заблокирован)',
    }.get(balancer_mode, f'режим: {balancer_mode or "балансировщик недоступен"}')

    summary_lines = [
        f'Проверка: {time.strftime("%Y-%m-%d %H:%M:%S")}',
        f'Режим маршрутизации: {mode_label}',
    ]

    alerted_down = set(json.loads(get_state(con, 'alerted_down', '[]') or '[]'))
    counts = json.loads(get_state(con, 'unhealthy_counts', '{}') or '{}')
    new_alerted_down = set()

    for slug, state in states.items():
        # Неисправен, если не прошла собственная проверка ИЛИ балансировщик считает его нездоровым
        own_ok = state['healthy']
        balancer_ok = balancer_health.get(slug, True)
        healthy = own_ok and balancer_ok

        balancer_mark = '' if balancer is None else ('' if balancer_ok else ' [балансировщик: неисправен]')

        if healthy:
            status, details = 'OK', 'работает'
            if slug in alerted_down:
                queue_message(con, f'✅ VPN-монитор: выход восстановлен: {state["label"]}')
            counts.pop(slug, None)
        else:
            count = int(counts.get(slug, '0')) + 1
            counts[slug] = count
            status = 'ПРОБЛЕМА'
            details = fmt_details(state) + balancer_mark
            if count >= threshold:
                new_alerted_down.add(slug)
                if slug not in alerted_down:
                    queue_message(con, f'🚨 VPN-монитор: выход неработоспособен: {state["label"]}. Проверки: {details}')
                else:
                    # продолжающаяся проблема — обновляем отметку, повторное уведомление не шлём
                    new_alerted_down.add(slug)

        summary_lines.append(f'- {state["label"]}: {status} ({details})')

    counts = {key: value for key, value in counts.items() if key in states}
    set_state(con, 'unhealthy_counts', json.dumps(counts, sort_keys=True))
    set_state(con, 'alerted_down', json.dumps(sorted(new_alerted_down)))

    # Уведомления об изменении режима маршрутизации
    previous_mode = get_state(con, 'route_mode')
    if previous_mode is not None and balancer_mode and balancer_mode != previous_mode:
        if balancer_mode == 'single':
            queue_message(con, f'⚠️ VPN-монитор: режим балансировки изменён: аварийный, весь трафик через {" ".join(balancer_route)}')
        elif balancer_mode == 'balanced':
            queue_message(con, '✅ VPN-монитор: восстановлена балансировка 50/50, оба выхода в строю')
        elif balancer_mode == 'none':
            queue_message(con, '🚨 VPN-монитор: ОБА ВЫХОДА НЕДОСТУПНЫ! Исходящий трафик клиентов заблокирован (blackhole).')
    if balancer_mode:
        set_state(con, 'route_mode', balancer_mode)

    # Балансировщик молчит — само по себе проблема
    if balancer is None:
        prev_missing = get_state(con, 'status_missing_alerted', '0')
        if prev_missing != '1':
            queue_message(con, '🚨 VPN-монитор: нет данных балансировщика (/run/wg-balance/status.json). Проверьте сервис wg-balance.')
            set_state(con, 'status_missing_alerted', '1')
    else:
        set_state(con, 'status_missing_alerted', '0')

    flush_queue(con)
    con.close()

    for line in summary_lines:
        log(line)


def send_test():
    secrets = load_secrets()
    token = secrets.get('VK_GROUP_TOKEN', '').strip()
    peer_raw = secrets.get('VK_PEER_ID', '').strip()
    if not token or not peer_raw:
        print('VK credentials are not configured.', file=sys.stderr)
        return 2
    peer_id = abs(int(peer_raw))
    message = f'✅ VPN-монитор: тестовое сообщение. Время сервера: {time.strftime("%Y-%m-%d %H:%M:%S")}'
    if send_vk(token, peer_id, message):
        print('Тестовое сообщение отправлено.')
        return 0
    print('Не удалось отправить тестовое сообщение.', file=sys.stderr)
    return 1


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--test':
        sys.exit(send_test())
    try:
        run_cycle()
    except Exception as exc:
        log(f'ERROR: {exc}')
        sys.exit(1)
