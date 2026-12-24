#!/usr/bin/env python3
"""Сбор и просмотр статистики трафика VPN.

Сбор (collect, cron каждые 5 мин):
  - iface  — счётчики интерфейсов главного и выходных серверов (/proc/net/dev);
  - client — per-client счётчики WireGuard из wg-easy (docker exec wg show).

Хранение: sqlite /var/lib/vpn-traffic/traffic.db, таблица deltas —
готовые неотрицательные приращения (дельты) между замерами, поэтому
периодные суммы считаются простым SELECT SUM(...) WHERE ts >= ....
Сброс счётчиков (ребут) обрабатывается клиппингом дельты до нуля.
"""
import json
import sqlite3
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

BASE = Path('/var/lib/vpn-traffic')
DB = BASE / 'traffic.db'
CONFIG = Path('/etc/vpn-traffic/exits.json')
LOCAL_IFACES = ['eth0', 'wg0']
WGEASY_DB = '/etc/docker/containers/wg-easy/wireguard/wg-easy.db'
STATUS_JSON = Path('/run/wg-balance/status.json')


def sh(args, timeout=25):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def current_tunnels():
    'Актуальные туннели из wg-balance — новые появляются, удалённые исчезают.'
    try:
        d = json.loads(STATUS_JSON.read_text())
        return [e['slug'] for e in d.get('exits', [])]
    except Exception:
        return []


def read_netdev_text(text):
    out = {}
    for line in text.splitlines():
        if ':' not in line:
            continue
        name, rest = line.split(':', 1)
        f = rest.split()
        if len(f) >= 16:
            out[name.strip()] = (int(f[0]), int(f[8]))  # rx, tx
    return out


def human(n):
    n = float(n)
    for unit in ('Б', 'КБ', 'МБ', 'ГБ', 'ТБ'):
        if n < 1024 or unit == 'ТБ':
            if unit == 'Б':
                return f'{int(n)} {unit}'
            return f'{n:.1f} {unit}'
        n /= 1024


def db_conn():
    BASE.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB)
    con.execute('CREATE TABLE IF NOT EXISTS deltas('
                'ts INT, kind TEXT, ident TEXT, rx INT, tx INT)')
    con.execute('CREATE INDEX IF NOT EXISTS idx_deltas ON deltas(kind, ts)')
    con.execute('CREATE TABLE IF NOT EXISTS last('
                'kind TEXT, ident TEXT, rx INT, tx INT, '
                'PRIMARY KEY(kind, ident))')
    con.commit()
    return con


def store(con, kind, ident, rx, tx):
    row = con.execute('SELECT rx, tx FROM last WHERE kind=? AND ident=?',
                      (kind, ident)).fetchone()
    if row is not None:
        drx = max(0, rx - row[0])
        dtx = max(0, tx - row[1])
        if drx or dtx:
            con.execute('INSERT INTO deltas VALUES(?,?,?,?,?)',
                        (int(time.time()), kind, ident, drx, dtx))
    con.execute('INSERT INTO last VALUES(?,?,?,?) '
                'ON CONFLICT(kind, ident) '
                'DO UPDATE SET rx=excluded.rx, tx=excluded.tx',
                (kind, ident, rx, tx))


def collect():
    con = db_conn()
    now = int(time.time())
    # --- локальные интерфейсы главного
    try:
        nd = read_netdev_text(Path('/proc/net/dev').read_text())
        for iface in LOCAL_IFACES + current_tunnels():
            if iface in nd:
                store(con, 'iface', f'main:{iface}', *nd[iface])
    except Exception:
        pass
    # --- клиенты wg-easy (per-peer счётчики WireGuard)
    try:
        names = {}
        c2 = sqlite3.connect(f'file:{WGEASY_DB}?mode=ro', uri=True)
        for name, pub in c2.execute(
                'SELECT name, public_key FROM clients_table'):
            names[pub] = name
        c2.close()
        res = sh(['docker', 'exec', 'wg-easy', 'wg', 'show', 'wg0', 'transfer'])
        for line in (res.stdout or '').splitlines():
            p = line.split()
            if len(p) >= 3 and p[0] in names:
                store(con, 'client', names[p[0]], int(p[1]), int(p[2]))
    except Exception:
        pass
    # --- выходные сервера по SSH
    try:
        exits = json.loads(CONFIG.read_text())
    except Exception:
        exits = []
    if exits:
        import paramiko

    def ssh_connect(ex):
        'Прямое SSH; если цель недоступна (блокировка провайдера) — через jump-хост.'
        cli = paramiko.SSHClient()
        cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        jump = ex.get('jump')
        if jump:
            try:
                proxy = paramiko.SSHClient()
                proxy.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                proxy.connect(jump['host'], username=jump.get('user', 'root'),
                              password=jump['password'], timeout=12,
                              banner_timeout=15, auth_timeout=15,
                              look_for_keys=False, allow_agent=False)
                chan = proxy.get_transport().open_channel(
                    'direct-tcpip', (ex['host'], 22), ('127.0.0.1', 0),
                    timeout=15)
                cli.connect(ex['host'], username=ex.get('user', 'root'),
                            password=ex['password'], sock=chan, timeout=15,
                            banner_timeout=15, auth_timeout=15,
                            look_for_keys=False, allow_agent=False)
                return cli
            except Exception:
                pass
        cli.connect(ex['host'], username=ex.get('user', 'root'),
                    password=ex['password'], timeout=12,
                    banner_timeout=15, auth_timeout=15,
                    look_for_keys=False, allow_agent=False)
        return cli

    tunnels = set(current_tunnels())
    for ex in exits:
        if ex.get('slug') not in tunnels:
            continue  # туннель удалён из wg-balance — не опрашиваем
        try:
            cli = ssh_connect(ex)
            _, out, _ = cli.exec_command('cat /proc/net/dev', timeout=15)
            nd = read_netdev_text(out.read().decode(errors='replace'))
            cli.close()
            for iface in ex.get('ifaces', ['eth0']):
                if iface in nd:
                    store(con, 'iface', f"{ex['slug']}:{iface}", *nd[iface])
        except Exception:
            continue
    # --- ротация: храним ~3 месяца дельт
    con.execute('DELETE FROM deltas WHERE ts < ?', (now - 95 * 86400,))
    con.commit()
    con.close()


# ---------------- просмотр ----------------

def day_start():
    now = datetime.now()
    return int(datetime(now.year, now.month, now.day).timestamp())


def sums(con, kind, since):
    rows = con.execute(
        'SELECT ident, SUM(rx), SUM(tx) FROM deltas '
        'WHERE kind=? AND ts>=? GROUP BY ident', (kind, since)).fetchall()
    return {i: (r or 0, t or 0) for i, r, t in rows}


def first_ts(con):
    row = con.execute('SELECT MIN(ts) FROM deltas').fetchone()
    return row[0] if row and row[0] else None


def exit_labels():
    'Только актуальные туннели; метка из exits.json, иначе сам slug.'
    labels = {}
    try:
        for ex in json.loads(CONFIG.read_text()):
            if ex.get('label'):
                labels[ex['slug']] = ex['label']
    except Exception:
        pass
    return {slug: labels.get(slug, slug) for slug in current_tunnels()}


def render_summary():
    con = db_conn()
    t0 = day_start()
    m0 = int(time.time()) - 30 * 86400
    d = sums(con, 'iface', t0)
    mo = sums(con, 'iface', m0)
    ft = first_ts(con)
    con.close()

    def g(src, ident):
        return src.get(ident, (0, 0))

    lines = ['📊 Трафик']
    rx, tx = g(d, 'main:eth0')
    rxx, txx = g(mo, 'main:eth0')
    lines.append(
        f'\n🖥 Главный сервер (eth0):'
        f'\n  сегодня: ↓{human(rx)} ↑{human(tx)} (Σ {human(rx + tx)})'
        f'\n  30 дн:  ↓{human(rxx)} ↑{human(txx)} (Σ {human(rxx + txx)})')
    lines.append('\n🚇 Туннели с главного (сегодня):')
    for slug, label in exit_labels().items():
        rx, tx = g(d, f'main:{slug}')
        lines.append(f'  {label}: Σ {human(rx + tx)} '
                     f'(↓{human(rx)} ↑{human(tx)})')
    if ft:
        lines.append(f'\nСбор статистики: каждые 5 мин, '
                     f'начало {datetime.fromtimestamp(ft):%d.%m.%Y %H:%M}')
    return '\n'.join(lines)


def render_clients():
    con = db_conn()
    t0 = day_start()
    m0 = int(time.time()) - 30 * 86400
    d = sums(con, 'client', t0)
    mo = sums(con, 'client', m0)
    ft = first_ts(con)
    con.close()
    keys = set(d) | set(mo)
    rows = []
    for k in keys:
        dt = sum(d.get(k, (0, 0)))
        mt = sum(mo.get(k, (0, 0)))
        if dt or mt:
            rows.append((dt + mt, k, dt, mt))
    rows.sort(reverse=True)
    lines = ['👥 Трафик клиентов (wg-easy, главный сервер):']
    if not rows:
        lines.append('  пока нет данных')
    for _, name, dt, mt in rows[:20]:
        lines.append(f'  {name}: сегодня {human(dt)}, 30 дн {human(mt)}')
    if len(rows) > 20:
        lines.append(f'  … ещё {len(rows) - 20}')
    if ft:
        lines.append(f'\nС {datetime.fromtimestamp(ft):%d.%m.%Y}')
    return '\n'.join(lines)


def render_exits():
    con = db_conn()
    t0 = day_start()
    m0 = int(time.time()) - 30 * 86400
    d = sums(con, 'iface', t0)
    mo = sums(con, 'iface', m0)
    ft = first_ts(con)
    con.close()
    labels = exit_labels()
    lines = ['🖥 Трафик зарубежных выходов:']
    for slug, label in labels.items():
        rx, tx = d.get(f'{slug}:eth0', (0, 0))
        rxx, txx = mo.get(f'{slug}:eth0', (0, 0))
        lines.append(f'\n{label} ({slug}):')
        lines.append(f'  сегодня: ↓{human(rx)} ↑{human(tx)} '
                     f'(Σ {human(rx + tx)})')
        lines.append(f'  30 дн:  ↓{human(rxx)} ↑{human(txx)} '
                     f'(Σ {human(rxx + txx)})')
    if ft:
        lines.append(f'\nС {datetime.fromtimestamp(ft):%d.%m.%Y}')
    return '\n'.join(lines)


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == 'collect':
        collect()
    else:
        print(render_summary())
