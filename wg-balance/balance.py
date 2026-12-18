#!/usr/bin/env python3
import configparser
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

# Сети Telegram (AS62041/AS59930/AS62397). api.telegram.org резолвится
# внутри них; трафик бота/мониторинга в Telegram ходит через выходы — прямой
# маршрут с хоста нестабилен (задержки до ~20 с на TLS-рукопожатие).
TELEGRAM_V4 = [
    '91.105.192.0/23',
    '91.108.4.0/22',
    '91.108.8.0/22',
    '91.108.12.0/22',
    '91.108.16.0/22',
    '91.108.20.0/22',
    '91.108.56.0/22',
    '95.161.64.0/20',
    '149.154.160.0/20',
    '185.76.151.0/24',
]
TELEGRAM_V6 = [
    '2001:67c:4e8::/48',
    '2001:b28:f23d::/48',
    '2001:b28:f23f::/48',
    '2a0a:f280::/32',
]

# Подсеть docker-сети контейнера amnezia-tproxy (Telegram WEB Proxy) на
# главном сервере. Её исходящий трафик в сети Telegram балансируется так же,
# как трафик самого хоста: пометка в mangle PREROUTING (для форварда) +
# SNAT в адрес туннеля.
TPROXY_SUBNET = '172.30.0.0/24'

CONFIG = Path('/etc/wg-balance/exits.ini')
EXITS_D = Path('/etc/wg-balance/exits.d')
PINS_FILE = Path('/etc/wg-balance/pins.ini')
STATE_DIR = Path('/run/wg-balance')
STATUS_FILE = STATE_DIR / 'status.json'
STOP = False

# Метки fwmark 0x2..0x6, таблицы 200..204 (v4) / 201..205 (v6),
# pref fwmark-правил 45..49 и 90..96 — больше пяти выходов не влезает
# в отведённые диапазоны приоритетов.
MAX_EXITS = 5


def log(message):
    print(time.strftime('[%Y-%m-%d %H:%M:%S]'), message, flush=True)


def run(command, timeout=15):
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


def parse_wg_conf(path):
    'Извлекает Endpoint (хост), label и флаг ipv6 из wg-quick конфига.'
    host = None
    label = None
    v6 = True
    try:
        lines = path.read_text(encoding='utf-8', errors='replace').splitlines()
    except OSError:
        return {'host': None, 'label': None, 'v6': True}
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        if line.startswith('#'):
            comment = line.lstrip('#').strip()
            if comment.lower().startswith('label') and '=' in comment:
                label = comment.split('=', 1)[1].strip() or None
            elif comment.lower().startswith('ipv6') and '=' in comment:
                v6 = comment.split('=', 1)[1].strip().lower() not in ('off', 'false', '0', 'no')
            continue
        if '=' not in line:
            continue
        key, _, value = line.partition('=')
        if key.strip().lower() == 'endpoint':
            value = value.strip()
            if value:
                # Endpoint = host:port (v6-адреса в [])
                host = value.rsplit(':', 1)[0].strip().strip('[]')
    return {'host': host, 'label': label, 'v6': v6}


def parse_config():
    parser = configparser.ConfigParser()
    if not CONFIG.exists():
        raise FileNotFoundError(f'Config not found: {CONFIG}')
    parser.read(CONFIG, encoding='utf-8')
    settings = {
        'check_interval': parser.getfloat('balance', 'check_interval', fallback=10.0),
        'failure_threshold': parser.getint('balance', 'failure_threshold', fallback=2),
        'recovery_threshold': parser.getint('balance', 'recovery_threshold', fallback=3),
        'client_subnet_v4': parser.get('balance', 'client_subnet_v4', fallback='10.42.42.0/24'),
        'client_subnet_v6': parser.get('balance', 'client_subnet_v6', fallback='fdcc:ad94:bacf:61a3::/64'),
        'table_v4_base': parser.getint('balance', 'route_table_v4', fallback=200),
        'table_v6_base': parser.getint('balance', 'route_table_v6', fallback=201),
        'gateway_v4': parser.get('balance', 'gateway_v4', fallback='10.42.42.1/32'),
        'gateway_v6': parser.get('balance', 'gateway_v6', fallback='fdcc:ad94:bacf:61a3::1/128'),
    }
    exits = []

    def add_exit(slug, label, host, config_path, check_v4=None, check_v6=None,
                 has_v6=True):
        slug = slug.strip()
        if not slug:
            return
        if any(e['slug'] == slug for e in exits):
            log(f'WARN: duplicate exit slug {slug}, skipped')
            return
        index = len(exits)
        if index >= MAX_EXITS:
            raise ValueError(f'too many exits: max {MAX_EXITS}')
        exits.append({
            'slug': slug,
            'label': label or slug,
            'host': host or '',
            'config': Path(config_path),
            'has_v6': bool(has_v6),
            'mark': 0x2 + index,
            'table_v4': settings['table_v4_base'] + index,
            'table_v6': settings['table_v6_base'] + index,
            'check_table_v4': check_v4 if check_v4 is not None else 210 + index,
            'check_table_v6': check_v6 if check_v6 is not None else 210 + index,
        })

    for section in parser.sections():
        if not section.startswith('exit:'):
            continue
        slug = section.split(':', 1)[1]
        add_exit(
            slug,
            parser.get(section, 'label', fallback=slug),
            parser.get(section, 'host', fallback=''),
            parser.get(section, 'config'),
            parser.getint(section, 'check_table_v4', fallback=None),
            parser.getint(section, 'check_table_v6', fallback=None),
            parser.getboolean(section, 'ipv6', fallback=True),
        )

    # Динамические выходы: wg-quick конфиги из exits.d/*.conf.
    # Имя интерфейса = имя файла; Endpoint из конфига — для проверки здоровья.
    if EXITS_D.is_dir():
        for conf in sorted(EXITS_D.glob('*.conf')):
            info = parse_wg_conf(conf)
            if not info['host']:
                log(f'WARN: {conf} has no Endpoint, skipped')
                continue
            add_exit(conf.stem, info['label'], info['host'], conf,
                     has_v6=info['v6'])

    if not exits:
        raise ValueError('no exits configured')
    return settings, exits


def read_pins():
    'Закрепления клиент (IP) -> slug приоритетного выхода. Файл пишет бот.'
    pins = {}
    parser = configparser.ConfigParser()
    parser.optionxform = str  # не портить регистр IPv6-адресов
    if PINS_FILE.exists():
        parser.read(PINS_FILE, encoding='utf-8')
        if parser.has_section('pins'):
            for ip, slug in parser.items('pins'):
                ip = ip.strip()
                slug = slug.strip()
                if ip and slug:
                    pins[ip] = slug
    return pins


def config_signature(exits):
    'Сигнатура конфигурации: любое изменение (ini, exits.d, pins) триггерит перевешивание правил.'
    parts = [str(CONFIG.stat().st_mtime if CONFIG.exists() else 0)]
    for exit_info in exits:
        try:
            mtime = exit_info['config'].stat().st_mtime
        except OSError:
            mtime = 0
        parts.append(f"{exit_info['slug']}:{mtime}")
    parts.append(str(PINS_FILE.stat().st_mtime if PINS_FILE.exists() else 0))
    return '|'.join(parts)


def rule_exists(family, pref, signature):
    command = ['ip']
    if family == 'inet6':
        command.append('-6')
    command += ['rule', 'show']
    result = run(command, timeout=5)
    if result.returncode != 0:
        return False
    prefix = f'{pref}:'
    for line in result.stdout.splitlines():
        if line.startswith(prefix) and all(part in line for part in signature):
            return True
    return False


def ensure_rule(family, pref, args, signature):
    if rule_exists(family, pref, signature):
        return
    command = ['ip']
    if family == 'inet6':
        command.append('-6')
    command += ['rule', 'add', 'pref', str(pref)] + args
    result = run(command, timeout=5)
    if result.returncode != 0:
        log(f'WARN: unable to add {family} rule pref={pref}: {result.stderr.strip()}')


def clear_managed_rules(exits):
    prefs = (list(range(45, 50)) + list(range(90, 97))
             + [190 + i for i in range(max(len(exits), MAX_EXITS))])
    for family in ('inet', 'inet6'):
        for pref in prefs:
            command = ['ip']
            if family == 'inet6':
                command.append('-6')
            run(command + ['rule', 'del', 'pref', str(pref)], timeout=5)


def iptables_has(command, args):
    return run([command, '-t', 'mangle', '-C'] + args, timeout=5).returncode == 0


def iptables_insert(command, position, args):
    result = run([command, '-t', 'mangle', '-I', 'PREROUTING', str(position)] + args, timeout=5)
    if result.returncode != 0:
        log(f'WARN: iptables insert failed: {result.stderr.strip()}')


def delete_mangle_rule(command, args):
    while run([command, '-t', 'mangle', '-D'] + args, timeout=5).returncode == 0:
        pass


def ensure_service_marking():
    service_rules = [
        ('udp', '51820'),
        ('tcp', '51821'),
    ]
    for command in ('iptables', 'ip6tables'):
        # Порядок в PREROUTING: 1) restore, 2) служебные пометки,
        # 2) jump в балансировку, 3) очистка меток ответов.
        delete_mangle_rule(command, ['PREROUTING', '-j', 'CONNMARK', '--restore-mark'])
        result = run([command, '-t', 'mangle', '-I', 'PREROUTING', '1', '-j', 'CONNMARK', '--restore-mark'], timeout=5)
        if result.returncode != 0:
            log(f'WARN: cannot insert CONNMARK restore for {command}: {result.stderr.strip()}')
        for proto, port in service_rules:
            base = ['PREROUTING', '-i', 'eth0', '-p', proto, '--dport', port, '-m', 'conntrack', '--ctstate', 'NEW']
            delete_mangle_rule(command, base + ['-j', 'CONNMARK', '--set-xmark', '0x1/0xffffffff'])
            delete_mangle_rule(command, base + ['-j', 'CONNMARK', '--set-mark', '0x1'])
            result = run([command, '-t', 'mangle', '-I', 'PREROUTING', '2'] + base[1:] + ['-j', 'CONNMARK', '--set-xmark', '0x1/0xffffffff'], timeout=5)
            if result.returncode != 0:
                log(f'WARN: cannot insert service mark for {command}/{proto}/{port}: {result.stderr.strip()}')


def ensure_balance_chain(command, chain, subnet, exits, pins):
    if command == 'ip6tables':
        # Выходы без IPv6 не участвуют в v6-распределении: их метки
        # привели бы v6-трафик в туннель без v6-выхода (чёрная дыра).
        exits = [e for e in exits if e.get('has_v6', True)]
        # Пины - хост-маппинг IPv4 (10.42.42.x); в v6-цепочке они не валидны и ломали её заполнение.
        pins = {}
    run([command, '-t', 'mangle', '-N', chain], timeout=5)
    run([command, '-t', 'mangle', '-F', chain], timeout=5)
    rules = []
    # 1) Закрепления: клиент (хост-видимый адрес из SNAT-маппинга) всегда
    # через свой выход. Правило без guard'а mark=0 — постоянная метка не
    # флипает поток. Failover при смерти приоритетного туннеля даёт
    # перенацеливание таблиц маршрутизации (update_routes).
    pin_marks = {}
    for ip, slug in pins.items():
        exit_info = next((e for e in exits if e['slug'] == slug), None)
        if exit_info is None:
            continue
        pin_marks.setdefault(exit_info['mark'], []).append(ip)
    for mark in sorted(pin_marks):
        for ip in sorted(pin_marks[mark]):
            rules.append(['-A', chain, '-s', ip, '-j', 'MARK',
                          '--set-xmark', f'0x{mark:x}/0xffffffff'])
    # 2) Равномерное распределение остальных новых соединений.
    # Guard mark=0: ретрансляты SYN с сохранённым connmark не перебрасываются.
    count = len(exits)
    for index, exit_info in enumerate(exits):
        rule = ['-A', chain, '-m', 'mark', '--mark', '0x0']
        if index < count - 1:
            probability = round(1.0 / (count - index), 6)
            rule += ['-m', 'statistic', '--mode', 'random', '--probability', str(probability)]
        rule += ['-j', 'MARK', '--set-xmark', f"0x{exit_info['mark']:x}/0xffffffff"]
        rules.append(rule)
        rules.append(['-A', chain, '-m', 'mark', '--mark', str(exit_info['mark']),
                      '-j', 'CONNMARK', '--save-mark'])
        rules.append(['-A', chain, '-m', 'mark', '--mark', str(exit_info['mark']), '-j', 'RETURN'])
    for args in rules:
        result = run([command, '-t', 'mangle'] + args, timeout=5)
        if result.returncode != 0:
            log(f'WARN: cannot fill balance chain {chain}: {result.stderr.strip()}')
    jump = ['PREROUTING', '-s', subnet, '-m', 'conntrack', '--ctstate', 'NEW', '-j', chain]
    delete_mangle_rule(command, jump)
    iptables_insert(command, 2, jump[1:])


def ensure_marking(settings, exits, pins):
    ensure_service_marking()
    ensure_balance_chain('iptables', 'WG-BALANCE-V4', settings['client_subnet_v4'], exits, pins)
    ensure_balance_chain('ip6tables', 'WG-BALANCE-V6', settings['client_subnet_v6'], exits, pins)
    # Ответы из туннелей не должны получать клиентскую метку балансировки:
    # очищаем packet mark, но сохраняем connmark для последующих исходящих пакетов клиента.
    for exit_info in exits:
        clear_v4 = ['PREROUTING', '-i', exit_info['slug'], '-j', 'MARK', '--set-xmark', '0x0/0xffffffff']
        clear_v6 = ['PREROUTING', '-i', exit_info['slug'], '-j', 'MARK', '--set-xmark', '0x0/0xffffffff']
        delete_mangle_rule('iptables', clear_v4)
        result = run(['iptables', '-t', 'mangle', '-I', 'PREROUTING', '3'] + clear_v4[1:], timeout=5)
        if result.returncode != 0:
            log(f"WARN: cannot insert tunnel reply mark clear for {exit_info['slug']}: {result.stderr.strip()}")
        delete_mangle_rule('ip6tables', clear_v6)
        result = run(['ip6tables', '-t', 'mangle', '-I', 'PREROUTING', '3'] + clear_v6[1:], timeout=5)
        if result.returncode != 0:
            log(f"WARN: cannot insert IPv6 tunnel reply mark clear for {exit_info['slug']}: {result.stderr.strip()}")


def ensure_client_map_route(settings):
    'Маршрут возврата SNAT-маппинга клиентов (10.42.42.128/25 → контейнер wg-easy).'
    container_ip = str(settings.get('wg_easy_container_ip', '10.42.42.42'))
    map_net = str(settings.get('client_map_net', '10.42.42.128/25'))
    result = run(['ip', 'route', 'show', 'to', str(settings['client_subnet_v4'])], timeout=5)
    device = None
    for line in result.stdout.splitlines():
        parts = line.split()
        if 'dev' in parts:
            device = parts[parts.index('dev') + 1]
            break
    if not device:
        log('WARN: cannot find device for client subnet, map route skipped')
        return
    run(['ip', 'route', 'replace', map_net, 'via', container_ip, 'dev', device], timeout=5)


def interface_addresses(interface, family):
    result = run(['ip', '-json', 'addr', 'show', 'dev', interface], timeout=5)
    if result.returncode != 0:
        return []
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return []
    addresses = []
    for item in data:
        for addr in item.get('addr_info', []):
            if addr.get('family') != family:
                continue
            local = addr.get('local')
            prefix = int(addr.get('prefixlen', 128 if family == 'inet6' else 32))
            if local:
                addresses.append(f'{local}/{prefix}')
    return addresses


def ensure_base_rules(settings, exits, pins):
    clear_managed_rules(exits)
    gateway_v4 = str(settings['gateway_v4'])
    gateway_v6 = str(settings['gateway_v6'])
    # Telegram-трафик самого хоста (bot API) идёт по тем же меткам, что и
    # клиентский, поэтому правила fwmark должны стоять ВЫШЕ pref 50
    # (from 203.0.113.10 lookup main), иначе хостовый трафик уходит напрямую.
    for index, exit_info in enumerate(exits):
        pref = 45 + index
        mark = f'0x{exit_info["mark"]:x}'
        ensure_rule('inet', pref, ['fwmark', mark, 'lookup', str(exit_info['table_v4'])], ['fwmark', mark, 'lookup'])
        if exit_info.get('has_v6', True):
            ensure_rule('inet6', pref, ['fwmark', mark, 'lookup', str(exit_info['table_v6'])], ['fwmark', mark, 'lookup'])
    # ip rule show печатает адрес без префикса (/32, /128) — в сигнатуре
    # префикс отрезаем, иначе правило каждый раз "не находится" и add
    # спотыкается о File exists.
    ensure_rule('inet', 89, ['from', gateway_v4, 'lookup', 'main'],
                ['from', gateway_v4.split('/')[0], 'lookup', 'main'])
    ensure_rule('inet6', 89, ['from', gateway_v6, 'lookup', 'main'],
                ['from', gateway_v6.split('/')[0], 'lookup', 'main'])
    for index, exit_info in enumerate(exits):
        pref = 90 + index
        mark = f'0x{exit_info["mark"]:x}'
        ensure_rule('inet', pref, ['fwmark', mark, 'lookup', str(exit_info['table_v4'])], ['fwmark', mark, 'lookup', str(exit_info['table_v4'])])
        if exit_info.get('has_v6', True):
            ensure_rule('inet6', pref, ['fwmark', mark, 'lookup', str(exit_info['table_v6'])], ['fwmark', mark, 'lookup', str(exit_info['table_v6'])])

    ensure_rule(
        'inet', 98,
        ['from', settings['client_subnet_v4'], 'lookup', str(exits[0]['table_v4'])],
        ['from', settings['client_subnet_v4'], 'lookup', str(exits[0]['table_v4'])],
    )
    ensure_rule(
        'inet6', 98,
        ['from', settings['client_subnet_v6'], 'lookup', str(exits[0]['table_v6'])],
        ['from', settings['client_subnet_v6'], 'lookup', str(exits[0]['table_v6'])],
    )
    # Service traffic (fwmark 0x1: wg-easy panel/handshake replies from the
    # docker container) MUST bypass the client-subnet rule below, otherwise
    # replies sourced from the container IP (10.42.42.42) get hijacked into
    # the tunnels and clients never see them.
    ensure_rule(
        'inet', 97,
        ['fwmark', '0x1', 'lookup', 'main'],
        ['fwmark', '0x1', 'lookup', 'main'],
    )
    ensure_rule(
        'inet6', 97,
        ['fwmark', '0x1', 'lookup', 'main'],
        ['fwmark', '0x1', 'lookup', 'main'],
    )

    for index, exit_info in enumerate(exits):
        pref = 190 + index
        for address in interface_addresses(exit_info['slug'], 'inet'):
            ensure_rule('inet', pref, ['from', address, 'lookup', str(exit_info['check_table_v4'])], ['from', address, 'lookup', str(exit_info['check_table_v4'])])
        for address in interface_addresses(exit_info['slug'], 'inet6'):
            ensure_rule('inet6', pref, ['from', address, 'lookup', str(exit_info['check_table_v6'])], ['from', address, 'lookup'])
    ensure_telegram_marking(exits)
    ensure_marking(settings, exits, pins)


def ensure_telegram_marking(exits):
    'Маршрутизация Telegram-трафика хоста (bot API) через выходы.'
    jobs = (
        ('iptables', 'WG-BALANCE-TG-V4', TELEGRAM_V4),
        ('ip6tables', 'WG-BALANCE-TG-V6', TELEGRAM_V6),
    )
    for command, chain, networks in jobs:
        run([command, '-t', 'mangle', '-N', chain], timeout=5)
        run([command, '-t', 'mangle', '-F', chain], timeout=5)
        for network in networks:
            result = run([command, '-t', 'mangle', '-A', chain, '-d', network,
                          '-j', 'CONNMARK', '--restore-mark'], timeout=5)
            if result.returncode != 0:
                log(f'WARN: cannot add tg restore for {network}: {result.stderr.strip()}')
                continue
            # Метим ТОЛЬКО помеченные restore'ом mark=0 — т.е. новые потоки.
            # Ретрансляты SYN (ctstate NEW) уже несут сохранённый connmark
            # и не должны перебрасываться на другой выход — иначе SYN одного
            # соединения уходил бы с разных IP и рукопожатие ломалось бы.
            count = len(exits)
            for index, exit_info in enumerate(exits):
                rule = [command, '-t', 'mangle', '-A', chain, '-d', network,
                        '-m', 'conntrack', '--ctstate', 'NEW',
                        '-m', 'mark', '--mark', '0x0']
                if index < count - 1:
                    probability = round(1.0 / (count - index), 6)
                    rule += ['-m', 'statistic', '--mode', 'random', '--probability', str(probability)]
                result = run(rule + ['-j', 'MARK', '--set-xmark', f"0x{exit_info['mark']:x}/0xffffffff"], timeout=5)
                if result.returncode != 0:
                    log(f'WARN: cannot add tg mark for {network}: {result.stderr.strip()}')
            run([command, '-t', 'mangle', '-A', chain, '-d', network,
                 '-m', 'conntrack', '--ctstate', 'NEW',
                 '-j', 'CONNMARK', '--save-mark'], timeout=5)
        jump = ['OUTPUT', '-p', 'tcp', '--dport', '443', '-j', chain]
        delete_mangle_rule(command, jump)
        result = run([command, '-t', 'mangle', '-I', 'OUTPUT', '1'] + jump[1:], timeout=5)
        if result.returncode != 0:
            log(f'WARN: cannot jump host OUTPUT to {chain}: {result.stderr.strip()}')
        if command == 'iptables':
            # Форвардный трафик контейнера tproxy: для него OUTPUT не
            # срабатывает (пакет порождён не хостом), поэтому помечаем в
            # PREROUTING — до route lookup, fwmark-правила уже применятся.
            jump = ['PREROUTING', '-s', TPROXY_SUBNET, '-p', 'tcp', '-j', chain]
            delete_mangle_rule(command, jump)
            result = run([command, '-t', 'mangle', '-I', 'PREROUTING', '2'] + jump[1:], timeout=5)
            if result.returncode != 0:
                log(f'WARN: cannot jump PREROUTING to {chain}: {result.stderr.strip()}')


def ensure_telegram_snat(exits, targets):
    'SNAT локального Telegram-трафика в адрес активного туннеля.'
    # Пометка в mangle OUTPUT заставляет ядро повторно выбрать маршрут
    # через fwmark-таблицу, но НЕ переписывает src пакета: сокет уже
    # унаследовал публичный адрес (pref 50) ещё до установки метки.
    # Поэтому помеченный пакет уходил бы в туннель с src=203.0.113.10
    # и зарубежный узел его отбрасывал. SNAT в POSTROUTING решает это
    # окончательно: src становится адресом туннеля. Защита
    # addrtype --src-type LOCAL не даёт правилу задеть форвардный
    # трафик клиентов wg (у него src из подсети туннеля, не локальный).
    chain = 'WG-BALANCE-TG-SNAT'
    run(['iptables', '-t', 'nat', '-N', chain], timeout=5)
    run(['iptables', '-t', 'nat', '-F', chain], timeout=5)
    for exit_info, target in zip(exits, targets):
        if target is None:
            continue
        addresses = interface_addresses(target, 'inet')
        source = addresses[0].split('/')[0] if addresses else None
        if not source:
            log(f'WARN: no inet address on {target}, tg snat skipped')
            continue
        result = run(['iptables', '-t', 'nat', '-A', chain,
                      '-o', target,
                      '-m', 'mark', '--mark', f'0x{exit_info["mark"]:x}',
                      '-m', 'addrtype', '--src-type', 'LOCAL',
                      '-j', 'SNAT', '--to-source', source], timeout=5)
        if result.returncode != 0:
            log(f'WARN: cannot add tg snat for {target}: {result.stderr.strip()}')
        # Тот же SNAT для форвардного трафика контейнера tproxy: у него src
        # из docker-подсети (не LOCAL), addrtype-правило выше его не поймает.
        result = run(['iptables', '-t', 'nat', '-A', chain,
                      '-o', target,
                      '-s', TPROXY_SUBNET,
                      '-m', 'mark', '--mark', f'0x{exit_info["mark"]:x}',
                      '-j', 'SNAT', '--to-source', source], timeout=5)
        if result.returncode != 0:
            log(f'WARN: cannot add tg snat (tproxy) for {target}: {result.stderr.strip()}')
    check = run(['iptables', '-t', 'nat', '-C', 'POSTROUTING', '-j', chain], timeout=5)
    if check.returncode != 0:
        result = run(['iptables', '-t', 'nat', '-I', 'POSTROUTING', '1', '-j', chain], timeout=5)
        if result.returncode != 0:
            log(f'WARN: cannot jump POSTROUTING to {chain}: {result.stderr.strip()}')


def link_exists(interface):
    return run(['ip', 'link', 'show', 'dev', interface], timeout=5).returncode == 0


def bring_up(exit_info):
    if link_exists(exit_info['slug']):
        return True
    result = run(['wg-quick', 'up', str(exit_info['config'])], timeout=30)
    if result.returncode != 0:
        log(f"ERROR: cannot bring up {exit_info['slug']}: {result.stderr.strip()}")
        return False
    log(f"interface up: {exit_info['slug']}")
    return True


def ensure_host_routes(exit_info):
    if not link_exists(exit_info['slug']):
        return
    for family, table_key in (('inet', 'check_table_v4'), ('inet6', 'check_table_v6')):
        addresses = interface_addresses(exit_info['slug'], family)
        source = addresses[0].split('/')[0] if addresses else None
        command = ['ip']
        if family == 'inet6':
            command.append('-6')
        command += ['route', 'replace', 'default', 'dev', exit_info['slug'],
                    'table', str(exit_info[table_key])]
        if source:
            command += ['src', source]
        result = run(command, timeout=5)
        if result.returncode != 0:
            log(f"WARN: cannot set {family} check route for {exit_info['slug']}: {result.stderr.strip()}")


def set_route(family, table, interface, source=None):
    base = ['ip']
    if family == 'inet6':
        base.append('-6')
    base += ['route']
    if interface is None:
        run(base + ['del', 'default', 'table', str(table)], timeout=5)
        result = run(base + ['replace', 'unreachable', 'default', 'table', str(table)], timeout=5)
        if result.returncode != 0:
            result = run(base + ['add', 'unreachable', 'default', 'table', str(table)], timeout=5)
        if result.returncode != 0:
            log(f'WARN: cannot blackhole table={table}: {result.stderr.strip()}')
        return
    command = base + ['replace', 'default', 'dev', interface, 'table', str(table)]
    if source:
        # Предпочтительный src критичен для трафика, помеченного в OUTPUT
        # (бот/мониторинг): сокет уже успевает унаследовать публичный адрес
        # через pref 50 (from 203.0.113.10), и без prefsrc пакет ушёл бы
        # в туннель с src=203.0.113.10 — зарубежный узел такие пакеты
        # отбрасывает (inbound AllowedIPs), соединение зависает.
        command += ['src', source]
    result = run(command, timeout=10)
    if result.returncode != 0:
        log(f'ERROR: cannot set route table={table} dev={interface}: {result.stderr.strip()}')


def update_routes(exits, active_interfaces):
    if not active_interfaces:
        targets = [None] * len(exits)
    else:
        # Недоступные выходы перенацеливаются на живые (round-robin), чтобы
        # нагрузка оставалась равномерной и закреплённые за умершим выходом
        # клиенты автоматически переходили на живые туннели.
        targets = [active_interfaces[i % len(active_interfaces)]
                   for i in range(len(exits))]

    source_by_target = {}
    for exit_info in exits:
        for family in ('inet', 'inet6'):
            addresses = interface_addresses(exit_info['slug'], family)
            source_by_target[(exit_info['slug'], family)] = addresses[0].split('/')[0] if addresses else None

    exits_by_slug = {e['slug']: e for e in exits}

    def v6_target(target):
        # Таблицы v6 недопустимо нацеливать на выход без IPv6 — трафик
        # провалился бы в чёрную дыру. Перенацеливаем на первый живой
        # v6-способный выход (или снимаем маршрут, если таких нет).
        if target is not None and exits_by_slug[target].get('has_v6', True):
            return target
        for candidate in active_interfaces:
            if exits_by_slug[candidate].get('has_v6', True):
                return candidate
        return None

    for exit_info, target in zip(exits, targets):
        set_route('inet', exit_info['table_v4'], target, source_by_target.get((target, 'inet')))
        target_v6 = v6_target(target)
        set_route('inet6', exit_info['table_v6'], target_v6,
                  source_by_target.get((target_v6, 'inet6')))

    ensure_telegram_snat(exits, targets)


def resolve_host(host):
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
    except socket.gaierror:
        return set()
    return {item[4][0] for item in infos}


def check_exit(exit_info):
    if not link_exists(exit_info['slug']):
        return False, 'interface down'
    expected = resolve_host(exit_info['host'])
    if not expected:
        return False, 'DNS failed'
    # Отдельные TCP-соединения через бюджетные выходы периодически
    # теряются (короткие всплески 5-15%). Однократная проверка давала
    # ложные unhealthy/healthy -> качели маршрутов и спам уведомлений.
    # Проверяем до 3 раз: первый успех = выход жив.
    for attempt in range(3):
        result = run([
            'curl', '-4', '--interface', exit_info['slug'],
            '--connect-timeout', '3', '--max-time', '8',
            '-fsS', 'https://api.ipify.org'
        ], timeout=12)
        got = result.stdout.strip()
        if result.returncode == 0 and got:
            if got in expected:
                return True, 'ok'
            return False, f'unexpected egress {got}'
        if attempt < 2:
            time.sleep(2)
    return False, 'HTTPS check failed'


def write_status(settings, exits, states, active_interfaces, route_mode):
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    payload = {
        'timestamp': int(time.time()),
        'route_mode': route_mode,
        'route': active_interfaces,
        'balancing': 'connection-mark even',
        'client_subnet_v4': settings['client_subnet_v4'],
        'client_subnet_v6': settings['client_subnet_v6'],
        'pins': read_pins(),
        'exits': [],
    }
    for exit_info in exits:
        state = states[exit_info['slug']]
        payload['exits'].append({
            'slug': exit_info['slug'],
            'label': exit_info['label'],
            'host': exit_info['host'],
            'has_v6': exit_info.get('has_v6', True),
            'healthy': bool(state['healthy']),
            'reason': state['reason'],
            'failures': state['failures'],
            'recoveries': state['recoveries'],
            'fwmark': f"0x{exit_info['mark']:x}",
            'table_v4': exit_info['table_v4'],
            'table_v6': exit_info['table_v6'],
            'ipv4_tunnel_addresses': interface_addresses(exit_info['slug'], 'inet'),
            'ipv6_tunnel_addresses': interface_addresses(exit_info['slug'], 'inet6'),
        })
    tmp = STATUS_FILE.with_suffix('.json.tmp')
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')
    os.replace(tmp, STATUS_FILE)


def handle_signal(signum, frame):
    global STOP
    STOP = True


def main():
    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)
    settings, exits = parse_config()
    states = {}

    log('starting balanced WireGuard egress')
    for exit_info in exits:
        up = bring_up(exit_info)
        states[exit_info['slug']] = {
            'healthy': up,
            'reason': 'starting' if up else 'interface down',
            'failures': 0,
            'recoveries': 0,
        }
        ensure_host_routes(exit_info)

    ensure_base_rules(settings, exits, read_pins())
    last_route_key = None
    last_config_sig = config_signature(exits)

    while not STOP:
        # Горячее перечитывание: новый/удалённый conf в exits.d или правка
        # pins.ini перевешивает правила без рестарта сервиса.
        try:
            settings, exits = parse_config()
        except Exception as exc:
            log(f'ERROR: config reload failed, keeping previous: {exc}')
            time.sleep(settings['check_interval'])
            continue
        sig = config_signature(exits)
        if sig != last_config_sig:
            current_slugs = {e['slug'] for e in exits}
            removed = [s for s in states if s not in current_slugs]
            for slug in removed:
                log(f'exit removed: {slug}, tearing down')
                # wg-quick down требует конфиг, который уже удалён — для
                # WireGuard-интерфейса достаточно удалить сам линк.
                result = run(['wg-quick', 'down', slug], timeout=30)
                if result is not None and result.returncode != 0:
                    run(['ip', 'link', 'delete', 'dev', slug], timeout=15)
                del states[slug]
            for exit_info in exits:
                states.setdefault(exit_info['slug'], {
                    'healthy': False, 'reason': 'new', 'failures': 0, 'recoveries': 0,
                })
                bring_up(exit_info)
                ensure_host_routes(exit_info)
            ensure_base_rules(settings, exits, read_pins())
            last_config_sig = sig
            last_route_key = None
            log(f'configuration re-applied: exits={",".join(sorted(current_slugs))}')

        for exit_info in exits:
            up = bring_up(exit_info)
            if up:
                ensure_host_routes(exit_info)
            state = states[exit_info['slug']]
            if not up:
                ok, reason = False, 'interface down'
            else:
                ok, reason = check_exit(exit_info)

            state['reason'] = reason
            ensure_client_map_route(settings)
            if ok:
                state['failures'] = 0
                if not state['healthy']:
                    state['recoveries'] += 1
                    if state['recoveries'] >= settings['recovery_threshold']:
                        state['healthy'] = True
                        log(f"healthy={exit_info['slug']} after recoveries={state['recoveries']} host={exit_info['host']}")
                else:
                    state['recoveries'] = 0
            else:
                state['recoveries'] = 0
                if state['healthy']:
                    state['failures'] += 1
                    if state['failures'] >= settings['failure_threshold']:
                        state['healthy'] = False
                        log(f"unhealthy={exit_info['slug']} reason={reason} failures={state['failures']}/{settings['failure_threshold']}")
                    elif state['failures'] == 1:
                        log(f"degraded={exit_info['slug']} reason={reason} failures=1/{settings['failure_threshold']}")
                else:
                    state['failures'] += 1

        active_interfaces = [exit_info['slug'] for exit_info in exits if states[exit_info['slug']]['healthy']]
        route_key = tuple(active_interfaces)
        if route_key != last_route_key:
            update_routes(exits, active_interfaces)
            if active_interfaces:
                log('route targets updated: ' + ','.join(active_interfaces))
            else:
                log('route targets blackholed: no healthy exits')
            last_route_key = route_key

        route_mode = 'none' if not active_interfaces else ('single' if len(active_interfaces) == 1 else 'balanced')
        write_status(settings, exits, states, active_interfaces, route_mode)
        time.sleep(settings['check_interval'])

    log('stopped')


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        log(f'ERROR: {exc}')
        sys.exit(1)
