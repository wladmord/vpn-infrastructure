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

CONFIG = Path('/etc/wg-balance/exits.ini')
STATE_DIR = Path('/run/wg-balance')
STATUS_FILE = STATE_DIR / 'status.json'
STOP = False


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
    for section in parser.sections():
        if not section.startswith('exit:'):
            continue
        slug = section.split(':', 1)[1].strip()
        index = len(exits)
        exits.append({
            'slug': slug,
            'label': parser.get(section, 'label', fallback=slug),
            'host': parser.get(section, 'host', fallback=''),
            'config': Path(parser.get(section, 'config')),
            'mark': 0x2 + index,
            'table_v4': settings['table_v4_base'] + index,
            'table_v6': settings['table_v6_base'] + index,
            'check_table_v4': parser.getint(section, 'check_table_v4', fallback=210 + index),
            'check_table_v6': parser.getint(section, 'check_table_v6', fallback=210 + index),
        })
    if len(exits) != 2:
        raise ValueError('This balancer expects exactly two [exit:...] sections')
    return settings, exits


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
    prefs = list(range(90, 100)) + [190 + i for i in range(len(exits))]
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


def ensure_balance_chain(command, chain, subnet, first_mark, second_mark):
    run([command, '-t', 'mangle', '-N', chain], timeout=5)
    run([command, '-t', 'mangle', '-F', chain], timeout=5)
    rules = [
        ['-A', chain, '-m', 'statistic', '--mode', 'random', '--probability', '0.5', '-j', 'MARK', '--set-xmark', f'0x{first_mark:x}/0xffffffff'],
        ['-A', chain, '-m', 'mark', '--mark', str(first_mark), '-j', 'CONNMARK', '--save-mark'],
        ['-A', chain, '-m', 'mark', '--mark', str(first_mark), '-j', 'RETURN'],
        ['-A', chain, '-j', 'MARK', '--set-xmark', f'0x{second_mark:x}/0xffffffff'],
        ['-A', chain, '-j', 'CONNMARK', '--save-mark'],
    ]
    for args in rules:
        result = run([command, '-t', 'mangle'] + args, timeout=5)
        if result.returncode != 0:
            log(f'WARN: cannot fill balance chain {chain}: {result.stderr.strip()}')
    jump = ['PREROUTING', '-s', subnet, '-m', 'conntrack', '--ctstate', 'NEW', '-j', chain]
    delete_mangle_rule(command, jump)
    iptables_insert(command, 2, jump[1:])


def ensure_marking(settings, exits):
    ensure_service_marking()
    ensure_balance_chain('iptables', 'WG-BALANCE-V4', settings['client_subnet_v4'], exits[0]['mark'], exits[1]['mark'])
    ensure_balance_chain('ip6tables', 'WG-BALANCE-V6', settings['client_subnet_v6'], exits[0]['mark'], exits[1]['mark'])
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


def ensure_base_rules(settings, exits):
    clear_managed_rules(exits)
    gateway_v4 = str(settings['gateway_v4'])
    gateway_v6 = str(settings['gateway_v6'])
    ensure_rule('inet', 89, ['from', gateway_v4, 'lookup', 'main'], ['from', gateway_v4, 'lookup', 'main'])
    ensure_rule('inet6', 89, ['from', gateway_v6, 'lookup', 'main'], ['from', gateway_v6, 'lookup', 'main'])
    for index, exit_info in enumerate(exits):
        pref = 90 + index
        mark = f'0x{exit_info["mark"]:x}'
        ensure_rule('inet', pref, ['fwmark', mark, 'lookup', str(exit_info['table_v4'])], ['fwmark', mark, 'lookup', str(exit_info['table_v4'])])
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
            ensure_rule('inet6', pref, ['from', address, 'lookup', str(exit_info['check_table_v6'])], ['from', address, 'lookup', str(exit_info['check_table_v6'])])
    ensure_marking(settings, exits
)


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
    result = run(['ip', 'route', 'replace', 'default', 'dev', exit_info['slug'], 'table', str(exit_info['check_table_v4'])], timeout=5)
    if result.returncode != 0:
        log(f"WARN: cannot set IPv4 check route for {exit_info['slug']}: {result.stderr.strip()}")
    result = run(['ip', '-6', 'route', 'replace', 'default', 'dev', exit_info['slug'], 'table', str(exit_info['check_table_v6'])], timeout=5)
    if result.returncode != 0:
        log(f"WARN: cannot set IPv6 check route for {exit_info['slug']}: {result.stderr.strip()}")


def set_route(family, table, interface):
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
    result = run(base + ['replace', 'default', 'dev', interface, 'table', str(table)], timeout=10)
    if result.returncode != 0:
        log(f'ERROR: cannot set route table={table} dev={interface}: {result.stderr.strip()}')


def update_routes(exits, active_interfaces):
    if not active_interfaces:
        targets = [None] * len(exits)
    elif len(active_interfaces) == 1:
        targets = [active_interfaces[0]] * len(exits)
    else:
        targets = [exit_info['slug'] for exit_info in exits]

    for exit_info, target in zip(exits, targets):
        set_route('inet', exit_info['table_v4'], target)
        set_route('inet6', exit_info['table_v6'], target)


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
    result = run([
        'curl', '-4', '--interface', exit_info['slug'],
        '--connect-timeout', '3', '--max-time', '8',
        '-fsS', 'https://api.ipify.org'
    ], timeout=12)
    got = result.stdout.strip()
    if result.returncode != 0 or not got:
        return False, 'HTTPS check failed'
    if got not in expected:
        return False, f'unexpected egress {got}'
    return True, 'ok'


def write_status(settings, exits, states, active_interfaces, route_mode):
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    payload = {
        'timestamp': int(time.time()),
        'route_mode': route_mode,
        'route': active_interfaces,
        'balancing': 'connection-mark 50/50',
        'client_subnet_v4': settings['client_subnet_v4'],
        'client_subnet_v6': settings['client_subnet_v6'],
        'exits': [],
    }
    for exit_info in exits:
        state = states[exit_info['slug']]
        payload['exits'].append({
            'slug': exit_info['slug'],
            'label': exit_info['label'],
            'host': exit_info['host'],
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

    ensure_base_rules(settings, exits)
    last_route_key = None

    while not STOP:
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
