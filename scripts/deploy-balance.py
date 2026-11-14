#!/usr/bin/env python3
"""Deploy wg-balance/balance.py to vpn host and restart wg-balance.

    SSH_PASSWORD='<пароль>' python3 deploy-balance.py [host]
"""
import os
import sys

import paramiko

HOST = sys.argv[1] if len(sys.argv) > 1 else os.environ.get('DEPLOY_HOST', 'vpn-main.example.com')
LOCAL = os.path.join(os.path.dirname(__file__), '..', 'wg-balance', 'balance.py')
REMOTE = '/usr/local/lib/wg-balance/balance.py'

cli = paramiko.SSHClient()
cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
cli.connect(HOST, username='root', password=os.environ['SSH_PASSWORD'],
            timeout=15, banner_timeout=15, auth_timeout=15)

sftp = cli.open_sftp()
sftp.put(LOCAL, REMOTE + '.new')
sftp.close()

for cmd in (
    f'cp {REMOTE} {REMOTE}.bak',
    f'mv {REMOTE}.new {REMOTE}',
    'chmod 755 ' + REMOTE,
    'systemctl restart wg-balance',
    'sleep 1; systemctl is-active wg-balance',
):
    stdin, stdout, stderr = cli.exec_command(cmd, timeout=30)
    out = stdout.read().decode(errors='replace')
    err = stderr.read().decode(errors='replace')
    print(f'$ {cmd}\n{out}{err}'.rstrip())
    code = stdout.channel.recv_exit_status()
    if code != 0:
        print(f'EXIT {code}')
        sys.exit(code)

cli.close()
print('DEPLOY_OK')
