#!/usr/bin/env python3
"""Deploy wg-telegram-bot (bot.py + vendor/) to vpn host and restart the service.

    SSH_PASSWORD='<пароль>' python3 deploy-bot.py [host]
"""
import io
import os
import sys
import tarfile

import paramiko

HOST = sys.argv[1] if len(sys.argv) > 1 else os.environ.get('DEPLOY_HOST', 'vpn-main.example.com')
BOT_DIR = os.path.join(os.path.dirname(__file__), '..', 'wg-telegram-bot')
REMOTE_DIR = '/usr/local/lib/vpn-telegram-bot'

cli = paramiko.SSHClient()
cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
cli.connect(HOST, username='root', password=os.environ['SSH_PASSWORD'],
            timeout=15, banner_timeout=15, auth_timeout=15)

buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode='w:gz') as tar:
    tar.add(os.path.join(BOT_DIR, 'bot.py'), arcname='bot.py')
    tar.add(os.path.join(BOT_DIR, 'vendor'), arcname='vendor')
buf.seek(0)

sftp = cli.open_sftp()
sftp.putfo(buf, '/tmp/bot-deploy.tar.gz')
sftp.close()

for cmd in (
    f'cp {REMOTE_DIR}/bot.py {REMOTE_DIR}/bot.py.bak',
    f'mkdir -p {REMOTE_DIR}/vendor',
    f'tar -xzf /tmp/bot-deploy.tar.gz -C {REMOTE_DIR}',
    f'chown -R root:root {REMOTE_DIR}',
    f'python3 -m py_compile {REMOTE_DIR}/bot.py && echo COMPILED_OK',
    f'cd {REMOTE_DIR} && python3 bot.py --selftest',
    'systemctl restart vpn-telegram-bot',
):
    stdin, stdout, stderr = cli.exec_command(cmd, timeout=120)
    out = stdout.read().decode(errors='replace')
    err = stderr.read().decode(errors='replace')
    print(f'$ {cmd}\n{out}{err}'.rstrip())
    code = stdout.channel.recv_exit_status()
    if code != 0:
        print(f'EXIT {code}')
        sys.exit(code)

cli.close()
print('DEPLOY_OK')
