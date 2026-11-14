#!/usr/bin/env python3
"""One-shot SSH runner.

Пароль берётся из окружения (не хранится в репозитории):

    SSH_PASSWORD='<пароль>' python3 ssh.py <host> '<command>' [timeout]
"""
import os
import sys

import paramiko

host = sys.argv[1]
cmd = sys.argv[2]
timeout = int(sys.argv[3]) if len(sys.argv) > 3 else 30
password = os.environ['SSH_PASSWORD']

cli = paramiko.SSHClient()
cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
cli.connect(host, username='root', password=password,
            timeout=15, banner_timeout=15, auth_timeout=15)
stdin, stdout, stderr = cli.exec_command(cmd, timeout=timeout)
out = stdout.read().decode(errors='replace')
err = stderr.read().decode(errors='replace')
sys.stdout.write(out)
sys.stderr.write(err)
code = stdout.channel.recv_exit_status()
cli.close()
