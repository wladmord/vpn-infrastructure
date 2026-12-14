#!/bin/bash
# Обновление пакетов по расписанию + принудительная перезагрузка.
# Расписание: systemd-таймер vpn-apt-upgrade.timer (04:00 Europe/Moscow = 01:00 UTC).
set -u
export DEBIAN_FRONTEND=noninteractive
LOG=/var/log/vpn-apt-upgrade.log

echo "===== $(date -Is) начало обновления =====" >> "$LOG"
apt-get update >> "$LOG" 2>&1
apt-get -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" upgrade >> "$LOG" 2>&1
RC=$?
apt-get -y autoremove >> "$LOG" 2>&1 || true
apt-get autoclean >> "$LOG" 2>&1 || true
echo "===== $(date -Is) apt upgrade rc=$RC, перезагрузка =====" >> "$LOG"

# Сброс кэшей/журнала на диск, затем принудительная перезагрузка
sync
sleep 5
systemctl reboot
