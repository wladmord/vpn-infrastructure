#!/bin/bash
# Ежедневный бэкап ГЛАВНОГО VPN-сервера на домашний сервер.
# Запуск: cron 01:00 (обычно заканчивает до 02:00).
# Структура: /data/Backup_vpn_server/<домен>/<YYYY-MM-DD>/... + ссылка latest
# Храним 30 последних снапшотов. Пароли — в backup.conf (права 600).
# Выходы НЕ бэкапятся: они пересоздаются ботом за минуты.

set -u
BASE=/data/Backup_vpn_server
CONF=$BASE/backup.conf
RETENTION_DAYS=30
SSH_OPTS="-o StrictHostKeyChecking=accept-new -o ConnectTimeout=15"

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"; }

[ -f "$CONF" ] || { log "ERROR: нет $CONF"; exit 1; }
# shellcheck disable=SC1090
source "$CONF"

DATE=$(date +%Y-%m-%d)

backup_host() {
    local name=$1 host=$2 pass=$3 paths=$4
    local snapdir=$BASE/$name/$DATE
    local current=$BASE/$name/latest
    mkdir -p "$snapdir"

    log "=== СТАРТ $name ($host) ==="
    local ok=0
    for path in $paths; do
        local dest="$snapdir$(dirname $path)"
        mkdir -p "$dest"
        SSHPASS="$pass" rsync -az --delete --ignore-missing-args --timeout=60 \
            -e "sshpass -e ssh $SSH_OPTS" \
            "root@$host:$path" "$dest/" \
            && { log "OK   $name:$path"; ok=$((ok+1)); } \
            || log "FAIL $name:$path"
    done

    if [ "$ok" -gt 0 ]; then
        rm -f "$current"
        ln -s "$snapdir" "$current"
    else
        log "WARN $name: ни одного успешного пути, latest не трогаем"
        rm -rf "$snapdir"
    fi
    find "$BASE/$name" -maxdepth 1 -type d -name '20*' -mtime +$RETENTION_DAYS -exec rm -rf {} + 2>/dev/null
    log "=== ГОТОВО $name ==="
}

# бэкапится только главный сервер
backup_host vpn0.example.com vpn0.example.com "$PASS_ONEDASH" "$PATHS_MAIN"

log "БЭКАП ЗАВЕРШЕН"
