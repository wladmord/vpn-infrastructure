#!/bin/bash
# Восстановление конфигурации VPN-сервера из бэкапа на домашнем сервере.
# Использование: vpn-restore.sh <домен> [YYYY-MM-DD|latest]
# Домены: test0.duckdns.org (главный), test1/test2 (выходы).
# Запускать через systemd-run: скрипт в конце перезапускает ботов,
# и должен пережить их остановку. Отчёт пишет в /run/vpn-restore-last-report.txt.
set -u

DOMAIN=${1:-}
DATE=${2:-latest}
[ -z "$DOMAIN" ] && { echo "ERROR: не указан сервер"; exit 2; }

BASE=/data/Backup_vpn_server
HOME_HOST=XX.XX.XX.XX
HOME_PORT=222
HOME_USER=wlad
SECRETS=/etc/vpn-restore/secrets.env
STAGE=/var/tmp/vpn-restore/stage
REPORT=/run/vpn-restore-last-report.txt
RUNLOG=/run/vpn-restore-run.log
LOG_PREFIX="[vpn-restore]"

exec > >(tee "$RUNLOG") 2>&1

log() { echo "$LOG_PREFIX $*"; }

# --- секреты
[ -f "$SECRETS" ] || { log "ERROR: нет $SECRETS"; exit 2; }
# shellcheck disable=SC1090
source "$SECRETS"

# --- параметры целей
case "$DOMAIN" in
  test0.duckdns.org)
    TARGET_KIND=local
    TARGET_HOST=localhost
    TARGET_LABEL="главный сервер"
    PATHS="/etc/wireguard /etc/wg-balance /etc/wg-panel /etc/vpn-vk-bot /etc/vpn-vk-monitor /etc/vpn-telegram-bot /etc/vpn-telegram-monitor /var/lib/vpn-vk-monitor /var/lib/vpn-telegram-monitor /etc/systemd/system /etc/letsencrypt /etc/docker /etc/vpn-restore /etc/duckdns /etc/vpn-traffic /etc/cron.d /etc/sysctl.d /usr/local/lib/wg-balance /usr/local/lib/vpn-traffic /usr/local/lib/vpn-telegram-bot /usr/local/lib/vpn-vk-bot /usr/local/sbin"
    ;;
  test1.duckdns.org)
    TARGET_KIND=remote
    TARGET_HOST=203.0.113.11
    TARGET_LABEL="vpn1 (Aeza 2)"
    TARGET_PASS="$PASS_TEST1"
    PATHS="/etc/docker /etc/systemd/system /etc/netplan /opt/amnezia"
    ;;
  test2.duckdns.org)
    TARGET_KIND=remote
    TARGET_HOST=203.0.113.12
    TARGET_LABEL="vpn2 (onedash)"
    TARGET_PASS="$PASS_TEST2"
    PATHS="/etc/docker /etc/systemd/system /etc/netplan /opt/amnezia"
    ;;
  *) log "ERROR: неизвестный сервер: $DOMAIN"; exit 2 ;;
esac

if [ "$TARGET_KIND" = remote ] && [ -z "${TARGET_PASS:-}" ]; then
  log "ERROR: нет пароля цели в $SECRETS"
  exit 2
fi

SSH_HOME_OPTS="-p $HOME_PORT -o StrictHostKeyChecking=accept-new -o ConnectTimeout=20"
SSH_TARGET_OPTS="-o StrictHostKeyChecking=accept-new -o ConnectTimeout=20"

# --- проверка наличия снапшота на домашнем сервере
SNAP=$BASE/$DOMAIN/$DATE
log "Проверяю снапшот $SNAP на домашнем сервере..."
if ! SSHPASS="$HOME_SSH_PASSWORD" sshpass -e ssh $SSH_HOME_OPTS $HOME_USER@$HOME_HOST \
     "test -d $SNAP" 2>/dev/null; then
  log "ERROR: снапшот не найден. Доступные даты:"
  SSHPASS="$HOME_SSH_PASSWORD" sshpass -e ssh $SSH_HOME_OPTS $HOME_USER@$HOME_HOST \
    "ls -1 $BASE/$DOMAIN/ | grep -v latest" 2>/dev/null
  exit 2
fi

# --- забираем снапшот
log "Забираю снапшот ($DOMAIN / $DATE)..."
rm -rf "$STAGE"
mkdir -p "$STAGE"
SSHPASS="$HOME_SSH_PASSWORD" rsync -az --timeout=120 \
  -e "sshpass -e ssh $SSH_HOME_OPTS" \
  "$HOME_USER@$HOME_HOST:$SNAP/" "$STAGE/" || { log "ERROR: не смог забрать снапшот"; exit 1; }

# --- safety-copy текущего состояния цели
SAFE_TAG=$(date +%Y%m%d-%H%M%S)
SAFE=/root/restore-backup-$SAFE_TAG
log "Safety-copy текущего состояния -> $SAFE"
if [ "$TARGET_KIND" = local ]; then
  mkdir -p "$SAFE"
  for p in $PATHS; do
    [ -e "$p" ] && rsync -a "$p" "$SAFE$(dirname $p)/" 2>/dev/null
  done
else
  SSHPASS="$TARGET_PASS" sshpass -e ssh $SSH_TARGET_OPTS root@$TARGET_HOST \
    "mkdir -p $SAFE; for p in $PATHS; do [ -e \$p ] && cp -a \$p \$SAFE\$(dirname $p)/ 2>/dev/null; done"
fi

# --- применение
log "Применяю восстановление на $TARGET_LABEL..."
FAIL=0
for p in $PATHS; do
  rel=${p#/}
  [ -d "$STAGE/$rel" ] || continue
  if [ "$TARGET_KIND" = local ]; then
    mkdir -p "$p"
    rsync -a --delete "$STAGE/$rel/" "$p/" && log "OK   $p" || { log "FAIL $p"; FAIL=1; }
  else
    SSHPASS="$TARGET_PASS" rsync -az --delete --timeout=120 \
      -e "sshpass -e ssh $SSH_TARGET_OPTS" \
      "$STAGE/$rel/" "root@$TARGET_HOST:$p/" && log "OK   $p" || { log "FAIL $p"; FAIL=1; }
  fi
done

# --- отчёт ПЕРЕД перезапуском сервисов (боты читают файл при старте)
if [ $FAIL -eq 0 ]; then
  STATUS_LINE="✅ ВОССТАНОВЛЕНИЕ ЗАВЕРШЕНО: $DOMAIN ($TARGET_LABEL)"
else
  STATUS_LINE="❌ ВОССТАНОВЛЕНИЕ ЗАВЕРШЕНО С ОШИБКАМИ: $DOMAIN ($TARGET_LABEL)"
fi
{
  echo "$STATUS_LINE"
  echo "Откат при необходимости: safety-copy в $SAFE на цели."
  echo "--- журнал (конец) ---"
  tail -n 20 "$RUNLOG"
} > "$REPORT"
chmod 644 "$REPORT"

# --- перезапуск сервисов (БОТЫ СТРОГО ПОСЛЕДНИМИ — они перезапускаются сами)
log "Перезапускаю сервисы..."
if [ "$TARGET_KIND" = local ]; then
  systemctl daemon-reload
  for s in wg-balance nginx vpn-telegram-monitor vpn-vk-monitor vpn-telegram-bot vpn-vk-bot; do
    systemctl restart "$s" 2>/dev/null && log "restart $s: OK" || true
  done
  log "WireGuard-интерфейсы НЕ трогал: новые конфиги подхватятся при перезагрузке или вручную (wg syncconf)."
else
  SSHPASS="$TARGET_PASS" sshpass -e ssh $SSH_TARGET_OPTS root@$TARGET_HOST '
    systemctl daemon-reload
    if [ -f /etc/docker/containers/wg-easy/docker-compose.yml ]; then
      (cd /etc/docker/containers/wg-easy && docker compose up -d 2>&1 | tail -1)
    fi
    docker restart $(docker ps -q) 2>/dev/null | wc -l | xargs echo "docker контейнеров перезапущено:"
  '
fi

rm -rf "$STAGE"
if [ $FAIL -eq 0 ]; then
  log "ГОТОВО. Отчёт: $REPORT"
  exit 0
else
  log "ГОТОВО С ОШИБКАМИ (см. FAIL выше). Отчёт: $REPORT"
  exit 1
fi
