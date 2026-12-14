#!/bin/bash
# net-guard: сторож дефолтного маршрута главного VPN-сервера.
# Лечит молчаливую потерю IPv4-конфигурации eth0, которая случается после
# автообновлений с перезапуском systemd-networkd (needrestart/daemon-reexec).
GW=203.0.113.1
IP=203.0.113.10
STATE=/run/net-guard.failed
LOG=/var/log/net-guard.log

log(){ echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" >> "$LOG"; }

tg(){
    local text="$1" env=/etc/vpn-telegram-bot/secrets.env token chat
    [ -f "$env" ] || return 0
    token=$(grep -m1 '^TELEGRAM_BOT_TOKEN=' "$env" | cut -d= -f2- | tr -d '"'"'"' ')
    chat=$(grep -m1 '^TELEGRAM_CHAT_ID=' "$env" | cut -d= -f2- | tr -d '"'"'"' ')
    [ -n "$token" ] && [ -n "$chat" ] || return 0
    timeout 20 curl -s -o /dev/null \
        --data-urlencode "chat_id=$chat" --data-urlencode "text=$text" \
        "https://api.telegram.org/bot${token}/sendMessage" 2>/dev/null
}

ok=1
ip route show default 2>/dev/null | grep -q "via $GW dev eth0" || ok=0
[ "$ok" = 1 ] && { ip -4 addr show eth0 2>/dev/null | grep -q "$IP" || ok=0; }
[ "$ok" = 1 ] && { ping -c1 -W2 "$GW" >/dev/null 2>&1 || ok=0; }

if [ "$ok" = 1 ]; then
    if [ -f "$STATE" ]; then
        rm -f "$STATE"
        log "сеть восстановилась"
        tg "✅ net-guard: сеть главного сервера восстановлена"
    fi
    exit 0
fi

log "СБОЙ: default route/eth0/ping $GW недоступны. Восстанавливаю..."
systemctl restart systemd-networkd >>"$LOG" 2>&1
sleep 6
if ! ip route show default 2>/dev/null | grep -q "via $GW"; then
    log "default route всё ещё отсутствует, netplan apply..."
    netplan apply >>"$LOG" 2>&1
    sleep 6
fi
systemctl restart wg-balance >>"$LOG" 2>&1
sleep 2
if ip route show default 2>/dev/null | grep -q "via $GW"; then
    log "восстановление выполнено"
else
    log "ВНИМАНИЕ: default route НЕ восстановлен, нужен ручной разбор"
fi
if [ ! -f "$STATE" ]; then
    touch "$STATE"
    tg "⚠️ net-guard: на главном сервере пропала сеть (default route eth0). Выполнен автоматический рестарт networkd/wg-balance. Проверь подключение клиентов."
else
    log "сеть всё ещё недоступна после восстановления"
fi
exit 0
