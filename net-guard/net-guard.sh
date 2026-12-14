#!/bin/bash
# net-guard: сторож дефолтного маршрута главного VPN-сервера.
# Лечит молчаливую потерю IPv4-конфигурации eth0, которая случается после
# автообновлений с перезапуском systemd-networkd (needrestart/daemon-reexec).
#
# Важно: одиночная потеря ICMP до шлюза — норма (у хостера шлюз
# периодически проглатывает пакеты). Пинг считается упавшим только если
# потеряны ВСЕ 3 попытки подряд. Если маршрут и адрес на месте, а шлюз
# молчит — сеть НЕ трогаем, только наблюдаем (до 5 проверок подряд).
GW=95.181.212.1
IP=95.181.213.69
STATE=/run/net-guard.failed
SOFT=/run/net-guard.softfail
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

route_ok=0; addr_ok=0; ping_ok=0
ip route show default 2>/dev/null | grep -q "via $GW dev eth0" && route_ok=1
ip -4 addr show eth0 2>/dev/null | grep -q "$IP" && addr_ok=1
ping -c3 -i 0.4 -W2 "$GW" >/dev/null 2>&1 && ping_ok=1

if [ "$route_ok" = 1 ] && [ "$addr_ok" = 1 ]; then
    if [ "$ping_ok" = 1 ]; then
        # Полное здоровье.
        if [ -f "$STATE" ]; then
            rm -f "$STATE"
            log "сеть восстановилась"
            tg "✅ net-guard: сеть главного сервера восстановлена"
        fi
        rm -f "$SOFT"
        exit 0
    fi
    # Маршрут и адрес на месте, шлюз не отвечает: НЕ лечим, только считаем.
    n=$(( $(cat "$SOFT" 2>/dev/null || echo 0) + 1 ))
    echo "$n" > "$SOFT"
    log "шлюз $GW не отвечает ($n проверок подряд); route/addr в порядке, лечение не запускаю"
    [ "$n" -lt 5 ] && exit 0
    log "шлюз молчит $n проверок подряд (~2,5 мин) — запускаю полное восстановление"
fi
rm -f "$SOFT"

log "СБОЙ: route=$route_ok addr=$addr_ok ping=$ping_ok. Восстанавливаю..."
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
