#!/bin/bash
# vpn-sync-endpoints: следит, чтобы endpoint туннелей совпадал с DNS.
# Если провайдер сменил IP выходного сервера, а duckdns-cron на нём уже
# обновил запись — подтягиваем endpoint туннеля без ручного вмешательства.
PATH=/usr/sbin:/usr/bin:/sbin:/bin

for conf in /etc/wireguard/wg0.conf /etc/wireguard/pool/*.conf /etc/wg-balance/exits.d/*.conf; do
    [ -f "$conf" ] || continue
    ifname=$(basename "$conf" .conf)
    # интерфейс должен существовать (поднят балансировщиком)
    wg show "$ifname" >/dev/null 2>&1 || continue
    cur=$(wg show "$ifname" endpoints 2>/dev/null | awk 'NR==1{print $2}')
    [ -z "$cur" ] && continue
    cur_ip=${cur%:*}; cur_port=${cur##*:}
    domain=$(grep -m1 '^Endpoint' "$conf" | sed -E 's/^Endpoint *= *([^:]+):.*/\1/')
    # если endpoint задан IP-адресом — не трогаем
    case "$domain" in
        *[!0-9.]*) ;;
        *) continue ;;
    esac
    new_ip=$(getent hosts "$domain" 2>/dev/null | awk '{print $1; exit}')
    [ -z "$new_ip" ] && continue
    if [ "$new_ip" != "$cur_ip" ]; then
        peer=$(wg show "$ifname" peers 2>/dev/null | head -1)
        [ -z "$peer" ] && continue
        if wg set "$ifname" peer "$peer" endpoint "${new_ip}:${cur_port}" 2>/dev/null; then
            logger -t vpn-sync-endpoints "$ifname: endpoint ${cur_ip} -> ${new_ip} (${domain})"
        fi
    fi
done
exit 0
