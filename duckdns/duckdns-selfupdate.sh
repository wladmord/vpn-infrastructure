#!/bin/bash
# duckdns-selfupdate: выходной сервер сам обновляет свою duckdns-запись.
# DOMAIN ставится при установке (см. /etc/cron.d/duckdns).
PATH=/usr/sbin:/usr/bin:/sbin:/bin
. /etc/duckdns/secrets.env
[ -n "$DOMAIN" ] || exit 1
res=$(curl -s -m 15 "https://www.duckdns.org/update?domains=${DOMAIN}&token=${DUCKDNS_TOKEN}&ip=")
echo "$(date -Is) ${DOMAIN} -> ${res}" >> /var/log/duckdns.log
