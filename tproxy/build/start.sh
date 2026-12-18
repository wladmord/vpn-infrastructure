#!/bin/sh

if [ ! -f /data/secret ]; then
    echo "ERROR: /data/secret not found"
    tail -f /dev/null
    exit 1
fi

SECRET=$(cat /data/secret)
WORKERS=1
if [ -f /data/tproxy-meta ]; then
    _w=$(grep '^workers=' /data/tproxy-meta 2>/dev/null | head -1 | cut -d= -f2-)
    [ -n "$_w" ] && WORKERS="$_w"
fi

mkdir -p /data/caddy /data/site
export XDG_DATA_HOME=/data/caddy
export XDG_CONFIG_HOME=/data/caddy

stop_children() {
    kill $MPID $RPID $CPID 2>/dev/null
    wait
}
trap 'stop_children; exit 0' TERM INT

NAT_FLAG=""
NAT_VALUE=""
INTERNAL_IP=$(hostname -i 2>/dev/null | awk '{print $1}')
EXTERNAL_IP="${EXTERNAL_IP:-}"
if [ -z "$EXTERNAL_IP" ]; then
    EXTERNAL_IP=$(curl -s --max-time 5 https://api.ipify.org 2>/dev/null)
    [ -z "$EXTERNAL_IP" ] && EXTERNAL_IP=$(curl -s --max-time 5 https://ifconfig.me 2>/dev/null)
fi
echo "[*] NAT info: internal=$INTERNAL_IP external=$EXTERNAL_IP"
if [ -n "$INTERNAL_IP" ] && [ -n "$EXTERNAL_IP" ] && [ "$INTERNAL_IP" != "$EXTERNAL_IP" ]; then
    NAT_FLAG="--nat-info"
    NAT_VALUE="${INTERNAL_IP}:${EXTERNAL_IP}"
fi

mtproto-proxy \
    -u root \
    -p 8888 \
    -H 2398 \
    -S ${SECRET} \
    --aes-pwd /data/proxy-secret \
    -M ${WORKERS} \
    -C 60000 \
    --allow-skip-dh \
    ${NAT_FLAG:+${NAT_FLAG} ${NAT_VALUE}} \
    /data/proxy-multi.conf &
MPID=$!

tproxy-server -config /data/config.json &
RPID=$!

caddy run --config /data/Caddyfile --adapter caddyfile &
CPID=$!

wait $MPID $RPID $CPID
