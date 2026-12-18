#!/usr/bin/env bash
set -euo pipefail
BACKUP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

systemctl stop wg-balance.service 2>/dev/null || true
systemctl disable wg-balance.service 2>/dev/null || true
wg-quick down onedash 2>/dev/null || true
wg-quick down wg0 2>/dev/null || true

cp -a "$BACKUP_DIR/files/etc/wireguard/wg0.conf" /etc/wireguard/wg0.conf
cp -a "$BACKUP_DIR/files/etc/wireguard/pool/onedash.conf" /etc/wireguard/pool/onedash.conf
cp -a "$BACKUP_DIR/files/etc/profiles.tsv" /etc/wg-panel/profiles.tsv
cp -a "$BACKUP_DIR/files/etc/systemd/system/wg-failover.service" /etc/systemd/system/wg-failover.service
cp -a "$BACKUP_DIR/files/usr/local/sbin/wg-failover" /usr/local/sbin/wg-failover

systemctl daemon-reload
wg-quick up /etc/wireguard/wg0.conf
systemctl enable --now wg-failover.service
systemctl restart wg-failover.service
