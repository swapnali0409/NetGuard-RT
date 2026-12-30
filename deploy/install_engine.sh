#!/usr/bin/env bash

set -euo pipefail

if [[ "$EUID" -eq 0 ]]; then
    echo "Run this installer as your normal user."
    exit 1
fi

ROOT=$(cd "$(dirname "$0")/.." && pwd)

READER_GROUP=$(id -gn)

if ! command -v logrotate > /dev/null; then
    echo "Install logrotate before continuing."
    exit 1
fi

state=$(systemctl show -p ActiveState     --value netguard.service 2>/dev/null || true)

case "$state" in
    active|activating|deactivating|reloading)
        echo "Stop netguard.service before installation."
        exit 1
        ;;
esac

make -C "$ROOT/linux_engine"

sudo -v

if ! getent passwd netguard > /dev/null; then
    sudo useradd \
        --system \
        --user-group \
        --no-create-home \
        --home-dir /nonexistent \
        --shell /usr/sbin/nologin \
        netguard
fi

sudo install -d -o root -g root -m 0755 \
    /usr/local/libexec/netguard \
    /etc/netguard

sudo install -d -o netguard -g "$READER_GROUP" \
    -m 2750 /var/lib/netguard

sudo install -o root -g root -m 0755 \
    "$ROOT/linux_engine/build/netguard" \
    /usr/local/libexec/netguard/netguard

if ! sudo test -e /etc/netguard/netguard.env; then
    sudo install -o root -g root -m 0644 \
        "$ROOT/deploy/netguard.env" \
        /etc/netguard/netguard.env
fi

for name in security_alerts.log prevention_events.log; do
    if ! sudo test -e "/var/lib/netguard/$name"; then
        sudo install -o netguard -g "$READER_GROUP" \
            -m 0640 /dev/null "/var/lib/netguard/$name"
    fi
done

sudo install -o root -g root -m 0644     "$ROOT/deploy/netguard.service"     /etc/systemd/system/netguard.service

temp_config=$(mktemp)

trap 'rm -f -- "$temp_config"' EXIT

sed "s/@READER_GROUP@/$READER_GROUP/g"     "$ROOT/deploy/netguard.logrotate" > "$temp_config"

sudo install -o root -g root -m 0644     "$temp_config" /etc/logrotate.d/netguard

sudo systemctl daemon-reload

echo "===== INSTALLATION COMPLETED ====="

getent passwd netguard

ls -ld /var/lib/netguard

ls -l /usr/local/libexec/netguard/netguard

ls -l /etc/netguard/netguard.env

ls -l /var/lib/netguard/
