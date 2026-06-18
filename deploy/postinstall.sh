#!/bin/sh
set -e

# Create the dedicated unprivileged system user the hardened unit runs as
# (EBS-85 / SA-014). No login shell, no home beyond its data dir.
if ! getent group eightly-backup >/dev/null 2>&1; then
    groupadd --system eightly-backup
fi
if ! getent passwd eightly-backup >/dev/null 2>&1; then
    useradd --system --gid eightly-backup \
        --home-dir /var/lib/eightly-backup --no-create-home \
        --shell /usr/sbin/nologin eightly-backup
fi

# The data and config dirs must be writable by the service user.
chown -R eightly-backup:eightly-backup /var/lib/eightly-backup /etc/eightly-backup 2>/dev/null || true
chmod 0750 /var/lib/eightly-backup /etc/eightly-backup 2>/dev/null || true

systemctl daemon-reload 2>/dev/null || true
systemctl enable eightly-backup.service 2>/dev/null || true
systemctl restart eightly-backup.service 2>/dev/null || true
echo "Eight.ly Backup Server installed. Web UI on http://<this-host>:8007"
