#!/bin/sh
set -e
systemctl daemon-reload 2>/dev/null || true
systemctl enable eightly-backup.service 2>/dev/null || true
systemctl restart eightly-backup.service 2>/dev/null || true
echo "Eight.ly Backup Server installed. Web UI on http://<this-host>:8007"
