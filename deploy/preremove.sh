#!/bin/sh
set -e
systemctl stop eightly-backup.service 2>/dev/null || true
systemctl disable eightly-backup.service 2>/dev/null || true
