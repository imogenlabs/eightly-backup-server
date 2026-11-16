#!/bin/sh
# Eight.ly Backup Server installer (Debian/Ubuntu).
# Usage: curl -fsSL https://raw.githubusercontent.com/imogenlabs/eightly-backup-server/main/install.sh | sh
set -e
REPO="imogenlabs/eightly-backup-server"
echo "Resolving latest Eight.ly Backup Server release..."
DEB_URL=$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
  | grep -oE "https://[^\"]+_amd64\.deb" | head -1)
if [ -z "$DEB_URL" ]; then
  echo "No .deb asset found in the latest release. For a private repo you may need a token,"
  echo "or use Docker:  docker run -d --restart unless-stopped -p 8007:8007 ghcr.io/${REPO}:latest"
  exit 1
fi
TMP=$(mktemp -d)
echo "Downloading ${DEB_URL}"
curl -fsSL "$DEB_URL" -o "${TMP}/eightly-backup.deb"
echo "Installing (sudo)..."
sudo apt-get install -y "${TMP}/eightly-backup.deb" 2>/dev/null || sudo dpkg -i "${TMP}/eightly-backup.deb"
rm -rf "$TMP"
echo "Done. Eight.ly Backup Server is starting on http://localhost:8007"
