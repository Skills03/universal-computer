#!/bin/sh
# Deploy the c9 site to a VM running nginx.
# Usage: ./deploy.sh root@<VM-IP>
set -e

TARGET="${1:?usage: ./deploy.sh root@<vm-ip>}"
REMOTE_DIR="/var/www/universal-computer"

echo "uploading to $TARGET ..."
scp -r index.html style.css app.js "$TARGET:$REMOTE_DIR/"
ssh "$TARGET" "nginx -t && systemctl reload nginx && echo deployed"
