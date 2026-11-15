#!/bin/sh
# Start the three intentionally weak services in one container:
#   nginx (weak TLS on 8443, strong reference TLS on 9443), sshd (22), admin API (8080)
set -e

CERT_DIR=/etc/nginx/certs
mkdir -p "$CERT_DIR" /run/nginx /var/log/nginx /evidence

if [ ! -f "$CERT_DIR/lab.key" ] || [ ! -f "$CERT_DIR/lab.crt" ]; then
    echo "[entrypoint] generating self-signed lab certificate"
    openssl req -x509 -newkey rsa:2048 -sha256 -days 3650 -nodes \
        -keyout "$CERT_DIR/lab.key" -out "$CERT_DIR/lab.crt" \
        -subj "/C=US/ST=Lab/L=Local/O=VPCSentry/OU=WeakTarget/CN=vpcsentry-lab.local" \
        >/dev/null 2>&1
fi

ssh-keygen -A >/dev/null 2>&1 || true
/usr/sbin/sshd -e
echo "[entrypoint] sshd listening on 22 (published as 2222)"

nginx
echo "[entrypoint] nginx listening on 8443 (weak TLS) and 9443 (strong TLS)"

exec python3 -u /opt/admin/app.py
