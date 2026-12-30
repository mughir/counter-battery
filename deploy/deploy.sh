#!/usr/bin/env bash
# Counter Battery (Rust) — production deploy helper
#   log-db.your-bait-domain.example       bait (attacker-facing, behind nginx)
#   fire-control.your-bait-domain.example defender console (loopback + nginx, token-gated)
#
# Run as root on the server from /opt/counter-battery:  bash deploy/deploy.sh
set -euo pipefail

APP_DIR=/opt/counter-battery
SVC_USER=cbattery

echo "==> packages"
apt-get update -qq
apt-get install -y -qq build-essential curl nginx openssl

echo "==> service user + app dir"
id -u "$SVC_USER" &>/dev/null || useradd --system --home "$APP_DIR" --shell /usr/sbin/nologin "$SVC_USER"
mkdir -p "$APP_DIR" "$APP_DIR/data"

echo "==> Rust toolchain"
if [ ! -x "$HOME/.cargo/bin/cargo" ]; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
fi
export PATH="$HOME/.cargo/bin:$PATH"
rustc --version
cargo --version

echo "==> build release binary"
cd "$APP_DIR"
cargo build --release

echo "==> .env (console token)"
if [ ! -f "$APP_DIR/.env" ]; then
    TOKEN=$(openssl rand -hex 24)
    sed "s/^CB_CONSOLE_TOKEN=$/CB_CONSOLE_TOKEN=$TOKEN/" "$APP_DIR/.env.example" > "$APP_DIR/.env"
    echo "    generated CB_CONSOLE_TOKEN: $TOKEN   <-- store this in your password manager"
else
    echo "    .env already exists — keeping current token"
fi

chown "$SVC_USER":"$SVC_USER" "$APP_DIR" "$APP_DIR/.env"
chown -R "$SVC_USER":"$SVC_USER" "$APP_DIR/data"
chmod 600 "$APP_DIR/.env"

echo "==> systemd service"
cp "$APP_DIR/deploy/counterbattery.service" /etc/systemd/system/counterbattery.service
systemctl daemon-reload
systemctl enable --now counterbattery
systemctl status counterbattery --no-pager | head -8

echo "==> nginx vhosts"
if [ ! -f /etc/nginx/sites-available/counterbattery ]; then
    cp "$APP_DIR/deploy/nginx-counterbattery.conf" /etc/nginx/sites-available/counterbattery
    ln -sf /etc/nginx/sites-available/counterbattery /etc/nginx/sites-enabled/counterbattery
fi
nginx -t
systemctl reload nginx

cat <<'EOF'

==> Verify
  curl -sS -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8081/               # 200
  curl -sS -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8081/fire-control   # 404
  curl -sS http://127.0.0.1:9090/fire-control/api/health                          # {"ok":true,...}
EOF
