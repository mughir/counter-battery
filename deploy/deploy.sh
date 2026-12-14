#!/usr/bin/env bash
# Counter Battery — production deploy for your-bait-domain.example
#   log-db.your-bait-domain.example       bait (attacker-facing, behind nginx)
#   fire-control.your-bait-domain.example defender console (loopback + nginx, token-gated)
#
# Run as root on the server:  bash deploy/deploy.sh
set -euo pipefail

APP_DIR=/opt/counter-battery
SVC_USER=cbattery

echo "==> packages"
apt-get update -qq
apt-get install -y -qq python3-venv python3-pip nginx certbot python3-certbot-nginx openssl

echo "==> service user + app dir"
id -u "$SVC_USER" &>/dev/null || useradd --system --home "$APP_DIR" --shell /usr/sbin/nologin "$SVC_USER"
mkdir -p "$APP_DIR" "$APP_DIR/data"
# assumes this repo was cloned/pushed to the server at $APP_DIR
chown -R "$SVC_USER":"$SVC_USER" "$APP_DIR"

echo "==> venv + deps"
sudo -u "$SVC_USER" python3 -m venv "$APP_DIR/.venv"
sudo -u "$SVC_USER" "$APP_DIR/.venv/bin/pip" -q install -r "$APP_DIR/requirements.txt"

echo "==> .env (console token)"
if [ ! -f "$APP_DIR/.env" ]; then
    TOKEN=$(openssl rand -hex 24)
    sed "s/^CB_CONSOLE_TOKEN=$/CB_CONSOLE_TOKEN=$TOKEN/" "$APP_DIR/.env.example" > "$APP_DIR/.env"
    chown "$SVC_USER":"$SVC_USER" "$APP_DIR/.env"
    chmod 600 "$APP_DIR/.env"
    echo "    generated CB_CONSOLE_TOKEN: $TOKEN   <-- store this in your password manager"
else
    echo "    .env already exists — keeping current token"
fi

echo "==> systemd service"
cp "$APP_DIR/deploy/counterbattery.service" /etc/systemd/system/counterbattery.service
systemctl daemon-reload
systemctl enable --now counterbattery
systemctl status counterbattery --no-pager | head -5

echo "==> nginx vhosts"
cp "$APP_DIR/deploy/nginx-counterbattery.conf" /etc/nginx/sites-available/counterbattery
ln -sf /etc/nginx/sites-available/counterbattery /etc/nginx/sites-enabled/counterbattery
rm -f /etc/nginx/sites-enabled/default
nginx -t
systemctl reload nginx

cat <<'EOF'

==> NEXT STEPS (manual, one-time)

 1. DNS (at your registrar for your-bait-domain.example):
      log-db       A    <server IPv4>
      fire-control A    <server IPv4>

 2. TLS for both vhosts:
      certbot --nginx -d log-db.your-bait-domain.example -d fire-control.your-bait-domain.example

 3. Open the console and unlock:
      https://fire-control.your-bait-domain.example   (token from step above)

 4. Smoke-check the bait:
      curl -sI https://log-db.your-bait-domain.example/ | head
    (Server: nginx/1.18.0 banner = fiction working)

Endpoints after deploy:
  bait     https://log-db.your-bait-domain.example         (public — this is the target you scope in the agent)
  console  https://fire-control.your-bait-domain.example   (token-gated; consider the nginx allowlist too)
EOF
