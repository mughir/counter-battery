---
name: counter-battery-deploy
description: Build, run, deploy, verify, and operate Counter Battery (Rust honeypot + Fire Control console + MCP server + data retention) locally or on a Linux VPS via systemd. Use whenever an AI agent is asked to start, update, deploy, troubleshoot, health-check, or prune data on Counter Battery.
---

# Counter Battery — Deploy, Run & Operate (AI Skill)

Single static Rust binary (`counterbattery`) serving:
- **Bait surface** (attacker-facing): `0.0.0.0:8081` (`CB_BAIT_PORT`)
- **Fire Control console + REST + MCP**: `127.0.0.1:9090/fire-control` (`CB_CONSOLE_BIND` / `CB_CONSOLE_PORT`)
- **Fake OpenSSH trap**: `0.0.0.0:2222` (`CB_SSH_ENABLED` / `CB_SSH_PORT`)
- **SQLite intel store** (WAL mode): `data/counterbattery.db` (`CB_DATA_DIR`)

## 1. Local verification before push/deploy

```bash
cargo clippy --all-targets -- -W clippy::all -D warnings
cargo test --no-fail-fast
```

Both must exit `0` with zero warnings before committing or deploying.

## 2. Run locally

```bash
cp .env.example .env    # set CB_CONSOLE_TOKEN before exposing beyond loopback
cargo run --release
```

### Connect an AI defender agent via MCP (`2025-06-18`)
- **Streamable HTTP**: `POST http://127.0.0.1:9090/fire-control/mcp` with `Authorization: Bearer <CB_CONSOLE_TOKEN>` (or `X-Console-Token` / `?token=` / `cb_token` cookie).
- **Stdio bridge**: `counterbattery mcp` (proxies to `CB_CONSOLE_URL`, default `http://127.0.0.1:9090`; zero SQLite lock contention with the daemon).
- **Discovery**:
  - `GET /fire-control/api/health`
  - `GET /fire-control/api/agent-manifest.json`
  - `GET /fire-control/api/openapi.json`

## 3. Deploy / update on a Linux VPS (systemd)

### First-time setup
1. Ensure build tools exist: `gcc`, `make`, `curl`.
2. Install Rust (`rustup`, minimal profile) if missing:
   ```bash
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
   export PATH="$HOME/.cargo/bin:$PATH"
   ```
3. Clone repo to `/opt/counter-battery` and create `/opt/counter-battery/.env` with a strong `CB_CONSOLE_TOKEN` (`chmod 600`, owned by `cbattery:cbattery`).
4. Build release binary:
   ```bash
   cd /opt/counter-battery
   cargo build --release
   ```
5. Install `deploy/counterbattery.service` to `/etc/systemd/system/counterbattery.service`.
   - Keep `ExecStart=/opt/counter-battery/target/release/counterbattery`.
   - Keep `ReadWritePaths=/opt/counter-battery/data /opt/counter-battery` so SQLite WAL files and atomic `.env.tmp.<pid>` token updates succeed under `ProtectSystem=strict`.
6. Enable and start:
   ```bash
   chown cbattery:cbattery /opt/counter-battery /opt/counter-battery/.env
   chown -R cbattery:cbattery /opt/counter-battery/data
   chmod 600 /opt/counter-battery/.env
   systemctl daemon-reload
   systemctl enable --now counterbattery
   ```

### Incremental update (safe workflow)
1. Back up `/opt/counter-battery/data`, `.env`, `counterbattery.service`, and any private `src/signatures_local.rs` before pulling:
   ```bash
   BK=/opt/counter-battery-backup-$(date +%Y%m%d-%H%M%S)
   mkdir -p "$BK"
   cp -a /opt/counter-battery/data /opt/counter-battery/.env /etc/systemd/system/counterbattery.service "$BK/"
   ```
2. Pull, rebuild, and restart:
   ```bash
   export PATH="$HOME/.cargo/bin:$PATH"
   cd /opt/counter-battery
   git fetch origin main
   git reset --hard origin/main
   cargo build --release
   systemctl restart counterbattery
   ```

## 4. Verify live health

```bash
systemctl is-active counterbattery
curl -sS -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8081/                 # expect 200
curl -sS -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8081/fire-control     # expect 404 (isolated)
curl -sS http://127.0.0.1:9090/fire-control/api/health                           # expect {"ok":true,...}
ss -tlnp | grep -E "8081|9090|2222"
journalctl -u counterbattery -n 20 --no-pager
```

## 5. Data retention & manual cleanup

Valid targets: `ssh_noise`, `events`, `captures_other`, `sessions`, `ipintel`.
- **Scheduled auto-cleanup** (runs every 6 hours, opt-in): `retention_days` must be `7`, `30`, `90`, or `365`.
  ```bash
  curl -X POST http://127.0.0.1:9090/fire-control/api/settings \
    -H "Authorization: Bearer $CB_CONSOLE_TOKEN" \
    -H "Content-Type: application/json" \
    -d '{"retention_enabled":true,"retention_days":30,"retention_targets":["ssh_noise","events"]}'
  ```
- **Manual cleanup** (supports `0` = All time, plus `7`, `30`, `90`, `365`):
  ```bash
  curl -X POST http://127.0.0.1:9090/fire-control/api/retention/run \
    -H "Authorization: Bearer $CB_CONSOLE_TOKEN" \
    -H "Content-Type: application/json" \
    -d '{"days":0,"targets":["ssh_noise"]}'
  ```
- **Via MCP**: call `cb_update_settings` (schedule) or `cb_prune_data` (manual wipe).
- **Via UI**: **CONTROL → Layer 3 · Automation → Data retention (auto-cleanup)**.

## 6. Troubleshooting

- **`ProtectSystem=strict` blocks token rotation**: verify `ReadWritePaths=/opt/counter-battery/data /opt/counter-battery` in `counterbattery.service` and `chown cbattery:cbattery /opt/counter-battery /opt/counter-battery/.env`.
- **No `cargo` on PATH in non-login SSH**: prefix with `export PATH="$HOME/.cargo/bin:$PATH"`.
- **Interrupted `rustup` install (`missing manifest`)**: run `rustup toolchain uninstall stable && rustup toolchain install stable --profile minimal && rustup default stable`.
- **Private signatures**: never commit `src/signatures_local.rs`; keep it on the private build host (`build.rs` auto-detects it at compile time).
