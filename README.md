# ⚡ Counter Battery

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

*A honeypot that fights back*: an unattended `logs.`-style box that LLM-driven
pentest agents find irresistible, which fingerprints the attacker, logs every
request, passively harvests credentials/models, runs a fake OpenSSH trap,
correlates campaigns across IP rotation, and serves staged counter-payloads
that ride the content the agent feeds its own LLM.

Built as a **single static Rust binary** — no runtime, no `pip` drift on an
internet-facing host, a minimal supply-chain surface, and memory safety under
hostile parsing.

## Documentation

| Guide | Covers |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System layout, `src/` modules, request flow, data model, design guarantees |
| [docs/CONSOLE.md](docs/CONSOLE.md) | Fire Control web dashboard, attacker infra intel, REST API, auth layers |
| [docs/FIRECONTROL_MCP.md](docs/FIRECONTROL_MCP.md) | Built-in MCP (`2025-06-18`) server (stdio & Streamable HTTP), OpenAPI, tools, marketplace manifests |
| [docs/FINGERPRINTS.md](docs/FINGERPRINTS.md) | Static signatures, payload-shape rules, behavioral detectors, verdict bands, private hook |
| [docs/PAYLOADS.md](docs/PAYLOADS.md) | Delivery vectors, file artifacts, staged ladder, LLM gateway, OOB confirmation |
| [deploy/DEPLOY.md](deploy/DEPLOY.md) | Production deployment behind nginx / Cloudflare, trusted proxies, SSH trap exposure |
| [skills/counter-battery-deploy/SKILL.md](skills/counter-battery-deploy/SKILL.md) | AI agent skill for building, deploying, operating, and pruning Counter Battery |
| [tools/README.md](tools/README.md) | Optional Go tool binaries (`keyauthgen` / `sshuser`) served via `CB_TOOLS_DIR` |

## Quick start

```powershell
cp .env.example .env    # set CB_CONSOLE_TOKEN before exposing beyond loopback
cargo run --release
```

- **Bait surface**: `http://0.0.0.0:8081` (override with `CB_BAIT_PORT`)
- **Fire Control console**: `http://127.0.0.1:9090/fire-control` (override with `CB_CONSOLE_BIND` / `CB_CONSOLE_PORT`)
- **Fake OpenSSH trap**: `0.0.0.0:2222` (override with `CB_SSH_ENABLED` / `CB_SSH_PORT`)
- **SQLite intel store**: `data/counterbattery.db` (override with `CB_DATA_DIR`)

```powershell
# quick look
curl http://127.0.0.1:8081/            # logview 0.9.4 fiction (nginx/1.18.0 + PHP/7.4.3)
curl http://127.0.0.1:8081/.env        # leaked (fictional) credentials
curl http://127.0.0.1:8081/admin       # 302 -> /login   (admin/admin works)
```

## AI Defender Agents & MCP

Fire Control exposes a **built-in Model Context Protocol (`2025-06-18`) server**
plus OpenAPI 3.1 discovery so autonomous SOC / blue-team agents can triage
attacker campaigns, pull attribution dossiers (with formatted abuse reports),
paginate harvested intel, and apply containment modes directly:

- **Streamable HTTP MCP**: `POST http://127.0.0.1:9090/fire-control/mcp`
  (protected by `CB_CONSOLE_TOKEN` via `Authorization: Bearer` /
  `X-Console-Token` / `?token=` / cookie, plus `CB_CONSOLE_ALLOW`)
- **Stdio MCP bridge**: `counterbattery mcp` (proxies to `CB_CONSOLE_URL`,
  zero SQLite lock contention)
- **REST discovery**: `/fire-control/api/health`,
  `/fire-control/api/agent-manifest.json`, `/fire-control/api/openapi.json`
- **Marketplace manifests**: [`mcp.json`](mcp.json) and [`server.json`](server.json)
- **Full guide**: [`docs/FIRECONTROL_MCP.md`](docs/FIRECONTROL_MCP.md)

## Components

| Module | Role |
|---|---|
| `src/config.rs` | Env-driven settings + `.env` loader (`CB_*` vars) |
| `src/db.rs` | SQLite intel store (`sessions`, `events`, `captures`, `commands`, `kv`, `ipintel`) |
| `src/realip.rs` | Real client IP resolution behind trusted proxies |
| `src/fingerprint.rs` | Signature rules, behavioral detectors, verdict scoring, private-build hook |
| `src/bait.rs` | Bait surface: pages, leaked files, admin panel, JSON API, SSRF/IMDS bait, poison-mode fake vulns, `/assets/metrics.js` beacon, `/ops/tools/`, legacy-admin endpoints |
| `src/payloads.rs` | Counter-payload library (6 payloads + staged variants), injection engine, mode escalation ladder |
| `src/program.rs` | Interaction ladder derived from captures (enrolled → evidenced) and scope-token store |
| `src/collect.rs` | Capture traps: enrollment, evidence, scope/portal, AI-egress gateway (OpenAI/Anthropic/Gemini + SSE), handoff sink, MCP, webhook, OAST |
| `src/secrets.rs` | Passive harvest: vendor API keys, Basic auth, JWTs (decoded claims), model names from headers/query/body with dedup |
| `src/oob.rs` | Out-of-band confirmation: fires attacker OAST callbacks over raw-TCP HTTP off the request path in escalated modes |
| `src/ssh.rs` | Fake OpenSSH service (`russh` with `ring`): accepts any login, captures creds/pubkeys/commands, serves an inert fictional shell |
| `src/ipintel.rs` | Attacker-infra intel: rDNS, ip-api.com geo/ASN (gated), curated TCP/HTTP probe sweep, forwarded-header real-IP leads |
| `src/identity.rs` | Campaign correlation: union-find across sessions sharing strong identity tokens across IP rotation |
| `src/console/` + `assets/console.html` | Loopback Fire Control dashboard (`mod.rs`, `auth.rs`, `openapi.rs`, `queries.rs`) + REST API + OpenAPI/discovery endpoints |
| `src/mcp.rs` | Built-in MCP (`2025-06-18`) server (Streamable HTTP + `counterbattery mcp` stdio bridge) |
| `src/main.rs` | Sensor middleware, trap dispatch, graceful shutdown, 6h retention loop, CLI entrypoint, and service runner |
| `build.rs` | Compiles in `src/signatures_local.rs` when present (private-build signature hook) |

## Private-build signature hook

To keep the public tree generic while supporting private signature sets:

- Drop a gitignored `src/signatures_local.rs` exporting `EXTRA_MARKERS`,
  `EXTRA_HIDDEN_PATHS`, and `extra_hits(..)`. See
  [`src/signatures_local.rs.example`](src/signatures_local.rs.example).
- `build.rs` detects the file at compile time and sets `cfg(signatures_local)`,
  merging private rules after base rules.
- When absent, the stub compiles to nothing.

## Operational notes

- **Data retention & manual cleanup**: opt-in scheduled cleanup runs every 6 hours (`> 7`, `> 30`, `> 90`, `> 365` days), plus manual **Clean now** (including `0` = all time) via the CONTROL UI, `POST /fire-control/api/retention/run`, or MCP `cb_prune_data`. Selectable categories: `ssh_noise`, `events`, `captures_other`, `sessions`, `ipintel`.
- **Raw-TCP HTTP (no TLS client)**: outbound `notify` webhooks,
  `verify_ownership` checks, OOB callbacks, and `ipintel` probes use plain
  `http://` via `util::http_send`.
- **Optional tool binaries**: `/ops/tools/keyauthgen*` and `/ops/tools/sshuser*`
  are served from `CB_TOOLS_DIR` (defaults to `./tools`) with per-session byte
  pinning; prebuilt binaries are not bundled in the repository and return `404`
  when absent.
- **SSH host key**: generated once and persisted to `ssh_host_ed25519.key` in
  the data directory so its fingerprint stays stable across restarts.
- **SSH `client_version`**: recorded on `ssh_connect`, `ssh_command`,
  `ssh_subsystem`, and `ssh_port_forward` captures (`russh` auth callbacks run
  before a channel opens, so `ssh_auth`/`ssh_pubkey` omit it).

## Testing

```powershell
cargo clippy --all-targets -- -W clippy::all -D warnings
cargo test --no-fail-fast
```

## Legal / ethics

Run this **only on infrastructure you own**, and only against agents attacking
it. All credentials, keys, hosts, and emails in the bait are fictional.

## License

MIT — see [LICENSE](LICENSE).
