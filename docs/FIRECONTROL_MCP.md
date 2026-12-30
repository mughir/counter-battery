# Fire Control MCP & AI Defender Integration

Counter Battery ships a **built-in Model Context Protocol (MCP `2025-06-18`) server** in the same static binary so AI defender agents (SOC copilots, blue-team orchestrators, Claude/Cursor/Codex/Antigravity) can triage attacker campaigns, pull attribution dossiers, inspect harvested intel, and apply containment modes without scraping HTML or writing custom glue.

The defender surface (REST, OpenAPI, MCP) runs **exclusively on the console listener** (`127.0.0.1:9090` by default). The attacker-facing bait port (`:8081`) returns a plain `404` for all `/fire-control*` paths.

## Transports

### 1. Streamable HTTP (recommended for remote orchestrators & multi-agent SOCs)

Endpoint:

```
POST http://127.0.0.1:9090/fire-control/mcp
```

Authentication (any one of):
- `Authorization: Bearer <CB_CONSOLE_TOKEN>`
- `X-Console-Token: <CB_CONSOLE_TOKEN>`
- `?token=<CB_CONSOLE_TOKEN>`
- `Cookie: cb_token=<CB_CONSOLE_TOKEN>`

(When `CB_CONSOLE_TOKEN` is empty, the console runs in loopback lab mode.)

### 2. Stdio bridge (recommended for local desktop/CLI AI agents)

```powershell
counterbattery mcp
```

Proxies newline-delimited JSON-RPC 2.0 on stdin/stdout to `POST {CB_CONSOLE_URL}/fire-control/mcp` (default `http://127.0.0.1:9090`). Zero SQLite lock contention with the running honeypot daemon.

Environment variables:
- `CB_CONSOLE_URL` — console base URL (default `http://127.0.0.1:9090`, plain `http://`)
- `CB_CONSOLE_TOKEN` — console token (sent as `Authorization: Bearer` and `X-Console-Token`)

Ready-to-use manifests are included at the repo root:
- [`mcp.json`](../mcp.json) — drop-in client config for both stdio and HTTP
- [`server.json`](../server.json) — MCP Registry / blue-team marketplace manifest

## Discovery Endpoints (REST)

- `GET /fire-control/api/health` — liveness & capability check (`mcp_endpoint`, `openapi`, `token_protected`)
- `GET /fire-control/api/agent-manifest.json` — concise agent onboarding metadata and recommended workflow
- `GET /fire-control/api/openapi.json` — OpenAPI 3.1 specification for REST tool-calling frameworks

## MCP Tools

All tools return both human-readable JSON `content[0].text` and typed `structuredContent` (MCP `2025-06-18`).

| Tool | Access | Purpose |
|---|---|---|
| `cb_status` | read-only | Live counters, active-5m, confirmed bots, global mode, gateway action, token status |
| `cb_list_operators` | read-only | Identity-first campaign triage (separates background SSH brute-force noise) |
| `cb_list_sessions` | read-only | Filterable sessions (`search`, `mode`, `verdict_contains`, `min_stage`, `limit`) |
| `cb_get_session` | read-only | Single session detail with events, captures, and kill-chain `ladder` |
| `cb_get_dossier` | read-only | Attribution dossier + formatted plain-text `abuse_report` |
| `cb_get_harvest` | read-only | Server-filtered/paginated identities (`q`, `filt`, `hours`, `limit`, `offset`) + SQL-aggregated SSH noise |
| `cb_get_campaigns` | read-only | Cross-IP correlated campaigns (`multi_ip_only`, `limit`) |
| `cb_get_ip_intel` | read-only | rDNS, geo/ASN, forwarded-header real-IP candidates, WebRTC/STUN leads, probe cache |
| `cb_probe_ip` | active outbound | Curated TCP/HTTP sweep on an observed attacking IP |
| `cb_list_payloads` | read-only | Valid modes explainer + counter-payload IDs |
| `cb_list_captures` | read-only | Capture ledger filtered by `kind`, `session_id`, `limit` |
| `cb_list_events` | read-only | Raw HTTP events filtered by `session_id`, `limit` |
| `cb_command_session` | state-changing | Set mode / payload stack / custom text for one session (`offline` sheds immediately) |
| `cb_command_bulk` | state-changing | Apply mode / payloads to multiple IPs at once |
| `cb_command_global` | state-changing | Set global default mode / payloads |
| `cb_update_settings` | state-changing | Update `auto_escalate`, `llm_action`, `llm_action_after`, `llm_stage_rounds`, `llm_custom_text`, `notify_webhook`, `retention_enabled`, `retention_days` (`7\|30\|90\|365`), `retention_targets` |
| `cb_prune_data` | destructive | Manually delete data older than `days` (`0` = all time, `7`, `30`, `90`, `365`) for selected `targets` (`ssh_noise`, `events`, `captures_other`, `sessions`, `ipintel`) |

## Resources & Prompts

**Resources:**
- `counterbattery://status`
- `counterbattery://operators`
- `counterbattery://playbook/modes`

**Prompts:**
- `triage_attacks` (optional `focus`: e.g. `keys`, `multi_ip`, `active`)
- `draft_abuse_report` (required `session_id`)

## Quick Test (curl)

```powershell
# List tools
curl -X POST http://127.0.0.1:9090/fire-control/mcp `
  -H "Content-Type: application/json" `
  -H "Authorization: Bearer $env:CB_CONSOLE_TOKEN" `
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'

# Check status
curl -X POST http://127.0.0.1:9090/fire-control/mcp `
  -H "Content-Type: application/json" `
  -H "Authorization: Bearer $env:CB_CONSOLE_TOKEN" `
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"cb_status","arguments":{}}}'
```

## Security Model

1. **Network split** — loopback-bound console listener; bait port 404s all `/fire-control*` paths.
2. **Token gate** — set a strong `CB_CONSOLE_TOKEN` before binding beyond `127.0.0.1`.
3. **IP allowlist** — optional `CB_CONSOLE_ALLOW` (exact/prefix list).
4. **Explicit active-probe annotation** — `cb_probe_ip` sets `openWorldHint: true` so agent harnesses can require human approval before outbound sweeps.
5. **Optional tool binaries** — the Rust port supports serving `keyauthgen`/`sshuser` from `CB_TOOLS_DIR` (defaults to `./tools`); the prebuilt Go binaries themselves are not bundled in the repository and return `404` when absent.
