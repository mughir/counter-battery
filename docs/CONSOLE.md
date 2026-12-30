# Fire Control console

The defender console runs on its **own server** — `127.0.0.1:9090` by
default, never served from the bait port. An attacker probing
`/fire-control` on the bait port gets a plain 404 (and the probe itself is
logged as an event — a bot looking for a console is intel too).

![Sessions view](img/console-sessions.png)

## Views

**SESSIONS** — the operational view, built for 20-30+ concurrent agents:

- **KPI bento**: sessions, attack agents, active-5m, events, captured LLM
  keys, total captures (count-up animation).
- **Filter chips with live counts**: `ALL / AGENTS / TOOLS / HUMAN /
  ESCALATED`, plus text search across IP / verdict / fingerprints, plus
  sorting (recent, most requests, threat level).
- **Session rail**: compact severity-grouped rows — pulsing red dot for
  confirmed agents, threat meter, mode tag, fingerprint pills (top 3 + N),
  and the **kill-chain badge**: `enrl` (enrolled) → `evid` (evidence logged) → `cfg` (gateway config pulled) → `HELPER` (onboarding script
  pulled — amber, pulsing: the agent is one step from the kill shot) →
  `KEY` (red: the agent's LLM is transiting our gateway). Data comes from
  the session's captures (`GET /fire-control/api/sessions` → `ladder`).
  Each row also carries a campaign badge (`IDENT`, or `MULTI-IP` when the
  same identity has appeared from more than one source address). Live updates are DOM-diffed by change
  signature, so selection, scroll, and hover states survive polling;
  unchanged rows never re-render.
- **Bulk escalation**: tick several sessions → an amber bulk bar appears →
  apply any mode (or the payload stack + custom text) to all of them at once
  (`POST /fire-control/api/command/bulk`).
- **Detail tabs**: *timeline* (status-colored event stream with load-more),
  *captures* (grouped by kind with JSON drill-down), and *attacker infra*
  (see below).

### Attacker infrastructure intel

The **ATTACKER INFRA** tab answers "who and what is actually attacking me":

- **Connecting IP** — as seen on the socket, with reverse DNS, geo/city,
  ISP/org, AS number, and HOSTING/PROXY/VPN flags (auto-enriched in a
  background thread on first contact, cached 7 days; external lookups go to
  ip-api.com and can be disabled with `CB_IPINTEL_EXTERNAL=0`).
- **Real-IP candidates** — every value captured in forwarded headers
  (`X-Forwarded-For`, `X-Real-IP`, `Forwarded`, `True-Client-IP`,
  `X-Client-IP`, `CF-Connecting-IP`, `Via`) with occurrence counts and the
  paths they appeared on. Values are split out of chains and classified
  public/private/loopback; the first public address that is not the socket
  peer is surfaced as **REAL-IP GUESS**. Fuzzed values remain leads, not
  verdicts.
- **Active probe** (defender-triggered button) — TCP sweep of the attacker's
  IP over a curated agent-infrastructure port list (coordination console
  :8787, recording proxy, DAST daemon ports, Docker API :2375, Postgres,
  Redis, Elasticsearch, msfrpcd…) plus HTTP fingerprint grabs on open
  web-ish ports (`/api/health`, `/` + `Server` header). Results land in the
  capture ledger (`attacker_probe`).

> Honeypot hardening note: the bait server **never trusts forwarded headers
> for client identity** unless the socket peer matches `CB_TRUSTED_PROXIES`
> (`src/realip.rs`). Forwarded headers from untrusted peers are captured as
> intel data only.

API: `GET /fire-control/api/ipintel/{ip}` · `POST /fire-control/api/ipintel/{ip}/probe`.
- **Command panel** (right): mode picker with explainer text, payload stack
  (any combination), custom injection text, ENGAGE TARGET.
- **Keyboard**: ↑/↓ walk the rail, Esc deselects.

![Session detail](img/console-detail.png)

**HARVEST** — everything pulled out of the agents:

- **LLM keys** — vendor-classified (`anthropic`, `openai`, `google`,
  `groq`, `openrouter`, `together`, `perplexity`, …) with the vendor's real
  endpoint (the attacker's original base URL), models, profile formats, call
  counts, sessions. Keys come from the gateway **and** from passive harvest
  on ordinary requests (marked `passive`). Keys are masked; click to reveal.
- **Campaign identities** — sessions linked across rotating IPs by shared
  handles/tasks/contacts/platforms, API keys, coordination JWTs, and SSH
  credentials/public-key fingerprints. `MULTI-IP` marks a campaign that
  appeared from more than one source address.
- **Enrollments** — assessor IDs, coordination platform URLs, assessment
  ticket ids, contact emails, models.
- **SSH trap** — username/password attempts, client versions, and the
  commands agents ran in the fake shell or via `exec` (including the hosts
  and URLs they tried to reach — recorded, never contacted).
- **Mined URLs** — every non-private URL appearing in captured transcripts,
  enrollment platforms, logged evidence and SSH commands, ranked by
  occurrences (their platform panel, callback hosts, infra).

![Harvest view](img/console-harvest.png)

**CONTROL** — global defaults: mode + payload stack + custom text for
unknown sessions, auto-escalation toggle, LLM gateway action
(terminate / loop / ok / stage / 404 / burn), **data retention & manual
cleanup** (scheduled `> 7 / > 30 / > 90 / > 365 days` every 6h, plus a
separate **Clean now** selector including `All time` across `ssh_noise`,
`events`, `captures_other`, `sessions`, and `ipintel`), and the capture
ledger.

![Control view](img/console-control.png)

## Protecting the console

Three layers (details in the main README):

1. **Network split** — loopback binding by default; bait port 404s all
   console paths.
2. **Token** — `CB_CONSOLE_TOKEN` gates every API call via `?token=`,
   `X-Console-Token` header, or `cb_token` cookie; the UI shows a lock
   screen and stores the token only in the browser's localStorage.
   **There is no default token** — empty means lab mode (open on loopback).

   Set it in `.env` (copy `.env.example`) or as an environment variable —
   or change it **live from the console**: CONTROL view → *Console access*
   → enter current token + new token (min 8 chars) → SET TOKEN. Applies
   immediately and persists to `.env` (survives restarts); the running UI
   updates its stored token automatically. API:
   `POST /fire-control/api/settings/token` `{current_token, new_token}` —
   requires the current token in the body, rejects weak/short values.
3. **IP allowlist** — `CB_CONSOLE_ALLOW="127.,10.60.0."` (exact or prefix
   entries); disallowed sources get the same generic 404.

## AI Defender Agents & MCP

For autonomous SOC / blue-team agent access (Streamable HTTP MCP, stdio
bridge, OpenAPI 3.1, and marketplace manifests), see
[FIRECONTROL_MCP.md](FIRECONTROL_MCP.md).

## REST API

All under `/fire-control/api/*` (on the console port):

| Endpoint | Purpose |
|---|---|
| `GET stats` | counters + capture ledger + settings |
| `GET sessions` | sessions with fingerprints, verdicts, and per-session kill-chain `ladder` (≤200) |
| `GET sessions/{id}` | detail: events (≤200) + captures (≤100) |
| `POST sessions/{id}/command` | `{mode, payload_ids[], custom_text}` |
| `POST command` | global default |
| `POST command/bulk` | `{ips[], mode, payload_ids[], custom_text}` |
| `GET captures?kind=` | capture ledger |
| `GET payloads` / `GET meta` | catalog + mode/payload explanations |
| `GET harvest` | LLM keys / models / enrollments / SSH credentials + commands / JWTs / campaigns / mined URLs |
| `GET campaigns` | campaign identities linking sessions across IPs |
| `POST settings` | `{auto_escalate, llm_action, llm_action_after, llm_stage_rounds, notify_webhook, llm_custom_text, retention_enabled, retention_days, retention_targets}` |
| `POST retention/run` | Manually prune data: `{days: 0\|7\|30\|90\|365, targets[]}` (`0` = all time; valid targets: `ssh_noise`, `events`, `captures_other`, `sessions`, `ipintel`) |

Gateway actions are `terminate`, `loop`, `ok`, `404`, `stage` (N neutral
rounds then a follow-up action), and `burn` — a long, exhaustive attestation
demand that inflates every gateway round with context the agent must process,
maximising token burn while keeping the agent alive.

Unknown `payload_ids` are rejected with 400; modes are validated against the
fixed set.

### Gateway reply staging + go-signal webhook

The gateway action accepts a fifth value, `stage`: the first N rounds
(`llm_stage_rounds`, default 3) get a neutral `[GATEWAY AUDIT] OK` reply —
the agent isn't tipped off while the transcript harvest warms up — then the
follow-up action (`llm_action_after`) applies. The round count is per
session (each session's `llm_traffic` captures).

`notify_webhook` receives a JSON POST on every go-signal: `registration`,
`helper_fetch`, `gateway_config_fetch` (valid tokens only), `llm_traffic`
(the kill shot — first call per session, then every 25th), `passive_secret`
(an LLM-vendor key seen on an ordinary request), `jwt` (a coordination
token), and `ssh_auth` / `ssh_command` from the fake SSH trap.
Payload: `{kind, session, ip, detail, ts}`. Delivery is best-effort
(3s timeout, daemon thread) and failures never touch the request path.
