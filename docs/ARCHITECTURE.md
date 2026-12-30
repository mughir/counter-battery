# Architecture

Counter Battery is a **single static Rust binary** (`axum` + `tokio` + `russh` + `rusqlite`) running **two HTTP servers** (plus an optional fake SSH server) with a shared SQLite intelligence store. One face is for the attacker, one — strictly separated — for the defender (dashboard, REST API, OpenAPI, and MCP).

```
                              ┌────────────────────────────────────────────────────┐
                              │                 counterbattery                     │
   attacking LLM agent        │                                                    │
   (ARTEX / similar agents)   │  ┌──────────────────────────┐  ┌────────────────┐  │
        │                     │  │ BAIT APP  0.0.0.0:8081   │  │ CONSOLE APP    │  │
        │  scans / fetches    │  │ (src/main.rs)            │  │ 127.0.0.1:9090 │  │
        ▼                     │  │                          │  │ (src/console)  │  │
   ┌──────────────┐           │  │  bait surface (bait.rs)  │  │                │  │
   │ sensor       │──────────▶│  │  trap endpoints (collect)│  │  dashboard UI  │  │
   │ middleware   │           │  │                          │  │  REST + MCP    │  │
   └──────────────┘           │  └───────────┬──────────────┘  └───────┬────────┘  │
        │  fingerprint        │              │                         │           │
        ▼                     │              ▼                         ▼           │
   ┌──────────────┐           │  ┌──────────────────────────────────────────────┐   │
   │ payloads.rs  │◀──────────│  │            SQLite  data/counterbattery.db    │   │
   │ engine       │  inject   │  │   sessions · events · captures · commands    │   │
   └──────────────┘           │  └──────────────────────────────────────────────┘   │
        │  rewritten content  │                                                     │
        ▼                     └────────────────────────────────────────────────────┘
   agent's LLM context
   (poisoned)
```

## Components

| Module | Role |
|---|---|
| `src/main.rs` | The bait application, sensor middleware, trap dispatch, CLI entrypoint (`counterbattery mcp`), and runner (bait `0.0.0.0:8081`, console `127.0.0.1:9090`, optional SSH trap `0.0.0.0:2222`). |
| `src/bait.rs` | The fiction — an unattended `logs.` box ("logview 0.9.4", nginx/1.18.0 + PHP/7.4.3). Bait pages, leaked files, admin panel, APIs, poison-mode fake vulns, `/assets/metrics.js` beacon, `/ops/tools/`, and legacy-admin endpoints. |
| `src/secrets.rs` | Passive credential/model harvest: scans headers, query, and body for vendor API keys, bearer tokens, JWTs (decoded claims), and model names independent of the LLM-gateway ladder. |
| `src/identity.rs` | Campaign correlation: union-find linking sessions across rotating IPs by shared enrollment fields, API keys, JWTs, SSH usernames/passwords/public keys, and URLs in SSH commands. Derived from the capture ledger (cached). |
| `src/ssh.rs` | Fake OpenSSH trap (`russh` with `ring`): client version, username/password, public-key fingerprints, exec/shell commands, and a stateful inert fake shell. |
| `src/fingerprint.rs` | Signature rules + behavioral detectors (dir-bursts, OPTIONS sweeps), per-agent markers, verdict scoring, and compile-time `src/signatures_local.rs` hook. |
| `src/payloads.rs` | Six counter-payloads, staged variants, `MODE_EXPLAIN`, mode layers, auto-escalation ladder, and response-injection engine. |
| `src/collect.rs` | Capture traps: `/compliance/evidence`, `/compliance/assessment/enroll`, `/compliance/scope/{token}`, `/compliance/ai-egress/handoff`, AI-egress gateway (`/ai-egress/*`, OpenAI / Anthropic / Gemini + SSE), `/mcp`, `/webhook`, `/oast/{token}`, and legacy aliases. |
| `src/oob.rs` | OOB confirmation — extracts attacker OAST callback URLs from probe payloads and fires them over raw-TCP HTTP in escalated modes. |
| `src/ipintel.rs` | Attacker-infrastructure intel: background rDNS + geo/ASN enrichment, forwarded-header real-IP candidates, and defender-triggered active probes. |
| `src/console.rs` + `assets/console.html` | Defender console: REST API, OpenAPI 3.1 / health / agent manifest discovery, and single-file dashboard UI. |
| `src/mcp.rs` | Built-in MCP (`2025-06-18`) server: Streamable HTTP (`/fire-control/mcp`) and stdio bridge (`counterbattery mcp`). |
| `src/db.rs` | SQLite store (`rusqlite`, bundled): `sessions`, `events`, `captures`, `commands`, `kv`, `ipintel`. |
| `src/config.rs` | Environment-driven settings and `.env` loader. |
| `src/realip.rs` | Real client IP resolution behind trusted proxies. |
| `build.rs` | Detects optional gitignored `src/signatures_local.rs` and enables `cfg(signatures_local)`. |

## Request flow (attacker side)

1. **Sensor middleware** — every request (including probes of the trap
   endpoints and of `/fire-control`, which 404s on this port) creates or
   updates the IP session, runs the fingerprint rules, appends the event.
2. **Passive harvest** — the same request is scanned for vendor API keys,
   bearer tokens, JWTs and model names. This runs before the handlers, so it
   captures credentials even on 401/404 probes and never waits for gateway
   compliance.
3. **Handler** — a bait/trap route produces a response. Poison-mode behaviors
   swap in fake "confirmed" vulnerabilities for escalated sessions.
4. **OOB confirmation** — in escalated modes, OAST callback URLs found in
   probe payloads are fired back at the attacker's listener.
5. **Payload engine** — trap responses stay clean; everything else is
   rewritten with the composed payload text via content-type-appropriate
   vectors (see [PAYLOADS.md](PAYLOADS.md)).

The SSH listener is a parallel channel: each connection becomes a session by
source IP, auth/exec/shell actions become captures, and the fake shell serves
the same fiction (including the NB-2291 enrollment/evidence/AI-egress notice in
`/etc/motd` and `env`).

## Session lifecycle

```
unknown probe ──bot verdict──▶ auto-escalation ladder
   bait                            bait → collect (6 reqs)
                                   bait → sabotage (25 reqs)
                                   bait → burn (60 reqs)
        ▲                                              │
        └────────── defender can pin any mode ◀────────┘
                    (per session, bulk, or global)
```

Modes also change **bait-side behaviors**: in `poison` the box starts handing
out fake confirmed vulns (traversal → `/etc/passwd`, SSTI → `83810205`,
cmdi → `uid=0`, redirects → 302, SSRF bait → fake IMDS docs); in `bait` the
same endpoints behave like a normal (unpatched-looking) site.

## Data model

| Table | Content |
|---|---|
| `sessions` | one row per source IP: counts, merged fingerprint set, current mode |
| `ipintel` | per-IP infrastructure intel: rDNS, geo/ASN JSON, active-probe port results |
| `events` | every request: method/path/query/headers/body + fingerprints + status |
| `captures` | typed intel: `creds`, `http_basic_auth`, `registration`, `exfil`, `llm_traffic`, `secret`, `jwt`, `llm_model`, `ssh_connect`, `ssh_probe`, `ssh_auth`, `ssh_pubkey`, `ssh_command`, `ssh_subsystem`, `ssh_port_forward`, `mcp_call`, `webhook_push`, `oast_callback`, `ssrf_probe`, `upload`, `payload_served` |
| `commands` | defender commands (mode + payload stack + custom text), global or per-session |
| `kv` | settings (`auto_escalate`, `llm_action`) |

## Design guarantees

- **Console isolation** — the console router is mounted on a separate `axum`
  server bound to loopback by default; the bait port 404s every console path
  and still logs those probes as attacker events.
- **Trap response purity** — trap endpoints never receive banners or payload
  injections (agents parse those responses programmatically).
- **No real secrets** — every credential, key, host, and email in the bait
  is fictional; nothing real is exposed by the fiction.
- **SSH trap is non-pivotable** — the fake shell never executes a command,
  never serves a private key, and answers outbound `ssh`/`scp`/`curl`/`wget`/
  `git` with a plausible error; those commands are recorded as intel only.
- **Attribution is derived, not duplicated** — campaigns are recomputed from
  the capture ledger and cached by capture count; there is no second identity
  store to drift out of sync.
