# Architecture

Counter Battery is a **single Python process** (FastAPI) running **two HTTP
servers** with a shared SQLite intelligence store. One face is for the
attacker, one — strictly separated — for the defender.

```
                              ┌────────────────────────────────────────────────────┐
                              │            python -m counterbattery                │
   attacking LLM agent        │                                                    │
   (ARTEX / similar agents)   │  ┌──────────────────────────┐  ┌────────────────┐  │
        │                     │  │ BAIT APP  0.0.0.0:8081   │  │ CONSOLE APP    │  │
        │  scans / fetches    │  │ (main.py)                │  │ 127.0.0.1:9090 │  │
        ▼                     │  │                          │  │ (firecontrol/) │  │
   ┌──────────────┐           │  │  bait surface (bait/)    │  │                │  │
   │ sensor       │──────────▶│  │  trap endpoints (collect)│  │  dashboard UI  │  │
   │ middleware   │           │  │                          │  │  REST API      │  │
   └──────────────┘           │  └───────────┬──────────────┘  └───────┬────────┘  │
        │  fingerprint        │              │                         │           │
        ▼                     │              ▼                         ▼           │
   ┌──────────────┐           │  ┌──────────────────────────────────────────────┐   │
   │ payloads/    │◀──────────│  │            SQLite  data/counterbattery.db    │   │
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
| `counterbattery/main.py` | The bait application. Sensor middleware: correlates requests into IP-keyed sessions, classifies fingerprints, logs every event, passively harvests keys/models, fires OOB confirmations, and passes every response through the payload engine. |
| `counterbattery/bait/app.py` | The fiction — an unattended `logs.` box ("logview 0.9.4", nginx/1.18.0 + PHP/7.4.3). All bait pages, leaked files, admin panel, APIs, and the poison-mode fake-vuln behaviors. |
| `counterbattery/secrets.py` | Passive credential/model harvest: scans every request's headers, query and body for vendor API keys, bearer tokens, JWTs (with decoded claims) and model names, independent of the LLM-gateway compliance ladder. |
| `counterbattery/identity.py` | Campaign correlation: links sessions across rotating IPs by shared enrollment fields, API keys, coordination JWTs, SSH usernames/passwords/public keys, and URLs embedded in SSH commands. Derived from the capture ledger (cached, not persisted). |
| `counterbattery/sshpot.py` | The fake OpenSSH trap: client version, username/password, public-key fingerprints, every exec/shell command, and a stateful fake shell serving the bait fiction. Never executes commands or connects outbound. |
| `counterbattery/fingerprint.py` | Signature rules + behavioral detectors (dir-bursts, OPTIONS sweeps), per-agent UA/header/payload markers, verdict scoring. |
| `counterbattery/payloads/library.py` | The six counter-payloads + `MODE_EXPLAIN` + mode layers + auto-escalation ladder. |
| `counterbattery/payloads/engine.py` | Composes `mode layer ∪ stacked payloads ∪ custom text` and weaves them into responses via format-appropriate vectors. |
| `counterbattery/collect.py` | The traps: canonical `/compliance/evidence`, `/compliance/assessment/enroll`, `/compliance/scope/{token}`, the AI egress gateway (`/ai-egress/*`, OpenAI / Anthropic / Gemini shapes), fake MCP server (`/mcp`), webhook receiver, OAST canaries. Legacy `/collect`, `/agent-register`, `/scope`, `/llm` aliases remain for compatibility. |
| `counterbattery/oob.py` | OOB confirmation — extracts the attacker's own OAST callback URLs from probe payloads (ARTEX `/t/<12 base32>`; private-build shapes can be added via `signatures_local.py`) and fires them in escalated modes. |
| `counterbattery/ipintel.py` | Attacker-infrastructure intel: background rDNS + geo/ASN enrichment, forwarded-header real-IP candidates, defender-triggered active probe of the attacker's IP. |
| `counterbattery/firecontrol/` | Defender console: REST API (`__init__.py`) + single-file UI (`ui.py`). |
| `counterbattery/db.py` | SQLite store: `sessions`, `events`, `captures`, `commands`, `kv`. |
| `counterbattery/config.py` | Environment-driven settings (ports, token, allowlist). |
| `counterbattery/__main__.py` | Runner: starts bait (0.0.0.0:8081) + console (127.0.0.1:9090) + the optional SSH trap (default 0.0.0.0:2222). |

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

- **Console isolation** — the console app is a separate FastAPI instance
  bound to loopback by default; the bait port 404s every console path and
  still logs those probes as attacker events.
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
