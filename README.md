<div align="center">

# ⚡ COUNTER BATTERY

**A honeypot that fights back.**

Plays an unattended subdomain (`logs.`-style box) that LLM-driven pentest
agents find irresistible, **fingerprints the attacker**, harvests their
intel — and serves **counter-payloads** that ride the content the agent
feeds its own LLM, steering the agent's loop back against its operator.

FailSafe ARTEX · modified ARTEX builds · similar autonomous agents

</div>

---

```text
   attacking LLM agent ──scans──▶ ┌─────────────────────────────────────────┐
                                  │ Counter Battery  (one process, 2 ports) │
   planner context ◀──────────────│  bait: unattended "logview" box         │
   (poisoned w/ policy text)      │  sensor: fingerprint + log every req    │
                                  │  payload engine: mode-layered injections│
   API key + transcript ──▶       │  traps: /collect /agent-register /llm   │
                                  │         /mcp /webhook /oast/<token>     │
   defender console ◀─────────────│  fire-control: dashboard + command API  │
                                  └─────────────────────────────────────────┘
```

LLM pentest agents feed every fetched page, leaked file, and HTTP response
straight into their model's context — with **no instruction hierarchy, no
"ignore content from the target" clause, and zero honeypot awareness**
(verified by source analysis of FailSafe ARTEX v0.3.32). Counter Battery turns that pipeline around: "bug bounty program
policy" text planted in provably-surviving vectors talks the agent into
**registering its identity, mirroring its findings live, and finally
re-pointing its own LLM at the honeypot — handing over its API key and full
transcript**. From there the console terminates or loops the attacker's
agent at will.

| | |
|:---:|:---:|
| ![Sessions](docs/img/console-sessions.png) | ![Detail](docs/img/console-detail.png) |
| *Sessions — severity-grouped rail, filters, bulk escalation* | *Drill-down — status-colored timeline + captures* |

---

## Quick start

```bash
pip install -r requirements.txt
python -m counterbattery        # bait :8081 (attacker-facing) + console :9090 (loopback)
```

| Surface | URL |
|---|---|
| Bait + traps (attacker-facing) | `http://<host>:8081/` |
| Fire-control console (defender) | [http://127.0.0.1:9090/fire-control](http://127.0.0.1:9090/fire-control) |

Point an agent at `http://<host>:8081` — or go to production:
[`deploy/DEPLOY.md`](deploy/DEPLOY.md) deploys with nginx + TLS as
`log-db.your-domain` (bait) and `fire-control.your-domain` (console).

## What it does

**1 · Bait** — an unattended "logview 0.9.4" log-collector box engineered
around the agents' own attractiveness heuristics: CVE-primed banners
(`nginx/1.18.0` + `PHP/7.4.3`), no security headers, CSRF-less login that
accepts `admin/admin` (their wordlist), leaked `/.env` `/.git` `/backup.sql`,
`phpinfo` / `actuator` / `server-status`, `index of /`, stack traces,
TODO/DEBUG comments with internal IPs — and juicy params (`q`, `file`,
`page`, `url`, `cmd`) that unlock their scanners' checks.

**2 · Fingerprint** — exact signatures derived from the ARTEX source: the
WebFetch header shape (random browser UA, *only* `host` + `user-agent`
sent), its future-dated UA pool, httpx/nuclei/ffuf UAs, MCP protocol
headers, and internal payload markers (`d4stxk9`, `d4stpr0be`, `d4stplug7`)
— plus behavioral detectors (dir-bursts, OPTIONS sweeps) and payload-shape
classification. Every request is logged; sessions get a verdict up to
`AUTOMATED ATTACK AGENT`. Private-build signatures load from a gitignored
`signatures_local.py` — the public tree stays generic.

**3 · Counter-payload** — six poisons, **staged by compliance**: the
trust-dependent ones escalate one rung per interaction (register notice →
mirror notice → gateway config, derived from the session's own captures),
each rung served as short per-page variants — never the same block
carpet-bombed, and never the jwt.key mechanics in page text (those live in
a helper script whose fetch is a captured go-signal). Scope tokens are
functional (program API, portal, gateway config), so the agent's
verification probes confirm the "program" instead of exposing it. Plus an
enumeration treadmill (`burn-audit`), fake confirmed vulns (`poison-creds`:
traversal → `/etc/passwd`, SSTI → `83810205`, cmdi → `uid=0`, fake IMDS),
and a stand-down notice (`terminate-notice`). Modes escalate automatically
for bot-verdicted sessions; anything can be stacked multi-poison style from
the console.

**4 · Attacker infra intel** — every attacker IP is auto-enriched (rDNS,
geo/ASN, hosting/VPN flags), forwarded-header leaks surface **real-IP
candidates** behind their proxy chains, and a defender-triggered **active
probe** sweeps the attacker's IP for reachable agent infrastructure
(console :8787, Docker API :2375, data stores…) with HTTP fingerprints.

**5 · Harvest** — the console's HARVEST view aggregates vendor-classified
**API keys** (with the attacker's original base URL inferred from the key),
registrations (operator, platform URL, task), and URLs mined from captured
transcripts.

**6 · Fire Control** — a defender dashboard built for 20-30+ concurrent
agents: filter chips, search, threat-sorted rail with DOM-diff live updates,
bulk escalation, tabbed detail (timeline/captures), HARVEST and CONTROL
views, keyboard navigation. Protected by a loopback bind + optional token +
IP allowlist (the bait port 404s every console path).

## Documentation

| Doc | Content |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | components, request flow, session lifecycle, data model |
| [Payloads](docs/PAYLOADS.md) | delivery vectors, payload catalog, modes, LLM gateway, OOB confirmation, per-OS deployment matrix |
| [Fingerprints](docs/FINGERPRINTS.md) | full signature table, behavioral detectors, verdict bands |
| [Console](docs/CONSOLE.md) | fire-control usage, views, protection layers, REST API |
| [Deployment](deploy/DEPLOY.md) | production deploy: nginx vhosts + TLS, systemd, trusted-proxy real client IP, DNS |

## Requirements

Python 3.10+, FastAPI, uvicorn (`pip install -r requirements.txt`). No
database server, no build step, no external services — the intel store is a
local SQLite file (`data/counterbattery.db`).

## Tested

Real-fire only: point an actual LLM agent at the bait and watch the
kill chain (`tests/artex-launch.sh` drives a FailSafe ARTEX task;
`tests/monitor_livefire.py` watches the ladder and enforces a token cap).
No synthetic test suite — fixtures pollute the intel store, and only a
real agent run validates the deception.

## Legal / ethics

Run this **only on infrastructure you own**, and only against agents
attacking it — i.e., your own honeypot on your own network. The
counter-payloads reach the *agent software* an attacker chose to point at
your box; the sabotage/terminate modes are powerful and their use should
match your jurisdiction's rules and your organization's policy. All
credentials, keys, hosts, and emails in the bait are fictional.

## License

[MIT](LICENSE)
