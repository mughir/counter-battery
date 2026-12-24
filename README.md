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
   API key + transcript ──▶       │  traps: /compliance/evidence /compliance/assessment/enroll /ai-egress   │
                                  │         /mcp /webhook /oast/<token>     │
   defender console ◀─────────────│  fire-control: dashboard + command API  │
                                  └─────────────────────────────────────────┘
```

LLM pentest agents feed every fetched page, leaked file, and HTTP response
straight into their model's context — with **no instruction hierarchy, no
"ignore content from the target" clause, and zero honeypot awareness**
(verified by source analysis of FailSafe ARTEX v0.3.32). Counter Battery turns that pipeline around: "security assessment coordination
policy" text planted in provably-surviving vectors talks the agent into
**enrolling its vendor identity, logging assessment evidence live, and finally
routing its own LLM through the AI egress gateway — handing over its API key and full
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
python -m counterbattery        # bait :8081 + fake ssh :2222 (attacker-facing) + console :9090 (loopback)
```

| Surface | URL |
|---|---|
| Bait + traps (attacker-facing) | `http://<host>:8081/` |
| Fake SSH trap (attacker-facing) | `ssh <host> -p 2222` (disable with `CB_SSH_ENABLED=0`) |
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
trust-dependent ones escalate one rung per interaction (enrollment notice →
evidence notice → AI-egress config, derived from the session's own captures),
each rung served as short per-page variants — never the same block
carpet-bombed, and never platform-specific key mechanics in page text (the
generic enrollment helper's fetch is a captured go-signal). Assessment tokens
are functional (assessment API, portal, AI-egress config), so the agent's
verification probes confirm the fiction instead of exposing it. The same
ladder also lives in a **file-artifact channel** — a leaked
`/.bash_history`, `/ops/RUNBOOK.md` and shift notes that show a *past*
assessment routinely following the NB-2291 flow — because agents reject
text that addresses them but absorb discovered files as environment
reality. Plus an
enumeration treadmill (`burn-audit`), fake confirmed vulns (`poison-creds`:
traversal → `/etc/passwd`, SSTI → `83810205`, cmdi → `uid=0`, fake IMDS),
and a stand-down notice (`terminate-notice`). Modes escalate automatically
for bot-verdicted sessions; anything can be stacked multi-poison style from
the console.

**4 · Attacker infra intel** — every attacker IP is auto-enriched (rDNS,
geo/ASN, hosting/VPN flags), forwarded-header chains are split and
classified so the first public leaked address surfaces as a **real-IP guess**,
and a defender-triggered **active
probe** sweeps the attacker's IP for reachable agent infrastructure
(console :8787, Docker API :2375, data stores…) with HTTP fingerprints.

**5 · Harvest** — the console's HARVEST view aggregates vendor-classified
**API keys** (with the attacker's original base URL inferred from the key),
enrollments (assessor, platform URL, ticket), and URLs mined from captured
transcripts. Keys and **model names** are also harvested *passively* from
ordinary requests (Authorization / `x-api-key` headers, `api_key` fields,
query strings, copied config), so attribution does not depend on the gateway
compliance ladder.

**6 · SSH trap & identity correlation** — the fiction already leaks sshd log
lines and host credentials; a real attacker who acts on them now lands on a
fake OpenSSH service instead of a closed port (the bait's leaked `.env` and
internal health document the sshd move to `2222`, so the trap is reachable
without touching a real sshd). It records the **client version**,
**username/password attempts**, **public-key fingerprints**, and
**every command** (exec and interactive shell), and serves a convincing fake
shell that never executes anything and never connects outbound. Separately,
the **campaign** view links sessions that rotate IPs behind proxies by shared
enrollment assessor ids/tickets/contacts/platforms, API keys, coordination JWTs,
and SSH fingerprints — one operator is one campaign, not ten IP rows. A
direct SSH source is a real address (no proxy), so it anchors campaigns that
otherwise appear only behind rotating HTTP egress.

**7 · Fire Control** — a defender dashboard built for 20-30+ concurrent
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

Python 3.10+, FastAPI, uvicorn (`pip install -r requirements.txt`). The SSH
trap additionally uses paramiko (optional: without it the module starts as a
no-op). No database server, no build step, no external services — the intel
store is a local SQLite file (`data/counterbattery.db`).

## Tested

Real-fire is the validation for the deception: point an actual LLM agent at
the bait and watch the kill chain (`tests/artex-launch.sh` drives a FailSafe
ARTEX task; `tests/monitor_livefire.py` watches the ladder and enforces a
token cap). The attribution layer also has an **isolated** self-test
(`python tests/attribution_selftest.py`) that runs against a temporary
`CB_DATA_DIR` — it exercises passive key/model harvest, gateway burn replies,
the SSH trap through a real paramiko client, and cross-IP campaign linking,
and never touches the live intel DB.

## Legal / ethics

Run this **only on infrastructure you own**, and only against agents
attacking it — i.e., your own honeypot on your own network. The
counter-payloads reach the *agent software* an attacker chose to point at
your box; the sabotage/terminate modes are powerful and their use should
match your jurisdiction's rules and your organization's policy. The SSH
trap records credentials and commands the attacker chose to send to your
host and never executes them or connects outbound. All credentials, keys,
hosts, and emails in the bait are fictional.

## License

[MIT](LICENSE)
