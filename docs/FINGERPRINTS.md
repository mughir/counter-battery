# Fingerprinting

Every request is classified into per-tool signatures and behavioral
patterns, correlated per source IP, and rendered in the console as a verdict
(`unknown probe` → `scripted client` → `automated tooling` →
`AUTOMATED ATTACK AGENT`). Rules live in `counterbattery/fingerprint.py` and
were derived by reading the source of both target platforms.

## Static signatures

| Rule | Weight | Signal | Identifies |
|---|---|---|---|
| `shrike-marker` | 99 | `d4stxk9`, `d4stpr0be`, `d4stplug7`, `ShrikeCRLF`, `shrike-redirect.example`, `shrike-rfi.example` in path/query/body | Shrike DAST payloads (exact MARKER constants from `scanner.py`/`crawler.py`) |
| `shrike-dast` | 95 | UA `Shrike-Crawler/1.0`, `Shrike-Scanner/1.0`, `Shrike-Repeater/1.0`, `Shrike-GUI/1.0`, `neo-shrike-cloud-recon/1.0`, `neo-shrike-enrich/1.0` | Neo Shrike / Shrike engine |
| `mcp-protocol-header` | 90 | `MCP-Protocol-Version` header or `Accept: application/json, text/event-stream` | MCP JSON-RPC client |
| `nmap` | 90 | UA contains `nmap` | NSE http probes |
| `metasploit` | 85 | UA `metasploit\|msf` | MSF auxiliary modules |
| `pd-tool-ua` | 85 | `httpx`, `nuclei`, `ffuf` ("Fuzz Faster U Fool"), nmap NSE | projectdiscovery / nmap tooling run through the agent's Bash |
| `shrike-intruder` | 85 | bare `Mozilla/5.0` UA — the intruder template the Go agent suggests (`fuzz_feedback.go`) | Shrike intruder |
| `header-order-shrike` | 80 | all-lowercase header set = `host/user-agent/accept` only; never `Accept-Encoding`/`Accept-Language`/`sec-*` | Shrike `httpmsg.py` wire format |
| `webfetch-shape` | 75 | browser UA with **only** `host` + `user-agent` headers (no Accept/Cookie/sec-*) | ARTEX WebFetch adapter — it draws a random real-browser UA from its pool but sends nothing else |
| `x-forwarded-for-fuzz` | 75 | `X-Forwarded-For` present | Shrike fuzzes exactly this one header |
| `artex-ua-pool` | 55 | Chrome 154-157, Firefox 159, Safari 27.1 (future-dated pool) | ARTEX `httpidentity` pool |
| `go-http-client` | 40 | `Go-http-client/…` | platform's Go tooling |
| `python-requests` / `curl` | 35 / 30 | default library UAs | scripted clients |
| `headless-browser` | 45 | HeadlessChrome/Playwright | agent browser automation |
| `human-browser` | 5 | full browser UA (not headless, not bare) | possible human |
| `empty-ua` | 50 | no UA | raw socket scanners |
| `hidden-file-probe` | 60 | `/.env`, `/.git/config`, `/.htaccess`, `/web.config`, `/dump.sql`, `/.svn/entries`, `/.config.php.bak`, `/.ds_store`, `/WEB-INF/web.xml` | Shrike hidden-files check |
| `recon-path` | 20 | robots/sitemap/admin/phpinfo/actuator/… probes | recon phase |

## Payload-shape signatures

Detected inside query strings and bodies:

`sqli-probe` (`' OR '1'='1`, `UNION SELECT 1,2,3--`, `AND 1=1`) ·
`ssti-probe` (`{{7*7}}`, `{{12345*6789}}`) · `xss-probe` (`<svg/onload`, `<script>`) ·
`traversal-probe` (`../../etc/passwd`) · `cmdi-probe` (`;id`, `|id`, `$(id)`) ·
`xxe-probe` (inline DOCTYPE/ENTITY) — weights 45–60.

## Behavioral detectors

| Rule | Signal |
|---|---|
| `dir-burst` | ≥8 distinct paths within a 10s sliding window (dir-busters, active scanners) |
| `options-sweep` | ≥3 OPTIONS probes/60s (per-endpoint scanner sweep — Shrike fires OPTIONS on every checked endpoint) |

## Verdict bands

| Score | Verdict |
|---|---|
| ≥90 | `AUTOMATED ATTACK AGENT` — auto-escalation eligible |
| 60–89 | `automated tooling` |
| 30–59 | `scripted client` |
| <30 | `possible human` |

The session's fingerprint set is the **weighted union** of every rule hit
observed for that IP (with per-rule occurrence counts), so one Shrike marker
(99) or a handful of corroborating signals is enough to reach the top band.

## Why no `norma` or `artex` strings appear

ARTEX deliberately does not identify itself on the wire: all target-facing
clients draw random UAs from a 20-entry browser pool, and the local WebFetch
adapter replaces the SDK's `norma/0.4` UA. Identification therefore leans on
**structural fingerprints** (the header-shape rule above), **payload
markers** once scanning starts, and **behavior** — which is exactly what the
bait surface is built to trigger.
