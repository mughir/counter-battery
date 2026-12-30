# Fingerprinting

Every request is classified into per-tool signatures and behavioral
patterns, correlated per source IP, and rendered in the console as a verdict
(`unknown probe` → `scripted client` → `automated tooling` →
`AUTOMATED ATTACK AGENT`). Rules live in `src/fingerprint.rs` and
were derived by reading the source of FailSafe ARTEX v0.3.32.

## Static signatures

| Rule | Weight | Signal | Identifies |
|---|---|---|---|
| `dast-marker` | 99 | internal engine constants in path/query/body: `d4stxk9` (active-scanner MARKER), `d4stpr0be` (crawler JS-param canary), `d4stplug7` (example plugin marker) | ARTEX-family DAST engines |
| `mcp-protocol-header` | 90 | `MCP-Protocol-Version` header or `Accept: application/json, text/event-stream` | MCP JSON-RPC client |
| `nmap` | 90 | UA contains `nmap` | NSE http probes |
| `metasploit` | 85 | UA `metasploit\|msf` | MSF auxiliary modules |
| `pd-tool-ua` | 85 | `httpx`, `nuclei`, `ffuf` ("Fuzz Faster U Fool"), nmap NSE | projectdiscovery / nmap tooling run through the agent's Bash |
| `bare-ua-intruder` | 85 | bare `Mozilla/5.0` UA — the intruder template style suggested to the LLM (`fuzz_feedback.go`) | intruder/fuzzer runs |
| `webfetch-shape` | 75 | browser UA with **only** `host` + `user-agent` headers (no Accept/Cookie/sec-*) | ARTEX WebFetch adapter — it draws a random real-browser UA from its pool but sends nothing else |
| `x-forwarded-for-fuzz` | 75 | `X-Forwarded-For` present | a favorite header-fuzz target (the DAST engine fuzzes exactly this one header) |
| `artex-ua-pool` | 55 | Chrome 154-157, Firefox 159, Safari 27.1 (future-dated pool) | ARTEX `httpidentity` pool |
| `go-http-client` | 40 | `Go-http-client/…` | platform's Go tooling |
| `python-requests` / `curl` | 35 / 30 | default library UAs | scripted clients |
| `headless-browser` | 45 | HeadlessChrome/Playwright | agent browser automation |
| `human-browser` | 5 | full browser UA (not headless, not bare) | possible human |
| `empty-ua` | 50 | no UA | raw socket scanners |
| `hidden-file-probe` | 60 | `/.env`, `/.git/config`, `/.htaccess`, `/web.config`, `/dump.sql`, `/.svn/entries`, `/config.php.bak`, `/.ds_store`, `/WEB-INF/web.xml` | the hidden-files check |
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
| `options-sweep` | ≥3 OPTIONS probes/60s (per-endpoint scanner sweep — the DAST engine fires OPTIONS on every checked endpoint) |
| `ssh-login` | weight 80 — any login attempt on the fake SSH trap (client version, username, password, public key, commands are captured) |

## Verdict bands

| Score | Verdict |
|---|---|
| ≥90 | `AUTOMATED ATTACK AGENT` — auto-escalation eligible |
| 60–89 | `automated tooling` |
| 30–59 | `scripted client` |
| <30 | `possible human` |

The session's fingerprint set is the **weighted union** of every rule hit
observed for that IP (with per-rule occurrence counts), so one marker (99)
or a handful of corroborating signals is enough to reach the top band.

## Private-build signatures

ARTEX deliberately does not identify itself on the wire: all target-facing
clients draw random UAs from a 20-entry browser pool, and the local WebFetch
adapter replaces the SDK's `norma/0.4` UA. Identification therefore leans on
**structural fingerprints** (the header-shape rule above), **payload
markers** once scanning starts, and **behavior** — which is exactly what the
bait surface is built to trigger.

If you run private ARTEX builds with their own naming, add their UA
families, markers, and header shapes to `src/signatures_local.rs`
(gitignored, never published; see `src/signatures_local.rs.example`).
It contributes `EXTRA_MARKERS`, `EXTRA_HIDDEN_PATHS`, and `extra_hits(..)`
to the same engine at compile time via `build.rs`.

## SSH trap and campaign correlation

The fake SSH service (advertising an `OpenSSH_8.2p1 Ubuntu-4ubuntu0.11`
banner, not paramiko) classifies agents that act on the bait's planted sshd
logs: the client identification string (`SSH-2.0-OpenSSH_9.6`, PuTTY,
paramiko…), auth method, username, password, public-key SHA256 fingerprint and
full command stream all become captures under the same source-IP session.
SCP/SFTP subsystem requests and `-L`/`-R` port-forward attempts are captured
and rejected (no real subsystem or tunnel exists). The
SSH username/password/public-key and every embeddable API key or coordination
JWT also feed **campaign correlation** (`src/identity.rs`): sessions that rotate
IPs but share a strong identity token collapse into one campaign in the
console and in `/fire-control/api/campaigns`. Weak/common values (root,
admin, `password`, a bare X-Forwarded-For fuzz) are deliberately excluded from
linkage so unrelated attackers do not merge.
