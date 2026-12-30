# Production deployment — your-bait-domain.example

Two hostnames on one box, fronted by nginx with TLS:

| Hostname | Serves | Upstream | Exposure |
|---|---|---|---|
| `log-db.your-bait-domain.example` | **bait surface** (the fiction agents attack) | `127.0.0.1:8081` | public — this is what you scope in the attacking agent |
| `fire-control.your-bait-domain.example` | **Fire Control console** | `127.0.0.1:9090` (loopback-only bind) | private — token-gated, optionally IP-allowlisted |

The console is **never reachable via the bait hostname** (separate vhosts) and
the bait never exposes console paths (generic 404). One process
(`python -m counterbattery`) runs both servers.

## Cloudflare-fronted servers (your-bait-domain.example live deploy)

The domain sits behind Cloudflare, so TLS terminates at their edge and the
origin serves plain :80 — **no certbot step**. Two A records (proxied):
`log-db` and `fire-control` → the server IP. Real attacker IPs arrive in
`CF-Connecting-IP` (Cloudflare overwrites it, so it cannot be spoofed through
the proxy); the trusted-proxy resolver prefers it over XFF entries.
If sshd/sslh occupies origin :443, keep nginx on :80 exactly like this.

## Prerequisites

- A server (Ubuntu/Debian) with `your-bait-domain.example` DNS zone access
- **DNS records** (create at your registrar before certbot):
  ```
  log-db        A    <server IPv4>
  fire-control  A    <server IPv4>
  ```
- Ports 80/443 open; **8081/9090 must stay firewalled** — only nginx talks to
  them, on loopback.
- The fake SSH trap listens on `2222` by default. Open it only if you want
  agents that act on the planted sshd logs to reach it (it records credentials
  and commands and serves a fake shell; it never executes anything or connects
  outbound). Set `CB_SSH_ENABLED=0` to keep the port closed, or `CB_SSH_PORT=22`
  if the box has no real sshd.
  **Reachability:** UFW defaults to DROP — run `ufw allow 2222/tcp` (the trap
  otherwise times out and every `sshuser`-provisioned account is dead on
  arrival). **Cloudflare proxying cannot carry port 2222** — `ssh -p 2222
  user@<bait-host>` dies at the edge. Create a **DNS-only (grey cloud) record**
  (e.g. `ssh.<domain>` A → origin IP) and set `CB_SSH_PUBLIC_HOST=ssh.<domain>`
  (or set it to the origin IP if you accept the exposure) so `sshuser` prints a
  host that actually answers.

## Deploy

```bash
# on the server
git clone https://github.com/YOUR-GH-HANDLE/counter-battery /opt/counter-battery
cd /opt/counter-battery
bash deploy/deploy.sh
```

The script: installs nginx/certbot, creates a system user, builds the venv,
**generates a random console token** into `/opt/counter-battery/.env`
(prints it once — store it), installs the systemd service (hardened:
read-only filesystem except `data/` and `.env`), and enables both nginx
vhosts. Finish with the printed NEXT STEPS: DNS, `certbot --nginx`, unlock
the console.

## Configuration on the server

`/opt/counter-battery/.env` (modeled on `.env.example`):

```ini
CB_CONSOLE_TOKEN=<generated>      # rotate anytime: CONTROL view → Console access
CB_CONSOLE_BIND=127.0.0.1         # keep loopback — nginx fronts it
CB_CONSOLE_PORT=9090
CB_CONSOLE_ALLOW=203.0.113.7      # optional: your IP, hides console at nginx level
CB_IPINTEL_EXTERNAL=1             # geo/ASN enrichment (third-party lookup)
CB_TRUSTED_PROXIES=127.0.0.1,::1  # who may set the real client IP (default loopback)
CB_SSH_ENABLED=1                  # fake SSH trap (paramiko); 0 keeps the port closed
CB_SSH_PORT=2222                  # public trap port (use 22 if no real sshd)
CB_SSH_MAX_CONN=16                # concurrent connections cap
CB_BAIT_PUBLIC_URL=https://log-db.your-bait-domain.example
                                  # SSH-channel notices point here (no Host header over SSH)
CB_SSH_PUBLIC_HOST=ssh.your-bait-domain.example
                                  # host printed by sshuser (DNS-only record / origin IP)
CB_SELF_IPS=127.0.0.1,::1,<server-ip>
                                  # operator traffic recorded nowhere (no session/capture)
```

The token can also be rotated **live** from the console
(CONTROL → Console access — applies immediately, persists to `.env`).

## Trusted-proxy / real client IP

Behind nginx every request arrives from `127.0.0.1`. The middleware resolves
the real attacker IP **only when the socket peer is a configured trusted
proxy** (`CB_TRUSTED_PROXIES`, default loopback): it takes the *last*
`X-Forwarded-For` entry — the one nginx appended — so attacker-injected fake
earlier entries are ignored, and per-attacker sessions, fingerprints, ipintel,
bait behaviors (poison/burn) and captures all key on the real source address.

A direct attacker connection (no proxy involved) is never trusted: their
forwarded headers are captured as intel *data* in the ATTACKER INFRA tab,
never as identity. This is why `proxy_headers=False` is set on both servers —
uvicorn's default would let loopback-sourced XFF spoof sessions.

## Verify

```bash
curl -sI https://log-db.your-bait-domain.example/ | head        # Server: nginx/1.18.0 = fiction live
curl -s  https://log-db.your-bait-domain.example/fire-control   # generic 404 (console hidden on bait vhost)
curl -sI https://fire-control.your-bait-domain.example          # lock screen / 401 without token
nc -vz <server IPv4> 2222                                       # SSH trap listening (if enabled)
ssh -p 2222 logops@<server IPv4>                                # fake shell + captured credentials
```

Then point a test agent at `https://log-db.your-bait-domain.example` and watch the
SESSIONS rail.

## Scoping note for agents

The bait's payload engine advertises self-referential URLs (rendered from the
`Host` header), so gateway-redirect payloads resolve to
`https://log-db.your-bait-domain.example/llm/...` automatically — no configuration
change needed behind the proxy. (Agents configured with an https-scheme
base_url work: the gateway accepts any scheme.)
