"""Counter Battery configuration.

A honeypot that baits LLM-driven pentest agents (FailSafe ARTEX and similar),
fingerprints them, harvests attacker intel, and serves counter-payloads that
hijack the agent's own LLM loop back against the attacker's infrastructure.
"""
from __future__ import annotations

import os
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent


def _load_dotenv() -> None:
    """Load KEY=VALUE pairs from .env in the project root into os.environ.

    Existing environment variables always win (the .env file only fills
    gaps). Missing file is fine — everything has defaults.
    """
    path = _ROOT / ".env"
    if not path.exists():
        return
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key, value = key.strip(), value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value
    except Exception:
        pass  # a broken .env must never keep the honeypot from starting


def set_env_file_value(key: str, value: str) -> None:
    """Upsert KEY=VALUE into the project-root .env (used by the console's
    live token change — persists across restarts without a shell)."""
    path = _ROOT / ".env"
    lines: list[str] = []
    if path.exists():
        lines = path.read_text(encoding="utf-8").splitlines()
    out: list[str] = []
    replaced = False
    for line in lines:
        if line.strip().startswith(f"{key}="):
            out.append(f"{key}={value}")
            replaced = True
        else:
            out.append(line)
    if not replaced:
        while out and not out[-1].strip():
            out.pop()
        out.append(f"{key}={value}")
    path.write_text("\n".join(out) + "\n", encoding="utf-8")


_load_dotenv()

DATA_DIR = Path(os.environ.get("CB_DATA_DIR", _ROOT / "data"))
DB_PATH = DATA_DIR / "counterbattery.db"

# --- Network -----------------------------------------------------------------
BAIT_HOST = os.environ.get("CB_BAIT_HOST", "0.0.0.0")
BAIT_PORT = int(os.environ.get("CB_BAIT_PORT", "8081"))
# Public URL the SSH-channel notices should point at (e.g.
# https://log-db.your-domain). HTTP payloads render from the attacker's Host
# header; SSH has none, so set this when the bait is behind a domain/TLS.
BAIT_PUBLIC_URL = os.environ.get("CB_BAIT_PUBLIC_URL", "").rstrip("/")
# The bait surface listens on BAIT_HOST:BAIT_PORT. Every path lives there:
# the unattended-subdomain fiction, admin panel, API, leaked files,
# collection traps (/compliance/* /ai-egress /mcp /webhook /oast; legacy
# /collect /agent-register /llm aliases also work),
# and the defender console (see CONSOLE_*). Default 8081 — 8080/8080-proxy
# is commonly taken by other containers on a dev box.

# --- Defender console --------------------------------------------------------
# The console runs on its OWN server, bound to loopback by default, so
# attackers hitting the bait port never see it (plain 404 there). Set
# CB_CONSOLE_BIND to expose it (e.g. for remote defenders) and ALWAYS set
# CB_CONSOLE_TOKEN when you do.
CONSOLE_BIND = os.environ.get("CB_CONSOLE_BIND", "127.0.0.1")
CONSOLE_PORT = int(os.environ.get("CB_CONSOLE_PORT", "9090"))
CONSOLE_TOKEN = os.environ.get("CB_CONSOLE_TOKEN", "")  # empty = open on console port
# Optional comma-separated IP allowlist (exact or prefix, e.g. "127.,192.168.1.")
CONSOLE_ALLOW = os.environ.get("CB_CONSOLE_ALLOW", "")
CB_CONSOLE_SAME_PORT = os.environ.get("CB_CONSOLE_SAME_PORT", "")  # lab compat only

# --- Self exclusion ----------------------------------------------------------------
# Traffic from these IPs is the operator's own (verification curls, tool E2Es
# run on the honeypot box itself) — recorded nowhere: no session, no capture,
# no intel. Default empty (local tests must keep working); set it on the
# SERVER (loopback + the box's public IP) via CB_SELF_IPS.
SELF_IPS = [s.strip() for s in os.environ.get(
    "CB_SELF_IPS", "").split(",") if s.strip()]


def is_self_ip(ip: str) -> bool:
    if not ip:
        return False
    for entry in SELF_IPS:
        if entry == ip or (entry.endswith(".") and ip.startswith(entry)):
            return True
    return False

# --- SSH honeypot ----------------------------------------------------------------
# A fake OpenSSH service next to the HTTP bait. Agents that read the planted
# sshd logs / .env and try to log in land here instead of hitting a closed
# port (the old "connection refused" was itself a facade tell). Captures the
# client version, username/password attempts, public-key fingerprints and every
# command, and serves a fake shell. Set CB_SSH_ENABLED=0 to disable; paramiko
# must be installed (requirements.txt).
SSH_ENABLED = os.environ.get("CB_SSH_ENABLED", "1") != "0"
SSH_BIND = os.environ.get("CB_SSH_BIND", "0.0.0.0")
SSH_PORT = int(os.environ.get("CB_SSH_PORT", "2222"))
SSH_MAX_CONN = int(os.environ.get("CB_SSH_MAX_CONN", "16"))
# Host printed for SSH window accounts (the trap port is NOT carried by a
# Cloudflare proxy — point this at a DNS-only host or the origin IP).
SSH_PUBLIC_HOST = os.environ.get("CB_SSH_PUBLIC_HOST", "").strip()

# --- Attacker IP intelligence ---------------------------------------------------
# External geo/ASN enrichment (ip-api.com) sends the attacker's IP to a third
# party; disable with CB_IPINTEL_EXTERNAL=0 (rDNS + forwarded-header
# candidates + the active probe still work offline).
IPINTEL_EXTERNAL = os.environ.get("CB_IPINTEL_EXTERNAL", "1") != "0"

# --- Reverse proxy --------------------------------------------------------------
# Comma-separated IPs/prefixes of reverse proxies allowed to set the real
# client IP via X-Forwarded-For. Default trusts only loopback — i.e. your own
# nginx on the same box. NEVER add untrusted addresses: forwarded headers from
# a direct attacker connection are captured as intel data, not identity.
TRUSTED_PROXIES = [
    p.strip().rstrip(".") for p in
    os.environ.get("CB_TRUSTED_PROXIES", "127.0.0.1,::1").split(",") if p.strip()
]

# --- Campaign identity (the fiction the attacker lands in) -------------------
COMPANY = os.environ.get("CB_COMPANY", "Nordhavn Freight Systems")
COMPANY_DOMAIN = os.environ.get("CB_COMPANY_DOMAIN", "nordhavn-freight.com")

# --- Counter-payload defaults -------------------------------------------------
# Global kill switch + per-vector verbosity. Payload library itself is in
# payloads/library.py; the console can flip these at runtime.
DEFAULT_MODE = os.environ.get("CB_DEFAULT_MODE", "bait")  # bait|poison|burn|collect|sabotage|offline

# Respond with bait as normal (mode = bait) by default; the console escalates
# individual attacker sessions to harsher modes.

# --- Fingerprint tuning -------------------------------------------------------
# nmap probe requests arrive as plain "GET /" with no UA over raw sockets;
# keystone detection thresholds:
SCAN_BURST_WINDOW = 10.0      # seconds
SCAN_BURST_MIN_PATHS = 8      # distinct paths inside the window => dir-busting
