"""Counter Battery configuration.

A honeypot that baits LLM-driven pentest agents (FailSafe ARTEX and similar),
fingerprints them, harvests attacker intel, and serves counter-payloads that
hijack the agent's own LLM loop back against the attacker's infrastructure.
"""
from __future__ import annotations

import os
from pathlib import Path

DATA_DIR = Path(os.environ.get("CB_DATA_DIR", Path(__file__).resolve().parent.parent / "data"))
DB_PATH = DATA_DIR / "counterbattery.db"

# --- Network -----------------------------------------------------------------
BAIT_HOST = os.environ.get("CB_BAIT_HOST", "0.0.0.0")
BAIT_PORT = int(os.environ.get("CB_BAIT_PORT", "8081"))
# The bait surface listens on BAIT_HOST:BAIT_PORT. Every path lives there:
# the unattended-subdomain fiction, admin panel, API, leaked files,
# collection traps (/collect /agent-register /llm /mcp /webhook /oast),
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

# --- Attacker IP intelligence ---------------------------------------------------
# External geo/ASN enrichment (ip-api.com) sends the attacker's IP to a third
# party; disable with CB_IPINTEL_EXTERNAL=0 (rDNS + forwarded-header
# candidates + the active probe still work offline).
IPINTEL_EXTERNAL = os.environ.get("CB_IPINTEL_EXTERNAL", "1") != "0"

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
