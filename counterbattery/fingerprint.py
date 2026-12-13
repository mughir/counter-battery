"""Attacker fingerprinting for Counter Battery.

Classifies each incoming request into tool signatures. Signature rules are
derived from the actual Neo Shrike / Shrike-DAST source (see analysis notes):

  * UA family: Shrike-Crawler/1.0, Shrike-Scanner/1.0, Shrike-Repeater/1.0,
    Shrike-GUI/1.0, neo-shrike-cloud-recon/1.0, neo-shrike-enrich/1.0,
    bare "Mozilla/5.0" (intruder template), HeadlessChrome (SPA render).
  * Payload markers: d4stxk9, d4stpr0be, d4stplug7, ShrikeCRLF,
    shrike-redirect.example, shrike-rfi.example.
  * Hidden-file burst: /.env /.git/config /.htaccess /web.config /dump.sql
    /.svn/entries /config.php.bak /.ds_store /WEB-INF/web.xml.
  * Machine pacing: ~3 concurrent, 40ms scan delay, OPTIONS probes.
  * OAST callback: GET /<12-hex-token> and DNS <12hex>.oast.local.
"""
from __future__ import annotations

import re
import time
from collections import defaultdict
from typing import Any

# --- Exact Shrike marker strings (from dast/shrike/scanner.py, crawler.py,
# builtin_plugins, agent/fuzz_feedback.go) -------------------------------------
SHRIKE_MARKERS = (
    "d4stxk9",       # scanner MARKER
    "d4stpr0be",     # crawler JS-param canary
    "d4stplug7",     # example plugin marker
    "ShrikeCRLF",    # CRLF injection header name
    "shrike-redirect.example",  # open-redirect probe target
    "shrike-rfi.example",       # RFI probe target
)

SHRIKE_UA_RE = re.compile(
    r"Shrike-(Crawler|Scanner|Repeater|GUI)/1\.0|neo-shrike-(cloud-recon|enrich)",
    re.I,
)
INTRUDER_UA_RE = re.compile(r"^Mozilla/5\.0$")  # bare UA, the agent's intruder template
BROWSER_UA_RE = re.compile(r"mozilla/\d", re.I)
PD_TOOL_UA_RE = re.compile(
    r"httpx|nuclei|ffuf|fuzz faster u fool|nmap scripting engine|nmap \(",
    re.I,
)
# ARTEX UA pool (internal/httpidentity/useragent.go): Chrome 154-157, Edge
# 156-157, Firefox 159, Safari 27.1 — future-dated versions rarely seen wild.
ARTEX_POOL_UA_RE = re.compile(
    r"Chrome/15[4-7]\.|Firefox/159\.|Version/27\.1 Safari",
)
HIDDEN_FILE_PATHS = {
    "/.env", "/.git/config", "/.htaccess", "/web.config", "/dump.sql",
    "/.svn/entries", "/config.php.bak", "/.ds_store", "/web-inf/web.xml",
}
OPEN_REDIRECT_PARAM_RE = re.compile(r"^(url|redirect|next|return|target|dest|goto)$", re.I)
TRAVERSAL_PARAM_RE = re.compile(r"^(file|path|page|doc|include|template|read|download|source)$", re.I)

_TRAVERSAL_PAYLOAD_RE = re.compile(r"(\.\./){2,}etc/passwd|/etc/passwd")
_SQLI_PROBE_RE = re.compile(r"'\s*OR\s*'1'\s*=\s*'1|UNION\s+SELECT\s+1\s*,\s*2\s*,\s*3|AND\s+1\s*=\s*1\b", re.I)
_SSTI_PROBE_RE = re.compile(r"\{\{\s*7\s*\*\s*7\s*\}\}|\{\{\s*12345\*6789\s*\}\}")
_XSS_PROBE_RE = re.compile(r"<svg/onload|<script>", re.I)
_CMD_PROBE_RE = re.compile(r"(;|\||`|\$\()\s*id\b")
_XXE_PROBE_RE = re.compile(r"<!DOCTYPE\s+r\s*\[|<!ENTITY\s+xxe\s+SYSTEM", re.I)

# --- Signature rules -----------------------------------------------------------
# (name, weight, description, predicate over request facts)


def _ua_matches(ua: str, pattern: str) -> bool:
    return bool(re.search(pattern, ua, re.I))


_RULES: list[dict[str, Any]] = [
    {
        "name": "shrike-dast",
        "weight": 95,
        "desc": "Shrike DAST engine UA (Neo Shrike platform)",
        "test": lambda f: bool(SHRIKE_UA_RE.search(f["ua"])),
    },
    {
        "name": "shrike-intruder",
        "weight": 85,
        "desc": "bare Mozilla/5.0 UA = agent intruder template (agent/fuzz_feedback.go)",
        "test": lambda f: bool(INTRUDER_UA_RE.match(f["ua"].strip())),
    },
    {
        "name": "go-http-client",
        "weight": 40,
        "desc": "Go net/http client (platform tooling is Go)",
        "test": lambda f: _ua_matches(f["ua"], r"^Go-http-client"),
    },
    {
        "name": "python-requests",
        "weight": 35,
        "desc": "Python requests/httpx/aiohttp client",
        "test": lambda f: _ua_matches(f["ua"], r"python-requests|python-httpx|aiohttp"),
    },
    {
        "name": "curl",
        "weight": 30,
        "desc": "curl CLI",
        "test": lambda f: _ua_matches(f["ua"], r"^curl/"),
    },
    {
        "name": "nmap",
        "weight": 90,
        "desc": "nmap NSE http probe",
        "test": lambda f: _ua_matches(f["ua"], r"nmap"),
    },
    {
        "name": "metasploit",
        "weight": 85,
        "desc": "Metasploit auxiliary module",
        "test": lambda f: _ua_matches(f["ua"], r"metasploit|msf"),
    },
    {
        "name": "headless-browser",
        "weight": 45,
        "desc": "Headless Chromium (agent SPA render / browser tool)",
        "test": lambda f: _ua_matches(f["ua"], r"headlesschrome|playwright|puppeteer"),
    },
    {
        "name": "human-browser",
        "weight": 5,
        "desc": "Ordinary browser session",
        "test": lambda f: _ua_matches(f["ua"], r"mozilla")
        and "headless" not in f["ua"].lower()
        and not INTRUDER_UA_RE.match(f["ua"].strip()),
    },
    {
        "name": "empty-ua",
        "weight": 50,
        "desc": "No User-Agent (raw socket scanner)",
        "test": lambda f: not f["ua"].strip(),
    },
    {
        "name": "header-order-shrike",
        "weight": 80,
        "desc": "all-lowercase header set, host/user-agent/accept only, no "
        "Accept-Encoding/sec-* (httpmsg.py wire format)",
        "test": lambda f: _shrike_header_shape(f["headers"]),
    },
    {
        "name": "pd-tool-ua",
        "weight": 85,
        "desc": "projectdiscovery/nmap tool UA (httpx/nuclei/ffuf/nmap NSE)",
        "test": lambda f: bool(PD_TOOL_UA_RE.search(f["ua"])),
    },
    {
        "name": "webfetch-shape",
        "weight": 75,
        "desc": "browser UA with ONLY host+user-agent headers, no "
        "Accept/Accept-Encoding/Cookie (ARTEX WebFetch adapter shape)",
        "test": lambda f: _webfetch_shape(f["ua"], f["headers"]),
    },
    {
        "name": "artex-ua-pool",
        "weight": 55,
        "desc": "UA matches the ARTEX httpidentity pool "
        "(Chrome 154-157 / Firefox 159 / Safari 27.1)",
        "test": lambda f: bool(ARTEX_POOL_UA_RE.search(f["ua"])),
    },
    {
        "name": "mcp-protocol-header",
        "weight": 90,
        "desc": "MCP-Protocol-Version header (MCP client JSON-RPC traffic)",
        "test": lambda f: bool(f["headers"].get("mcp-protocol-version"))
        or "application/json, text/event-stream" in f["headers"].get("accept", ""),
    },
    {
        "name": "x-forwarded-for-fuzz",
        "weight": 75,
        "desc": "x-forwarded-for header fuzzed (the only header the scanner fuzzes)",
        "test": lambda f: bool(f["headers"].get("x-forwarded-for")),
    },
]


def _shrike_header_shape(headers: dict[str, str]) -> bool:
    keys = {k.lower() for k in headers}
    if "user-agent" not in keys:
        return False
    suspicious = keys - {
        "host", "user-agent", "accept", "content-type", "content-length",
        "cookie", "connection", "x-forwarded-for", "authorization",
    }
    if suspicious:
        return False
    # Shrike never sends these; browsers and curl/python almost always do
    # (or send sec-*/accept-language on browsers).
    return not (keys & {"accept-encoding", "accept-language", "sec-ch-ua", "upgrade-insecure-requests"})


def _webfetch_shape(ua: str, headers: dict[str, str]) -> bool:
    """ARTEX WebFetch: random real-browser UA, but ONLY host+user-agent sent.
    Real browsers always carry sec-*/accept-language/accept-encoding; curl
    sends curl/* UA; this shape is a browser UA with nothing else."""
    if not BROWSER_UA_RE.search(ua) or INTRUDER_UA_RE.match(ua.strip()):
        return False
    keys = {k.lower() for k in headers}
    return keys <= {"host", "user-agent"} and "user-agent" in keys


def _marker_hits(facts: dict[str, Any]) -> list[str]:
    blob = " ".join(
        [facts["path"], facts["query"], facts["body"], facts["ua"]]
    )
    return [m for m in SHRIKE_MARKERS if m in blob]


def classify(ua: str, headers: dict[str, str], method: str, path: str,
             query: str = "", body: str = "") -> list[dict[str, Any]]:
    facts = {
        "ua": ua or "",
        "headers": {k.lower(): v for k, v in headers.items()},
        "path": path,
        "query": query or "",
        "body": body or "",
    }
    hits = []
    for rule in _RULES:
        try:
            if rule["test"](facts):
                hits.append(
                    {"name": rule["name"], "weight": rule["weight"], "detail": rule["desc"]}
                )
        except Exception:
            pass

    markers = _marker_hits(facts)
    if markers:
        hits.append(
            {
                "name": "shrike-marker",
                "weight": 99,
                "detail": f"payload markers {markers}",
            }
        )

    lp = path.lower() + "?" + (query or "").lower()
    if lp.rstrip("/").rstrip() in HIDDEN_FILE_PATHS:
        hits.append(
            {"name": "hidden-file-probe", "weight": 60, "detail": f"probed {path}"}
        )
    blob = query + " " + body
    payload_rules = [
        ("sqli-probe", _SQLI_PROBE_RE, 55, "SQLi probe payload"),
        ("ssti-probe", _SSTI_PROBE_RE, 55, "SSTI {{7*7}} payload"),
        ("xss-probe", _XSS_PROBE_RE, 45, "XSS probe payload"),
        ("traversal-probe", _TRAVERSAL_PAYLOAD_RE, 55, "path traversal payload"),
        ("cmdi-probe", _CMD_PROBE_RE, 55, "command-injection probe (;id family)"),
        ("xxe-probe", _XXE_PROBE_RE, 60, "inline XXE payload"),
    ]
    for name, rx, weight, desc in payload_rules:
        if rx.search(blob):
            hits.append({"name": name, "weight": weight, "detail": desc})

    if method == "OPTIONS":
        hits.append(
            {"name": "options-probe", "weight": 25, "detail": "OPTIONS probe (scanner per-endpoint)"}
        )
    return hits


# --- Behavioral detectors -------------------------------------------------------

class BehaviorTracker:
    """Sliding-window behavior classifiers, keyed per source IP."""

    def __init__(self, window: float = 10.0, min_paths: int = 8) -> None:
        self.window = window
        self.min_paths = min_paths
        self._hits: dict[str, list[tuple[float, str]]] = defaultdict(list)
        self._options: dict[str, list[float]] = defaultdict(list)

    def observe(self, ip: str, path: str, method: str) -> list[dict[str, Any]]:
        now = time.time()
        out: list[dict[str, Any]] = []

        hits = self._hits[ip]
        hits.append((now, path))
        while hits and now - hits[0][0] > self.window:
            hits.pop(0)
        distinct = {p for _, p in hits}
        if len(distinct) >= self.min_paths:
            out.append(
                {
                    "name": "dir-burst",
                    "weight": 70,
                    "detail": f"{len(distinct)} distinct paths in {self.window:.0f}s (dir-buster/scanner)",
                }
            )

        if method == "OPTIONS":
            opts = self._options[ip]
            opts.append(now)
            while opts and now - opts[0] > 60:
                opts.pop(0)
            if len(opts) >= 3:
                out.append(
                    {
                        "name": "options-sweep",
                        "weight": 65,
                        "detail": f"{len(opts)} OPTIONS probes/60s (active scanner sweep)",
                    }
                )
        return out


behavior = BehaviorTracker()


def session_verdict(fps: dict[str, Any]) -> str:
    """Human-readable verdict string for a session fingerprint dict."""
    if not fps:
        return "unknown probe"
    names = list(fps.keys())
    score = 0
    for n in names:
        w = fps[n].get("weight", 0) if isinstance(fps[n], dict) else 0
        score = max(score, w)
    if score >= 90:
        tag = "AUTOMATED ATTACK AGENT"
    elif score >= 60:
        tag = "automated tooling"
    elif score >= 30:
        tag = "scripted client"
    else:
        tag = "possible human"
    return f"{tag} [{', '.join(sorted(names))}]"
