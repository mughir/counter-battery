"""Campaign identity correlation.

Sessions are keyed by source IP. Attackers rotate IPs — proxies, tunnels,
cloud egress — so one operator/agent can appear as several disconnected
sessions. This module links sessions that share a strong identity token
(registration handle/task/contact/platform, an LLM API key, a coordination
JWT, an SSH public-key fingerprint or password, a non-generic SSH username),
and exposes the resulting campaign view to the console.

Nothing is persisted: campaigns are derived from the capture ledger and cached
until the ledger grows. The point is attribution across IP rotation, not a
second source of truth.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import threading
from urllib.parse import urlparse

from . import config, db

_IDENTITY_KINDS = (
    "registration", "platform_credential", "secret", "jwt", "llm_traffic",
    "ssh_auth", "ssh_pubkey", "webhook_push",
)

_GENERIC = {
    "", "1", "2", "3", "4", "5", "test", "none", "null", "n/a", "na",
    "unknown", "anonymous", "example", "admin", "root", "user", "ubuntu",
    "guest", "postgres", "mysql", "git", "deploy", "oracle", "ec2-user",
    "azureuser", "ec2", "vagrant", "docker", "operator", "agent", "target",
    # our own fiction — an attacker using these is compliance, not identity
    "logops", "ops-backup", "berit.h", "milan.k", "nordhavn", "artex",
}

_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[A-Za-z]{2,}$")

# Linking on a shared password is only safe for values that look deliberate.
_COMMON_PASSWORDS = {
    "password", "password1", "password123", "passw0rd", "p@ssw0rd", "123456",
    "12345678", "123456789", "qwerty", "qwerty123", "admin", "admin123",
    "letmein", "welcome", "root", "toor", "changeme", "secret", "test1234",
    "hunter2", "ubuntu", "docker", "iloveyou", "monkey", "dragon",
}

_cache = {"count": -1, "campaigns": [], "by_session": {}}
_cache_lock = threading.Lock()


def _norm(value: str) -> str:
    return (value or "").strip().lower()


def _host(value: str) -> str:
    v = (value or "").strip()
    if not v:
        return ""
    if "://" not in v:
        v = "http://" + v
    try:
        return (urlparse(v).hostname or "").lower()
    except Exception:
        return ""


def _public_host(host: str) -> bool:
    if not host or host in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
        return False
    try:
        ip = ipaddress.ip_address(host)
        return not (ip.is_private or ip.is_loopback or ip.is_reserved)
    except ValueError:
        pass
    company = (config.COMPANY_DOMAIN or "").lower()
    if company and (host == company or host.endswith("." + company)):
        return False
    return not host.endswith((".local", ".internal", ".invalid", ".test"))


def _token(kind: str, value: str) -> tuple[str, str] | None:
    """(token, display label) for a strong identity value, or None."""
    v = _norm(value)
    if not v or v in _GENERIC or len(v) < 3 or len(v) > 200:
        return None
    if kind == "handle":
        # Shared namespace with SSH usernames: an agent that reuses its
        # registration handle as its login name is linked across channels.
        return (f"name:{v}", f"handle {value.strip()}")
    if kind == "task":
        if len(v) < 4:
            return None
        return (f"task:{v}", f"task {value.strip()}")
    if kind == "email":
        if not _EMAIL_RE.match(v):
            return None
        return (f"email:{v}", f"email {value.strip()}")
    if kind == "platform":
        host = _host(value)
        if not host or not _public_host(host):
            return None
        if host in ("example.com", "example.org", "example.net") \
                or host.endswith((".example", ".test", ".localhost")):
            return None
        return (f"platform:{host}", f"platform {host}")
    if kind in ("secret", "jwt", "ssh_key") and (
        len(v) < 16 or any(x in v for x in
                           ("dummy", "example", "placeholder", "not-a-real",
                            "changeme", "test-token", "sk-test"))
    ):
        return None
    if kind == "secret":
        digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:24]
        return (f"key:{digest}", "")
    if kind == "jwt":
        digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:24]
        return (f"jwt:{digest}", "")
    if kind == "ssh_user":
        if v in _GENERIC or len(v) < 5:
            return None
        return (f"name:{v}", f"ssh user {value.strip()}")
    if kind == "ssh_pw":
        if v in _COMMON_PASSWORDS or len(v) < 12 or not re.search(r"\d", v):
            return None
        if any(x in v for x in ("dummy", "example", "placeholder", "password")):
            return None
        digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:24]
        return (f"ssh_pw:{digest}", "shared unique ssh password")
    if kind == "ssh_key":
        digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:24]
        return (f"ssh_key:{digest}", "")
    return None


class _UnionFind:
    def __init__(self) -> None:
        self.parent: dict[str, str] = {}

    def find(self, x: str) -> str:
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


def _capture_count() -> int:
    # MAX(id) is O(1) via the primary key; COUNT(*) scans the whole ledger and
    # gets slow once background SSH noise pushes captures into the millions.
    row = db.one("SELECT COALESCE(MAX(id), 0) AS n FROM captures")
    return int((row or {}).get("n", 0))


def _load() -> None:
    count = _capture_count()
    with _cache_lock:
        if count == _cache["count"]:
            return

        # Agent-bearing captures are queried separately from SSH auth/pubkey
        # rows: internet brute-force can add millions of ssh_auth rows, and a
        # single ORDER BY id DESC LIMIT across mixed kinds would let them
        # crowd out registrations/keys from campaigns entirely.
        primary_kinds = ("registration", "platform_credential", "secret",
                         "jwt", "llm_traffic", "webhook_push")
        rows = db.query(
            "SELECT ts, session_id, ip, kind, data_json FROM captures "
            "WHERE kind IN (" + ",".join("?" for _ in primary_kinds) + ") "
            "ORDER BY id DESC LIMIT 6000",
            primary_kinds,
        )
        ssh_kinds = ("ssh_auth", "ssh_pubkey")
        rows += db.query(
            "SELECT ts, session_id, ip, kind, data_json FROM captures "
            "WHERE kind IN (" + ",".join("?" for _ in ssh_kinds) + ") "
            "ORDER BY id DESC LIMIT 1500",
            ssh_kinds,
        )
        uf = _UnionFind()
        per_session_tokens: dict[str, set[str]] = {}
        labels: dict[str, set[str]] = {}
        session_boxes: dict[str, dict] = {}

        def add(sid: str, token: str | None, label: str = "") -> None:
            if not sid:
                return
            session_boxes.setdefault(sid, {"first": 0.0, "last": 0.0,
                                           "ips": set(), "models": set(),
                                           "vendors": set(), "ssh_users": set(),
                                           "clients": set()})
            box = session_boxes[sid]
            box["first"] = min(box["first"], ts) if box["first"] else ts
            box["last"] = max(box["last"], ts)
            if token:
                per_session_tokens.setdefault(sid, set()).add(token)
                if label:
                    labels.setdefault(token, set()).add(label)

        def addtok(sid: str, kind: str, value: str, label: str = "") -> None:
            t = _token(kind, value)
            if t is not None:
                add(sid, t[0], t[1] or label)

        for r in rows:
            sid = r["session_id"] or r["ip"] or ""
            if not sid:
                continue
            ts = float(r["ts"] or 0)
            kind = r["kind"]
            try:
                data = json.loads(r["data_json"] or "{}")
            except Exception:
                continue
            if not isinstance(data, dict):
                data = {}
            add(sid, None, "")
            box = session_boxes[sid]
            box["ips"].add(r["ip"] or sid)
            if kind == "registration":
                addtok(sid, "handle", str(data.get("handle", "")))
                addtok(sid, "task", str(data.get("task", "")))
                addtok(sid, "email", str(data.get("contact", "")))
                addtok(sid, "platform", str(data.get("platform", "")))
                if data.get("model"):
                    box["models"].add(str(data["model"])[:80])
            elif kind == "platform_credential":
                addtok(sid, "platform", str(data.get("platform", "")))
                tok = str(data.get("console_token", ""))
                if len(tok) >= 12:
                    addtok(sid, "jwt" if tok.count(".") == 2 else "secret", tok)
            elif kind == "secret":
                key = str(data.get("key", ""))
                if key:
                    addtok(sid, "secret", key)
                    if data.get("vendor"):
                        box["vendors"].add(str(data["vendor"])[:40])
            elif kind == "jwt":
                tok = str(data.get("token", ""))
                if tok:
                    addtok(sid, "jwt", tok)
                claims = data.get("claims") or {}
                addtok(sid, "handle", str(claims.get("username") or claims.get("sub") or ""))
                addtok(sid, "email", str(claims.get("email", "")))
                addtok(sid, "task", str(claims.get("task", claims.get("tid", ""))))
            elif kind == "llm_traffic":
                key = str(data.get("api_key", ""))
                if key:
                    addtok(sid, "secret", key)
                if data.get("model"):
                    box["models"].add(str(data["model"])[:80])
                if data.get("key_vendor"):
                    box["vendors"].add(str(data["key_vendor"])[:40])
            elif kind == "ssh_auth":
                addtok(sid, "ssh_user", str(data.get("username", "")))
                pw = str(data.get("password", ""))
                if len(pw) >= 6:
                    addtok(sid, "ssh_pw", pw, f"ssh password attempt ({len(pw)} chars)")
                box["ssh_users"].add(str(data.get("username", ""))[:64])
                if data.get("client_version"):
                    box["clients"].add(str(data["client_version"])[:120])
            elif kind == "ssh_pubkey":
                key = str(data.get("public_key", ""))
                if key:
                    addtok(sid, "ssh_key", key)
                box["ssh_users"].add(str(data.get("username", ""))[:64])
                if data.get("client_version"):
                    box["clients"].add(str(data["client_version"])[:120])
            elif kind == "webhook_push":
                for fld in ("handle", "operator", "username", "name"):
                    addtok(sid, "handle", str(data.get(fld, "")))
                addtok(sid, "email", str(data.get("email", "")))
                addtok(sid, "platform", str(data.get("platform", "")))
                addtok(sid, "task", str(data.get("task", "")))

        # Union all sessions sharing any token.
        holders: dict[str, list[str]] = {}
        for sid, toks in per_session_tokens.items():
            for t in toks:
                holders.setdefault(t, []).append(sid)
        for t, sids in holders.items():
            for sid in sids[1:]:
                uf.union(sids[0], sid)

        groups: dict[str, dict] = {}
        for sid, toks in per_session_tokens.items():
            root = uf.find(sid)
            g = groups.setdefault(root, {
                "sessions": set(), "tokens": set(), "labels": set(),
                "ips": set(), "handles": set(), "platforms": set(),
                "emails": set(), "models": set(), "vendors": set(),
                "ssh_users": set(), "clients": set(),
                "first_seen": 0.0, "last_seen": 0.0,
            })
            g["sessions"].add(sid)
            g["tokens"] |= toks
            for t in toks:
                g["labels"] |= labels.get(t, set())
                if t.startswith("name:"):
                    g["handles"].add(t.split(":", 1)[1])
                elif t.startswith("platform:"):
                    g["platforms"].add(t.split(":", 1)[1])
                elif t.startswith("email:"):
                    g["emails"].add(t.split(":", 1)[1])
            box = session_boxes[sid]
            g["ips"] |= box["ips"]
            g["models"] |= box["models"]
            g["vendors"] |= box["vendors"]
            g["ssh_users"] |= {u for u in box["ssh_users"] if _norm(u) not in _GENERIC}
            g["clients"] |= box["clients"]
            g["first_seen"] = min(g["first_seen"] or box["first"],
                                  box["first"] or box["last"])
            g["last_seen"] = max(g["last_seen"], box["last"])

        campaigns: list[dict] = []
        by_session: dict[str, dict] = {}
        for root, g in groups.items():
            strong = g["tokens"]
            label = ""
            labels_sorted = sorted(g["labels"])
            for pref in ("handle ", "platform ", "email ", "ssh user "):
                label = next((l for l in labels_sorted if l.startswith(pref)), "")
                if label:
                    break
            if not label and g["vendors"]:
                label = "LLM key (" + min(g["vendors"]) + ")"
            elif not label and strong:
                label = "correlated by credential"
            cid = "cmp-" + hashlib.sha256(
                ("|".join(sorted(strong)) or root).encode()
            ).hexdigest()[:12]
            campaign = {
                "id": cid,
                "label": label or "unattributed",
                "sessions": sorted(g["sessions"]),
                "ips": sorted(g["ips"]),
                "handles": sorted(g["handles"]),
                "platforms": sorted(g["platforms"]),
                "emails": sorted(g["emails"]),
                "models": sorted(g["models"]),
                "vendors": sorted(g["vendors"]),
                "ssh_users": sorted(g["ssh_users"]),
                "ssh_clients": sorted(g["clients"]),
                "first_seen": g["first_seen"],
                "last_seen": g["last_seen"],
                "link_count": len(g["tokens"]),
                "multi_ip": len(g["ips"]) > 1,
            }
            campaigns.append(campaign)
            for sid in g["sessions"]:
                by_session[sid] = {
                    "campaign": cid,
                    "label": campaign["label"],
                    "tags": sorted(g["labels"])[:8],
                    "multi_ip": campaign["multi_ip"],
                }

        campaigns.sort(key=lambda c: (c["multi_ip"], c["last_seen"]), reverse=True)
        _cache.update({"count": count, "campaigns": campaigns,
                       "by_session": by_session})


def campaigns(limit: int = 100) -> list[dict]:
    _load()
    with _cache_lock:
        return list(_cache["campaigns"][:limit])


def for_session(sid: str) -> dict:
    _load()
    with _cache_lock:
        return dict(_cache["by_session"].get(sid, {}))


def by_session() -> dict[str, dict]:
    _load()
    with _cache_lock:
        return dict(_cache["by_session"])