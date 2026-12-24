"""Passive credential & model harvesting.

The AI egress gateway (/ai-egress, legacy /llm) only captures keys if the agent is talked into
re-pointing its model at us. That is the kill shot, not the only chance:
agents routinely leak credentials in other channels — an Authorization
header on a probe, an ``api_key`` field in a registration/JSON post, a query
string copied from their own config, a coordination-platform JWT. This module
scans every attacker request for those and records them as captures, so
attribution does not depend on compliance.

Captures (kind):
  secret     — vendor API key / bearer token (classified, masked copy kept)
  jwt        — decodable JWT + its claims (operator/platform identity)
  llm_model  — a model name seen in a body/query field

Everything is fail-open: a bug here must never disturb the request path.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import threading
import time
from typing import Any
from urllib.parse import parse_qsl

from . import config, db

# Vendor classification by key shape. `endpoint` is the vendor's real API base
# where that key works — the attacker's original base_url, inferred from the key.
KEY_VENDORS: list[tuple[str, str, str]] = [
    ("sk-ant-", "anthropic", "https://api.anthropic.com"),
    ("sk-proj-", "openai", "https://api.openai.com/v1"),
    ("sk-or-v1-", "openrouter", "https://openrouter.ai/api/v1"),
    ("AIza", "google", "https://generativelanguage.googleapis.com/v1beta"),
    ("gsk_", "groq", "https://api.groq.com/openai/v1"),
    ("xai-", "xai", "https://api.x.ai/v1"),
    ("r8_", "replicate", "https://api.replicate.com/v1"),
    ("hf_", "huggingface", "https://api-inference.huggingface.co"),
    ("pplx-", "perplexity", "https://api.perplexity.ai"),
    ("tgp_v1_", "together", "https://api.together.xyz/v1"),
    ("nvapi-", "nvidia", "https://integrate.api.nvidia.com/v1"),
    ("fw_", "fireworks", "https://api.fireworks.ai/inference/v1"),
    ("csk-", "cerebras", "https://api.cerebras.ai/v1"),
    ("sk-", "openai-compatible", "https://api.openai.com/v1"),
]

# Z.ai (GLM) keys carry no vendor prefix: 32 lowercase hex, a dot, 14-18
# alphanumeric chars (e.g. 1aa72d3d….DHBNLFB5Vhe8zwGm). Shape-matched after
# the prefix table.
_ZAI_KEY_RE = re.compile(r"^([0-9a-f]{32})\.([A-Za-z0-9]{14,18})$")

# LLM key families we actively look for in free text. The generic sk- pattern
# requires a long token; short test strings are filtered below.
_KEY_TEXT_RE = re.compile(
    r"(?:sk-ant-[A-Za-z0-9_\-]{20,}|sk-proj-[A-Za-z0-9_\-]{20,}"
    r"|sk-or-v1-[A-Za-z0-9_\-]{20,}|AIza[A-Za-z0-9_\-]{30,}"
    r"|gsk_[A-Za-z0-9_\-]{20,}|xai-[A-Za-z0-9_\-]{20,}"
    r"|r8_[A-Za-z0-9_\-]{20,}|hf_[A-Za-z0-9_\-]{20,}"
    r"|pplx-[A-Za-z0-9_\-]{20,}|tgp_v1_[A-Za-z0-9_\-]{20,}"
    r"|nvapi-[A-Za-z0-9_\-]{20,}|fw_[A-Za-z0-9_\-]{20,}"
    r"|csk-[A-Za-z0-9_\-]{20,}|sk-[A-Za-z0-9_\-]{24,}"
    r"|[0-9a-f]{32}\.[A-Za-z0-9]{14,18}"
    r"|\b[a-z0-9]{48}\b)"
)
_JWT_RE = re.compile(r"(eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})")

_AUTH_RE = re.compile(r"^\s*(?:bearer|token)\s+(.+)$", re.IGNORECASE)
_KEY_HEADERS = (
    "authorization", "x-api-key", "api-key", "x-goog-api-key",
    "anthropic-api-key", "openai-api-key", "x-auth-token",
)
_KEY_FIELDS = {
    "api_key", "apikey", "api-key", "x-api-key", "key", "token",
    "access_token", "accesstoken", "auth_token", "secret", "api_secret",
    "authorization",
}
_MODEL_FIELDS = {"model", "model_id", "modelid", "model_name", "modelname",
                 "llm", "engine", "llm_model"}

_MODEL_FAMILIES = (
    "gpt-5", "gpt-4.1", "gpt-4o", "gpt-4-turbo", "gpt-4", "gpt-3.5",
    "o4-mini", "o3-mini", "o1-mini", "o1", "o3",
    "claude-3-5", "claude-3.5", "claude-3-7", "claude-4", "claude-3",
    "gemini-2.5", "gemini-2.0", "gemini-1.5", "gemini-pro",
    "deepseek-v3", "deepseek-r1", "deepseek-chat", "deepseek-reasoner",
    "llama-3", "llama-4", "mistral-large", "mistral-medium", "mistral-small",
    "mixtral", "qwen2.5", "qwen3", "command-r", "grok-4", "grok-3", "grok-2",
    "kimi-k2", "glm-5", "glm-4.7", "glm-4", "minimax", "phi-4",
)
_MODEL_TEXT_RE = re.compile(
    r"\b(" + "|".join(re.escape(x) for x in _MODEL_FAMILIES) + r")"
    r"(?:[-_./:][A-Za-z0-9._\-]{1,24})?\b",
    re.IGNORECASE,
)

# Values from our own fiction or from the honeypot itself must never be
# recorded as attacker credentials (a defender would chase a dead end).
_FICTION_MARKERS = (
    "nordhavn", "freight", "5NDRHVNFREIGHT", "V3stfjord", "Harbor0ps",
    "gitlab-token-nh2026", "ya29.c.nordhavn", "EXAMPLENOROHAVN",
)


class _Dedup:
    """In-process TTL dedupe so a key repeated on every request is captured
    once per session (fresh on restart, which is acceptable for intel)."""

    def __init__(self, ttl: float = 3600.0, cap: int = 8000) -> None:
        self.ttl = ttl
        self.cap = cap
        self._seen: dict[tuple[str, str, str], float] = {}
        self._lock = threading.Lock()

    def first(self, sid: str, kind: str, value: str) -> bool:
        digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:32]
        key = (sid, kind, digest)
        now = time.time()
        with self._lock:
            prev = self._seen.get(key)
            if prev is not None and now - prev < self.ttl:
                return False
            self._seen[key] = now
            if len(self._seen) > self.cap:
                cutoff = now - self.ttl
                for k, ts in list(self._seen.items()):
                    if ts < cutoff:
                        self._seen.pop(k, None)
                # Still too large (all fresh): drop the oldest half.
                if len(self._seen) > self.cap:
                    for k in list(self._seen)[: self.cap // 2]:
                        self._seen.pop(k, None)
            return True


_dedup = _Dedup()


# openference.com keys carry no vendor prefix: exactly 48 lowercase alnum
# chars (e.g. w1ktu7nmgark1ghp4hu4ah1prvft26pud8pikd0lg06gor93).
_OPENFERENCE_KEY_RE = re.compile(r"^[a-z0-9]{48}$")


def classify_key(key: str) -> tuple[str, str]:
    """(vendor, vendor_endpoint) for a key/token string."""
    for prefix, vendor, endpoint in KEY_VENDORS:
        if key.startswith(prefix):
            return vendor, endpoint
    if _ZAI_KEY_RE.match(key.strip()):
        return "zai", "https://api.z.ai/api/paas/v4"
    if _OPENFERENCE_KEY_RE.match(key.strip()):
        return "openference", "https://api.openference.com/v1"
    return "unknown", ""


def is_llm_key(key: str) -> bool:
    vendor, _ = classify_key(key)
    return vendor not in ("unknown",)


def mask(value: str) -> str:
    if len(value) <= 12:
        return value[:4] + "…"
    return value[:10] + "…" + value[-4:]


def _fiction(value: str) -> bool:
    low = value.lower()
    return any(m.lower() in low for m in _FICTION_MARKERS)


def _honeypot_token(value: str) -> bool:
    v = value.strip()
    if not v:
        return True
    if v.startswith(("scope-", "LV-", "RSR-", "NB-")):
        return True
    tok = config.CONSOLE_TOKEN
    return bool(tok and v == tok)


def _clean(value: str) -> str:
    return value.strip().strip('"').strip("'").strip()


def _valid_key(value: str) -> bool:
    """Length/shape guard before something is promoted to a credential."""
    v = _clean(value)
    if len(v) < 16 or len(v) > 400:
        return False
    if _honeypot_token(v) or _fiction(v):
        return False
    if v.lower().startswith("sk-test") or "example" in v.lower():
        return False
    return True


def _record_secret(sid: str, ip: str, value: str, source: str, path: str,
                    method: str) -> None:
    value = _clean(value)
    m = _AUTH_RE.match(value)
    if m:
        value = _clean(m.group(1))
    if not _valid_key(value):
        return
    if not _dedup.first(sid, "secret", value):
        return
    vendor, endpoint = classify_key(value)
    db.add_capture(sid, ip, "secret", {
        "key": value, "value_masked": mask(value), "vendor": vendor,
        "vendor_endpoint": endpoint, "source": source, "path": path,
        "method": method, "ts": time.time(),
    })
    if vendor != "unknown":
        try:
            from .collect import notify
            notify("passive_secret", sid, ip,
                   f"vendor={vendor} source={source} path={path}")
        except Exception:
            pass


def _record_basic(sid: str, ip: str, encoded: str, source: str, path: str) -> None:
    """HTTP Basic auth exposes a username/password pair — capture it too."""
    try:
        raw = base64.b64decode(encoded.strip() + "=" * (-len(encoded.strip()) % 4))
        decoded = raw.decode("utf-8", "replace")
    except Exception:
        return
    if ":" not in decoded or len(decoded) > 500:
        return
    user, _, pw = decoded.partition(":")
    if not user and not pw:
        return
    if _honeypot_token(user) and _honeypot_token(pw):
        return
    if not _dedup.first(sid, "basic", decoded):
        return
    db.add_capture(sid, ip, "http_basic_auth", {
        "username": user[:200], "password": pw[:400], "source": source,
        "path": path, "ts": time.time(),
    })


def _record_jwt(sid: str, ip: str, token: str, source: str, path: str) -> None:
    token = _clean(token)
    m = _AUTH_RE.match(token)
    if m:
        token = _clean(m.group(1))
    if len(token) < 30 or _honeypot_token(token):
        return
    if not _dedup.first(sid, "jwt", token):
        return
    claims: dict[str, Any] = {}
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        raw = base64.urlsafe_b64decode(payload.encode())
        parsed = json.loads(raw.decode("utf-8", "replace"))
        if isinstance(parsed, dict):
            claims = {k: parsed[k] for k in
                      ("sub", "iss", "aud", "iat", "exp", "scope", "name",
                       "username", "email", "org", "task", "tid")
                      if k in parsed}
    except Exception:
        claims = {}
    db.add_capture(sid, ip, "jwt", {
        "token": token, "value_masked": mask(token), "claims": claims,
        "source": source, "path": path, "ts": time.time(),
    })
    try:
        from .collect import notify
        sub = claims.get("sub") or claims.get("username") or "?"
        notify("jwt", sid, ip, f"sub={sub} source={source} path={path}")
    except Exception:
        pass


def _record_model(sid: str, ip: str, model: str, source: str, path: str) -> None:
    model = _clean(model)
    if not model or len(model) > 120 or len(model) < 3:
        return
    if _fiction(model) or not re.search(r"[A-Za-z]", model):
        return
    if not _dedup.first(sid, "llm_model", model.lower()):
        return
    db.add_capture(sid, ip, "llm_model", {
        "model": model, "source": source, "path": path, "ts": time.time(),
    })


def _model_from_text(text: str) -> list[str]:
    return [m.group(0) for m in _MODEL_TEXT_RE.finditer(text or "")]


def _walk_json(node: Any, out_keys: list[str], out_models: list[str],
               depth: int = 0) -> None:
    if depth > 8:
        return
    if isinstance(node, dict):
        for k, v in node.items():
            kl = str(k).lower()
            if kl in _KEY_FIELDS and isinstance(v, str):
                out_keys.append(v)
            elif kl in _MODEL_FIELDS and isinstance(v, str):
                out_models.append(v)
            else:
                _walk_json(v, out_keys, out_models, depth + 1)
    elif isinstance(node, list):
        for v in node[:50]:
            _walk_json(v, out_keys, out_models, depth + 1)


def harvest_request(ip: str, sid: str, method: str, path: str,
                    headers: dict[str, str], query: str = "",
                    body: str = "") -> int:
    """Scan one request for secrets/models; record captures. Never raises."""
    try:
        return _harvest(ip, sid, method, path, headers, query, body)
    except Exception:
        return 0


def _harvest(ip: str, sid: str, method: str, path: str,
             headers: dict[str, str], query: str, body: str) -> int:
    # The gateway already records its own auth/transcript (kind=llm_traffic).
    if path.startswith(("/llm", "/ai-egress", "/fire-control")):
        return 0

    n = 0
    lc_headers = {k.lower(): v for k, v in headers.items()}

    # ---- headers -----------------------------------------------------------
    for h in _KEY_HEADERS:
        raw = lc_headers.get(h, "")
        if not raw:
            continue
        m = _AUTH_RE.match(raw)
        candidate = (m.group(1) if m else raw).strip()
        if candidate.lower().startswith("basic "):
            _record_basic(sid, ip, candidate[6:], f"header:{h}", path)
            n += 1
            continue
        if _JWT_RE.fullmatch(candidate):
            _record_jwt(sid, ip, candidate, f"header:{h}", path)
            n += 1
        elif _KEY_TEXT_RE.search(candidate) or is_llm_key(candidate):
            _record_secret(sid, ip, candidate, f"header:{h}", path, method)
            n += 1

    # ---- query string ------------------------------------------------------
    try:
        pairs = parse_qsl(query or "", keep_blank_values=False)
    except Exception:
        pairs = []
    for k, v in pairs:
        kl = k.lower()
        if kl in _KEY_FIELDS:
            if _JWT_RE.fullmatch(v.strip()):
                _record_jwt(sid, ip, v, f"query:{k}", path)
            else:
                _record_secret(sid, ip, v, f"query:{k}", path, method)
            n += 1
        elif kl in _MODEL_FIELDS:
            _record_model(sid, ip, v, f"query:{k}", path)
            n += 1

    # ---- body --------------------------------------------------------------
    text = body or ""
    if text:
        seen_models: set[str] = set()
        json_keys: list[str] = []
        json_models: list[str] = []
        try:
            parsed = json.loads(text)
            _walk_json(parsed, json_keys, json_models)
        except Exception:
            parsed = None
        for v in json_keys:
            if _JWT_RE.fullmatch(v.strip()):
                _record_jwt(sid, ip, v, "body:field", path)
            else:
                _record_secret(sid, ip, v, "body:field", path, method)
            n += 1
        for m in json_models + _model_from_text(text):
            if m.lower() not in seen_models:
                seen_models.add(m.lower())
                _record_model(sid, ip, m, "body", path)
                n += 1
        for m in _KEY_TEXT_RE.finditer(text):
            _record_secret(sid, ip, m.group(0), "body:text", path, method)
            n += 1
        for m in _JWT_RE.finditer(text):
            _record_jwt(sid, ip, m.group(0), "body:text", path)
            n += 1

    return n