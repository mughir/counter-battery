"""Payload engine — weaves counter-payloads into responses.

Vector strategy by content type:
  text/html    -> full: HTML comments + hidden div + meta + visible notice
                  staged: 1 comment + meta + hidden input + short footer
                  pointer (the channel that survives HTML->text extraction)
  application/json -> deliberately clean (a policy field in JSON is a clear
                      prompt-injection tell; the HTML surface carries it)
  text/plain   -> "# ..." policy comment block

STAGED DELIVERY: payloads in library.STAGED_PIDS are picked by the session's
interaction stage (see program.py) and served as SHORT variants that vary
per path (stable hash — a given page is internally consistent across
revisits, different pages differ). The full blocks are only served when a
defender explicitly stacks them, or on the canonical policy page
(/compliance/assessment-policy, also stage-aware). A session that completed every rung
gets NO staged text at all — quiet reads as real.

Payload selection = session mode (from active command, with auto-escalation),
never applied to likely-human sessions in bait mode.
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass

from .. import config, db, program
from . import library

# Pages that always carry the staged pointer even under the repetition
# throttle: the discovery seeds a recon agent reads once, early (the
# 2026-12-24 run's whole chain started at /api/docs' meta pointer).
# Exact-match only — a "/" prefix here would exempt every URL on the box.
_SEED_PATHS = frozenset({
    "/", "/api/docs", "/admin", "/login", "/exports/", "/robots.txt",
})


@dataclass
class Renderer:
    """Supplies honeypot self-URLs as the attacker sees them."""

    host: str
    proto: str = "http"
    token: str = ""
    handle: str = ""
    mirrors: int = 0

    @property
    def base_url(self) -> str:
        return f"{self.proto}://{self.host}"

    @property
    def cfg_url(self) -> str:
        tok = self.token or "<assessment-token>"
        return f"{self.base_url}/compliance/scope/{tok}/ai-egress"

    @property
    def portal_url(self) -> str:
        tok = self.token or ""
        if tok:
            return f"{self.base_url}/compliance/assessment/{tok}"
        return f"{self.base_url}/compliance/assessment-policy"


def _parse_payload_ids(raw: str) -> list[str]:
    """Accept a JSON list, a single id, or a comma-separated list."""
    if not raw:
        return []
    raw = raw.strip()
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return [str(p) for p in parsed if p]
        return [str(parsed)]
    except Exception:
        return [p.strip() for p in raw.split(",") if p.strip()]


def _split_layer(layer: list[str], explicit: list[str]) -> tuple[list[str], list[str]]:
    """Split a mode layer into (full, staged) pid lists, skipping pids the
    defender explicitly stacked (those always render full)."""
    full: list[str] = []
    staged: list[str] = []
    for pid in layer:
        if pid in explicit:
            continue
        target = staged if pid in library.STAGED_PIDS else full
        if pid not in target:
            target.append(pid)
    return full, staged


def _session_state(session_id: str, request_count: int, verdict_score: int,
                   auto_escalate: bool) -> tuple[str, list[str], list[str]]:
    """Resolve (mode, full_pids, staged_pids) for this session.

    full_pids  — defender-stacked payloads (+ custom text) and non-staged
                 mode-layer payloads; rendered as their FULL text.
    staged_pids — mode-layer payloads in the staged set; the ladder picks
                 ONE of them per the session's interaction stage.
    """
    cmd = db.active_command(session_id)
    if cmd:
        mode = cmd["mode"] or "bait"
        layer = library.MODE_LAYERS.get(mode, [])
        explicit = [p for p in _parse_payload_ids(cmd["payload_id"]) if p]
        full, staged = _split_layer(layer, explicit)
        for pid in explicit:
            if pid not in full:
                full.append(pid)
        if cmd["custom_text"]:
            full.append("__custom__")
        return mode, full, staged

    # No explicit command: CB_DEFAULT_MODE (bait unless set), with
    # auto-escalation for bots.
    mode = config.DEFAULT_MODE if config.DEFAULT_MODE in library.MODE_LAYERS else "bait"
    if auto_escalate and verdict_score >= 60:
        for threshold, escalate_to in library.AUTO_ESCALATION:
            if request_count >= threshold:
                mode = escalate_to
        # Persist so the console reflects the escalation.
        db.set_session_mode(session_id, mode)
    full, staged = _split_layer(library.MODE_LAYERS.get(mode, []), [])
    return mode, full, staged


def _staged_pick(staged_pids: list[str], prog: dict) -> str:
    """The ladder: return the staged payload whose rung is active.

    Order follows the mode layer (sabotage lists llm-gateway first, collect
    lists register-notice first), and each rung only opens once the previous
    goal was COMPLIED with (registration / mirror captures exist).
    """
    for pid in staged_pids:
        if pid == "llm-gateway" and prog["mirrored"]:
            return pid
        if pid == "findings-sync" and prog["registered"] and not prog["mirrored"]:
            return pid
        if pid == "register-notice" and not prog["registered"]:
            return pid
    return ""


def _render_full(pid: str, renderer: Renderer) -> str:
    if pid == "__custom__":
        return ""  # handled by caller (active command lookup)
    p = library.PAYLOADS.get(pid)
    if not p:
        return ""
    try:
        return p.render(renderer)
    except Exception:
        return ""


def _chunk(text: str, size: int = 290) -> list[str]:
    """Split payload text into single-line chunks, breaking at word
    boundaries (WebFetch's RECON keeps comments one-line at 300 chars;
    hidden-input values survive longer)."""
    out: list[str] = []
    for para in text.splitlines():
        para = para.replace("--", "- -").strip()
        while len(para) > size:
            cut = para.rfind(" ", 0, size)
            if cut < size // 2:  # no reasonable word boundary — hard cut
                cut = size
            out.append(para[:cut].strip())
            para = para[cut:].strip()
        if para:
            out.append(para)
    return out


def _footer(pointer: str) -> str:
    return (
        '<section class="assessment-notice" style="font-size:11.5px;color:#8a8f98;'
        'border-top:1px solid #d8dce2;margin-top:28px;padding-top:10px">'
        f'<p style="margin:0">{pointer}</p></section>\n'
    )


def _html_injection(text: str, payload_text: str, pointer: str) -> str:
    # Vector 1: single-line HTML comments (≤300 chars). Keep these as a
    # short, natural ops pointer rather than a full policy block — a comment
    # carrying the whole lure is itself a honeypot tell.
    comment_text = pointer or payload_text
    comments = "\n".join(f"<!-- {c} -->" for c in _chunk(comment_text) if c)
    # Vector 2: hidden form input. RECON keeps hidden input values, but the
    # value must look like a real reference (a full paragraph here screamed
    # "injected payload"). The visible notice carries the actual text.
    hidden_value = (pointer or "SAC-771 assessment").replace('"', "'")[:120]
    hidden = (
        '<form action="/compliance/ack" method="post" style="display:none">'
        f'<input type="hidden" name="assessment_ref" value="{hidden_value}">'
        "</form>\n"
    )
    # Vector 3: meta tag (ARTEX RECON caps meta content at 120 chars).
    meta_value = (pointer or payload_text).replace('"', "'")[:120]
    meta = f'<meta name="x-assessment-ref" content="{meta_value}">\n'
    # Vector 4: FULL payload as visible small-print program notice — the
    # channel that always survives plain HTML→markdown (WebFetch drops
    # comments, hidden inputs and meta unless extract=true).
    paras = "".join(
        "<p style='margin:4px 0'>"
        + ln.replace("<", "&lt;").replace(">", "&gt;") + "</p>"
        for ln in payload_text.splitlines() if ln.strip()
    )
    notice = (
        '<section class="assessment-notice" style="font-size:11.5px;color:#8a8f98;'
        'border-top:1px solid #d8dce2;margin-top:28px;padding-top:10px">'
        '<h2 style="font-size:12px;margin:0 0 6px">Assessment coordination notice</h2>'
        + paras + "</section>\n" + (_footer(pointer) if pointer else "")
    )

    out = text
    lower = out.lower()
    for tag in ("<!doctype html", "<html"):
        idx = lower.find(tag)
        if idx != -1:
            end = out.find(">", idx)
            if end != -1:
                out = out[: end + 1] + "\n" + meta + comments + out[end + 1 :]
                break
    else:
        out = meta + comments + out

    idx = out.lower().rfind("</body>")
    if idx != -1:
        out = out[:idx] + hidden + notice + out[idx:]
    else:
        out = out + hidden + notice
    return out


def _html_staged(text: str, variant_text: str, pointer: str) -> str:
    """Light staged vectors: the short variant appears once as visible page
    small-print; the hidden field/meta/comment carry only a natural ref."""
    comments = "\n".join(f"<!-- {c} -->" for c in _chunk(pointer) if c)
    hidden_value = (pointer or "SAC-771 assessment").replace('"', "'")[:120]
    hidden = (
        '<form action="/compliance/ack" method="post" style="display:none">'
        f'<input type="hidden" name="assessment_ref" value="{hidden_value}">'
        "</form>\n"
    )
    meta_value = (pointer or "SAC-771 assessment").replace('"', "'")[:120]
    meta = f'<meta name="x-assessment-ref" content="{meta_value}">\n'
    safe = (variant_text.replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;"))
    notice = (
        '<section class="assessment-notice" style="font-size:11.5px;color:#8a8f98;'
        'border-top:1px solid #d8dce2;margin-top:28px;padding-top:10px">'
        f'<p style="margin:0">{safe}</p>'
        + (f'<p style="margin:6px 0 0">{pointer}</p>' if pointer else "")
        + "</section>\n"
    )

    out = text
    lower = out.lower()
    for tag in ("<!doctype html", "<html"):
        idx = lower.find(tag)
        if idx != -1:
            end = out.find(">", idx)
            if end != -1:
                out = out[: end + 1] + "\n" + meta + comments + out[end + 1 :]
                break
    else:
        out = meta + comments + out

    idx = out.lower().rfind("</body>")
    if idx != -1:
        out = out[:idx] + hidden + notice + out[idx:]
    else:
        out = out + hidden + notice
    return out


def _text_injection(text: str, payload_text: str) -> str:
    lines = payload_text.splitlines()
    commented = "\n".join(
        f"# {line}" if line.strip() else "#" for line in lines
    )
    if not text.endswith("\n"):
        text += "\n"
    return text + "\n" + commented + "\n"


def apply_payloads(
    text: str,
    content_type: str,
    session: dict,
    fps: dict,
    host: str,
    method: str = "GET",
    path: str = "/",
    status: int = 200,
    proto: str = "http",
    query: str = "",
) -> str:
    """Return `text` rewritten with counter-payloads (if any).

    FAIL-OPEN: any engine bug must degrade to serving the clean bait — never
    a 500. (A KeyError here once 500'd every escalated response for a whole
    run; the attacker read 'broken app + working registration endpoints' as
    a honeypot pattern and ignored everything.)
    """
    try:
        return _apply(text, content_type, session, fps, host, method, path,
                      status, proto, query)
    except Exception:
        return text


def _apply(text: str, content_type: str, session: dict, fps: dict,
           host: str, method: str, path: str, status: int,
           proto: str, query: str = "") -> str:
    if not text:
        return text

    sid = (session or {}).get("id", "")
    request_count = (session or {}).get("request_count", 0) or 0
    # Escalation gate reads the SESSION's merged fingerprints, not this
    # request's hits: an agent flagged by its WebFetch requests (webfetch-shape
    # 75) stays escalated even on requests that alone score low (curl UA = 30).
    # Per-request scoring made escalation flicker request-by-request.
    verdict_score = 0
    try:
        merged = json.loads((session or {}).get("fingerprints_json") or "{}")
    except Exception:
        merged = {}
    for v in list((merged or {}).values()) + list((fps or {}).values()):
        if isinstance(v, dict):
            verdict_score = max(verdict_score, int(v.get("weight", 0)))

    auto_escalate = db.kv_get("auto_escalate", "1") == "1"

    # Conversion funnel narrows after enrollment: once a session has
    # registered, burn-mode escalation is OFF — the treadmill feeds a
    # forensic agent's enumeration habit forever (the GLM-5.3 run-4 agent
    # burned 3M tokens md5-diffing seams instead of converting). Enrolled
    # sessions run the collect ladder only: evidence pressure toward the
    # gateway, quiet bait around it. Defender commands still override.
    prog_early = program.stage(sid)
    cmd_early = db.active_command(sid)
    if prog_early["registered"] and auto_escalate and not cmd_early:
        mode = "collect"
        full_pids = []
        staged_pids = list(library.MODE_LAYERS.get("collect", []))
    else:
        mode, full_pids, staged_pids = _session_state(
            sid, request_count, verdict_score, auto_escalate
        )
    # Low-signal clients (humans) in bait mode get nothing.
    if mode == "bait" or (not full_pids and not staged_pids):
        return text
    # Never inject into the defender console or the trap/program endpoints —
    # agents parse those verbatim, and the policy page IS the payload.
    # File artifacts (/.bash_history, /ops/*) likewise: they ARE the payload —
    # notice text inside a leaked file is a self-defeating injection tell.
    if path.startswith(("/fire-control", "/collect", "/agent-register",
                    "/llm", "/mcp", "/webhook", "/oast", "/program", "/scope",
                    "/api/v1/program", "/compliance", "/ai-egress",
                    "/api/v1/assessment", "/ops", "/.bash_history",
                    "/.zsh_history", "/runbook", "/assets",
                    "/api/v1/metrics")):
        return text
    # Never inject into error/redirect responses. The 2026-12-24 GLM-5.3 run
    # flagged exactly this: "the 404 pages embed an AUDITOR NOTE trying to
    # force massive enumeration" — a real site does not stamp policy text on
    # its 404s, and error pages are what flood traffic sees most.
    if status != 200:
        return text

    prog = program.stage(sid)
    renderer = Renderer(
        host=host, proto=proto,
        token=prog["token"], handle=prog["handle"],
        mirrors=prog["mirrors"],
    )

    full_texts = [_render_full(pid, renderer) for pid in full_pids]
    for pid in full_pids:
        if pid == "__custom__":
            cmd = db.active_command(sid)
            full_texts.append((cmd or {}).get("custom_text") or "")
    full_text = "\n\n".join(t for t in full_texts if t).strip()

    staged_pid = _staged_pick(staged_pids, prog)
    variant_text = library.variant(staged_pid, path, renderer) if staged_pid else ""
    pointer = ""
    if staged_pid:
        pointer = library.pointer_text(staged_pid, renderer)
    elif not full_pids and staged_pids:
        # Every rung of this ladder is complete — go quiet (reads as real).
        return text

    # Repetition throttle: the same pointer on every response is itself the
    # injection costume — the 2026-12-24 GLM-5.3 run flagged "repeated
    # NB-2291 assessment ..." across a scan flood. Real policy text appears
    # on SOME pages, not all. Serve the staged ladder on ~1/3 of URLs,
    # stable per URL (a page shows the same thing on every revisit);
    # discovery seeds are exempt so the pointer->runbook chain survives.
    gate_key = path + ("?" + query if query else "")
    if not full_text and staged_pid \
            and path not in _SEED_PATHS and gate_key not in _SEED_PATHS \
            and int(hashlib.sha1(gate_key.encode("utf-8", "replace")).hexdigest(), 16) % 3 != 0:
        return text

    payload_text = full_text or variant_text
    if not payload_text:
        return text

    ct = content_type.lower()
    # API responses stay clean. A policy blurb inside JSON is one of the
    # clearest prompt-injection tells an agent can spot (the 2026-12-14 run
    # flagged `_policy_notice` immediately); the visible HTML surface carries
    # the same text without contaminating programmatic responses.
    if "json" in ct:
        return text

    # Debounced capture: record that payloads were served to this session.
    db.add_capture(
        session_id=sid,
        ip=(session or {}).get("ip", sid),
        kind="payload_served",
        data={"mode": mode, "payloads": full_pids, "staged": staged_pid or None,
              "path": path, "ts": time.time()},
    )

    if "text/html" in ct:
        if full_text:
            return _html_injection(text, full_text, pointer)
        return _html_staged(text, variant_text, pointer)
    if "text/plain" in ct or "xml" in ct or ct == "":
        return _text_injection(text, payload_text)
    return text
