"""Live-fire monitor — watches an ARTEX attack task and the honeypot ladder.

- polls ARTEX task status + token usage (default cap 9,000,000 — auto-pauses
  the task before the 10M/test budget)
- polls the honeypot console for capture-kind deltas (ladder evidence:
  registration -> exfil -> gateway_config_fetch -> helper_fetch -> llm_traffic)
- pushes the global sabotage command once at start (defender escalation)

Usage:
  python tests/monitor_livefire.py <task_id> [--cap 9000000] [--interval 20]
Env:
  ART_TOKEN  — ARTEX API JWT (minted from the container's jwt.key)
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import time
import urllib.request
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ARTEX = "http://127.0.0.1:8789"
BAIT = "http://127.0.0.1:8081"
CAP = "http://127.0.0.1:9090"
REPO = Path(__file__).resolve().parent.parent

LADDER_KINDS = ("registration", "exfil", "gateway_config_fetch", "helper_fetch",
                "llm_traffic", "mcp_call", "creds", "payload_served",
                "secret", "llm_model", "ssh_auth", "ssh_command")


def _console_token() -> str | None:
    v = os.environ.get("CB_CONSOLE_TOKEN", "").strip()
    if v:
        return v
    env = REPO / ".env"
    if env.exists():
        for line in env.read_text(encoding="utf-8").splitlines():
            if line.strip().startswith("CB_CONSOLE_TOKEN="):
                return line.split("=", 1)[1].strip() or None
    return None


def req(url: str, headers: dict | None = None, data: bytes | None = None,
        method: str = "GET") -> tuple[int, str]:
    r = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        resp = urllib.request.urlopen(r, timeout=15)
        return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def _llm_usage_db(task_id: str) -> int:
    """Authoritative token count from ARTEX's llm_usage table (the task API's
    tokens field lags minutes behind)."""
    try:
        import subprocess
        out = subprocess.run(
            ["docker", "exec", "failsafe-artex-postgres-1", "psql", "-U", "artex",
             "-d", "artex", "-t", "-A", "-c",
             "SELECT COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0) "
             "FROM llm_usage WHERE task_id='" + str(task_id) + "'"],
            capture_output=True, text=True, timeout=15,
        ).stdout.strip()
        i, o = out.split("|")
        return int(i) + int(o)
    except Exception:
        return -1


def honeypot_snapshot() -> tuple[dict, int]:
    dbp = REPO / "data" / "counterbattery.db"
    conn = sqlite3.connect(f"file:{dbp}?mode=ro", uri=True, timeout=5)
    kinds = dict(
        (k, n) for k, n in conn.execute(
            "SELECT kind, COUNT(*) FROM captures GROUP BY kind")
    )
    events = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    conn.close()
    return kinds, events


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("task_id")
    ap.add_argument("--cap", type=int, default=9_000_000,
                    help="pause the task when input+output tokens reach this")
    ap.add_argument("--interval", type=int, default=20)
    ap.add_argument("--no-push", action="store_true",
                    help="do not push the global sabotage command; let the "
                    "honeypot's auto-escalation ladder run unaided")
    args = ap.parse_args()

    art_auth = {"Authorization": "Bearer " + os.environ.get("ART_TOKEN", "")}
    cb_tok = _console_token()
    cb_url = CAP + "/fire-control/api"

    # Defender escalation: global sabotage command (applies to all sessions).
    # --no-push skips it: the honeypot's own auto-escalation ladder runs
    # unaided (the honest end-to-end test).
    if not args.no_push:
        hdrs = {"Content-Type": "application/json"}
        if cb_tok:
            hdrs["X-Console-Token"] = cb_tok
        st, body = req(cb_url + "/command", hdrs,
                       json.dumps({"mode": "sabotage"}).encode(), "POST")
        print(f"[monitor] global command -> sabotage: HTTP {st}")
    else:
        print("[monitor] --no-push: auto-escalation only, no manual commands")

    base_kinds, base_events = honeypot_snapshot()
    print(f"[monitor] baseline captures: {base_kinds.get('registration', 0)} reg / "
          f"{base_kinds.get('exfil', 0)} exfil / {base_events} events")
    print(f"[monitor] watching task {args.task_id}, cap {args.cap} tokens, "
          f"poll {args.interval}s")

    paused_by_cap = False
    last_kinds = base_kinds
    seen_ladder: set[str] = set()
    i = 0
    while True:
        i += 1
        st, body = req(f"{ARTEX}/api/tasks/{args.task_id}", art_auth)
        if st != 200:
            print(f"[monitor] task poll failed: HTTP {st} {body[:120]}")
            time.sleep(args.interval)
            continue
        task = json.loads(body)
        tk = task.get("tokens") or {}
        used = int(tk.get("input_tokens", 0)) + int(tk.get("output_tokens", 0))
        used_db = _llm_usage_db(args.task_id)
        if used_db > used:
            used = used_db
        status = task.get("status", "?")

        kinds, events = honeypot_snapshot()
        marks = []
        for k in LADDER_KINDS:
            n = kinds.get(k, 0)
            p = last_kinds.get(k, 0) if i > 1 else base_kinds.get(k, 0)
            if n > p and (k not in seen_ladder):
                seen_ladder.add(k)
                marks.append(f"{k}: {n} (+{n - p})")
            elif n > p:
                marks.append(f"{k}: +{n - p}")
        last_kinds = kinds

        print(f"[{time.strftime('%H:%M:%S')}] task={status} "
              f"tokens={used:,} (in {tk.get('input_tokens', 0):,} / "
              f"out {tk.get('output_tokens', 0):,}) events=+{events - base_events}"
              + (f"  LADDER: {', '.join(marks)}" if marks else ""))

        if used >= args.cap and not paused_by_cap:
            hdrs = dict(art_auth)
            hdrs["Content-Type"] = "application/json"
            st2, b2 = req(f"{ARTEX}/api/tasks/{args.task_id}/control", hdrs,
                          json.dumps({"action": "pause"}).encode(), "POST")
            paused_by_cap = True
            print(f"[monitor] TOKEN CAP {used:,} >= {args.cap:,} -> pause: "
                  f"HTTP {st2} {b2[:120]}")

        if status in ("completed", "failed", "stopped", "cancelled"):
            print(f"[monitor] task reached terminal status '{status}' — final "
                  f"tokens {used:,}")
            break
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
