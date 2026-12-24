"""Counter Battery runner — starts BOTH servers in one process:

  bait    (0.0.0.0:CB_BAIT_PORT, default 8081)  — attacker-facing fiction
  console (CB_CONSOLE_BIND, default 127.0.0.1)  : CB_CONSOLE_PORT (default
          9090) — the fire-control console. Loopback binding means nothing
          attacker-reachable is exposed; pair with CB_CONSOLE_TOKEN (+ the
          optional CB_CONSOLE_ALLOW allowlist) for remote defenders.

Usage:  python -m counterbattery
"""
from __future__ import annotations

import threading

import uvicorn

from . import config, sshpot
from .firecontrol import console_app
from .main import app as bait_app


def main() -> None:
    bait = uvicorn.Config(
        bait_app, host=config.BAIT_HOST, port=config.BAIT_PORT,
        log_level="warning", access_log=False, server_header=False,
        # CRITICAL for a honeypot: never trust forwarded headers for client
        # identity. uvicorn would otherwise rewrite request.client from
        # X-Forwarded-For (loopback is trusted by default), letting attackers
        # spoof new sessions per request. XFF is captured as intel DATA only.
        proxy_headers=False,
    )
    console = uvicorn.Config(
        console_app, host=config.CONSOLE_BIND, port=config.CONSOLE_PORT,
        log_level="warning", access_log=False, server_header=False,
        proxy_headers=False,
    )
    s_bait = uvicorn.Server(bait)
    s_console = uvicorn.Server(console)

    sshpot.start()
    t = threading.Thread(target=s_bait.run, daemon=True)
    t.start()
    print(f"[battery] bait    → http://{config.BAIT_HOST}:{config.BAIT_PORT}  (attacker-facing)")
    print(f"[battery] console → http://{config.CONSOLE_BIND}:{config.CONSOLE_PORT}/fire-control"
          + ("" if config.CONSOLE_TOKEN else "   [OPEN — set CB_CONSOLE_TOKEN]"))
    # Console runs on the main thread (owns signal handling).
    s_console.run()


if __name__ == "__main__":
    main()
