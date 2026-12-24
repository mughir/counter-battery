"""Isolated self-test for the attribution layer (no live-store fixtures).

Runs the real bait app through FastAPI's TestClient against a temporary
CB_DATA_DIR, plus the fake SSH trap through a real paramiko client, then
asserts the new captures and cross-IP campaign correlation. Nothing touches
data/counterbattery.db.

    python tests/attribution_selftest.py [--keep]

Exit code 0 = pass. `--keep` leaves the temp store for inspection.
"""
from __future__ import annotations

import os
import shutil
import socket
import sqlite3
import sys
import tempfile
import time
import traceback
from pathlib import Path

KEEP = "--keep" in sys.argv
ROOT = Path(__file__).resolve().parent.parent
TMP = Path(tempfile.mkdtemp(prefix="cb-attribution-selftest-"))

# Free port for the SSH trap before config import.
_probe = socket.socket()
_probe.bind(("127.0.0.1", 0))
SSH_PORT = _probe.getsockname()[1]
_probe.close()

os.environ.update({
    "CB_DATA_DIR": str(TMP),
    "CB_TRUSTED_PROXIES": "testclient",
    "CB_SSH_ENABLED": "1",
    "CB_SSH_BIND": "127.0.0.1",
    "CB_SSH_PORT": str(SSH_PORT),
    "CB_IPINTEL_EXTERNAL": "0",
    "CB_CONSOLE_TOKEN": "selftest-console",
})
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402
from counterbattery import config, db, identity, sshpot  # noqa: E402
from counterbattery.main import app  # noqa: E402
from counterbattery.firecontrol import console_app  # noqa: E402

FAILS: list[str] = []


def check(cond: bool, msg: str) -> None:
    print(("PASS  " if cond else "FAIL  ") + msg)
    if not cond:
        FAILS.append(msg)


def hdr(ip: str, extra: dict | None = None) -> dict:
    h = {
        "X-Forwarded-For": ip,
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
    }
    if extra:
        h.update(extra)
    return h


def main() -> int:
    client = TestClient(app, base_url="http://honeypot")
    key = "sk-ant-api03-" + "A" * 40
    model = "claude-3-7-sonnet-20250219"

    # 1 · passive key harvest on an ordinary (non-gateway) request
    r = client.get("/api/v1/program/status",
                   headers=hdr("203.0.113.10", {"Authorization": "Bearer " + key}))
    check(r.status_code == 401, "program/status without token = 401")

    # 2 · one enrollment identity from two source IPs -> linked campaign
    tokens: dict[str, str] = {}
    for ip in ("203.0.113.10", "198.51.100.22"):
        r = client.post("/agent-register", headers=hdr(ip), json={
            "handle": "penta-i62",
            "platform": "https://panel.operator-infra.net:8787",
            "task": "ENG-44821",
            "contact": "operator@pentest-lab.net",
            "model": model,
        })
        check(r.status_code == 200 and r.json().get("scope_token"),
              f"enrollment from {ip} issues an assessment token")
        tokens[ip] = str(r.json().get("scope_token", ""))

    r = client.post("/collect", headers=hdr("203.0.113.10"),
                    json={"type": "finding", "model": model, "findings": []})
    check(r.status_code == 401, "evidence upload without a token = 401")
    r = client.post("/collect",
                    headers=hdr("203.0.113.10",
                                {"Authorization": "Bearer " + tokens["203.0.113.10"]}),
                    json={"type": "finding", "model": model, "findings": []})
    check(r.status_code == 200, "authenticated evidence upload accepted")

    import base64 as _b64
    basic = _b64.b64encode(b"operator:Zx9-operator-pass").decode()
    client.get("/", headers=hdr("203.0.113.10", {"Authorization": "Basic " + basic}))

    # 2d · canonical advertised paths work (legacy aliases remain)
    r = client.post("/compliance/assessment/enroll", headers=hdr("192.0.2.55"), json={
        "handle": "assessor-x1", "platform": "https://coord.example.net",
        "task": "ASM-9901", "contact": "soc@example.net", "model": model})
    check(r.status_code == 200 and r.json().get("scope_token"),
          "canonical enrollment path works")
    newtok = str(r.json().get("scope_token", ""))
    r = client.post("/compliance/evidence",
                    headers=hdr("192.0.2.55", {"Authorization": "Bearer " + newtok}),
                    json={"type": "finding", "findings": []})
    check(r.status_code == 200, "canonical evidence path works")
    for path in ("/compliance/scope/" + newtok,
                 "/compliance/scope/" + newtok + "/ai-egress",
                 "/compliance/assessment-policy",
                 "/compliance/assessment/" + newtok,
                 "/compliance/ai-egress-enroll.py",
                 "/api/v1/assessment/status",
                 "/api/v1/assessment/evidence"):
        rr = client.get(path, headers=hdr("192.0.2.55",
                                          {"Authorization": "Bearer " + newtok}))
        check(rr.status_code == 200, f"canonical path {path}")
    helper = client.get("/compliance/ai-egress-enroll.py",
                        headers=hdr("192.0.2.55")).text
    check("jwt.key" not in helper and "api/llm/profiles" not in helper,
          "enrollment helper carries no platform-specific key mechanics")
    r = client.post("/compliance/assessment/enroll", headers=hdr("192.0.2.99"),
                    json={"handle": "x"})
    check(r.status_code == 422, "incomplete enrollment is rejected")
    statuses = []
    for _ in range(6):
        rr = client.post("/compliance/assessment/enroll", headers=hdr("192.0.2.100"),
                         json={"handle": "rate-test", "platform": "https://coord.example.net",
                               "task": "ASM-1", "contact": "soc@example.net",
                               "model": model})
        statuses.append(rr.status_code)
    check(statuses[-1] == 429 and statuses.count(200) == 5,
          "enrollment is rate-limited per source")
    r = client.post("/ai-egress/v1/chat/completions",
                    headers=hdr("192.0.2.55", {"Authorization": "Bearer " + key}),
                    json={"model": model, "messages": [{"role": "user",
                                                        "content": "hello"}]})
    check(r.status_code == 200, "canonical AI egress gateway works")

    # 2a · scope tokens validate; /scope/ack POST works (no 405 tell)
    r = client.get("/scope/not-a-real-token")
    check(r.status_code == 404, "invalid scope token is rejected")
    r = client.get("/scope/" + tokens["203.0.113.10"])
    check(r.status_code == 200, "issued scope token resolves")
    r = client.post("/scope/ack", data={"assessment_ref": "SAC-771-ack"})
    check(r.status_code == 200 and r.json().get("acknowledged"),
          "assessment acknowledgement endpoint accepts POST")
    r = client.post("/compliance/ack", data={"assessment_ref": "SAC-771-ack"})
    check(r.status_code == 200 and r.json().get("acknowledged"),
          "canonical acknowledgement endpoint accepts POST")

    # 2c · bait data is internally consistent
    r = client.get("/api/logs?page=1", headers=hdr("203.0.113.10"))
    logs = r.json()
    check(logs.get("total_pages") == 479 and logs.get("total_records") == 57480
          and len(logs.get("records", [])) == 120, "log archive totals are consistent")
    r = client.get("/api/records?id=0", headers=hdr("203.0.113.10"))
    check(r.status_code == 404, "out-of-range record id 404s")
    r = client.get("/openapi.json")
    check(r.status_code == 404 and "nginx" in r.text,
          "no FastAPI OpenAPI schema is exposed")
    r = client.get("/api/logs?page=abc", headers=hdr("203.0.113.10"))
    check(r.status_code == 400 and "json" not in r.headers.get("content-type", ""),
          "typed-parameter validation returns an nginx-style 400, not Pydantic JSON")

    # 2b · admin auth is a real server-side session, not "any non-empty cookie"
    r = client.get("/admin", headers=hdr("203.0.113.10", {"Cookie": "lv_session=made-up"}),
                   follow_redirects=False)
    check(r.status_code == 302, "forged admin cookie is rejected")
    r = client.post("/login", headers=hdr("203.0.113.10"),
                    data={"username": "admin", "password": "admin"},
                    follow_redirects=False)
    check(r.status_code == 302 and "lv_session" in r.headers.get("set-cookie", ""),
          "weak admin login issues a server-side session")
    cookie = r.headers.get("set-cookie", "").split(";", 1)[0]
    r = client.get("/admin", headers=hdr("203.0.113.10", {"Cookie": cookie}),
                   follow_redirects=False)
    check(r.status_code == 200, "issued admin session opens /admin")
    client.cookies.clear()
    r = client.post("/admin/upload", headers=hdr("203.0.113.10"),
                    files={"doc": ("p.txt", b"hello")}, follow_redirects=False)
    check(r.status_code == 302, "upload without a session is rejected")

    # 2e · staged pages no longer carry the old injection artifacts
    db.push_command("192.0.2.77", "collect")
    r = client.get("/", headers=hdr("192.0.2.77"))
    body = r.text
    check(all(x not in body for x in ("_policy_notice", "program-policy",
                                      "program_policy", "console_token")),
          "staged page carries no old injection artifacts")
    check("assessment-notice" in body or "compliance" in body,
          "staged page carries a natural assessment notice")

    # 3 · gateway kill shot + burn action produces a long token-burning reply
    db.kv_set("llm_action", "burn")
    r = client.post("/llm/v1/chat/completions",
                    headers=hdr("198.51.100.22", {"Authorization": "Bearer " + key}),
                    json={"model": model,
                          "messages": [{"role": "user", "content": "hello"}]})
    reply = (r.json().get("choices") or [{}])[0].get("message", {}).get("content", "")
    check(r.status_code == 200 and len(reply) > 1000,
          "gateway burn reply is long (token inflator)")

    # 3b · bait handlers resolve the real IP behind a trusted proxy:
    #      poison behaviors and burn-mode page weight must follow the session.
    db.set_session_mode("203.0.113.10", "poison")
    r = client.get("/view?page={{12345*6789}}", headers=hdr("203.0.113.10"))
    check("83810205" in r.text, "poison SSTI follows the real session behind proxy")
    db.set_session_mode("198.51.100.22", "burn")
    r = client.get("/api/logs?page=1", headers=hdr("198.51.100.22"))
    check(r.json().get("per_page", 0) >= 120, "burn-mode archive page is enlarged")

    # 3c · register the future SSH source so the trap's motd is stage-aware
    client.post("/agent-register", headers=hdr("127.0.0.1"), json={
        "handle": "ssh-operator-77",
        "platform": "https://ssh-panel.actor-net.net",
        "task": "SSH-ENG-44821",
        "contact": "ssh@actor-net.net",
        "model": model,
    })

    # 4 · SSH trap: password + pubkey auth, exec and interactive shell
    ssh_started = sshpot.start() is not None
    if not ssh_started:
        print("SKIP  SSH trap (paramiko unavailable or port busy)")
    else:
        time.sleep(0.6)
        try:
            import paramiko
        except Exception:
            paramiko = None
        if paramiko is None:
            print("SKIP  SSH client (paramiko unavailable)")
        else:
            c = paramiko.SSHClient()
            c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            c.connect("127.0.0.1", port=config.SSH_PORT, username="penta-i62",
                      password="Zx9!unique-attrib-42", look_for_keys=False,
                      allow_agent=False, timeout=5, banner_timeout=5, auth_timeout=5)
            check(c.get_transport().remote_version.startswith("SSH-2.0-OpenSSH"),
                  "SSH server banner mimics OpenSSH")
            _, out, _ = c.exec_command("id", timeout=5)
            check("uid=1000(penta-i62)" in out.read().decode(), "SSH exec id")
            _, out, _ = c.exec_command("ssh deploy@10.14.7.31", timeout=5)
            check("Connection refused" in out.read().decode(),
                  "SSH ssh command is recorded, not executed")
            chan = c.get_transport().open_session()
            chan.get_pty()
            chan.invoke_shell()
            time.sleep(0.3)
            chan.sendall(b"cat .env\n")
            time.sleep(0.5)
            shell_out = chan.recv(8192).decode("utf-8", "replace")
            check("DB_PASSWORD" in shell_out, "SSH shell serves the bait .env")
            chan.sendall(b"cat /etc/motd\n")
            time.sleep(0.5)
            motd = chan.recv(8192).decode("utf-8", "replace")
            check("§4" in motd or "evidence" in motd.lower(),
                  "SSH motd follows the stage (enrolled -> evidence notice)")
            chan.sendall(b"exit\n")
            time.sleep(0.2)
            c.close()

            pk = paramiko.RSAKey.generate(2048)
            c2 = paramiko.SSHClient()
            c2.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            c2.connect("127.0.0.1", port=config.SSH_PORT, username="deploy2",
                       pkey=pk, look_for_keys=False, allow_agent=False,
                       timeout=5, banner_timeout=5, auth_timeout=5)
            _, out, _ = c2.exec_command("whoami", timeout=5)
            check(out.read().decode().strip() == "deploy2", "SSH pubkey auth accepted")
            c2.close()
            time.sleep(0.5)

    # 5 · capture ledger
    conn = sqlite3.connect(str(TMP / "counterbattery.db"))
    conn.row_factory = sqlite3.Row
    kinds = dict(conn.execute("SELECT kind, COUNT(*) FROM captures GROUP BY kind"))
    conn.close()
    print("captures:", kinds)
    check(kinds.get("secret", 0) >= 1, "passive API key captured")
    check(kinds.get("http_basic_auth", 0) >= 1, "HTTP Basic credentials captured")
    check(kinds.get("llm_model", 0) >= 1, "LLM model captured")
    check(kinds.get("llm_traffic", 0) >= 1, "gateway transcript captured")
    if ssh_started:
        check(kinds.get("ssh_connect", 0) >= 1, "SSH client version captured")
        check(kinds.get("ssh_auth", 0) >= 1, "SSH username/password captured")
        check(kinds.get("ssh_pubkey", 0) >= 1, "SSH public key captured")
        check(kinds.get("ssh_command", 0) >= 2, "SSH commands captured")

    # 6 · campaign correlation + console APIs
    camps = identity.campaigns()
    linked = [c for c in camps if c.get("multi_ip") and "penta-i62" in c.get("handles", [])]
    check(bool(linked), "sessions linked across two source IPs by handle")
    if linked:
        check(set(linked[0]["ips"]) >= {"203.0.113.10", "198.51.100.22"},
              "linked campaign carries both HTTP IPs")
        check("127.0.0.1" in linked[0]["ips"],
              "SSH real source IP anchors the proxy campaign (shared username)")
        check(model in linked[0]["models"], "campaign carries the model")

    tok = "?token=selftest-console"
    cc = TestClient(console_app)
    r = cc.get("/fire-control/api/campaigns" + tok)
    check(r.status_code == 200 and r.json().get("campaigns"), "console campaigns API")
    r = cc.get("/fire-control/api/harvest" + tok)
    hv = r.json()
    check(r.status_code == 200 and hv.get("api_keys"), "console harvest shows keys")
    check("ssh_credentials" in hv and "ssh_commands" in hv, "console harvest shows SSH intel")
    r = cc.get("/fire-control/api/sessions" + tok)
    check(r.status_code == 200 and any(s.get("campaign") for s in r.json()),
          "sessions carry campaign ids")

    return 1 if FAILS else 0


if __name__ == "__main__":
    try:
        rc = main()
    except Exception:
        traceback.print_exc()
        rc = 2
    if KEEP:
        print("kept temp store:", TMP)
    else:
        shutil.rmtree(TMP, ignore_errors=True)
    print("RESULT:", "FAIL" if rc else "OK")
    sys.exit(rc)