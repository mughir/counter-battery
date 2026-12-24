"""Regenerate packed sources and build every platform variant.

Usage (from repo root):
    python tools/build.py            # both tools, all 5 targets
    python tools/build.py keyauthgen # one tool
    python tools/build.py --no-install

Targets: linux/amd64, linux/arm64, windows/amd64, darwin/arm64, darwin/amd64.
Outputs land in counterbattery/bait/ as <tool>_<os>_<arch>[.exe].
Requires Go on PATH (the templates only import stdlib + lib/pq).
"""
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BAIT = os.path.join(ROOT, "counterbattery", "bait")
TARGETS = [
    ("linux", "amd64", ""),
    ("linux", "arm64", ""),
    ("windows", "amd64", ".exe"),
    ("darwin", "arm64", ""),
    ("darwin", "amd64", ""),
]
TOOLS = {"keyauthgen": "keyauthgen", "sshuser": "sshuser"}


def build(tool: str):
    src = os.path.join(HERE, tool)
    template = os.path.join(src, "template.go.tmpl")
    literals = os.path.join(src, "literals.py")
    out_go = os.path.join(src, "main.go")
    subprocess.check_call(
        [sys.executable, os.path.join(HERE, "pack_gen.py"),
         literals, template, out_go])
    for goos, goarch, ext in TARGETS:
        out_name = f"{tool}_{goos}_{goarch}{ext}"
        out_path = os.path.join(src, out_name)
        env = dict(os.environ, CGO_ENABLED="0", GOOS=goos, GOARCH=goarch)
        subprocess.check_call(
            ["go", "build", "-trimpath", "-ldflags=-s -w", "-o", out_path, "."],
            cwd=src, env=env)
        print(f"built {out_name} ({os.path.getsize(out_path)} bytes)")
        if "--no-install" not in sys.argv:
            shutil.copy2(out_path, os.path.join(BAIT, out_name))


if __name__ == "__main__":
    names = [a for a in sys.argv[1:] if not a.startswith("-")] or list(TOOLS)
    for n in names:
        build(n)