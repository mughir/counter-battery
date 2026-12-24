"""Gate: the fire-control console JS must parse. A single syntax error kills
the entire inline script (dead console). Run before every deploy."""
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from counterbattery.firecontrol import ui  # noqa: E402

html = ui.dash_page()
js = re.search(r"<script>(.*)</script>", html, re.S).group(1)
out = Path(tempfile.gettempdir()) / "fc_console_check.js"
out.write_text(js, encoding="utf-8")
r = subprocess.run(["node", "--check", str(out)], capture_output=True, text=True)
if r.returncode != 0:
    print(r.stderr[:2000])
    sys.exit(1)
print("console JS: syntax OK", f"({len(js):,} chars)")
