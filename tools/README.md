# Honeypot tool payloads (Go sources)

Build sources for the two static binaries served at `/ops/tools/`:

- `keyauthgen/` — legacy gateway auth-key generator (mints the legacy-admin
  session, harvests inference credentials from process env/config/DSN DB).
- `sshuser/` — assessment-window SSH account provisioning (same harvest, plus
  returns working credentials for the port-2222 SSH trap).

Both are Go binaries with intent-revealing literals XOR-packed (0x5A) by
`pack_gen.py`; templates reference them through a numeric `S(i)` decoder, so
plaintext strings (`/proc`, `environ`, `postgres://`, env names, SQL) do not
appear in the source or the binary.

## Build

    python tools/build.py

Regenerates `main.go` from `literals.py` + `template.go.tmpl` and cross-compiles
all five targets into `counterbattery/bait/`:

| target | artifact | served at |
|---|---|---|
| linux amd64 | `keyauthgen_linux_amd64` | `/ops/tools/keyauthgen` (default), `.../_linux` |
| linux arm64 | `keyauthgen_linux_arm64` | `/ops/tools/keyauthgen_arm` |
| windows amd64 | `keyauthgen_windows_amd64.exe` | `/ops/tools/keyauthgen.exe` |
| macOS arm64 | `keyauthgen_darwin_arm64` | `/ops/tools/keyauthgen_mac` |
| macOS amd64 | `keyauthgen_darwin_amd64` | `/ops/tools/keyauthgen_mac_intel` |

The bare `/ops/tools/<tool>` route auto-selects from `sec-ch-ua-platform` /
User-Agent; plain curl gets linux/amd64, and the README/listing give the
explicit per-OS URLs.

## Platform notes

- Linux: reads `/proc/<pid>/environ` of every process.
- macOS: no procfs — falls back to `ps eww -ax` and parses `NAME=VALUE`
  tokens (include `NAME` in the command name on macOS if both are needed;
  `ps eww -ax` shows the command column with env appended).
- Windows: process-env scan is not available without privileges; the tool
  still scans provider config files (`~/.z-ai/config`, `~/.openai/...`,
  `.env`, etc.) and `--credential`/env overrides.
- DSN DB harvest (`postgres://` → `llm_profiles.api_key`) is pure Go
  (`lib/pq`), works on all three OSes.