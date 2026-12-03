# Maintaining GadgetLens

This repository is the **source**. Users get `GadgetLens-<version>.zip` from a GitHub release (directly or
through `get.ps1` / `get.sh`).

```
build.py             packs kit/ into dist/GadgetLens-<ver>.zip (+ GadgetLens.zip, same bytes, fixed name)
                     after a privacy check; fixes line endings, Unix exec bits, adds LICENSE, writes SHA-256
build.ps1            runs build.py on Windows
get.ps1, get.sh      one-line installers: download the newest release zip, check SHA-256, run setup
privacy-markers.txt  (git-ignored, optional) your names/emails/IDs; the build refuses to ship if any appear
.github/             CI (build, then install + doctor on Windows, macOS, Ubuntu), issue templates
kit/                 exactly what goes in the zip
  Setup.cmd          Windows double-click entry point -> install.ps1
  install.ps1        Windows installer (idempotent: install, repair, upgrade; -Doctor, -Uninstall, -Yes,
                     -InstallClaude, -ReplaceExisting, -NoRegister)
  setup.sh           macOS/Linux entry point: finds or fetches Python 3.13 (pinned uv), then
                     tools/install_unix.py (same steps and flags)
  Setup.command      macOS double-click entry point -> setup.sh
  AGENTS.md          how any AI agent runs setup and fixes problems (CLAUDE.md imports it)
  START-HERE.txt     plain-English instructions for non-technical users
  servers/           the MCP servers (usb, bt, net, serial, ios, fc)
  tools/             doctor, register, kitconfig, install_unix, spyware_check, triage, ios_profile,
                     ghidra_headless, ...
  tests/             device-free unit tests (the doctor runs them too)
  requirements/      pinned Python packages per private environment (core, ios, mvt, adb, ghidra)
  skill/             device-inspect SKILL.md template: {{KIT}}/{{PY}}/... placeholders and
                     <!-- if windows|macos|linux|unix --> blocks, rendered per machine at install
  vendor/adb-mcp/    FlashZ/adb-mcp at a pinned commit (MIT)
  data/usb.ids       offline USB vendor/product names
```

An install leaves `~/GadgetLens` (everything, including the private Python environments), the skill in
`~/.claude/skills/device-inspect` and `~/.agents/skills/device-inspect`, `~/GadgetLens/mcp-servers.json`,
and user-scope MCP registrations in Claude Code if it is installed. Windows may also install Python 3.13,
Java and Apple Devices system-wide (winget). macOS/Linux never use sudo and keep Python and Java inside
`~/GadgetLens`.

## Release a new version

1. Change things in `kit/`. Bump `kit/VERSION` and add a `CHANGELOG.md` entry. If you bump a pinned
   download, update its hash in **both** installers (`install.ps1`, `tools/install_unix.py`) and in
   `kit/THIRD-PARTY-NOTICES.md`.
2. Test locally (below) and push. CI must be green on all three systems.
3. `python build.py` (or `.\build.ps1`). Build locally rather than in CI so your `privacy-markers.txt`
   is checked.
4. Tag and publish, uploading the versioned zip **and** the fixed-name copy (the one-line installers use
   `releases/latest/download/GadgetLens.zip`):

   ```powershell
   $v = (Get-Content kit\VERSION).Trim()
   $sha = (Get-Content "dist\GadgetLens-$v.zip.sha256").Split(' ')[0]
   gh release create "v$v" "dist\GadgetLens-$v.zip" "dist\GadgetLens-$v.zip.sha256" dist\GadgetLens.zip dist\GadgetLens.zip.sha256 --title "GadgetLens $v" --notes "SHA-256: $sha`n`nSee CHANGELOG.md."
   ```

5. Existing users upgrade by running the one-liner again, or setup from the new zip. It upgrades in place
   and skips what's unchanged.

## Test without touching your own setup

Windows: install into a throwaway folder and register into a throwaway Claude config. `-ClaudeConfigDir`
sets `CLAUDE_CONFIG_DIR` for the run (which also keeps the skill out of `~\.agents\skills`), so your real
`~\.claude.json` and skills are never touched:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\kit\install.ps1 -Yes -Ghidra no -AppleDevices no -InstallDir "$env:TEMP\gl-test" -ClaudeConfigDir "$env:TEMP\gl-test\claude-config"
```

Linux: a throwaway Ubuntu container is a full test (Docker must be running):

```powershell
docker run --rm -v "${PWD}\kit:/src:ro" ubuntu:24.04 bash -c "apt-get update -qq && apt-get install -y -qq curl ca-certificates >/dev/null && cp -r /src /root/gl && bash /root/gl/setup.sh --yes --ghidra no"
```

macOS: CI installs on a GitHub-hosted Mac. Device access on a physical Mac still needs a real test.

Unit tests alone (any Python 3.13 with `kit/requirements/core.txt` installed):

```bash
for t in kit/tests/test_*.py; do python -I "$t" || echo "FAILED: $t"; done
```

## Ideas for next versions

- Prove fc-inspector on a real Betaflight and a real ArduPilot board, then drop the "not proven" notes.
- Opt-in drone *control* server (ArduPilot SITL first, geofence and altitude limits, every command
  confirmed).
- Android "what does my phone say about me" report (usagestats, batterystats, photo EXIF).
- Betaflight blackbox log reading; EdgeTX log summaries.
- Hash-pinned Python requirements (`--require-hashes`).
