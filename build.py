#!/usr/bin/env python3
"""Package kit/ into dist/GadgetLens-<version>.zip: one file for Windows, macOS and Linux.

Before packing it refuses to build if any personal detail slipped into the kit:
  * any absolute home-folder path (C:\\Users\\<name>\\, /Users/<name>/, /home/<name>/); the kit must
    only use relative paths or placeholders such as <you>, and
  * every line of privacy-markers.txt next to this script, if present (your names, emails, company,
    machine IDs: one per line). That file is git-ignored so the list itself never gets published.
It also fixes line endings (CRLF for .cmd, which cmd.exe needs; LF for everything else), stores the
Unix "executable" bit for setup.sh and Setup.command so they run after unzipping on a Mac or Linux
box, adds the repo's LICENSE, and writes the zip's SHA-256 so the person you send it to can check they got
the same file. It also writes GadgetLens.zip (+ .sha256), an identical copy under a fixed name: upload both
to a GitHub release so the one-line installers (get.ps1 / get.sh) always fetch the newest one.

  python build.py
"""

from __future__ import annotations

import hashlib
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
KIT = ROOT / "kit"
EXECUTABLE = {"setup.sh", "Setup.command"}
TEXT = {".py", ".sh", ".command", ".md", ".txt", ".ps1", ".cmd", ".toml", ".json", ".cfg", ""}
SKIP_DIRS = {"__pycache__", ".pytest_cache"}
HOME_PATH = re.compile(r"(?:[A-Za-z]:\\{1,2}Users\\{1,2}|/Users/|/home/)(?!<you>|you[\\/]|x[\\/]|me[\\/])"
                       r"([^\\/<>%$\"'\s]+)[\\/]")


def files() -> list[Path]:
    return sorted(p for p in KIT.rglob("*") if p.is_file() and not (SKIP_DIRS & set(p.relative_to(KIT).parts)))


def privacy_problems(paths: list[Path]) -> list[str]:
    problems = []
    markers_file = ROOT / "privacy-markers.txt"
    markers = []
    if markers_file.is_file():
        markers = [m.strip() for m in markers_file.read_text(encoding="utf-8").splitlines()
                   if m.strip() and not m.strip().startswith("#")]
    else:
        print("note: no privacy-markers.txt - only the generic path check ran.")
    for p in paths:
        if p.name == "usb.ids" or p.suffix.lower() not in TEXT:
            continue
        for n, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            m = HOME_PATH.search(line)
            # sample paths in docs and fixtures use placeholder names (you, x, me, tester)
            if m and m.group(1).lower() not in {"you", "x", "me", "tester", "user", "<you>", "runner"}:
                problems.append(f"home-folder path  {p.relative_to(KIT)}:{n}: {line.strip()[:120]}")
            low = line.lower()
            for mk in markers:
                if mk.lower() in low:
                    problems.append(f"private marker    {p.relative_to(KIT)}:{n}: {line.strip()[:120]}")
    return problems


def normalized(p: Path) -> bytes:
    data = p.read_bytes()
    if p.suffix.lower() not in TEXT or p.name == "usb.ids":
        return data
    data = data.replace(b"\r\n", b"\n")
    return data.replace(b"\n", b"\r\n") if p.suffix.lower() == ".cmd" else data


def main() -> int:
    ver = (KIT / "VERSION").read_text(encoding="utf-8").strip()
    paths = files()
    problems = privacy_problems(paths)
    if problems:
        for pr in problems:
            print("  " + pr)
        print(f"Not building: {len(problems)} personal detail(s) found in kit/ (listed above).")
        return 1
    print(f"privacy check passed ({len(paths)} files)")

    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    out = dist / f"GadgetLens-{ver}.zip"
    licence = ROOT / "LICENSE"
    if not licence.is_file():
        print("Not building: LICENSE is missing next to build.py.")
        return 1
    top = f"GadgetLens-{ver}"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for p in paths:
            rel = p.relative_to(KIT).as_posix()
            info = zipfile.ZipInfo(f"{top}/{rel}", date_time=(2026, 1, 1, 0, 0, 0))
            info.create_system = 3  # Unix, so the permission bits below are honoured by unzip tools
            mode = 0o755 if p.name in EXECUTABLE else 0o644
            info.external_attr = (0o100000 | mode) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, normalized(p))
        info = zipfile.ZipInfo(f"{top}/LICENSE", date_time=(2026, 1, 1, 0, 0, 0))
        info.create_system = 3
        info.external_attr = (0o100000 | 0o644) << 16
        info.compress_type = zipfile.ZIP_DEFLATED
        z.writestr(info, normalized(licence))
    digest = hashlib.sha256(out.read_bytes()).hexdigest().upper()
    (dist / f"{out.name}.sha256").write_text(f"{digest}  {out.name}\n", encoding="ascii")
    stable = dist / "GadgetLens.zip"
    stable.write_bytes(out.read_bytes())
    (dist / f"{stable.name}.sha256").write_text(f"{digest}  {stable.name}\n", encoding="ascii")
    print(f"\nbuilt : {out}\nsize  : {out.stat().st_size / (1 << 20):.1f} MB\nsha256: {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
