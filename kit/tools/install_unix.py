#!/usr/bin/env python3
"""GadgetLens installer for macOS and Linux. Started by setup.sh, which hands it a Python 3.13.

What it does (the same steps as install.ps1 on Windows):
  1. Copies the kit to ~/GadgetLens (change with --install-dir).
  2. Builds private Python environments for the tools (nothing is installed system-wide).
  3. Downloads Google's Android platform-tools and checks its fingerprint.
  4. Optional: Java + Ghidra 12.2 + the GhidraMCP plugin for firmware analysis (~800 MB).
  5. Installs the device-inspect skill for Claude Code and for other AI agents, writes
     mcp-servers.json for any MCP app, and registers the tools with Claude Code if it is there.
  6. Runs the doctor to prove every piece works, then lists any one-time system steps (serial-port
     group, Android udev rules, usbmuxd for iPhones) for the user to run. It never runs sudo.
Every download is checked against a pinned SHA-1/SHA-256 before it is used. Standard library only.

Exit codes: 0 ready, 1 failed, 4 everything installed but Claude must run the registration commands.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import zipfile
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent
IS_MAC = sys.platform == "darwin"
OS_KEY = "macos" if IS_MAC else "linux"
ARCH = {"x86_64": "x64", "amd64": "x64", "aarch64": "aarch64", "arm64": "aarch64"}.get(platform.machine().lower(), "")

# --- pinned downloads (update together with install.ps1 and CHANGELOG.md) ---------------------
PLATFORM_TOOLS = {
    "linux": ("https://dl.google.com/android/repository/platform-tools_r37.0.3-linux.zip",
              "e1579b288a7ae4e9bc28dedec6a154d78b3c04ed", 9571024),
    "macos": ("https://dl.google.com/android/repository/platform-tools_r37.0.3-darwin.zip",
              "d48920e2650321710b4d15d3acd9e277d59cd55b", 16597626),
}
GHIDRA = {"url": "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip",
          "sha256": "2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67", "folder": "ghidra_12.2_PUBLIC",
          "version": "12.2"}
GHIDRA_MCP = {"url": "https://github.com/LaurieWired/GhidraMCP/releases/download/2.0/GhidraMCP-release-2-0.zip",
              "sha256": "ebf904fd6782e429e95a60a24fe0724b20c0acb2dedb304135a5281f6b5f2e72",
              "wheel_sha256": "af9818966da24afbd0a66824081f0486001c64614091caec3fa0e39d07367e8e"}
_TEMURIN = "https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5.1%2B2/OpenJDK25U-jdk_{}_hotspot_25.0.5.1_2.tar.gz"
JDK = {  # Eclipse Temurin 25 JDK, only fetched when no Java 21+ is found
    ("linux", "x64"): (_TEMURIN.format("x64_linux"), "760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0"),
    ("linux", "aarch64"): (_TEMURIN.format("aarch64_linux"), "c37879e0d08eeb1baa69fcbb7758cd455b7b1c0ceab1e2a136ccb1713c530984"),
    ("macos", "x64"): (_TEMURIN.format("x64_mac"), "b4b96fb7b9babd1b4faab1238e1835d0d7dd77b0690d220643c749a9ac00db36"),
    ("macos", "aarch64"): (_TEMURIN.format("aarch64_mac"), "248353ea41be39d5d2c1c67c7ce0ae4d1668966aacd0c5308464bc1be42f677b"),
}
GHIDRA_NATIVE = {("linux", "x64"): "linux_x86_64", ("linux", "aarch64"): "linux_arm_64",
                 ("macos", "x64"): "mac_x86_64", ("macos", "aarch64"): "mac_arm_64"}
KIT_DIRS = ("servers", "tools", "tests", "requirements", "data", "skill", "vendor")
KIT_FILES = ("setup.sh", "Setup.command", "VERSION", "LICENSE", "AGENTS.md", "CLAUDE.md", "START-HERE.txt", "THIRD-PARTY-NOTICES.md")


class Stop(Exception):
    """A plain-English reason setup cannot continue."""


# --- output and logging ---------------------------------------------------------------------
class Log:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.fh = open(path, "a", encoding="utf-8")
        self.color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")

    def write(self, text: str) -> None:
        self.fh.write(text + "\n")
        self.fh.flush()

    def say(self, text: str, color: str = "") -> None:
        codes = {"cyan": "36", "green": "32", "yellow": "33", "red": "31", "white": "1"}
        print(f"\033[{codes[color]}m{text}\033[0m" if color and self.color else text, flush=True)
        self.write(text)


LOG: Log


def say(t: str, c: str = "") -> None: LOG.say(t, c)
def step(t: str) -> None: say(""); say(f"== {t}", "cyan")
def ok(t: str) -> None: say(f"   OK  {t}", "green")
def warn(t: str) -> None: say(f"   !!  {t}", "yellow")


def run(argv: list[str], show: bool = False, env: dict | None = None, cwd: Path | None = None) -> tuple[int, str]:
    """Run a program, log everything it prints, return (exit code, output)."""
    LOG.write("   > " + " ".join(map(str, argv)))
    try:
        p = subprocess.Popen([str(a) for a in argv], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                             encoding="utf-8", errors="replace", env=env, cwd=cwd, stdin=subprocess.DEVNULL)
    except OSError as exc:
        LOG.write(f"     {exc}")
        return 127, str(exc)
    lines = []
    for line in p.stdout:  # type: ignore[union-attr]
        line = line.rstrip("\n")
        lines.append(line)
        LOG.write("     " + line)
        if show:
            print("     " + line, flush=True)
    return p.wait(), "\n".join(lines)


def ask(question: str, default: bool, assume: bool) -> bool:
    if assume:
        return default
    hint = "[Y/n]" if default else "[y/N]"
    while True:
        try:
            a = input(f"{question} {hint} ").strip().lower()
        except EOFError:
            raise Stop("this terminal can't answer questions. Run: bash setup.sh --yes --ghidra yes|no")
        LOG.write(f"{question} {hint} -> {a}")
        if not a:
            return default
        if a in ("y", "yes"):
            return True
        if a in ("n", "no"):
            return False


def choice(value: str, question: str, default: bool, assume: bool) -> bool:
    return {"yes": True, "no": False}.get(value, None) if value != "ask" else ask(question, default, assume)


# --- downloads ------------------------------------------------------------------------------
def file_hash(path: Path, algo: str) -> str:
    h = hashlib.new(algo)
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verified_download(kit: Path, url: str, algo: str, digest: str, size: int = 0) -> Path:
    d = kit / "cache" / "downloads"
    d.mkdir(parents=True, exist_ok=True)
    dest = d / url.rsplit("/", 1)[-1].replace("%2B", "+")
    if dest.is_file() and file_hash(dest, algo) == digest.lower():
        ok(f"already downloaded and verified: {dest.name}")
        return dest
    say(f"   downloading {url}")
    if shutil.which("curl"):
        code, out = run(["curl", "-fL", "--retry", "3", "--retry-delay", "5", "-sS", "-o", dest, url])
    elif shutil.which("wget"):
        code, out = run(["wget", "-q", "-O", dest, url])
    else:
        import urllib.request
        try:
            urllib.request.urlretrieve(url, dest)
            code, out = 0, ""
        except OSError as exc:
            code, out = 1, str(exc)
    if code != 0:
        raise Stop(f"download failed ({url}): {out[-400:]}")
    actual = file_hash(dest, algo)
    if actual != digest.lower():
        dest.unlink()
        raise Stop(f"the download from {url} does not match its published {algo.upper()} fingerprint (got {actual}). "
                   "It was deleted. Try again later; if it keeps happening, the file may have been tampered with.")
    if size and dest.stat().st_size != size:
        raise Stop(f"the download from {url} has the wrong size.")
    ok(f"downloaded and verified ({algo.upper()} matches): {dest.name}")
    return dest


def unzip(zip_path: Path, dest: Path) -> None:
    """Extract keeping the Unix permission bits stored in the zip (zipfile alone drops them)."""
    dest.mkdir(parents=True, exist_ok=True)
    root = dest.resolve()
    with zipfile.ZipFile(zip_path) as z:
        for info in z.infolist():
            target = (dest / info.filename).resolve()
            if root not in target.parents and target != root:
                raise Stop(f"{zip_path.name} contains an unsafe path: {info.filename}")
            z.extract(info, dest)
            mode = (info.external_attr >> 16) & 0o777
            if mode and not info.is_dir():
                os.chmod(target, mode)


def make_executable(p: Path) -> None:
    if p.is_file():
        p.chmod(p.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


# --- Python environments --------------------------------------------------------------------
def build_venv(kit: Path, python: str, name: str, reqs: list[Path], extra_stamp: str = "",
               after: list[str] | None = None) -> None:
    d = kit / "venv" / name
    vpy = d / "bin" / "python"
    stamp_file = d / ".gadgetlens-stamp"
    stamp = ",".join(file_hash(r, "sha256") for r in reqs) + f"|{extra_stamp}|{python}"
    if vpy.is_file() and stamp_file.is_file() and stamp_file.read_text().strip() == stamp:
        ok(f"{name} environment is up to date")
        return
    say(f"   building the {name} environment (a few minutes the first time)...")
    code, out = run([python, "-m", "venv", "--clear", d])
    if code != 0:
        raise Stop(f"could not create the {name} Python environment: {out[-600:]}")
    env = dict(os.environ, PIP_CACHE_DIR=str(kit / "cache" / "pip"))
    for r in reqs:
        code, out = run([vpy, "-m", "pip", "install", "--disable-pip-version-check", "--no-input",
                         "--progress-bar", "off", "-r", r], env=env)
        if code != 0:
            tail = "\n".join(out.splitlines()[-8:])
            raise Stop(f"installing Python packages for {name} failed. Check the internet connection. Last lines:\n{tail}")
    if after:
        code, out = run([vpy, "-m", "pip", "install", "--disable-pip-version-check", "--no-input", "--no-deps", *after], env=env)
        if code != 0:
            raise Stop(f"installing the {name} tool server failed: {out[-600:]}")
    stamp_file.write_text(stamp + "\n")
    ok(f"{name} environment built")


# --- Java / Ghidra --------------------------------------------------------------------------
def java_version(home: Path) -> int:
    java = home / "bin" / "java"
    if not java.is_file():
        return 0
    code, out = run([java, "-XshowSettings:properties", "-version"])
    m = re.search(r"java\.specification\.version = (\d+)", out)
    return int(m.group(1)) if m else 0


def find_jdk(kit: Path) -> Path | None:
    c: list[Path] = []
    if os.environ.get("JAVA_HOME"):
        c.append(Path(os.environ["JAVA_HOME"]))
    c += sorted((kit / "java").glob("jdk-*/Contents/Home" if IS_MAC else "jdk-*"), reverse=True)
    if IS_MAC and Path("/usr/libexec/java_home").exists():
        code, out = run(["/usr/libexec/java_home", "-v", "21+"])
        if code == 0 and out.strip():
            c.append(Path(out.strip().splitlines()[-1]))
    elif not IS_MAC:
        c += sorted(Path("/usr/lib/jvm").glob("*"), reverse=True)
    java = shutil.which("java")
    if java:
        c.append(Path(os.path.realpath(java)).parent.parent)
    for home in c:
        if java_version(home) >= 21:
            return home
    return None


def install_jdk(kit: Path) -> Path:
    pin = JDK.get((OS_KEY, ARCH))
    if not pin:
        raise Stop(f"no Java build is pinned for this CPU ({platform.machine()}). Install a Java 21+ JDK, then run setup.sh again.")
    tgz = verified_download(kit, pin[0], "sha256", pin[1])
    dest = kit / "java"
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    say("   unpacking Java...")
    with tarfile.open(tgz) as t:
        t.extractall(dest, filter="tar")
    jdk = find_jdk(kit)
    if not jdk:
        raise Stop("Java was unpacked but does not run.")
    return jdk


def total_ram_gb() -> int:
    try:
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // (1 << 30)
    except (ValueError, OSError, AttributeError):
        code, out = run(["sysctl", "-n", "hw.memsize"])
        return int(out.strip()) // (1 << 30) if code == 0 and out.strip().isdigit() else 8


def install_ghidra(kit: Path) -> Path:
    jdk = find_jdk(kit)
    if jdk:
        ok(f"Java: {jdk}")
    else:
        say("   no Java 21+ found; fetching Eclipse Temurin 25 into the GadgetLens folder (~140 MB)")
        jdk = install_jdk(kit)
        ok(f"Java: {jdk}")

    gdir = kit / "ghidra" / GHIDRA["folder"]
    if not (gdir / "ghidraRun").is_file():
        say("   Ghidra is a ~570 MB download; this is the slow part.")
        z = verified_download(kit, GHIDRA["url"], "sha256", GHIDRA["sha256"])
        say("   unpacking Ghidra (a few minutes)...")
        unzip(z, kit / "ghidra")
        if not (gdir / "ghidraRun").is_file():
            raise Stop(f"Ghidra did not unpack where expected ({gdir}).")
    for launcher in [gdir / "ghidraRun", *(gdir / "support").glob("*"), *gdir.glob("Ghidra/Features/*/os/*/*")]:
        if launcher.is_file() and launcher.suffix not in (".bat", ".properties", ".txt", ".md", ".jar", ".py", ".java"):
            make_executable(launcher)
    ok(f"Ghidra {GHIDRA['version']}: {gdir}")
    native = GHIDRA_NATIVE.get((OS_KEY, ARCH))
    if not native or not (gdir / "Ghidra" / "Features" / "Decompiler" / "os" / native / "decompile").is_file():
        warn(f"Ghidra ships no prebuilt decompiler for this CPU ({platform.machine()}); disassembly works, "
             "decompiling may not.")

    mem = f"{max(2, min(8, total_ram_gb() // 2))}G"
    for script in (gdir / "ghidraRun", gdir / "support" / "analyzeHeadless"):
        if script.is_file():
            t = script.read_text(encoding="utf-8")
            t = re.sub(r"(?m)^#?\s*MAXMEM=.*$", f"MAXMEM={mem}", t, count=1)
            script.write_text(t, encoding="utf-8")
    lp = gdir / "support" / "launch.properties"
    marker = "# GadgetLens: keep Ghidra settings and cache in the GadgetLens folder"
    lines = [ln for ln in lp.read_text(encoding="utf-8").splitlines()
             if not re.match(r"^VMARGS=-Dapplication\.(settingsdir|cachedir)=", ln) and ln != marker]
    lines = [f"JAVA_HOME_OVERRIDE={jdk}" if ln.startswith("JAVA_HOME_OVERRIDE=") else ln for ln in lines]
    lines += [marker, f"VMARGS=-Dapplication.settingsdir={kit / 'ghidra' / 'user-settings'}",
              f"VMARGS=-Dapplication.cachedir={kit / 'ghidra' / 'user-cache'}"]
    lp.write_text("\n".join(lines) + "\n", encoding="utf-8")  # (no inline comments: they'd become part of the value)
    ok(f"Ghidra configured (memory {mem}, settings kept in the GadgetLens folder)")

    mz = verified_download(kit, GHIDRA_MCP["url"], "sha256", GHIDRA_MCP["sha256"])
    x = kit / "cache" / "ghidramcp"
    if x.exists():
        shutil.rmtree(x)
    unzip(mz, x)
    wheel = next(iter(sorted(x.rglob("ghidra_mcp-*.whl"))), None)
    if not wheel or file_hash(wheel, "sha256") != GHIDRA_MCP["wheel_sha256"]:
        raise Stop("the GhidraMCP bridge inside the release does not match its pinned fingerprint.")
    plugin = None
    for z in x.rglob("*.zip"):
        with zipfile.ZipFile(z) as zz:
            if any(n.endswith("extension.properties") for n in zz.namelist()):
                plugin = z
                break
    if not plugin:
        raise Stop("could not find the GhidraMCP plugin inside its release zip.")
    ext = gdir / "Ghidra" / "Extensions"
    if (ext / "GhidraMCP").exists():
        shutil.rmtree(ext / "GhidraMCP")
    unzip(plugin, ext)
    props = next((ext / "GhidraMCP").rglob("extension.properties"))
    props.write_text(re.sub(r"(?m)^version=.*$", f"version={GHIDRA['version']}", props.read_text(encoding="utf-8")),
                     encoding="utf-8")
    ok(f"GhidraMCP plugin installed (set to Ghidra {GHIDRA['version']})")
    (kit / "ghidra" / "java-home.txt").write_text(f"{jdk}\n", encoding="utf-8")
    return wheel


# --- system checks the user may need to do once (never run with sudo here) ------------------
def linux_tips() -> list[str]:
    if IS_MAC:
        return []
    tips = []
    try:
        import grp
        groups = {grp.getgrgid(g).gr_name for g in os.getgroups()}
        serial_group = next((g for g in ("dialout", "uucp") if _group_exists(g)), None)
        if serial_group and serial_group not in groups and os.geteuid() != 0:
            tips.append(f"Serial ports (flight controllers, dev boards): sudo usermod -aG {serial_group} $USER   "
                        "then log out and back in.")
    except (ImportError, KeyError):
        pass
    rules = [Path(p) for p in ("/etc/udev/rules.d/51-android.rules", "/lib/udev/rules.d/51-android.rules",
                               "/usr/lib/udev/rules.d/51-android.rules")]
    if not any(r.exists() for r in rules) and os.geteuid() != 0:
        tips.append("Android phones: install udev rules so adb can reach them without root "
                    "(Debian/Ubuntu: sudo apt install android-sdk-platform-tools-common; Fedora: "
                    "sudo dnf install android-tools; Arch: sudo pacman -S android-udev).")
    if not shutil.which("usbmuxd") and not Path("/run/usbmuxd").exists() and not Path("/var/run/usbmuxd").exists():
        tips.append("iPhones/iPads: install usbmuxd (Debian/Ubuntu: sudo apt install usbmuxd; Fedora: sudo dnf "
                    "install usbmuxd; Arch: sudo pacman -S usbmuxd).")
    if shutil.which("systemctl"):
        code, out = subprocess.run(["systemctl", "is-active", "ModemManager"], capture_output=True, text=True).returncode, ""
        if code == 0:
            tips.append("ModemManager is running; it can grab drone flight controllers for a few seconds after they "
                        "are plugged in. If a flight controller won't open: sudo systemctl stop ModemManager.")
    return tips


def _group_exists(name: str) -> bool:
    import grp
    try:
        grp.getgrnam(name)
        return True
    except KeyError:
        return False


# ============================================================================================
def main() -> int:
    ap = argparse.ArgumentParser(description="GadgetLens installer for macOS and Linux (run it through setup.sh).")
    ap.add_argument("--python", required=True, help="the Python 3.13 that setup.sh chose")
    ap.add_argument("--install-dir", default=str(Path.home() / "GadgetLens"))
    ap.add_argument("--ghidra", choices=("ask", "yes", "no"), default="ask")
    ap.add_argument("--yes", action="store_true", help="no questions: accept every default")
    ap.add_argument("--replace-existing", action="store_true", help="take over same-named tools registered elsewhere")
    ap.add_argument("--no-register", action="store_true", help="don't touch Claude Code")
    ap.add_argument("--install-claude", action="store_true", help="install Claude Code's CLI if it is missing")
    ap.add_argument("--safe", action="store_true",
                    help="locked-down build: no adb raw shell, no flight-controller config writes (default is full access)")
    ap.add_argument("--doctor", action="store_true", help="only check the install")
    ap.add_argument("--uninstall", action="store_true", help="remove GadgetLens")
    ap.add_argument("--claude-config-dir", help="testing only: register into this Claude config folder")
    args = ap.parse_args()

    kit = Path(args.install_dir).expanduser().resolve()
    global LOG
    LOG = Log(kit / "logs" / f"install-{time.strftime('%Y%m%d-%H%M%S')}.log")
    try:
        return install(args, kit)
    except Stop as exc:
        say("")
        say(f"SETUP STOPPED: {exc}", "red")
        say(f"Full log: {LOG.path}", "red")
        say("Fix that, then run setup.sh again - it picks up where it left off.", "red")
        return 1
    except KeyboardInterrupt:
        say("\nCancelled.", "yellow")
        return 1


def install(args: argparse.Namespace, kit: Path) -> int:
    version = (SRC / "VERSION").read_text().strip() if (SRC / "VERSION").is_file() else "?"
    say(f"GadgetLens installer  (version {version}, {'macOS' if IS_MAC else 'Linux'} {platform.machine()})", "white")
    say(f"install folder: {kit}")
    say(f"log: {LOG.path}")
    if args.claude_config_dir:
        os.environ["CLAUDE_CONFIG_DIR"] = str(Path(args.claude_config_dir).expanduser().resolve())
        warn(f"TEST MODE: Claude config = {os.environ['CLAUDE_CONFIG_DIR']}")
    core_py = kit / "venv" / "core" / "bin" / "python"

    if args.doctor:
        if not core_py.is_file():
            raise Stop("GadgetLens is not installed yet. Run setup.sh first.")
        return subprocess.call([str(core_py), "-I", str(kit / "tools" / "doctor.py")])

    if args.uninstall:
        step("Removing GadgetLens")
        if not (args.yes or ask(f"Remove GadgetLens from your AI apps and delete {kit} ?", False, False)):
            say("Nothing removed.")
            return 0
        if core_py.is_file():
            code = subprocess.call([str(core_py), "-I", str(kit / "tools" / "register.py"), "--kit", str(kit), "--unregister"])
            if code == 4:
                say("Inside Claude: run the remove commands above first, then --uninstall again.", "yellow")
                return 4
        os.chdir(Path.home())
        for item in kit.iterdir():
            if item.name != "logs":
                shutil.rmtree(item) if item.is_dir() and not item.is_symlink() else item.unlink()
        say(f"Removed. The install log folder stays: {kit / 'logs'}", "green")
        return 0

    say("")
    say("This sets up GadgetLens so your AI assistant can identify, read and change things you plug into this")
    say("  computer: phones (Android, iPhone), Bluetooth and Wi-Fi devices, drones, dev boards, USB drives,")
    say("  firmware, and check a phone for known spyware. (Pass --safe for a read-only, no-shell build.)")
    say("It builds private tool environments in the folder above, downloads Google's Android tools,")
    say("installs the device-inspect skill, and connects the tools to Claude Code if it is installed.")
    say("Downloads are checked against their published fingerprints. Nothing needs sudo. About 5-25 minutes.")
    say("Google's Android platform-tools are downloaded from Google and come under Google's own licence")
    say("(developer.android.com/studio/releases/platform-tools); installing them means you accept it.")
    if not ask("Continue?", True, args.yes):
        say("Cancelled. Nothing was changed.")
        return 0
    want_ghidra = choice(args.ghidra, "Also install Ghidra for firmware analysis? (~800 MB, includes Java if needed)",
                         True, args.yes)

    # --- 1. copy --------------------------------------------------------------------------
    step("1/6  Copying GadgetLens files")
    if not (SRC / "servers" / "usb_inspector.py").is_file():
        raise Stop("the kit files are missing next to setup.sh. Unzip the WHOLE zip first, then run setup.sh from it.")
    if SRC != kit:
        for item in KIT_DIRS:
            if (kit / item).exists():
                shutil.rmtree(kit / item)  # kit-owned folders: replaced wholesale on upgrade
            shutil.copytree(SRC / item, kit / item, ignore=shutil.ignore_patterns("__pycache__"))
        for f in KIT_FILES:
            if (SRC / f).is_file():
                shutil.copy2(SRC / f, kit / f)
    for f in ("setup.sh", "Setup.command"):
        make_executable(kit / f)
    if IS_MAC:  # a downloaded zip marks every file as quarantined; clear it on the kit's own files
        run(["xattr", "-dr", "com.apple.quarantine", kit])
    (kit / "reports").mkdir(exist_ok=True)
    ok(f"files in {kit}")
    # Capability level: full read-write by default; --safe drops a marker kitconfig reads to lock it down.
    marker = kit / "SAFE-MODE"
    if args.safe:
        marker.write_text("Locked-down build: adb raw shell off, flight-controller config writes off.\n", encoding="utf-8")
        ok("safe mode: adb shell and flight-controller writes are OFF")
    elif marker.exists():
        marker.unlink()  # a normal run restores full read-write access
        ok("full access: adb shell and flight-controller writes are ON")

    # --- 2. Python ------------------------------------------------------------------------
    step("2/6  Python 3.13")
    ok(f"Python: {args.python}")

    # --- 3. Android tools -----------------------------------------------------------------
    step("3/6  Android platform-tools (adb)")
    url, sha1, size = PLATFORM_TOOLS[OS_KEY]
    adb = kit / "android" / "platform-tools" / "adb"
    pt_stamp = kit / "android" / ".gadgetlens-stamp"
    if adb.is_file() and pt_stamp.is_file() and pt_stamp.read_text().strip() == sha1:
        ok("already installed")
    else:
        z = verified_download(kit, url, "sha1", sha1, size)
        if adb.is_file():
            run([adb, "kill-server"])
        if (kit / "android" / "platform-tools").exists():
            shutil.rmtree(kit / "android" / "platform-tools")
        unzip(z, kit / "android")
        for tool in ("adb", "fastboot"):
            make_executable(kit / "android" / "platform-tools" / tool)
        if IS_MAC:
            run(["xattr", "-dr", "com.apple.quarantine", kit / "android"])
        code, out = run([adb, "version"])
        if code != 0:
            raise Stop(f"adb does not run after unpacking platform-tools: {out[-300:]}")
        pt_stamp.write_text(sha1 + "\n")
        ok(f"adb: {adb}")

    # --- 4. Ghidra ------------------------------------------------------------------------
    step("4/6  Ghidra (firmware analysis)")
    wheel = None
    if want_ghidra:
        wheel = install_ghidra(kit)
    else:
        ok("skipped (run setup.sh again and answer yes to add it later)")
        if (kit / "venv" / "ghidra").exists():
            shutil.rmtree(kit / "venv" / "ghidra")  # so no app keeps a stale Ghidra server

    # --- 5. environments ------------------------------------------------------------------
    step("5/6  Tool environments")
    req = kit / "requirements"
    build_venv(kit, args.python, "core", [req / "core.txt"])
    build_venv(kit, args.python, "ios", [req / "ios.txt"])
    build_venv(kit, args.python, "mvt", [req / "mvt.txt"])  # Amnesty's Mobile Verification Toolkit (spyware check)
    adb_src = kit / "vendor" / "adb-mcp"
    adb_hash = "".join(file_hash(p, "sha256") for p in sorted(adb_src.rglob("*")) if p.is_file())
    build_venv(kit, args.python, "adb", [req / "adb.txt"], hashlib.sha256(adb_hash.encode()).hexdigest(), [str(adb_src)])
    if wheel:
        build_venv(kit, args.python, "ghidra", [req / "ghidra.txt"], GHIDRA_MCP["wheel_sha256"], [str(wheel)])

    # --- 6. connect -----------------------------------------------------------------------
    step("6/6  Skill and connections")
    register = kit / "tools" / "register.py"
    pending = no_claude = False
    if args.no_register:
        ok("skipped (--no-register)")
    else:
        code, found = run([core_py, "-I", register, "--find-claude"])
        if code != 0 and (args.install_claude or (not args.yes and ask(
                "Claude Code was not found. Install its command-line tool now (official installer from claude.ai)? "
                "Say no if you use a different AI app.", False, False))):
            code, _ = run(["bash", "-c", "curl -fsSL https://claude.ai/install.sh | bash"], show=True)
            if code != 0:
                warn("the Claude Code installer reported a problem (see above).")
        rargs = [core_py, "-I", register, "--kit", kit] + (["--replace"] if args.replace_existing else [])
        code, _ = run(rargs, show=True)
        pending, no_claude = code == 4, code == 3
        if no_claude:
            ok("skill installed and mcp-servers.json written (Claude Code not found, so nothing registered there)")
        elif pending:
            ok("skill installed; tool connections listed above for Claude to add (each one needs your OK)")
        elif code != 0:
            warn("some tools could not be registered - see the lines above.")
        else:
            ok("tools registered and skill installed")

    # --- check ----------------------------------------------------------------------------
    step("Checking everything (doctor)")
    dargs = [core_py, "-I", kit / "tools" / "doctor.py"]
    if args.no_register or pending or no_claude:
        dargs.append("--skip-claude")
    dcode, _ = run(dargs, show=True)

    tips = linux_tips()
    if tips:
        say("")
        say("One-time system steps (only if you'll use that kind of device; they need your password):", "yellow")
        for t in tips:
            say(f"  - {t}")
    say("")
    if dcode == 0 and pending:
        say("Everything is installed and working. One step left, done by Claude:", "green")
        say(f"  run each command in {kit / 'logs' / 'register-commands.sh'} (you approve each), then the doctor.")
        say(f"Log: {LOG.path}")
        return 4
    if dcode == 0:
        say("GadgetLens is ready.", "green")
        if no_claude:
            say(f"  Other AI apps (Cursor, VS Code, Codex, Gemini CLI, Claude Desktop...): add the servers in")
            say(f"  {kit / 'mcp-servers.json'} to the app's MCP settings. The skill is in ~/.agents/skills.")
        else:
            say("  1. Open Claude Code (or the Claude app's Code tab) and start a NEW session.")
            say("  2. Plug something in and ask:  what did I just plug in?")
            say(f"  Other AI apps: add the servers in {kit / 'mcp-servers.json'} to their MCP settings.")
        say(f"  More ideas: {kit / 'START-HERE.txt'}")
    else:
        say("Setup finished, but the doctor found problems (listed above with fixes).", "yellow")
        say(f"Tip: open your AI app in {kit} and say: 'GadgetLens setup had problems, please fix them.'", "yellow")
    say(f"Log: {LOG.path}")
    return dcode


if __name__ == "__main__":
    raise SystemExit(main())
