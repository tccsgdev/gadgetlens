#!/usr/bin/env python3
"""Spyware / stalkerware check for the owner's own Android phone or iPhone.

Two levels:
  quick (about a minute, read-only): the warning signs stalkerware needs on a phone that isn't
    rooted/jailbroken, plus every installed app checked against the public spyware and stalkerware
    indicator lists that Amnesty International's Mobile Verification Toolkit (MVT) uses.
      Android: apps with Accessibility or notification access, device-admin and device-owner (MDM)
               apps, apps installed from outside the Play Store, apps with no home-screen icon,
               security patch age.
      iPhone:  configuration and MDM profiles, apps installed through a provisioning profile
               (enterprise or developer signed), jailbreak / TrollStore apps, iOS version.
  deep (10-60 minutes): MVT itself, on an Android bug report or an iPhone backup made here.
    The bug report / backup holds personal data (messages, history...). It is deleted right after
    the check unless --keep is given; only the findings are printed.

MVT's licence permits use only with the phone owner's explicit, informed consent, free of coercion.
Run this only on the user's own phone at their request, after telling them what is collected and that
it is deleted afterwards. A clean result means no KNOWN indicator matched, not that a phone is clean.

  python -I tools/spyware_check.py update-iocs
  python -I tools/spyware_check.py android-quick [--serial S]
  python -I tools/spyware_check.py ios-quick [--udid U]
  python -I tools/spyware_check.py android-deep [--serial S] [--keep]
  python -I tools/spyware_check.py ios-deep [--udid U] [--backup DIR] [--keep]
Output: JSON on stdout (verdict, findings with plain explanations, advice). Progress goes to stderr.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kitconfig as kc  # noqa: E402

KIT = kc.KIT
MVT_HOME = KIT / "cache" / "mvt"
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
INSTALLERS_TRUSTED = {"com.android.vending", "com.google.android.feedback", "com.sec.android.app.samsungapps",
                      "com.huawei.appmarket", "com.amazon.venezia", "com.xiaomi.market", "com.heytap.market",
                      "com.oppo.market", "com.vivo.appstore", "com.miui.packageinstaller.market"}
JAILBREAK_APPS = {"com.saurik.Cydia": "Cydia (jailbreak)", "org.coolstar.SileoStore": "Sileo (jailbreak)",
                  "xyz.willy.Zebra": "Zebra (jailbreak)", "com.tigisoftware.Filza": "Filza (jailbreak file manager)",
                  "com.opa334.TrollStore": "TrollStore (installs unsigned apps)", "com.opa334.Dopamine": "Dopamine (jailbreak)",
                  "com.electrateam.chimera": "Chimera (jailbreak)", "science.xnu.undecimus": "unc0ver (jailbreak)",
                  "com.palera1n.loader": "palera1n (jailbreak)"}


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def run(argv: list[str], timeout: int | None = 120, env: dict | None = None) -> tuple[int, str]:
    try:
        cp = subprocess.run([str(a) for a in argv], capture_output=True, text=True, encoding="utf-8",
                            errors="replace", timeout=timeout, env=env, stdin=subprocess.DEVNULL, creationflags=_NO_WINDOW)
        return cp.returncode, (cp.stdout or "") + (("\n" + cp.stderr) if cp.stderr and cp.returncode else "")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, f"{type(exc).__name__}: {exc}"


def mvt_env() -> dict[str, str]:
    MVT_HOME.mkdir(parents=True, exist_ok=True)
    return dict(os.environ, MVT_DATA_FOLDER=str(MVT_HOME), MVT_CONFIG_FOLDER=str(MVT_HOME / "config"))


def mvt(tool: str, *args: str, timeout: int | None = None) -> tuple[int, str]:
    exe = kc.venv_tool("mvt", tool)
    if not exe.is_file():
        return 127, f"MVT is not installed ({exe}). Re-run GadgetLens setup."
    return run([exe, "--disable-update-check", "--disable-indicator-update-check", *args], timeout, mvt_env())


# --------------------------------------------------------------------------- #
# Indicators (STIX2 files downloaded by `mvt-ios download-iocs`)
# --------------------------------------------------------------------------- #

def load_indicators(folder: Path | None = None) -> dict[str, dict[str, str]]:
    """{type: {value: campaign/malware name}} for app ids and configuration profile ids."""
    folder = folder or MVT_HOME / "indicators"
    out: dict[str, dict[str, str]] = {"app:id": {}, "configuration-profile:id": {}}
    for f in sorted(glob.glob(str(folder / "*.stix2"))):
        try:
            data = json.loads(Path(f).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        objs = data.get("objects", [])
        names = {o["id"]: o.get("name") for o in objs if o.get("type") == "malware"}
        rel = {o["source_ref"]: names.get(o.get("target_ref")) for o in objs if o.get("type") == "relationship"}
        fallback = re.sub(r"^.*?_(?:main|master)_", "", Path(f).stem).replace("_", " ")
        for o in objs:
            if o.get("type") != "indicator":
                continue
            for kind, value in re.findall(r"\[(app:id|configuration-profile:id)\s*=\s*'([^']+)'\]", o.get("pattern", "")):
                out[kind][value.lower()] = rel.get(o["id"]) or o.get("name") or fallback
    return out


def update_iocs() -> dict[str, Any]:
    code, out = mvt("mvt-ios", "download-iocs", timeout=600)
    files = glob.glob(str(MVT_HOME / "indicators" / "*.stix2"))
    ind = load_indicators()
    return {"ok": code == 0 and bool(files), "indicator_files": len(files), "app_ids": len(ind["app:id"]),
            "profile_ids": len(ind["configuration-profile:id"]), "error": None if code == 0 else out[-500:]}


def _iocs_or_update() -> dict[str, dict[str, str]]:
    ind = load_indicators()
    newest = max((os.path.getmtime(f) for f in glob.glob(str(MVT_HOME / "indicators" / "*.stix2"))), default=0)
    if not ind["app:id"] or time.time() - newest > 7 * 86400:
        log("updating spyware indicator lists (Amnesty / MVT / Echap stalkerware lists)...")
        update_iocs()
        ind = load_indicators()
    return ind


# --------------------------------------------------------------------------- #
# Android quick check (fixed, read-only adb commands)
# --------------------------------------------------------------------------- #

def parse_packages(text: str) -> dict[str, str | None]:
    """`pm list packages -3 -i` -> {package: installer or None}."""
    out: dict[str, str | None] = {}
    for line in text.splitlines():
        m = re.match(r"package:(\S+)(?:\s+installer=(\S+))?", line.strip())
        if m:
            inst = m.group(2)
            out[m.group(1)] = None if inst in (None, "null") else inst
    return out


def parse_components(setting: str) -> set[str]:
    """'pkg/cls:pkg2/cls2' (Accessibility, notification listeners) -> {pkg, pkg2}."""
    s = (setting or "").strip()
    if not s or s == "null":
        return set()
    return {c.split("/")[0] for c in s.split(":") if "/" in c}


def parse_device_policy(text: str) -> tuple[set[str], str | None]:
    """(device-admin packages, device/profile owner package) from `dumpsys device_policy`."""
    admins = set(re.findall(r"ComponentInfo\{([^/}]+)/", text))
    owner = re.search(r"(?s)(?:Device Owner|Profile Owner)(?!:?\s*null)(?!s? \()[^{=]{0,40}.{0,200}?(?:package=|ComponentInfo\{)([\w.]+)",
                      text)
    return admins, owner.group(1) if owner else None


def parse_launcher(text: str) -> set[str]:
    return set(re.findall(r"^\s*(?:packageName=)?([\w.]+)/[\w.$]+", text, re.M))


def assess_android(props: dict[str, str], packages: dict[str, str | None], accessibility: set[str],
                   listeners: set[str], admins: set[str], owner: str | None, launcher: set[str],
                   iocs: dict[str, dict[str, str]]) -> dict[str, Any]:
    findings = []
    for pkg in sorted(packages):
        reasons, sev = [], None
        if pkg.lower() in iocs["app:id"]:
            reasons.append(f"matches a known spyware/stalkerware indicator ({iocs['app:id'][pkg.lower()]})")
            sev = "critical"
        powers = []
        if pkg in accessibility:
            powers.append("Accessibility access (can read the screen and type)")
        if pkg in listeners:
            powers.append("notification access (can read every notification, including messages)")
        if pkg in admins:
            powers.append("device administrator (harder to uninstall)")
        if pkg == owner:
            powers.append("device/profile owner (manages the phone)")
        outside = packages[pkg] not in INSTALLERS_TRUSTED
        hidden = bool(launcher) and pkg not in launcher
        if powers:
            reasons += powers
            if outside:
                reasons.append("installed from outside an app store" if packages[pkg] is None else f"installed by {packages[pkg]}")
            if hidden:
                reasons.append("has no home-screen icon")
            sev = sev or ("high" if (outside or hidden) else "review")
        if sev:
            findings.append({"app": pkg, "severity": sev, "why": reasons})
    patch = props.get("ro.build.version.security_patch")
    old_patch = None
    if patch and re.match(r"\d{4}-\d{2}", patch):
        y, m = map(int, patch.split("-")[:2])
        now = time.gmtime()
        old_patch = (now.tm_year - y) * 12 + (now.tm_mon - m)
    sideloaded = sorted(p for p, i in packages.items() if i is None)
    return _verdict(findings, {
        "phone": " ".join(x for x in (props.get("ro.product.manufacturer"), props.get("ro.product.model")) if x),
        "android_version": props.get("ro.build.version.release"), "security_patch": patch,
        "security_patch_months_old": old_patch, "apps_checked": len(packages),
        "apps_from_outside_app_stores": sideloaded[:40], "device_owner": owner,
        "indicators_loaded": len(iocs["app:id"]),
    }, extra_advice=(["The security patch is over a year old: install updates (Settings > System > Software "
                      "update); old patches leave the phone open to known attacks."] if (old_patch or 0) > 12 else []))


def android_quick(serial: str | None) -> dict[str, Any]:
    adb = kc.adb_path(KIT)
    if not adb.is_file():
        return {"ok": False, "error": f"adb not found at {adb}. Re-run GadgetLens setup."}
    base = [adb] + (["-s", serial] if serial else [])
    code, state = run(base + ["get-state"], 20)
    if code != 0 or "device" not in state:
        return {"ok": False, "error": f"no authorised Android phone over adb ({state.strip()[:200]}). Unlock it, "
                                      "enable USB debugging and tap Allow."}
    sh = lambda *c: run(base + ["shell", *c], 60)[1]  # noqa: E731 - fixed read-only commands only
    props = {k: sh("getprop", k).strip() for k in ("ro.product.manufacturer", "ro.product.model",
                                                   "ro.build.version.release", "ro.build.version.security_patch")}
    log("reading installed apps and the permissions stalkerware needs...")
    packages = parse_packages(sh("pm", "list", "packages", "-3", "-i"))
    accessibility = parse_components(sh("settings", "get", "secure", "enabled_accessibility_services"))
    listeners = parse_components(sh("settings", "get", "secure", "enabled_notification_listeners"))
    admins, owner = parse_device_policy(sh("dumpsys", "device_policy"))
    launcher = parse_launcher(sh("cmd", "package", "query-activities", "--brief", "-a", "android.intent.action.MAIN",
                                 "-c", "android.intent.category.LAUNCHER"))
    return assess_android(props, packages, accessibility, listeners, admins, owner, launcher, _iocs_or_update())


# --------------------------------------------------------------------------- #
# iPhone quick check (pymobiledevice3, read-only)
# --------------------------------------------------------------------------- #

def _pmd3(*args: str, udid: str | None = None, timeout: int = 120) -> tuple[int, Any]:
    exe = kc.venv_tool("ios", "pymobiledevice3")
    code, out = run([exe, *args] + (["--udid", udid] if udid else []), timeout, dict(os.environ, NO_COLOR="1"))
    try:
        return code, json.loads(out)
    except ValueError:
        return code, out


def assess_ios(info: dict[str, Any], profiles: Any, apps: dict[str, Any], iocs: dict[str, dict[str, str]]) -> dict[str, Any]:
    findings = []
    meta = profiles.get("ProfileMetadata", {}) if isinstance(profiles, dict) else {}
    for pid, p in meta.items():
        uuid = str(p.get("PayloadUUID", "")).lower()
        name = p.get("PayloadDisplayName") or pid
        why = [f"configuration profile '{name}'" + (f" from {p['PayloadOrganization']}" if p.get("PayloadOrganization") else "")]
        sev = "review"
        if uuid in iocs["configuration-profile:id"] or pid.lower() in iocs["configuration-profile:id"]:
            why.append("matches a known spyware indicator")
            sev = "critical"
        if p.get("PayloadRemovalDisallowed"):
            why.append("can't be removed by the user (the phone is managed)")
            sev = "high" if sev == "review" else sev
        findings.append({"profile": name, "severity": sev, "why": why + [
            "profiles can route traffic through a VPN/proxy, add trusted certificates or manage the phone (MDM)"]})
    for bid, a in sorted((apps or {}).items()):
        why, sev = [], None
        if bid.lower() in iocs["app:id"]:
            why.append(f"matches a known spyware/stalkerware indicator ({iocs['app:id'][bid.lower()]})")
            sev = "critical"
        if bid in JAILBREAK_APPS:
            why.append(f"{JAILBREAK_APPS[bid]}: the phone's built-in protections are bypassed")
            sev = sev or "high"
        if isinstance(a, dict) and a.get("ProfileValidated"):
            why.append("installed through a provisioning profile (enterprise or developer signed), not the App Store")
            sev = sev or "review"
        if sev:
            name = (a.get("CFBundleDisplayName") or a.get("CFBundleName")) if isinstance(a, dict) else None
            findings.append({"app": f"{name} ({bid})" if name else bid, "severity": sev, "why": why})
    return _verdict(findings, {"phone": info.get("ProductType"), "ios_version": info.get("ProductVersion"),
                               "apps_checked": len(apps or {}), "profiles": len(meta),
                               "indicators_loaded": len(iocs["app:id"])},
                    extra_advice=["Keep iOS up to date (Settings > General > Software Update). If you're at high risk "
                                  "(journalist, activist, abuse situation), turn on Lockdown Mode (Settings > Privacy "
                                  "& Security > Lockdown Mode)."])


def ios_quick(udid: str | None) -> dict[str, Any]:
    code, info = _pmd3("lockdown", "info", udid=udid, timeout=60)
    if code != 0 or not isinstance(info, dict):
        why = "; ".join(re.findall(r"\bERROR\s+(.+)", str(info))) or str(info).strip()[:200]
        return {"ok": False, "error": f"can't read the iPhone ({why}). Connect it by USB, unlock it and tap Trust."}
    log("reading profiles and installed apps...")
    _, profiles = _pmd3("profile", "list", udid=udid)
    _, apps = _pmd3("apps", "list", "-t", "User", udid=udid, timeout=300)
    return assess_ios(info, profiles if isinstance(profiles, dict) else {}, apps if isinstance(apps, dict) else {},
                      _iocs_or_update())


# --------------------------------------------------------------------------- #
# Deep checks with MVT
# --------------------------------------------------------------------------- #

def summarize_mvt(out_dir: Path) -> dict[str, Any]:
    """Every '*_detected.json' MVT wrote -> findings (module, indicator, malware)."""
    findings = []
    for f in sorted(out_dir.glob("*_detected.json")):
        try:
            records = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        module = f.stem.removesuffix("_detected")
        for r in records if isinstance(records, list) else [records]:
            mi = r.get("matched_indicator") or {}
            findings.append({"severity": "critical", "where": module, "indicator": mi.get("value"),
                             "indicator_type": mi.get("type"), "campaign": mi.get("name") or mi.get("stix2_file_name")})
    modules = len(list(out_dir.glob("*.json")))
    return {"findings": findings, "modules_with_results": modules}


def _deep_verdict(summary: dict[str, Any], phone: dict[str, Any], ok: bool, log_tail: str) -> dict[str, Any]:
    if not ok and not summary["modules_with_results"]:
        return {"ok": False, "error": "MVT did not finish: " + log_tail[-600:]}
    return _verdict(summary["findings"], {**phone, "mvt_modules_with_results": summary["modules_with_results"]}, deep=True)


def android_deep(serial: str | None, keep: bool) -> dict[str, Any]:
    adb = kc.adb_path(KIT)
    base = [adb] + (["-s", serial] if serial else [])
    work = KIT / "reports" / f"spyware-android-{time.strftime('%Y%m%d-%H%M%S')}"
    work.mkdir(parents=True)
    _iocs_or_update()
    log("collecting an Android bug report (1-5 minutes; keep the phone unlocked)...")
    zip_path = work / "bugreport.zip"
    code, out = run(base + ["bugreport", zip_path], timeout=1800)
    if code != 0 or not zip_path.is_file():
        shutil.rmtree(work, ignore_errors=True)
        return {"ok": False, "error": f"adb bugreport failed: {out[-400:]}"}
    log("checking it with MVT...")
    code, out = mvt("mvt-android", "check-bugreport", "--output", str(work / "mvt"), str(zip_path), timeout=3600)
    result = _deep_verdict(summarize_mvt(work / "mvt"), {"check": "MVT on an Android bug report"}, code == 0, out)
    _cleanup(work, keep, result)
    return result


def ios_deep(udid: str | None, backup: str | None, keep: bool) -> dict[str, Any]:
    work = KIT / "reports" / f"spyware-ios-{time.strftime('%Y%m%d-%H%M%S')}"
    work.mkdir(parents=True)
    _iocs_or_update()
    if backup:
        bdir = Path(backup)
    else:
        free = shutil.disk_usage(work).free / 2**30
        log(f"making an iPhone backup for the check ({free:.0f} GB free here; it can be as big as the phone's used "
            "space and take 10-60 minutes; keep the phone unlocked and enter its passcode if asked)...")
        code, out = _pmd3("backup2", "backup", "--full", str(work / "backup"), udid=udid, timeout=4 * 3600)
        if code != 0:
            shutil.rmtree(work, ignore_errors=True)
            return {"ok": False, "error": f"the backup failed: {str(out)[-400:]}"}
        found = [p for p in (work / "backup").iterdir() if (p / "Manifest.plist").is_file()]
        bdir = found[0] if found else work / "backup"
    try:
        manifest = plistlib.loads((bdir / "Manifest.plist").read_bytes())
    except (OSError, plistlib.InvalidFileException):
        manifest = {}
    if manifest.get("IsEncrypted"):
        mvt_ios = kc.venv_tool("mvt", "mvt-ios")
        return {"ok": False, "encrypted_backup": str(bdir), "next_step_for_the_owner": (
            "This iPhone encrypts its backups (good for privacy), so MVT needs them decrypted first. The phone's owner "
            "runs this in their own terminal and types the backup password when asked (never share it):\n"
            f'  "{mvt_ios}" decrypt-backup -d "{work / "decrypted"}" "{bdir}"\n'
            f"then the check runs on the decrypted copy: ios-deep --backup \"{work / 'decrypted'}\". Both copies are "
            "deleted after the check.")}
    log("checking the backup with MVT...")
    code, out = mvt("mvt-ios", "check-backup", "--output", str(work / "mvt"), str(bdir), timeout=4 * 3600)
    result = _deep_verdict(summarize_mvt(work / "mvt"), {"check": "MVT on an iPhone backup"}, code == 0, out)
    _cleanup(work, keep, result)
    if backup and not keep:
        shutil.rmtree(bdir, ignore_errors=True)
    return result


def _cleanup(work: Path, keep: bool, result: dict[str, Any]) -> None:
    if keep:
        result["kept_at"] = str(work)
        result.setdefault("advice", []).append(f"The raw data was kept at {work} as asked. It contains personal data: "
                                               "delete it when done.")
    else:
        shutil.rmtree(work, ignore_errors=True)
        result["raw_data"] = "deleted (only these findings were kept)"


# --------------------------------------------------------------------------- #
# Verdict wording
# --------------------------------------------------------------------------- #

def _verdict(findings: list[dict[str, Any]], facts: dict[str, Any], extra_advice: list[str] | None = None,
             deep: bool = False) -> dict[str, Any]:
    sevs = {f["severity"] for f in findings}
    if "critical" in sevs:
        verdict = "MATCHES KNOWN SPYWARE OR STALKERWARE"
        advice = ["Don't confront anyone or delete it straight away if someone may be monitoring you: removing it can "
                  "alert them, and it can be evidence. Use a different, safe device to get help.",
                  "Help: Amnesty Security Lab (securitylab.amnesty.org), Access Now's digital security helpline "
                  "(accessnow.org/help), or in an abuse situation a domestic-violence hotline (US: 1-800-799-7233), "
                  "who can plan safely with you."]
    elif "high" in sevs:
        verdict = "warning signs found: check the apps listed"
        advice = ["Ask the owner whether they installed and recognise each listed app. Powerful access from an app "
                  "that didn't come from an app store, or that hides its icon, is how stalkerware works.",
                  "If an app isn't recognised: note its name, then remove its access (Android: Settings > "
                  "Accessibility / Notification access / Device admin apps) and uninstall it, unless safety "
                  "comes first (see the help advice when it matches known stalkerware)."]
    elif findings:
        verdict = "nothing known found; a few things worth a look"
        advice = ["Nothing matched known spyware. The listed items are normal for many phones (password managers, "
                  "smartwatches, work profiles) but worth a quick 'do I recognise this?'"]
    else:
        verdict = "no known spyware found"
        advice = []
    advice.append("This checks for KNOWN spyware and the usual warning signs. A clean result is good news but not "
                  "proof: new or targeted spyware can go unseen." + ("" if deep else
                  " For a deeper check, run the deep scan (MVT on a full bug report / backup)."))
    if facts.get("indicators_loaded") == 0:
        advice.insert(0, "The spyware indicator lists couldn't be downloaded (offline?), so only the warning signs "
                         "were checked. Run update-iocs when online and check again.")
    return {"ok": True, "verdict": verdict, "facts": facts, "findings": findings,
            "advice": (extra_advice or []) + advice}


def main() -> int:
    ap = argparse.ArgumentParser(description="Spyware/stalkerware check for the owner's own phone.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("update-iocs")
    for name in ("android-quick", "android-deep"):
        p = sub.add_parser(name)
        p.add_argument("--serial")
        if name.endswith("deep"):
            p.add_argument("--keep", action="store_true")
    for name in ("ios-quick", "ios-deep"):
        p = sub.add_parser(name)
        p.add_argument("--udid")
        if name.endswith("deep"):
            p.add_argument("--keep", action="store_true")
            p.add_argument("--backup", help="check an existing (decrypted) backup folder instead of making one")
    a = ap.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    result = {"update-iocs": update_iocs, "android-quick": lambda: android_quick(a.serial),
              "ios-quick": lambda: ios_quick(a.udid), "android-deep": lambda: android_deep(a.serial, a.keep),
              "ios-deep": lambda: ios_deep(a.udid, a.backup, a.keep)}[a.cmd]()
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
