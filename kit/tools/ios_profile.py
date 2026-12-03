"""ios_profile.py - "what does my phone say about me", read-only, for an iPhone the user owns.

Run with the ios venv's Python:
    %USERPROFILE%\\GadgetLens\\venv\\ios\\Scripts\\python.exe -I %USERPROFILE%\\GadgetLens\\tools\\ios_profile.py [--app BUNDLE_ID] [--keep]

It shells out to the pymobiledevice3 CLI (read-only commands only), copies the Photos database, the Photos
search index and the crash reports into a private temp folder, computes AGGREGATES, prints one JSON report to
stdout, and deletes the temp folder (unless --keep). It never writes the profile itself to disk.

The JSON has a top-level "withheld" block: street-level places, text read out of photos, sensitive-topic hits
and similar. Use it to reason, but do not print it unless the user asks for that specific item.

Nothing here changes the device: no crash --erase, no crash clear, no installs, no settings writes.
"""
import argparse
import collections
import datetime as dt
import glob
import json
import os
import plistlib
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
_BIN, _EXE = ("Scripts", ".exe") if os.name == "nt" else ("bin", "")
PMD3 = Path(os.environ.get("PMD3_PATH") or HERE.parent / "venv" / "ios" / _BIN / f"pymobiledevice3{_EXE}")
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
APPLE_EPOCH = dt.datetime(2001, 1, 1, tzinfo=dt.timezone.utc)

TERMINATION_MEANING = {
    0x8BADF00D: "froze and was killed by the watchdog (too slow to launch/respond)",
    0xDEAD10CC: "killed in the background for holding a file/database lock",
    0xBAADCA11: "internet-calling app failed to show an incoming call in time (possible missed call)",
    0xC00010FF: "killed because the phone was too hot",
    0xDEADFA11: "force-quit by the user",
    0x2BADDB10: "killed for using too much memory while in the background",
}
SENSITIVE_WORDS = {
    "health": {"patient", "mental", "health", "clinic", "hospital", "diagnosis", "prescription", "pharmacy",
               "therapy", "therapist", "medical", "medication", "alcohol", "substance", "rehab", "counseling"},
    "legal": {"court", "probation", "parole", "inmate", "custody", "attorney", "citation", "warrant",
              "sentencing", "bail", "offender", "correctional", "jail", "prison", "defendant", "plaintiff"},
    "money": {"invoice", "balance", "overdue", "loan", "debt", "collections", "credit", "routing", "tax", "irs"},
}
# Photos search-index (leo.sqlite) lexicon categories, as observed on iOS 27. Unknown ones are ignored.
LEO_CATEGORIES = {
    1030: "holidays", 2030: "venue_types", 2060: "landmarks", 2090: "cities", 2140: "states",
    2220: "named_places", 2230: "place_categories", 2240: "events", 2250: "performers", 3030: "age_groups",
    4000: "scenes", 4010: "species_breeds", 4060: "actions", 4080: "document_types", 4090: "activities",
}
LEO_WITHHELD = {2050: "streets", 4120: "ocr_words"}


def run(args, timeout=180):
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    try:
        cp = subprocess.run([str(PMD3), "--no-color", *args], capture_output=True, timeout=timeout,
                            creationflags=NO_WINDOW, env=env)
    except subprocess.TimeoutExpired:
        return None, f"timed out after {timeout}s"
    out = cp.stdout.decode("utf-8", errors="replace")
    if cp.returncode != 0:
        return None, (cp.stderr.decode("utf-8", errors="replace") or out)[-400:]
    return out, None


def run_json(args, timeout=180):
    out, err = run(args, timeout)
    if out is None:
        return None, err
    try:
        return json.loads(out), None
    except json.JSONDecodeError as e:
        return None, f"not JSON: {e}"


def apple_time(seconds, tz):
    if not seconds:
        return None
    return (APPLE_EPOCH + dt.timedelta(seconds=seconds)).astimezone(tz)


def unix_time(seconds, tz):
    return dt.datetime.fromtimestamp(seconds, tz) if seconds else None


def day(x):
    return x.strftime("%Y-%m-%d") if x else None


def hexbytes(v):
    if isinstance(v, dict) and "$hex" in v:
        try:
            return bytes.fromhex(v["$hex"]).decode("utf-8", errors="replace")
        except ValueError:
            return None
    return v if isinstance(v, str) else None


def device_section(report, errors):
    info, err = run_json(["lockdown", "info"])
    if info is None:
        errors["lockdown info"] = err
        return dt.timezone.utc
    tzname = info.get("TimeZone") or "UTC"
    try:
        from zoneinfo import ZoneInfo
        tz = ZoneInfo(tzname)
    except Exception:
        tz = dt.timezone(dt.timedelta(seconds=info.get("TimeZoneOffsetFromUTC", 0)))
    nvram = info.get("NonVolatileRAM") or {}
    erase = hexbytes(nvram.get("obliteration")) or ""
    m = re.search(r"@(\d{9,})", erase)
    carriers = [c.get("CFBundleIdentifier", "").replace("com.apple.", "") for c in info.get("CarrierBundleInfoArray", [])]
    report["device"] = {
        "product_type": info.get("ProductType"), "hardware_model": info.get("HardwareModel"),
        "ios": info.get("ProductVersion"), "build": info.get("BuildVersion"),
        "device_name": info.get("DeviceName"), "timezone": tzname,
        "passcode_set": info.get("PasswordProtected"),
        "find_my_activation_lock": hexbytes(nvram.get("fm-activation-locked")),
        "find_my_account_masked": hexbytes(nvram.get("fm-account-masked")),
        "esim": info.get("SIM1IsEmbedded"), "carrier_bundles": carriers,
        "phone_area_code": (re.findall(r"\((\d{3})\)", info.get("PhoneNumber") or "") or [None])[0],
        "last_full_erase": day(unix_time(int(m.group(1)), tz)) if m else None,
        "trusted_by_this_pc": info.get("TrustedHostAttached"),
    }
    return tz


def setup_section(report, tz, errors):
    pb, err = run_json(["lockdown", "get", "com.apple.PurpleBuddy"])
    if pb is None:
        errors["PurpleBuddy"] = err
    else:
        chron = {f.get("type"): f.get("data", {}).get("productVersion") for f in (pb.get("chronicle") or {}).get("features", [])}
        report["setup"] = {
            "first_setup": day(unix_time(pb.get("CKStartupTime"), tz)),
            "set_up_on_ios": chron.get(1), "current_ios_per_setup": chron.get(2),
            "setup_assistant_last_ran": pb.get("SetupLastExit"), "restored_from_backup": pb.get("RestoreChoice"),
        }
    bk, err = run_json(["lockdown", "get", "com.apple.mobile.backup"])
    if bk is not None:
        report["setup"] = report.get("setup", {})
        report["setup"]["icloud_backup_on"] = bk.get("CloudBackupEnabled")
        last = apple_time(bk.get("LastCloudBackupDate"), tz)
        report["setup"]["last_icloud_backup"] = last.strftime("%Y-%m-%d %H:%M") if last else None
    sync, _ = run_json(["lockdown", "get", "com.apple.mobile.data_sync"])
    if sync:
        report.setdefault("setup", {})["icloud_syncs"] = sorted(k for k, v in sync.items() if "iCloud" in json.dumps(v))
    for name, args in (("profiles", ["profile", "list"]), ("paired_watches", ["companion", "list"])):
        val, err = run_json(args)
        report.setdefault("security", {})[name] = (len(val.get("OrderedIdentifiers", [])) if isinstance(val, dict) else len(val)) if val is not None else f"error: {err}"


def power_storage_section(report, tz, errors):
    disk, err = run_json(["lockdown", "get", "com.apple.disk_usage"])
    if disk:
        gb = lambda k: round((disk.get(k) or 0) / 1e9, 1)
        report["storage"] = {"capacity_gb": gb("TotalDataCapacity"), "truly_empty_gb": gb("AmountDataAvailable"),
                             "available_incl_purgeable_gb": gb("TotalDataAvailable")}
    else:
        errors["disk_usage"] = err
    bat, err = run_json(["diagnostics", "battery", "single"])
    if bat:
        bd = bat.get("BatteryData", {})
        design = bd.get("DesignCapacity") or 0
        nominal = bd.get("NominalChargeCapacity") or 0
        shut = (bat.get("BatteryShutdownReason") or {}).get("ShutDownTimestamp")
        report["battery"] = {
            "cycle_count": bat.get("CycleCount"), "health_pct": bat.get("MaxCapacity"),
            "holds_mah": nominal, "design_mah": design,
            "holds_more_than_new": bool(design and nominal > design),
            "charge_pct_now": bat.get("CurrentCapacity"), "charging": bat.get("IsCharging"),
            "temp_c": round((bat.get("Temperature") or 0) / 100, 1),
            "last_shutdown": unix_time(shut, tz).strftime("%Y-%m-%d %H:%M") if shut else None,
        }
    else:
        errors["battery"] = err


def apps_section(report, errors, deep_app):
    apps, err = run_json(["apps", "list", "-t", "User", "--calculate-sizes"], timeout=400)
    if apps is None:
        errors["apps"] = err
        return {}
    clean = lambda s: (s or "").replace("\u200e", "").strip()
    name = {b: clean(a.get("CFBundleDisplayName") or a.get("CFBundleName") or b) for b, a in apps.items()}
    scheme_owner = collections.defaultdict(set)
    for b, a in apps.items():
        for t in a.get("CFBundleURLTypes") or []:
            for s in t.get("CFBundleURLSchemes") or []:
                scheme_owner[s.lower()].add(b)
    can_detect, detected_by = {}, collections.defaultdict(set)
    for b, a in apps.items():
        hits = set()
        for s in a.get("LSApplicationQueriesSchemes") or []:
            for owner in scheme_owner.get(s.lower(), ()):
                if owner != b:
                    hits.add(owner)
        if hits:
            can_detect[name[b]] = sorted(name[h] for h in hits)
            for h in hits:
                detected_by[name[h]].add(name[b])
    sizes = sorted(((a.get("StaticDiskUsage") or 0) + (a.get("DynamicDiskUsage") or 0), name[b], a.get("DynamicDiskUsage") or 0)
                   for b, a in apps.items())[::-1]
    report["apps"] = {
        "count": len(apps),
        "names": sorted(name.values(), key=str.lower),
        "not_from_app_store": [name[b] for b, a in apps.items() if a.get("SignerIdentity") not in (None, "Apple iPhone OS Application Signing")],
        "storage_top": [{"app": n, "gb": round(t / 1e9, 2), "data_cache_gb": round(d / 1e9, 2)} for t, n, d in sizes[:12]],
        "storage_total_gb": round(sum(t for t, _, _ in sizes) / 1e9, 1),
        "app_checks_declared_top": sorted(((len(a.get("LSApplicationQueriesSchemes") or []), name[b]) for b, a in apps.items()), reverse=True)[:8],
        "can_detect_installed_apps": dict(sorted(can_detect.items(), key=lambda kv: -len(kv[1]))[:20]),
        "most_watched_apps": sorted(((len(v), k) for k, v in detected_by.items()), reverse=True)[:8],
        "location_push_apps": [name[b] for b, a in apps.items() if (a.get("Entitlements") or {}).get("com.apple.developer.location.push")],
        "wifi_name_readers": [name[b] for b, a in apps.items() if (a.get("Entitlements") or {}).get("com.apple.developer.networking.wifi-info")],
        "background_modes_top": sorted(((len(a.get("UIBackgroundModes") or []), name[b]) for b, a in apps.items()), reverse=True)[:8],
        "https_rule_off": sorted(name[b] for b, a in apps.items() if (a.get("NSAppTransportSecurity") or {}).get("NSAllowsArbitraryLoads")),
        "tracking_prompt_apps": len([1 for a in apps.values() if a.get("NSUserTrackingUsageDescription")]),
        "purchaser_accounts": len({a.get("ApplicationDSID") for a in apps.values() if a.get("ApplicationDSID")}),
    }
    if deep_app and deep_app in apps:
        a = apps[deep_app]
        ent = a.get("Entitlements") or {}
        queries = a.get("LSApplicationQueriesSchemes") or []
        report["app_deep_dive"] = {
            "app": name[deep_app], "executable": a.get("CFBundleExecutable"), "version": a.get("CFBundleShortVersionString"),
            "size_gb": round(((a.get("StaticDiskUsage") or 0) + (a.get("DynamicDiskUsage") or 0)) / 1e9, 2),
            "permission_texts": {k: v for k, v in a.items() if k.startswith("NS") and k.endswith("UsageDescription")},
            "background_modes": a.get("UIBackgroundModes"),
            "notable_entitlements": sorted(k for k in ent if k.startswith("com.apple.developer.")),
            "checks_for_apps": queries,
            "of_which_installed": can_detect.get(name[deep_app], []),
            "apps_that_check_for_it": sorted(detected_by.get(name[deep_app], [])),
            "https_rule_off": bool((a.get("NSAppTransportSecurity") or {}).get("NSAllowsArbitraryLoads")),
            "ad_networks": len(a.get("SKAdNetworkItems") or []),
            "url_schemes": sorted({s for t in a.get("CFBundleURLTypes") or [] for s in t.get("CFBundleURLSchemes") or []}),
        }
    elif deep_app:
        errors["app_deep_dive"] = f"{deep_app} is not installed"
    return {b: name[b] for b in apps}


def crash_section(report, tmp, tz, errors, bundle_names, deep_app):
    cdir = os.path.join(tmp, "crash")
    os.makedirs(cdir, exist_ok=True)
    out, err = run(["crash", "pull", cdir], timeout=400)
    if out is None:
        errors["crash pull"] = err
        return
    files = glob.glob(os.path.join(cdir, "**", "*.ips"), recursive=True)
    exe_to_name = {}
    kinds = collections.Counter()
    app_kills = collections.defaultdict(collections.Counter)
    jetsam_largest, low_battery, ota = collections.Counter(), [], collections.Counter()
    deep_mem = []
    for p in files:
        base = os.path.basename(p)
        kind = re.sub(r"[-.]\d{4}-\d\d-\d\d.*", "", base)
        try:
            text = open(p, encoding="utf-8", errors="replace").read()
            nl = text.find("\n")
            head = json.loads(text[:nl])
        except Exception:
            continue
        try:
            body = json.loads(text[nl + 1:])
        except Exception:
            body = None
        bt = str(head.get("bug_type"))
        if kind == "JetsamEvent" and isinstance(body, dict):
            kinds["memory_pressure_events"] += 1
            jetsam_largest[body.get("largestProcess")] += 1
            ps = body.get("pageSize", 16384)
            exe = report.get("app_deep_dive", {}).get("executable")
            if exe:
                for proc in body.get("processes", []):
                    if proc.get("name") == exe:
                        deep_mem.append(round(proc.get("rpages", 0) * ps / 1e9, 2))
        elif kind.startswith("LowBatteryLog"):
            m = re.search(r"Date:\s+(\S+ \S+)", text)
            fg = re.search(r"Foreground Applications:\s*(.*)", text)
            fg_ids = (fg.group(1).split() if fg else [])
            low_battery.append({"when": m.group(1)[:16] if m else base[14:29],
                                "on_screen": [bundle_names.get(b, b) for b in fg_ids] or None})
        elif kind.startswith("OTAUpdate"):
            ota["update_logs"] += 1
            targets = set(re.findall(r'\bOSVersion = "([\d.]+)"', text))
            for v in targets:
                ota["offered " + v] += 1
            if "Connection interrupted" in text:
                ota["logs_with_interrupted_download"] += 1
        elif bt in ("309", "109") and isinstance(body, dict):
            appname = head.get("app_name") or kind
            bid = head.get("bundleID") or ""
            parent = next((b for b in bundle_names if bid.startswith(b + ".")), None)
            label = bundle_names.get(bid) or (f"{bundle_names[parent]} ({appname})" if parent else appname)
            term = body.get("termination") or {}
            code = term.get("code")
            meaning = TERMINATION_MEANING.get(code, "crashed (a bug in the app)")
            app_kills[label][meaning] += 1
        elif bt == "210":
            kinds["kernel_panics"] += 1
        else:
            kinds[kind if len(kind) < 40 else "other"] += 1
    report["stability"] = {
        "reports_on_phone": len(files),
        "app_kills": {k: dict(v) for k, v in sorted(app_kills.items(), key=lambda kv: -sum(kv[1].values()))},
        "memory_pressure_events": kinds.get("memory_pressure_events", 0),
        "biggest_memory_user_at_those_times": jetsam_largest.most_common(6),
        "kernel_panics": kinds.get("kernel_panics", 0) + len(glob.glob(os.path.join(cdir, "Panics", "*"))),
        "low_battery_events": sorted(low_battery, key=lambda x: x["when"]),
        "ios_update_attempts": dict(ota),
        "background_resource_reports": sum(v for k, v in kinds.items() if "resource" in k),
    }
    if deep_app and "app_deep_dive" in report:
        report["app_deep_dive"]["memory_gb_at_pressure_events"] = deep_mem


def leo_counts(db):
    c = sqlite3.connect(db)
    lex = collections.defaultdict(dict)
    for lid, cat, content in c.execute("select lexeme_id, category, content from lexicon where content <> ''"):
        lex[cat].setdefault(lid, content)
    counts = collections.Counter()
    for (ids,) in c.execute("select lexeme_ids from items"):
        if ids:
            for x in set(struct.unpack("<%dI" % (len(ids) // 4), ids)):
                counts[x] += 1
    out = {}
    for cat, label in {**LEO_CATEGORIES, **LEO_WITHHELD}.items():
        ranked = sorted(((counts[lid], content) for lid, content in lex.get(cat, {}).items() if counts[lid]), reverse=True)
        out[label] = ranked
    return out


def photos_section(report, tmp, tz, errors):
    pdir = os.path.join(tmp, "photos")
    os.makedirs(pdir, exist_ok=True)
    pulled = []
    for remote in ("/PhotoData/Photos.sqlite", "/PhotoData/Photos.sqlite-wal", "/PhotoData/Photos.sqlite-shm",
                   "/PhotoData/Caches/search/leo.sqlite", "/PhotoData/Caches/search/leo.sqlite-wal",
                   "/PhotoData/Caches/search/leo.sqlite-shm", "/PhotoData/Caches/search/recentSearches.bplist"):
        out, err = run(["afc", "pull", remote, pdir], timeout=400)
        if out is not None:
            pulled.append(os.path.basename(remote))
    db = os.path.join(pdir, "Photos.sqlite")
    if not os.path.exists(db):
        errors["photos"] = "could not copy Photos.sqlite (AFC blocked or no Photos library)"
        return
    c = sqlite3.connect(db)
    q = lambda s, *a: c.execute(s, a).fetchall()
    live = "z.ZTRASHEDSTATE = 0"
    rows = q(f"select z.ZDATECREATED, z.ZKIND, z.ZKINDSUBTYPE, z.ZDERIVEDCAMERACAPTUREDEVICE, z.ZFAVORITE, z.ZHIDDEN, z.ZDURATION, "
             f"a.ZIMPORTEDBYDISPLAYNAME, a.ZIMPORTEDBYBUNDLEIDENTIFIER, a.ZVIEWCOUNT, e.ZCAMERAMODEL, e.ZTIMEZONENAME "
             f"from ZASSET z left join ZADDITIONALASSETATTRIBUTES a on a.ZASSET = z.Z_PK "
             f"left join ZEXTENDEDATTRIBUTES e on e.ZASSET = z.Z_PK where {live}")
    when = [apple_time(r[0], tz) for r in rows]
    shots = [w for w, r in zip(when, rows) if w and r[2] != 10]
    screenshots = sum(1 for r in rows if r[2] == 10)
    videos = [r for r in rows if r[1] == 1]
    by_month = collections.Counter(w.strftime("%Y-%m") for w in shots)
    top_viewed = sorted(((r[9] or 0, w) for w, r in zip(when, rows) if w), key=lambda x: -x[0])[:3]
    report["photos"] = {
        "items": len(rows), "first": day(min(w for w in when if w)) if rows else None, "last": day(max(w for w in when if w)) if rows else None,
        "photos": sum(1 for r in rows if r[1] == 0 and r[2] != 10), "screenshots": screenshots,
        "videos": len(videos), "video_minutes": round(sum((r[6] or 0) for r in videos) / 60, 1),
        "selfies": sum(1 for r in rows if r[3] == 1), "favorites": sum(1 for r in rows if r[4]), "hidden": sum(1 for r in rows if r[5]),
        "busiest_months": by_month.most_common(4),
        "hour_of_day": sorted(collections.Counter(w.hour for w in shots).items()),
        "weekday": collections.Counter(w.strftime("%a") for w in shots).most_common(),
        "saved_by_app": collections.Counter((r[7] or r[8] or "unknown").replace("\u200e", "") for r in rows).most_common(10),
        "camera_models": collections.Counter(r[10] for r in rows if r[10]).most_common(10),
        "timezones": collections.Counter(r[11] for r in rows if r[11]).most_common(6),
        "most_replayed": [{"views": v, "when": w.strftime("%Y-%m-%d %H:%M")} for v, w in top_viewed if v],
    }
    moments = q("select ZTITLE, min(ZSTARTDATE), max(ZENDDATE), sum(ZCACHEDCOUNT), count(*) from ZMOMENT where ZTITLE is not null group by ZTITLE")
    moments = [(t.replace("\xa0", " "), s, e, n or 0, k) for t, s, e, n, k in moments]
    moments.sort(key=lambda m: -m[4])
    sensitive_place = re.compile(r"(?i)hospital|medical|clinic|health|rehab|jail|prison|correctional|detention|court|probation|sheriff|police")
    withheld = report.setdefault("withheld", {})
    withheld["sensitive_places"] = [{"place": t, "from": day(apple_time(s, tz)), "to": day(apple_time(e, tz)), "items": n}
                                    for t, s, e, n, k in moments if sensitive_place.search(t)]
    moments = [m for m in moments if not sensitive_place.search(m[0])]
    home = moments[0][0] if moments else None
    report["photos"]["home_area_city"] = home
    regular, trips = [], []
    for t, s, e, n, k in moments[1:]:
        entry = {"place": t, "from": day(apple_time(s, tz)), "to": day(apple_time(e, tz)), "items": n, "visits": k}
        span = (e - s) / 86400 if s and e else 0
        (regular if k >= 3 or span > 30 else trips).append(entry)
    report["photos"]["regular_places"] = sorted(regular, key=lambda x: -x["visits"])[:12]
    report["photos"]["trips"] = sorted(trips, key=lambda x: x["from"] or "")
    people = q("select ZFACECOUNT from ZPERSON where ZDETECTIONTYPE = 1 order by ZFACECOUNT desc limit 6")
    report["photos"]["people"] = {
        "face_groups": q("select count(*) from ZPERSON where ZDETECTIONTYPE = 1")[0][0],
        "named": q("select count(*) from ZPERSON where coalesce(ZDISPLAYNAME, ZFULLNAME, '') <> ''")[0][0],
        "top_group_appearances": [p[0] for p in people],
        "pet_faces": q("select count(*) from ZDETECTEDFACE where ZDETECTIONTYPE in (3, 4)")[0][0],
    }
    report["photos"]["albums"] = [(t, n) for t, n in q("select ZTITLE, ZCACHEDCOUNT from ZGENERICALBUM where ZKIND = 2 and ZTRASHEDSTATE = 0 and ZTITLE is not null order by ZCACHEDCOUNT desc limit 10")]
    report["photos"]["memories"] = [t for (t,) in q("select ZTITLE from ZMEMORY where ZTITLE not like '%|%'")]
    streets = collections.Counter()
    for (blob,) in q("select ZREVERSELOCATIONDATA from ZADDITIONALASSETATTRIBUTES where ZREVERSELOCATIONDATA is not null"):
        try:
            objs = plistlib.loads(blob).get("$objects", [])
            strs = [o for o in objs if isinstance(o, str) and 0 < len(o) < 60]
            if len(strs) > 2:
                streets[" | ".join(strs[1:4])] += 1
        except Exception:
            pass
    withheld["street_level_places_top"] = streets.most_common(6)
    leo = os.path.join(pdir, "leo.sqlite")
    if os.path.exists(leo):
        counts = leo_counts(leo)
        report["photos"]["ai_labels"] = {k: v[:15] for k, v in counts.items() if k in LEO_CATEGORIES.values() and v}
        ocr = counts.get("ocr_words", [])
        words = [(n, w) for n, w in ocr if re.fullmatch(r"[A-Za-z][A-Za-z'&-]{4,}", w)]
        withheld["ocr_distinct_tokens"] = len(ocr)
        withheld["ocr_top_words"] = [w for _, w in words[:60]]
        withheld["sensitive_topic_hits"] = {topic: sorted({w for _, w in words if w.lower() in vocab})
                                            for topic, vocab in SENSITIVE_WORDS.items()}
        withheld["streets_in_index"] = counts.get("streets", [])[:8]
    rs = os.path.join(pdir, "recentSearches.bplist")
    if os.path.exists(rs):
        try:
            objs = plistlib.load(open(rs, "rb")).get("$objects", [])
            report["photos"]["recent_photo_searches"] = [o for o in objs if isinstance(o, str) and o and not re.fullmatch(r"[0-9A-F-]{36}|\$null|PH\w+", o)][:15]
        except Exception as e:
            errors["recentSearches"] = str(e)
    report["photos"]["files_copied"] = pulled


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", help="bundle id for a per-app deep dive, e.g. com.toyopagroup.picaboo")
    ap.add_argument("--keep", action="store_true", help="keep the temp copies (default: delete them)")
    ap.add_argument("--skip", default="", help="comma list of sections to skip: apps,crash,photos")
    args = ap.parse_args()
    if not PMD3.exists():
        print(json.dumps({"error": f"pymobiledevice3 not found at {PMD3}"}))
        return 2
    devices, err = run_json(["usbmux", "list"])
    if not devices:
        print(json.dumps({"error": "no iPhone attached or not trusted", "detail": err}))
        return 2
    skip = set(filter(None, args.skip.split(",")))
    report, errors = {"generated": dt.datetime.now().strftime("%Y-%m-%d %H:%M")}, {}
    tmp = tempfile.mkdtemp(prefix="iosprof_")
    try:
        tz = device_section(report, errors)
        setup_section(report, tz, errors)
        power_storage_section(report, tz, errors)
        names = apps_section(report, errors, args.app) if "apps" not in skip else {}
        if "crash" not in skip:
            crash_section(report, tmp, tz, errors, names, args.app)
        if "photos" not in skip:
            photos_section(report, tmp, tz, errors)
    finally:
        if args.keep:
            report["temp_copies"] = tmp
        else:
            shutil.rmtree(tmp, ignore_errors=True)
            report["temp_copies"] = "deleted"
    report["errors"] = errors
    sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps(report, indent=1, ensure_ascii=False, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
