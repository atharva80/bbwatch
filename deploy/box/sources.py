"""Per-source observability for the box: the watcher's journal, parsed.

The watcher (watch.py) logs one line per finished poll ("H1: 756 programs, 38
events (18.6s)" or "H1: FAILED (6.5s, 3x in a row): TypeError: ...") plus
warnings (GraphQL errors, partial listings, failed scope fetches, mirror
cross-checks). This turns the last 24 h of them into /sources.json for the
dashboard's Sources tab: health, success rates, latency percentiles, events,
error classes, warnings, an hourly series and the recent poll log per source.

It reads the journal only (`journalctl -u bbwatch`): the watcher and its
state files are untouched. Cached for CACHE_S.
"""
import json
import re
import subprocess
import time

CACHE_S = 60
WINDOW_H = 24
RECENT = 80          # polls kept per source in the log
WARN_RECENT = 25     # warning lines kept per source
UNIT = "bbwatch"

POLL_OK = re.compile(r"^(?P<label>[^:]+): (?P<n>\d+) programs, (?P<ev>\d+) events \((?P<dt>[\d.]+)s\)$")
BASELINE = re.compile(r"^(?P<label>[^:]+): baseline (?P<n>\d+) programs \((?P<dt>[\d.]+)s\)$")
POLL_FAIL = re.compile(r"^(?P<label>[^:]+): FAILED \((?P<dt>[\d.]+)s, (?P<k>\d+)x in a row\): (?P<err>.*)$")
MIRROR_NONE = re.compile(r"^Mirror: no new mirror commit \((?P<dt>[\d.]+)s\)$")
MIRROR_CHECK = re.compile(r"^Mirror: (?P<label>[^:]+): (?P<n>\d+) programs cross-checked, (?P<behind>\d+) behind")
WARNS = [
    ("graphql_errors", re.compile(r"^(?P<label>H1): (?P<n>\d+) GraphQL errors \(first: (?P<msg>.*)\)$")),
    ("partial_listing", re.compile(r"^(?P<label>[^:]+): partial listing (?P<msg>\d+/\d+.*)$")),
    ("page_failed", re.compile(r"^(?P<label>[^:]+): page at offset \d+ failed: (?P<msg>.*)$")),
    ("scope_fetch_failed", re.compile(r"^(?P<label>[^:]+): (?:full scope fetch failed for \S+|"
                                      r"\d+/\d+ scope fetches failed)[: ]*(?P<msg>.*)$")),
    ("tier_fetch_failed", re.compile(r"^(?P<label>[^:]+): tier fetch failed for \S+: (?P<msg>.*)$")),
    ("listing_shrank", re.compile(r"^(?P<label>[^:]+): listing stayed at (?P<msg>.*)$")),
    ("merge_failed", re.compile(r"^merge of (?P<label>[^:]+) failed: (?P<msg>.*)$")),
]
PROC = [
    ("start", re.compile(r"^bbwatch: (?!stopped)(?P<msg>.*)$")),
    ("stop", re.compile(r"^bbwatch: stopped$")),
    ("state_sync_failed", re.compile(r"^state sync (?:failed|timed out)(?P<msg>.*)$")),
    ("push_failed", re.compile(r"^ntfy publish failed: (?P<msg>.*)$")),
    ("healthcheck_failed", re.compile(r"^healthcheck ping failed: (?P<msg>.*)$")),
    ("log_write_failed", re.compile(r"^(?:change|targets) log write failed: (?P<msg>.*)$")),
]
TS_PREFIX = re.compile(r"^\d\d:\d\d:\d\d ")

_cache = {"at": 0, "body": None}


def error_class(err):
    """'HTTPError: HTTP Error 429: Too Many Requests' -> 'HTTP 429';
    'URLError: <urlopen error [Errno -3] ...>' -> 'URLError: DNS'; else the type."""
    m = re.search(r"HTTP Error (\d{3})", err)
    if m:
        return f"HTTP {m.group(1)}"
    if "name resolution" in err or "Name or service not known" in err:
        return "DNS"
    if "timed out" in err.lower() or "Timeout" in err:
        return "timeout"
    if err.startswith("RuntimeError: partial listing"):
        return "partial listing"
    return err.split(":", 1)[0][:40] or "error"


def pct(xs, p):
    if not xs:
        return None
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))], 1)


def journal(hours=WINDOW_H, unit=UNIT):
    """[(epoch_s, pid, message)] oldest first."""
    out = subprocess.run(["journalctl", "-u", unit, "--since", f"-{hours}h", "--no-pager", "-o", "json",
                          "--output-fields=MESSAGE,_PID"], capture_output=True, text=True, timeout=60)
    rows = []
    for line in out.stdout.splitlines():
        try:
            j = json.loads(line)
        except ValueError:
            continue
        msg = j.get("MESSAGE")
        if isinstance(msg, list):          # non-UTF-8 payloads come as byte arrays
            msg = bytes(msg).decode("utf-8", "replace")
        if not isinstance(msg, str):
            continue
        rows.append((int(j["__REALTIME_TIMESTAMP"]) / 1e6, j.get("_PID"), TS_PREFIX.sub("", msg, 1)))
    return rows, (out.stderr or "").strip()[:300] if out.returncode else None


def blank(label):
    return {"label": label, "polls": [], "warn": {}, "warn_recent": [], "mirror": None}


def build(rows, sources=None, status=None, now=None, hours=WINDOW_H):
    """rows: journal() rows. sources: {name: (label, every_s)}. status: status.json."""
    now = now or time.time()
    sources = sources or {}
    by_label = {lab: name for name, (lab, _) in sources.items()}
    per = {name: blank(lab) for name, (lab, _) in sources.items()}
    proc = {k: [] for k, _ in PROC}
    mirror = {"polls": [], "checks": {}}

    def slot(label):
        name = by_label.get(label)
        if name is None:
            name = label.lower().replace(" ", "")
            by_label[label] = name
            per.setdefault(name, blank(label))
        return per[name]

    for t, pid, msg in rows:
        m = POLL_OK.match(msg) or BASELINE.match(msg)
        if m and not msg.startswith("Mirror"):
            s = slot(m["label"])
            s["polls"].append({"t": int(t), "ok": True, "dt": float(m["dt"]), "n": int(m["n"]),
                               "ev": int(m.groupdict().get("ev") or 0),
                               **({"baseline": True} if "baseline" in msg else {})})
            continue
        m = POLL_FAIL.match(msg)
        if m:
            s = slot(m["label"])
            s["polls"].append({"t": int(t), "ok": False, "dt": float(m["dt"]), "streak": int(m["k"]),
                               "err": m["err"][:300], "cls": error_class(m["err"])})
            continue
        m = MIRROR_NONE.match(msg)
        if m:
            p = {"t": int(t), "ok": True, "dt": float(m["dt"]), "n": 0, "ev": 0, "note": "no new mirror commit"}
            mirror["polls"].append(p)
            slot("Mirror")["polls"].append(p)
            continue
        m = MIRROR_CHECK.match(msg)
        if m:
            ms = slot("Mirror")["polls"]
            # one poll logs a line per platform: group them (mirror polls are 300 s apart)
            if not ms or ms[-1].get("note") != "new mirror commit cross-checked" or t - ms[-1]["t"] > 120:
                p = {"t": int(t), "ok": True, "dt": 0.0, "n": 0, "ev": 0, "note": "new mirror commit cross-checked"}
                ms.append(p)
                mirror["polls"].append(p)
            mirror["checks"][m["label"]] = {"t": int(t), "checked": int(m["n"]), "behind": int(m["behind"]),
                                            "line": msg[:300]}
            name = by_label.get(m["label"])
            if name in per:
                per[name]["mirror"] = mirror["checks"][m["label"]]
            continue
        for kind, rx in WARNS:
            m = rx.match(msg)
            if m:
                s = slot(m["label"])
                w = s["warn"].setdefault(kind, {"count": 0, "last": None, "sum": 0})
                w["count"] += 1
                w["last"] = int(t)
                if kind == "graphql_errors":
                    w["sum"] += int(m["n"])
                s["warn_recent"].append({"t": int(t), "kind": kind, "msg": msg[:300]})
                break
        else:
            for kind, rx in PROC:
                m = rx.match(msg)
                if m:
                    proc[kind].append({"t": int(t), "pid": pid, "msg": msg[:300]})
                    break

    st_src = (status or {}).get("sources") or {}
    out = {}
    h_edges = [now - (hours - i) * 3600 for i in range(hours + 1)]
    for name, s in per.items():
        polls = s["polls"]
        oks = [p for p in polls if p["ok"]]
        fails = [p for p in polls if not p["ok"]]
        last = polls[-1] if polls else None
        # current failing streak: from the last ok poll on
        streak = []
        for p in reversed(polls):
            if p["ok"]:
                break
            streak.append(p)
        st = st_src.get(name) or {}
        fails_now = int(st.get("fails") or (last["streak"] if last and not last["ok"] else 0))
        hourly = []
        for i in range(hours):
            a, b = h_edges[i], h_edges[i + 1]
            hp = [p for p in polls if a <= p["t"] < b]
            hourly.append({"t": int(a), "ok": sum(p["ok"] for p in hp), "fail": sum(not p["ok"] for p in hp),
                           "ev": sum(p.get("ev", 0) for p in hp),
                           "dt": pct([p["dt"] for p in hp if p["ok"]], 50)})
        classes = {}
        for p in fails:
            c = classes.setdefault(p["cls"], {"count": 0, "first": p["t"], "last": p["t"], "sample": p["err"]})
            c["count"] += 1
            c["last"] = p["t"]
            c["sample"] = p["err"]
        h1 = [p for p in polls if p["t"] >= now - 3600]
        dts = [p["dt"] for p in oks]
        label, every = sources.get(name, (s["label"], None))
        out[name] = {
            "label": label, "every": every,
            "programs": st.get("programs") if st.get("programs") is not None else (oks[-1]["n"] if oks else None),
            "health": ("failing" if fails_now >= 5 else "degraded" if fails_now else
                       "idle" if not polls else "ok"),
            "fails_in_a_row": fails_now,
            "failing_since": streak[-1]["t"] if streak else None,
            "failing_before_window": bool(streak) and len(streak) == len(polls),
            "last_poll": last and last["t"], "last_ok": oks[-1]["t"] if oks else None,
            "ok_at": st.get("ok_at"), "last_error": (fails[-1]["err"] if fails else None),
            "polls_24h": len(polls), "ok_24h": len(oks), "fail_24h": len(fails),
            "polls_1h": len(h1), "fail_1h": sum(not p["ok"] for p in h1),
            "success_24h": round(100 * len(oks) / len(polls), 1) if polls else None,
            "events_24h": sum(p.get("ev", 0) for p in oks), "events_1h": sum(p.get("ev", 0) for p in h1),
            "last_event_poll": next((p["t"] for p in reversed(oks) if p.get("ev")), None),
            "dt": {"p50": pct(dts, 50), "p95": pct(dts, 95), "max": max(dts) if dts else None,
                   "avg": round(sum(dts) / len(dts), 1) if dts else None, "last": last and last["dt"]},
            "programs_range": [min(p["n"] for p in oks), max(p["n"] for p in oks)] if oks else None,
            "errors": dict(sorted(classes.items(), key=lambda kv: -kv[1]["count"])),
            "warnings": s["warn"], "warn_recent": s["warn_recent"][-WARN_RECENT:],
            "mirror": s["mirror"], "hourly": hourly, "recent": polls[-RECENT:][::-1],
        }
    starts = proc["start"]
    return {
        "generated": int(now), "window_h": hours, "sources": out,
        "mirror": {"polls_24h": len(mirror["polls"]), "last_poll": mirror["polls"][-1]["t"] if mirror["polls"] else None,
                   "checks": mirror["checks"]},
        "watcher": {
            "started": starts[-1]["t"] if starts else None, "start_line": starts[-1]["msg"] if starts else None,
            "restarts_24h": len(starts), "pid": rows[-1][1] if rows else None,
            "lines_24h": len(rows), "last_line": int(rows[-1][0]) if rows else None,
            **{k: {"count": len(v), "recent": v[-10:][::-1]} for k, v in proc.items() if k not in ("start", "stop")},
        },
        "status": {k: (status or {}).get(k) for k in ("updated", "outbox", "outbox_since")},
    }


def source_table():
    """{name: (label, every)} from watch.py's registry; empty if it cannot be imported."""
    try:
        import watch
        return {n: (c.label, c.every) for n, c in watch.SOURCES.items()}
    except Exception:
        return {}


ROOT = __import__("os").path.dirname(__import__("os").path.dirname(
    __import__("os").path.dirname(__import__("os").path.abspath(__file__))))
SERVICE_FILES = {"bbwatch": ["watch.py"],
                 "bbwatch-web": ["deploy/box/serve.py", "deploy/box/sources.py", "query.py", "mcp_server.py",
                                 "dashboard.py"]}


def _git(*args):
    try:
        r = subprocess.run(["git", "-C", ROOT, *args], capture_output=True, text=True, timeout=10)
        return r.stdout.strip() if r.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def code_status(state_dir):
    """What code the box has and what each service runs (deploy/box/update.sh keeps them in step)."""
    import os
    head = _git("log", "-1", "--format=%H%x09%ct%x09%s")
    out = {"head": None, "services": {}, "update": None}
    if head:
        h, t, subj = (head.split("\t") + ["", "", ""])[:3]
        out["head"] = {"commit": h[:10], "at": int(t or 0), "subject": subj[:120]}
    for unit, files in SERVICE_FILES.items():
        disk = _git("log", "-1", "--format=%H%x09%ct", "--", *files)
        d, dt = (disk.split("\t") + [""])[:2] if disk else (None, None)
        try:
            with open(os.path.join(state_dir, f".code-{unit}")) as f:
                running = f.read().strip() or None
        except OSError:
            running = None
        out["services"][unit] = {"disk": d and d[:10], "disk_at": int(dt) if dt else None,
                                 "running": running and running[:10],
                                 "stale": bool(d and running and d != running), "unknown": running is None}
    try:
        with open(os.path.join(state_dir, ".update.json")) as f:
            out["update"] = json.load(f)
    except (OSError, ValueError):
        pass
    return out


def snapshot(status_path):
    if _cache["body"] is not None and time.time() - _cache["at"] < CACHE_S:
        return _cache["body"]
    try:
        with open(status_path) as f:
            status = json.load(f)
    except (OSError, ValueError):
        status = None
    try:
        rows, err = journal()
    except (OSError, subprocess.SubprocessError) as e:
        rows, err = [], str(e)[:300]
    doc = build(rows, source_table(), status)
    doc["code"] = code_status(__import__("os").path.dirname(status_path))
    if err or not rows:
        doc["journal_error"] = err or "no journal lines (is the web user in the systemd-journal group?)"
    body = json.dumps(doc, separators=(",", ":")).encode()
    _cache.update(at=time.time(), body=body)
    return body
