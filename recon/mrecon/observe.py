"""Recon pipeline observability: the laptop's logs -> per-source detail for the
dashboard's Sources tab (published inside infra.json, behind the view token).

Sources, each with runs/failures, durations, last result and its recent log:
- ingest steps (ops/ingest-loop.sh): scope-pull (bbwatch state), scope-sync,
  ingest (bbpipe/btd/artifact imports), workspaces (~/BB)
- coordinator cycles (massrecon coordinate): feed, merge, publish
- the laptop worker: per kind done/failed/cancelled, durations, tool timeouts
- queue: failovers to the D1 standby seen by every laptop process
- backups and atom's replica of the kratos queue

Counts only and log lines from our own processes: no scope data, targets or
findings beyond the program ids the logs already carry.
"""
import calendar
import collections
import json
import os
import re
import time

WINDOW = 86400
TS = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ) (.*)$")
INGEST_STEPS = ("scope-pull", "scope-sync", "ingest", "workspaces")
COORD_STEPS = ("feed", "merge", "publish")


def _ts(s):
    try:
        return calendar.timegm(time.strptime(s, "%Y-%m-%dT%H:%M:%SZ"))
    except (ValueError, TypeError):
        return None


def read_lines(path, max_bytes=4 * 1024 * 1024):
    try:
        with open(path, "rb") as fh:
            fh.seek(0, 2)
            fh.seek(max(0, fh.tell() - max_bytes))
            return fh.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return []


def stamped(lines, since):
    """[(t, text)] for timestamped lines at/after `since`; un-stamped lines (tracebacks,
    pretty JSON) are attached to the previous stamped line as `extra`."""
    out = []
    for line in lines:
        m = TS.match(line)
        if m:
            t = _ts(m.group(1))
            if t is not None:
                out.append([t, m.group(2), []])
                continue
        if out:
            out[-1][2].append(line)
    return [(t, txt, extra) for t, txt, extra in out if t >= since]


def pct(xs, p):
    if not xs:
        return None
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))], 1)


def _hourly(times, now, hours=24, weights=None):
    out = [0] * hours
    for i, t in enumerate(times):
        k = int((t - (now - hours * 3600)) // 3600)
        if 0 <= k < hours:
            out[k] += weights[i] if weights else 1
    return out


def _json_tail(extra):
    """The pretty JSON a step printed after its stamped line (scope-sync)."""
    txt = "\n".join(extra).strip()
    i = txt.find("{")
    if i < 0:
        return None
    try:
        return json.loads(txt[i:txt.rfind("}") + 1])
    except ValueError:
        return None


def ingest(lines, now):
    rows = stamped(lines, now - WINDOW - 6 * 3600)
    runs = {s: [] for s in INGEST_STEPS}
    cur = None
    for t, txt, extra in rows:
        word = txt.split(" ", 1)[0]
        if txt in INGEST_STEPS:
            if cur:
                cur["end"] = t
            cur = {"step": txt, "start": t, "end": None, "ok": True, "log": [], "error": None}
            runs[txt].append(cur)
            cur["log"].extend(extra[-80:])
            continue
        m = re.match(r"^(\S+) failed \((\d+)\)$", txt)
        if m and m.group(1) in runs and runs[m.group(1)]:
            r = runs[m.group(1)][-1]
            r["ok"], r["error"], r["end"] = False, f"exit {m.group(2)}", t
            continue
        if cur:
            cur["log"].append(txt)
            cur["log"].extend(extra[-80:])
    out = {}
    for step, rs in runs.items():
        for r in rs:
            if r["step"] == "scope-sync":
                r["result"] = _json_tail(r["log"])
            if any("error" in l.lower() or "fatal:" in l or "Traceback" in l for l in r["log"]) and r["ok"]:
                r["warn"] = True
            r["dur"] = (r["end"] - r["start"]) if r["end"] else None
            r["log"] = [l[:240] for l in r["log"] if l.strip()][-40:]
        rs24 = [r for r in rs if r["start"] >= now - WINDOW]
        durs = [r["dur"] for r in rs24 if r["dur"] is not None and r["ok"]]
        last = rs[-1] if rs else None
        last_ok = next((r for r in reversed(rs) if r["ok"]), None)
        out[step] = {
            "runs_24h": len(rs24), "fail_24h": sum(not r["ok"] for r in rs24),
            "warn_24h": sum(bool(r.get("warn")) for r in rs24),
            "last_start": last and last["start"], "last_ok": last_ok and last_ok["start"],
            "last_dur": last and last["dur"], "running": bool(last and last["end"] is None),
            "dur_p50": pct(durs, 50), "dur_max": max(durs) if durs else None,
            "last_error": next((r["error"] for r in reversed(rs) if not r["ok"]), None),
            "result": next((r.get("result") for r in reversed(rs) if r.get("result")), None),
            "recent": [{k: r.get(k) for k in ("start", "dur", "ok", "warn", "error", "log")}
                       for r in rs[-12:]][::-1],
            "hourly": _hourly([r["start"] for r in rs24], now),
        }
    return out


def coordinator(lines, now):
    rows = stamped(lines, now - WINDOW)
    steps = {s: [] for s in COORD_STEPS}
    errors = []
    for t, txt, extra in rows:
        word, _, rest = txt.partition(" ")
        if word in steps and rest.startswith("{"):
            try:
                steps[word].append((t, json.loads(rest)))
            except ValueError:
                steps[word].append((t, {"raw": rest[:200]}))
        elif " error" in txt or txt.startswith("error"):
            errors.append({"t": t, "msg": (txt + (" " + extra[-1] if extra else ""))[:300]})
    fed = collections.Counter()
    for _, d in steps["feed"]:
        for kind, v in d.items():
            if isinstance(v, dict):
                fed[kind] += int(v.get("units", 0) or v.get("local", 0) or 0)
    merged = [d.get("merged", 0) for _, d in steps["merge"]]
    ops = collections.Counter()
    for _, d in steps["merge"]:
        for k, v in (d.get("ops") or {}).items():
            ops[k] += int(v or 0)
    out = {}
    for s, rs in steps.items():
        out[s] = {"runs_24h": len(rs), "last": rs[-1][0] if rs else None,
                  "last_result": rs[-1][1] if rs else None,
                  "hourly": _hourly([t for t, _ in rs], now),
                  "recent": [{"t": t, "result": d} for t, d in rs[-10:]][::-1]}
    out["feed"]["units_24h"] = dict(fed)
    out["feed"]["hourly_units"] = _hourly(
        [t for t, _ in steps["feed"]], now,
        weights=[sum(int(v.get("units", 0) or 0) for v in d.values() if isinstance(v, dict))
                 for _, d in steps["feed"]])
    out["merge"]["merged_24h"] = sum(merged)
    out["merge"]["errors_24h"] = sum(int(d.get("errors", 0) or 0) for _, d in steps["merge"])
    out["merge"]["ops_24h"] = dict(ops.most_common(12))
    out["merge"]["hourly_merged"] = _hourly([t for t, _ in steps["merge"]], now, weights=merged)
    out["errors"] = {"count_24h": len(errors), "recent": errors[-15:][::-1]}
    return out


DONE = re.compile(r"^done (?P<id>(?P<kind>[a-z]+):\w+) (?P<prog>\S+) (?P<js>\{.*\})$")
FAIL = re.compile(r"^fail (?P<id>(?P<kind>[a-z]+):\w+): (?P<err>.*)$")
CANCEL = re.compile(r"^cancel (?P<id>(?P<kind>[a-z]+):\w+) (?P<prog>\S+): (?P<why>.*)$")


def worker(lines, now):
    rows = stamped(lines, now - WINDOW)
    kinds = collections.defaultdict(lambda: {"done": 0, "failed": 0, "cancelled": 0, "done_1h": 0,
                                             "elapsed": [], "timed_out": 0, "dropped": 0, "times": []})
    progs = collections.Counter()
    fails, events = [], collections.Counter()
    sessions = []
    for t, txt, extra in rows:
        m = DONE.match(txt)
        if m:
            k = kinds[m["kind"]]
            k["done"] += 1
            k["times"].append(t)
            k["done_1h"] += t >= now - 3600
            progs[m["prog"]] += 1
            try:
                c = json.loads(m["js"])
            except ValueError:
                c = {}
            if c.get("elapsed_s") is not None:
                k["elapsed"].append(float(c["elapsed_s"]))
            k["timed_out"] += int(c.get("timed_out") or 0)
            k["dropped"] += int(c.get("dropped") or 0)
            continue
        m = FAIL.match(txt)
        if m:
            kinds[m["kind"]]["failed"] += 1
            fails.append({"t": t, "unit": m["id"], "err": m["err"][:240]})
            continue
        m = CANCEL.match(txt)
        if m:
            kinds[m["kind"]]["cancelled"] += 1
            continue
        word = txt.split(" ", 1)[0]
        if word == "worker" and "boot=" in txt:
            sessions.append({"t": t, "line": txt[:200]})
        elif txt.startswith(("claim error", "result error", "renew error", "heartbeat error",
                             "lease lost", "offline error")):
            events[txt.split(":", 1)[0].split(" ")[0] + " " + txt.split(":", 1)[0].split(" ")[1]] += 1
            fails.append({"t": t, "unit": None, "err": txt[:240]})
    out = {}
    for kind, k in sorted(kinds.items()):
        out[kind] = {"done_24h": k["done"], "done_1h": k["done_1h"], "failed_24h": k["failed"],
                     "cancelled_24h": k["cancelled"], "elapsed_p50": pct(k["elapsed"], 50),
                     "elapsed_p95": pct(k["elapsed"], 95), "timed_out_24h": k["timed_out"],
                     "dropped_24h": k["dropped"], "hourly": _hourly(k["times"], now)}
    return {"kinds": out, "top_programs": progs.most_common(12), "events_24h": dict(events),
            "recent_errors": fails[-20:][::-1], "sessions": sessions[-5:][::-1]}


def failovers(paths, now):
    """'queue: kratos unreachable (...)' lines (mrecon/queue.py FailoverQueue)."""
    out = []
    for name, path in paths.items():
        for t, txt, _ in stamped(read_lines(path, 1024 * 1024), now - WINDOW):
            if "kratos unreachable" in txt:
                out.append({"t": t, "log": name, "msg": txt[:240]})
    out.sort(key=lambda r: r["t"])
    return {"count_24h": len(out), "hourly": _hourly([r["t"] for r in out], now),
            "recent": out[-10:][::-1]}


def backup(lines, now):
    rows = stamped(lines, now - 7 * 86400)
    runs, cur = [], None
    for t, txt, _ in rows:
        if txt.startswith("backup snapshot"):
            cur = {"start": t, "steps": [], "ok": False}
            runs.append(cur)
        if cur is not None:
            cur["steps"].append(txt[:200])
            if txt == "backup done":
                cur["ok"], cur["end"] = True, t
            elif "fail" in txt.lower() or "error" in txt.lower():
                cur["error"] = txt[:200]
    return {"runs_7d": len(runs), "ok_7d": sum(r["ok"] for r in runs), "recent": runs[-5:][::-1]}


def pipeline(state, now=None):
    now = now or time.time()

    def p(n):
        return os.path.join(state, n)
    return {
        "generated": int(now),
        "ingest": ingest(read_lines(p("ingest.log")), now),
        "coordinator": coordinator(read_lines(p("coord.log")), now),
        "worker": worker(read_lines(p("worker.log")), now),
        "failovers": failovers({"coordinator": p("coord.log"), "worker": p("worker.log"),
                                "ingest": p("ingest.log"), "replica": p("replica.log")}, now),
        "backup": backup(read_lines(p("backup.log")), now),
        "replica_log": [l[:200] for l in read_lines(p("replica.log"), 64 * 1024)[-10:]][::-1],
    }
