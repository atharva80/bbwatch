"""Recon data for the bbwatch dashboard's Recon tab.

The laptop holds the only copy of the recon DB; the dashboard is a public
page. So the coordinator publishes *summaries* into the queue's R2
(PUT /recon/<name>, queue token), and the page reads them with a separate
read-only view token the user pastes into their own browser. Nothing here
is ever written to a repository.

  summary.json      every recon'd program (bounty, HackerOne/YesWeHack/
                    Intigriti/Bugcrowd): scope, subdomains, DNS, live hosts,
                    URLs, leads by type, freshness of each stage
  p-<hash>.json     one program in depth: live hosts, wildcards, leads
  infra.json        laptop side of the infrastructure: services, DB, feed,
                    merge, ingest, backups (the page adds the queue's /stats)
"""
import collections
import hashlib
import json
import os
import socket
import subprocess
import time

from .db import now_iso
from .feed import LIVE
from .scope import (DIST_PLATFORMS, DIST_SOURCES, DIST_STATUSES, ScopeIndex)
from .units import program_boost

MAX_HOSTS = 300          # live hosts listed per program file
MAX_LEADS = 200
MAX_WILDCARDS = 300
SERVICES = tuple(os.environ.get("MASRECON_SERVICES", "").split()) or (
    "massrecon-coord", "massrecon-feed", "massrecon-worker", "massrecon-ingest",
    "massrecon-replica", "massrecon-backup.timer")


def program_file(pid):
    return "p-" + hashlib.sha1(pid.encode()).hexdigest()[:16] + ".json"


def _later(a, b):
    return a if (a or "") >= (b or "") else b


def _status_class(st):
    if not st:
        return "none"
    return f"{int(st) // 100}xx"


def _merge_workspaces(store, P, blank):
    """Recon from the hunting workspaces (~/BB, state/workspaces.json, built
    by `massrecon workspaces`): programs the queue never recon'd get rows of
    their own; recon'd programs get the workspace's extra in-scope hosts.
    Display only: nothing here enqueues work."""
    from . import workspaces as wsmod
    data = wsmod.load(os.path.join(os.path.dirname(os.path.abspath(store.path)), "state"))
    if not data:
        return
    for pid, w in (data.get("programs") or {}).items():
        new = pid not in P
        if new:
            P[pid] = blank(pid)
            P[pid]["recon_source"] = "workspace"
        p = P[pid]
        extra = [h for h in w.get("all_hosts", ()) if h not in p["_seen"]]
        extra_live = [h for h in w.get("live_all", ()) if h not in p["_live"]]
        p["subdomains"] += len(extra)
        p["live"] += len(extra_live)
        p["probed"] += len(extra_live)
        p["_seen"].update(extra)
        p["_live"].update(extra_live)
        if new:
            p["urls"] = w.get("urls", 0)
            p["status"].update(w.get("status") or {})
            p["tech"].update(w.get("tech") or {})
        have = {h["host"] for h in p["_hosts"]}
        for r in w.get("hosts_list", ()):
            if r["host"] not in have and len(p["_hosts"]) < MAX_HOSTS * 4:
                p["_hosts"].append(dict(r, probed=w.get("last_activity"), urls=0,
                                        source="workspace"))
        p["workspace"] = {"dirs": w.get("dirs", []), "how": w.get("how", []),
                          "last_activity": w.get("last_activity"),
                          "subdomains": w.get("subdomains", 0), "live": w.get("live", 0),
                          "added_hosts": len(extra)}
        p["last"]["workspace"] = w.get("last_activity")


def build(store):
    """-> (summary dict, {filename: program dict})"""
    t0 = time.time()
    idx = ScopeIndex.from_store(store, sources=DIST_SOURCES,
                                statuses=DIST_STATUSES, bounty_only=True)
    pids = set(idx.programs())
    meta = {r["id"]: r for r in store.q(
        "SELECT id, platform, name, url, max_reward, active_at FROM programs")}

    def blank(pid):
        m = meta.get(pid)
        return {
            "id": pid, "name": (m["name"] if m else None) or pid,
            "platform": pid.split(":", 1)[0], "url": m["url"] if m else None,
            "max_reward": m["max_reward"] if m else None,
            "active_at": m["active_at"] if m else None,
            "rank": program_boost(pid, m["active_at"] if m else None),
            "scope": {"hosts": 0, "wildcards": 0, "excluded": 0},
            "subdomains": 0, "resolved": 0, "unresolved": 0, "dns_pending": 0,
            "probed": 0, "live": 0, "crawled": 0, "urls": 0,
            "status": collections.Counter(), "tech": collections.Counter(),
            "waf": collections.Counter(),
            "last": {"dns": None, "probe": None, "crawl": None, "enum": None,
                     "passive": None},
            "leads": collections.Counter(), "validated": 0,
            "_hosts": [], "_wild": [], "_leads": [], "_seen": set(), "_live": set(),
        }

    P = {pid: blank(pid) for pid in pids}

    for r in store.q(
            "SELECT program_id, kind, count(*) n FROM assets WHERE in_scope=1 "
            "AND COALESCE(out_of_scope,0)=0 GROUP BY program_id, kind"):
        p = P.get(r["program_id"])
        if p:
            p["scope"]["wildcards" if r["kind"] == "wildcard" else "hosts"] += r["n"]
    for r in store.q(
            "SELECT program_id, count(*) n FROM assets WHERE "
            "COALESCE(out_of_scope,0)=1 OR in_scope=0 GROUP BY program_id"):
        p = P.get(r["program_id"])
        if p:
            p["scope"]["excluded"] += r["n"]

    url_counts = dict(store.q("SELECT host, count(*) FROM urls GROUP BY host").fetchall())
    live = set(LIVE)
    for r in store.q(
            "SELECT s.host, s.resolved, s.last_dns, h.status, h.url, h.title, "
            "h.tech, h.server, h.waf, h.last_probe, h.last_crawl "
            "FROM subdomains s LEFT JOIN hosts h ON h.host=s.host WHERE s.scoped=1"):
        progs = idx.programs_for(r["host"])
        if not progs:
            continue
        st = r["status"]
        is_live = st in live
        n_urls = url_counts.get(r["host"], 0)
        for pid in progs:
            p = P[pid]
            p["_seen"].add(r["host"])
            p["subdomains"] += 1
            if r["resolved"] == 1:
                p["resolved"] += 1
            elif r["resolved"] == 0:
                p["unresolved"] += 1
            if not r["last_dns"]:
                p["dns_pending"] += 1
            if r["last_probe"]:
                p["probed"] += 1
                p["status"][_status_class(st)] += 1
            if r["last_crawl"]:
                p["crawled"] += 1
            p["urls"] += n_urls
            L = p["last"]
            L["dns"] = _later(L["dns"], r["last_dns"])
            L["probe"] = _later(L["probe"], r["last_probe"])
            L["crawl"] = _later(L["crawl"], r["last_crawl"])
            if is_live:
                p["live"] += 1
                p["_live"].add(r["host"])
                for t in (r["tech"] or "").split(","):
                    t = t.strip()
                    if t:
                        p["tech"][t] += 1
                if r["waf"]:
                    p["waf"][r["waf"]] += 1
                if len(p["_hosts"]) < MAX_HOSTS * 4:
                    p["_hosts"].append({
                        "host": r["host"], "url": r["url"], "status": st,
                        "title": (r["title"] or "")[:120], "tech": r["tech"],
                        "server": r["server"], "probed": r["last_probe"],
                        "urls": n_urls})

    for r in store.q("SELECT pattern, root, last_enum, enum_count FROM wildcards "
                     "WHERE in_scope=1 AND root IS NOT NULL"):
        for pid in idx.allow_roots.get(r["root"], ()):
            p = P.get(pid)
            if p is None:
                continue
            p["last"]["enum"] = _later(p["last"]["enum"], r["last_enum"])
            if len(p["_wild"]) < MAX_WILDCARDS:
                p["_wild"].append({"pattern": r["pattern"], "last_enum": r["last_enum"],
                                   "found": r["enum_count"]})
    for r in store.q("SELECT root, last_passive FROM roots WHERE in_scope=1 "
                     "AND last_passive IS NOT NULL"):
        for pid in idx.allow_roots.get(r["root"], ()):
            if pid in P:
                P[pid]["last"]["passive"] = _later(P[pid]["last"]["passive"],
                                                   r["last_passive"])

    for r in store.q("SELECT program, type, host, k, url, severity, validated, "
                     "evidence, first_seen FROM leads "
                     "ORDER BY validated DESC, (type='surface'), first_seen DESC"):
        p = P.get(r["program"])
        if p is None:
            continue
        p["leads"][r["type"]] += 1
        if r["validated"]:
            p["validated"] += 1
        if len(p["_leads"]) < MAX_LEADS:
            p["_leads"].append({k: r[k] for k in ("type", "host", "k", "url", "severity",
                                                   "validated", "evidence", "first_seen")})

    _merge_workspaces(store, P, blank)

    files, rows = {}, []
    totals = collections.Counter()
    for pid, p in P.items():
        p.pop("_seen", None)
        p.pop("_live", None)
        hosts = sorted(p.pop("_hosts"), key=lambda h: (
            0 if h["status"] == 200 else 1, -(h["urls"] or 0), h["host"]))[:MAX_HOSTS]
        wild = sorted(p.pop("_wild"), key=lambda w: w["pattern"])
        leads = p.pop("_leads")
        p["status"] = dict(p["status"])
        p["tech"] = dict(p["tech"].most_common(15))
        p["waf"] = dict(p["waf"].most_common(5))
        p["leads"] = dict(p["leads"])
        p["file"] = program_file(pid)
        files[p["file"]] = dict(p, hosts=hosts, wildcards=wild, lead_list=leads,
                                generated=now_iso())
        rows.append(p)
        for k in ("subdomains", "resolved", "unresolved", "dns_pending", "probed",
                  "live", "crawled", "urls", "validated"):
            totals[k] += p[k]
        totals["leads"] += sum(p["leads"].values())
        totals["programs"] += 1
        totals["programs_with_live"] += 1 if p["live"] else 0
        if p.get("workspace"):
            totals["programs_with_workspace"] += 1
            if p.get("recon_source") == "workspace":
                totals["programs_workspace_only"] += 1
    rows.sort(key=lambda p: (-p["rank"], -p["live"], p["id"]))
    summary = {
        "generated": now_iso(), "build_s": round(time.time() - t0, 1),
        "policy": {"platforms": list(DIST_PLATFORMS), "bounty_only": True,
                   "order": "platform (HackerOne > YesWeHack > Intigriti > Bugcrowd), "
                            "then most recently active"},
        "totals": dict(totals), "programs": rows,
    }
    return summary, files


# -- infrastructure (laptop side) ---------------------------------------------
def _tail(path, n=400):
    try:
        with open(path, "rb") as fh:
            fh.seek(0, 2)
            fh.seek(max(0, fh.tell() - 256 * 1024))
            return fh.read().decode("utf-8", "replace").splitlines()[-n:]
    except OSError:
        return []


def _last_json(lines, marker):
    for line in reversed(lines):
        if marker in line:
            ts, _, rest = line.partition(" ")
            try:
                return {"at": ts, **json.loads(rest.split(marker, 1)[1].strip())}
            except (ValueError, IndexError):
                return {"at": ts, "raw": rest[:300]}
    return None


def _service(name):
    try:
        out = subprocess.run(
            ["systemctl", "--user", "show", name, "-p", "ActiveState",
             "-p", "SubState", "-p", "ActiveEnterTimestamp", "-p", "NRestarts",
             "-p", "LastTriggerUSec", "-p", "NextElapseUSecRealtime"],
            capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return {"state": "unknown"}
    kv = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)
    return {"state": kv.get("ActiveState"), "sub": kv.get("SubState"),
            "since": kv.get("ActiveEnterTimestamp") or None,
            "restarts": kv.get("NRestarts"),
            "last_trigger": kv.get("LastTriggerUSec") or None}


def infra(store, root):
    state = os.path.join(root, "state")
    db = store.path
    size = sum(os.path.getsize(p) for p in (db, db + "-wal") if os.path.exists(p))
    coord = _tail(os.path.join(state, "coord.log"))
    ingest = _tail(os.path.join(state, "ingest.log"), 60)
    backup = _tail(os.path.join(state, "backup.log"), 60)
    worker = _tail(os.path.join(state, "worker.log"), 2000)
    errors = [l[:300] for l in coord if " error" in l][-5:]
    w = collections.Counter()
    for l in worker:
        parts = l.split(" ", 3)
        if len(parts) > 2 and parts[1] in ("done", "cancel", "failed", "fail"):
            w[parts[1]] += 1
    try:
        with open("/proc/uptime") as fh:
            uptime = int(float(fh.read().split()[0]))
    except OSError:
        uptime = None
    day = now_iso()[:10]
    return {
        "generated": now_iso(), "host": socket.gethostname(), "uptime_s": uptime,
        "services": {s: _service(s) for s in SERVICES},
        "db": {"path": db, "bytes": size,
               "last": {k: store.get_meta(k) for k in (
                   "last_btd_import", "last_bbpipe_import", "last_artifact_sync",
                   "last_export")}},
        "coordinator": {"feed": _last_json(coord, " feed "),
                        "merge": _last_json(coord, " merge "),
                        "enqueued_today": int(store.get_meta("enqueued:" + day, 0) or 0),
                        "recent_errors": errors},
        "ingest": {"log": ingest[-8:]},
        "backup": {"log": backup[-8:],
                   "last_ok": next((l.split(" ")[0] for l in reversed(backup)
                                    if l.endswith(" done")), None),
                   "targets": ["Cloudflare R2 massrecon-backup (7 nightly)",
                               "EC2 ~/massrecon-backup (2 nightly)"]},
        "laptop_worker_recent": dict(w),
        "replica": _read_json(os.path.join(state, "replica.json")),
        "pipeline": _pipeline(state),
    }


def _pipeline(state):
    from . import observe
    try:
        return observe.pipeline(state)
    except Exception as exc:          # observability must never break publishing
        return {"error": f"{type(exc).__name__}: {exc}"[:300]}


def _read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


# -- publish --------------------------------------------------------------------
def put(queue, name, obj):
    body = json.dumps(obj, separators=(",", ":"), default=str).encode()
    queue._req("PUT", "/recon/" + name, raw=body,
               headers={"Content-Type": "application/json"})
    return len(body)


def _digest(obj):
    body = {k: v for k, v in obj.items() if k != "generated"}
    return hashlib.sha1(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()


def publish(store, queue, root, full=True):
    """Upload infra.json always; summary + changed program files when full.
    Unchanged program files are skipped (sha1 of their content without the
    timestamp, kept in state/publish-hashes.json)."""
    out = {"infra": put(queue, "infra.json", infra(store, root))}
    if full:
        summary, files = build(store)
        hpath = os.path.join(root, "state", "publish-hashes.json")
        try:
            with open(hpath) as fh:
                seen = json.load(fh)
        except (OSError, ValueError):
            seen = {}
        todo = []
        for name, obj in files.items():
            d = _digest(obj)
            if seen.get(name) != d:
                todo.append((name, obj, d))
        # parallel uploads: ~1 s per request, hundreds of programs
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=8) as ex:
            for (name, _, d), _r in zip(todo, ex.map(lambda t: put(queue, t[0], t[1]), todo)):
                seen[name] = d
        sent = len(todo)
        out["summary"] = put(queue, "summary.json", summary)
        tmp = hpath + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(seen, fh)
        os.replace(tmp, hpath)
        out.update(programs=len(files), uploaded=sent, build_s=summary["build_s"])
    return out
