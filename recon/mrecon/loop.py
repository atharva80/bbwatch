"""Continuous recon supervisor.

A cycle is: refresh targets -> import new artifacts -> refresh scope ->
bounded enum/dns/probe/crawl/passive batches -> periodic flat export.
Every stage is independently resumable; killing the loop loses at most the
in-flight tool invocation.
"""
import fcntl
import json
import os
import signal
import time
import traceback

from . import active, export, ingest
from .db import Store, iso_ago, now_iso

DEFAULT_BUDGETS = {
    "enum": 2,
    "dns": 2000,
    "probe": 1000,
    "urls": 10,
    "passive": 2,
}


def _deadline_reached(deadline):
    return bool(deadline) and time.time() >= deadline


def _log(msg):
    print(f"{now_iso()} {msg}", flush=True)


def _progress(step):
    keys = ("stage", "root", "files", "lines", "hosts", "domains", "found",
            "new", "resolved", "live", "urls", "params", "records", "skipped")
    compact = {k: step[k] for k in keys if k in step}
    if compact:
        _log("  " + json.dumps(compact, sort_keys=True))


def _due(store, key, hours):
    last = store.get_meta(key)
    if not last:
        return True
    return last < iso_ago(hours=hours)


def _asset_sig(store):
    a = store.q(
        "SELECT count(*)||':'||COALESCE(sum(in_scope),0) FROM assets"
    ).fetchone()[0]
    w = store.q(
        "SELECT count(*)||':'||COALESCE(sum(in_scope),0) FROM wildcards"
    ).fetchone()[0]
    return a + "|" + w


def _stage(store, name, fn, out, **kwargs):
    try:
        out[name] = fn(store, progress=_progress, **kwargs)
        _log(f"{name}: {json.dumps(out[name], sort_keys=True)}")
    except Exception as exc:
        out[name] = {"error": str(exc)[:300]}
        _log(f"{name}: ERROR {exc}")
        traceback.print_exc()
    return out[name]


def cycle(store, budgets=None, artifacts=True, artifact_hours=12,
          btd_hours=6, bbpipe_hours=12, export_hours=24, deadline=None,
          scale=1.0, ingest_only=False):
    b = dict(DEFAULT_BUDGETS)
    b.update(budgets or {})
    if scale and scale != 1.0:
        b = {k: max(1, int(v * scale)) for k, v in b.items()}
    out = {"started": now_iso()}
    if _deadline_reached(deadline):
        out["skipped"] = "deadline"
        return out
    force_scope = False

    try:
        out["targets"] = ingest.import_targets(store)
    except Exception as exc:
        out["targets"] = {"error": str(exc)[:300]}

    if _due(store, "last_btd_import", btd_hours):
        try:
            out["btd"] = ingest.import_btd(store)
            store.set_meta("last_btd_import", now_iso())
            _log(f"btd: {json.dumps(out['btd'], sort_keys=True)}")
        except Exception as exc:
            out["btd"] = {"error": str(exc)[:300]}
            _log(f"btd: ERROR {exc}")

    if _due(store, "last_bbpipe_import", bbpipe_hours):
        try:
            out["bbpipe"] = ingest.import_bbpipe(store)
            store.set_meta("last_bbpipe_import", now_iso())
            _log(f"bbpipe: {json.dumps(out['bbpipe'], sort_keys=True)}")
        except Exception as exc:
            out["bbpipe"] = {"error": str(exc)[:300]}
            _log(f"bbpipe: ERROR {exc}")

    if artifacts and _due(store, "last_artifact_sync", artifact_hours):
        try:
            out["artifacts"] = ingest.ingest_artifacts(store, progress=_progress)
            store.set_meta("last_artifact_sync", now_iso())
            force_scope = True
            _log(f"artifacts: {json.dumps(out['artifacts'], sort_keys=True)}")
        except Exception as exc:
            out["artifacts"] = {"error": str(exc)[:300]}
            _log(f"artifacts: ERROR {exc}")

    try:
        out["derived"] = ingest.derive_roots(store)
    except Exception as exc:
        out["derived"] = {"error": str(exc)[:300]}

    sig = _asset_sig(store)
    if force_scope or sig != store.get_meta("asset_sig"):
        try:
            out["scope"] = ingest.refresh_scope(store)
            store.set_meta("asset_sig", sig)
            _log(f"scope: {json.dumps(out['scope'], sort_keys=True)}")
        except Exception as exc:
            out["scope"] = {"error": str(exc)[:300]}

    # ingest_only: distributed mode, where the queue's workers do the active
    # stages; this process only keeps the DB's inputs fresh
    for name, kw in () if ingest_only else (
        ("enum", {"limit": b["enum"]}),
        ("dns", {"limit": b["dns"]}),
        ("probe", {"limit": b["probe"]}),
        ("urls", {"limit": b["urls"]}),
        ("passive", {"limit": b["passive"]}),
    ):
        if _deadline_reached(deadline):
            out[name] = {"skipped": "deadline"}
            _log(f"{name}: skipped (deadline)")
            continue
        if deadline:
            remaining = int(deadline - time.time())
            if remaining <= 0:
                out[name] = {"skipped": "deadline"}
                _log(f"{name}: skipped (deadline)")
                continue
            # Never let a single stage outlive the window; leave a small
            # reserve only for the final export.
            budget = max(10, remaining - 30)
            kw = dict(kw, **({"total_timeout": budget} if name == "passive"
                             else {"timeout": budget}))
        _stage(store, name, getattr(active, name + "_stage"), out, **kw)

    if _due(store, "last_export", export_hours):
        try:
            inv = export.export_all(store)
            out["export"] = {"elapsed_s": inv.get("elapsed_s"),
                             "counts": inv.get("counts")}
            _log(f"export: {json.dumps(out['export'], sort_keys=True)}")
        except Exception as exc:
            out["export"] = {"error": str(exc)[:300]}

    out["finished"] = now_iso()
    return out


def _heartbeat(store, payload):
    state = os.path.join(os.path.dirname(os.path.abspath(store.path)), "state")
    os.makedirs(state, exist_ok=True)
    path = os.path.join(state, "loop.json")
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=1, sort_keys=True)
    os.replace(tmp, path)


def loop(store, interval=900, budgets=None, artifacts=True,
         artifact_hours=12, btd_hours=6, bbpipe_hours=12, export_hours=24,
         once=False, deadline_seconds=0, max_cycles=0, scale=1.0,
         ingest_only=False):
    state = os.path.join(os.path.dirname(os.path.abspath(store.path)), "state")
    os.makedirs(state, exist_ok=True)
    lock_path = os.path.join(state, "loop.lock")
    lock = open(lock_path, "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit(f"massrecon loop already running ({lock_path})")

    stop = {"flag": False}

    def handler(signum, frame):
        stop["flag"] = True
        _log(f"signal {signum}: stopping after current stage")

    signal.signal(signal.SIGTERM, handler)
    signal.signal(signal.SIGINT, handler)

    removed = active.cleanup_tmp()
    if removed:
        _log(f"removed {removed} stale stage temp files")
    deadline = time.time() + deadline_seconds if deadline_seconds else None
    _log(f"loop start interval={interval}s artifacts={artifacts} budgets={budgets}"
         + (f" scale={scale}" if scale != 1.0 else "")
         + (f" deadline={deadline_seconds}s" if deadline else ""))
    cycles = 0
    while not stop["flag"] and not _deadline_reached(deadline):
        try:
            result = cycle(
                store, budgets=budgets, artifacts=artifacts,
                artifact_hours=artifact_hours, btd_hours=btd_hours,
                bbpipe_hours=bbpipe_hours, export_hours=export_hours,
                deadline=deadline,
                scale=scale, ingest_only=ingest_only,
            )
        except Exception as exc:
            result = {"error": str(exc)[:500], "finished": now_iso()}
            _log(f"cycle ERROR {exc}")
            traceback.print_exc()
        _heartbeat(store, {
            "pid": os.getpid(),
            "last_cycle": result,
            "interval_s": interval,
            "next_cycle": time.time() + interval,
            "counts": store.counts(),
        })
        cycles += 1
        if once or (max_cycles and cycles >= max_cycles):
            break
        slept = 0
        while slept < interval and not stop["flag"] and not _deadline_reached(deadline):
            time.sleep(min(5, interval - slept))
            slept += 5
    _log("loop stop" + (" (deadline)" if _deadline_reached(deadline) else ""))
    lock.close()
    return 0
