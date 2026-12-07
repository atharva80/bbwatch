"""Merge worker artifacts into the local DB exactly once.

Sources:
  * a local directory of *.ndjson.gz (Instabox rsync, serve.py store)
  * a queue (serve.py or the Cloudflare Worker): GET /artifacts lists keys
    with presigned download URLs (R2), fetched over plain HTTPS

Every merged key is recorded in `merged_artifacts` in the same transaction
as its rows, so re-running merge is a no-op and a crash mid-artifact rolls
back cleanly.
"""
import calendar
import glob
import time
import json
import os

from . import ingest
from .artifact import replay
from .db import now_iso
from .scope import ScopeIndex


class Scoper:
    """scoped flag for merged hosts, from local scope (never the artifact)."""

    def __init__(self, store):
        self.hosts, self.roots = ingest._scope_sets(store)
        self.idx = ScopeIndex.from_store(store)
        self.deny = self.idx.has_denies()

    def __call__(self, host):
        val = ingest.host_scoped(host, self.hosts, self.roots)
        if val and self.deny and self.idx.denied(host) and not self.idx.programs_for(host):
            return 0
        return val


def _merged(store, key):
    return store.q("SELECT 1 FROM merged_artifacts WHERE key=?",
                   (key,)).fetchone() is not None


def merge_bytes(store, key, data, scoper=None, dry_run=False):
    """Merge one artifact. -> {"key","status","counts"}"""
    if _merged(store, key):
        return {"key": key, "status": "skipped"}
    try:
        header, counts = replay(store, data, scoper=scoper, dry_run=dry_run)
    except Exception as exc:
        store.db.rollback()
        return {"key": key, "status": "error", "error": str(exc)[:300]}
    if dry_run:
        store.db.rollback()
        return {"key": key, "status": "dry-run", "counts": counts}
    unit = (header or {}).get("unit") or {}
    store.q(
        "INSERT INTO merged_artifacts(key,unit_id,merged_at,counts) VALUES(?,?,?,?)",
        (key, unit.get("id"), now_iso(), json.dumps(counts, sort_keys=True)))
    store.commit()
    return {"key": key, "status": "merged", "counts": counts}


def _read(path):
    with open(path, "rb") as fh:
        return fh.read()


def _iter_dir(path):
    for f in sorted(glob.glob(os.path.join(path, "*.ndjson.gz"))):
        yield os.path.basename(f), (lambda f=f: _read(f))


CURSOR_REWIND = 1800   # s; keys carry the upload time, but a unit's /result
                       # (which lists its artifact) can land after a newer
                       # key already moved the cursor: re-list the last 30 min


def _rewind(key, seconds=CURSOR_REWIND):
    """'20261207T193512Z_w_dns_..' -> '20261207T190512Z' (sorts before every
    key uploaded in the last `seconds`)."""
    try:
        t = calendar.timegm(time.strptime(key[:16], "%Y%m%dT%H%M%SZ"))
    except (ValueError, TypeError):
        return key
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(t - seconds))


FETCH_THREADS = 8      # downloads run in parallel (~1 s each over the
                       # network); records are still applied one at a time


def _iter_queue(client, store, page=200):
    from concurrent.futures import ThreadPoolExecutor
    cur_key = "merge_cursor:" + client.base
    after = store.get_meta(cur_key) or ""
    with ThreadPoolExecutor(max_workers=FETCH_THREADS) as pool:
        while True:
            items = client.list_artifacts(after=after, limit=page)
            if not items:
                break
            # prefetch only what is not merged yet (the rewound cursor re-lists
            # the last 30 min every cycle)
            futs = {it["key"]: pool.submit(client.download, it)
                    for it in items if not _merged(store, it["key"])}
            for item in items:
                f = futs.get(item["key"])
                yield item["key"], ((lambda f=f: f.result()) if f else
                                    (lambda item=item: client.download(item)))
                after = item["key"]
            yield None, after          # page boundary: advance the cursor
            if len(items) < page:
                break


def merge(store, source, dry_run=False, limit=0, progress=None):
    """source: directory path or QueueClient. Returns summary counts."""
    out = {"merged": 0, "skipped": 0, "errors": 0, "records": 0,
           "dry_run": bool(dry_run), "ops": {}}
    scoper = Scoper(store)
    it = _iter_dir(source) if isinstance(source, str) else _iter_queue(source, store)
    seen = 0
    page_error = False
    for key, fetch in it:
        if key is None:
            # listing cursor only skips the listing work; merged_artifacts
            # is the real idempotency guard. A page with a failed artifact
            # does not advance it, so the failure is retried next run.
            if not dry_run and not page_error:
                store.set_meta("merge_cursor:" + source.base, _rewind(fetch))
                store.commit()
            page_error = False
            continue
        if _merged(store, key):
            out["skipped"] += 1
            continue
        if limit and seen >= limit:
            break
        seen += 1
        try:
            data = fetch()
        except Exception as exc:
            out["errors"] += 1
            page_error = True
            if progress:
                progress({"key": key, "status": "error", "error": str(exc)[:200]})
            continue
        r = merge_bytes(store, key, data, scoper=scoper, dry_run=dry_run)
        if r["status"] in ("merged", "dry-run"):
            out["merged"] += 1
            for op, n in r["counts"].items():
                if op == "records":
                    out["records"] += n
                elif op != "errors":
                    out["ops"][op] = out["ops"].get(op, 0) + n
        elif r["status"] == "skipped":
            out["skipped"] += 1
        else:
            out["errors"] += 1
            page_error = True
        if progress:
            progress(r)
    return out
