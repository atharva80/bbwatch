"""Work queue: local SQLite implementation + HTTP client.

LocalQueue is the reference implementation used by tests, `massrecon
serve` and `massrecon worker --local-db`. The Cloudflare Worker
(worker/src/index.js + worker/schema.sql) mirrors the same tables and SQL
against D1, and QueueClient speaks the HTTP API of both.

All times are integer epoch seconds. Unit states:
  pending -> leased -> done
                    -> pending (fail with backoff, attempts < 3)
                    -> failed  (attempts exhausted)
  pending/leased -> cancelled (targets left scope)
"""
import gzip
import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from .units import MAX_ATTEMPTS, RECENCY_MAX, URL_KINDS, Unit, backoff, ranked

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA busy_timeout=30000;

CREATE TABLE IF NOT EXISTS units (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    targets TEXT NOT NULL,
    program TEXT NOT NULL,
    root TEXT,
    priority INTEGER NOT NULL DEFAULT 50,
    max INTEGER DEFAULT 0,
    scope_version TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    lease_until INTEGER,
    lease_owner TEXT,
    lease_boot TEXT,
    not_before INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_units_claim
    ON units(status, priority DESC, created_at);
CREATE INDEX IF NOT EXISTS idx_units_program ON units(program, status);
CREATE INDEX IF NOT EXISTS idx_units_owner ON units(lease_owner, status);

CREATE TABLE IF NOT EXISTS results (
    unit_id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    worker TEXT,
    counts TEXT,
    artifact_key TEXT,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS workers (
    worker TEXT PRIMARY KEY,
    boot_id TEXT,
    kinds TEXT,
    status TEXT NOT NULL DEFAULT 'online',
    last_seen INTEGER,
    stats TEXT,
    claimed INTEGER DEFAULT 0,
    completed INTEGER DEFAULT 0,
    failed INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS scope_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    program TEXT NOT NULL,
    action TEXT NOT NULL,
    asset TEXT,
    kind TEXT,
    detail TEXT
);

CREATE TABLE IF NOT EXISTS cursors (
    name TEXT PRIMARY KEY,
    value TEXT,
    updated_at INTEGER
);

CREATE TABLE IF NOT EXISTS scope (
    program TEXT NOT NULL,
    pattern TEXT NOT NULL,
    kind TEXT NOT NULL,
    in_scope INTEGER NOT NULL DEFAULT 1,
    updated_at INTEGER,
    PRIMARY KEY (program, pattern)
);

CREATE TABLE IF NOT EXISTS artifacts (
    key TEXT PRIMARY KEY,
    unit_id TEXT,
    worker TEXT,
    size INTEGER,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_artifacts_created ON artifacts(created_at, key);
"""

ACTIVE = ("pending", "leased")


def _now():
    return int(time.time())


# ---------------------------------------------------------------------------
# HMAC (POST /scope)
# ---------------------------------------------------------------------------
def sign(secret, ts, body):
    """hex HMAC-SHA256 over '<ts>.' + body (bytes)."""
    if isinstance(body, str):
        body = body.encode("utf-8")
    msg = str(int(ts)).encode() + b"." + body
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify(secret, ts, sig, body, skew=300, now=None):
    if not secret or not sig or not ts:
        return False
    try:
        ts = int(ts)
    except (TypeError, ValueError):
        return False
    if abs((now or _now()) - ts) > skew:
        return False
    return hmac.compare_digest(sign(secret, ts, body), sig)


def target_host(kind, target):
    """Host a unit target points at (for cancellation / scope checks)."""
    t = (target or "").strip().lower()
    if kind in URL_KINDS or "://" in t:
        try:
            return (urllib.parse.urlsplit(t).hostname or "").lower()
        except ValueError:
            return ""
    return t[2:] if t.startswith("*.") else t


# ---------------------------------------------------------------------------
# local queue
# ---------------------------------------------------------------------------
class LocalQueue:
    def __init__(self, path, artifact_dir=None):
        self.path = path
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        self.artifact_dir = artifact_dir or os.path.join(parent, "artifacts")
        self.lock = threading.RLock()
        self.db = sqlite3.connect(path, timeout=30, check_same_thread=False,
                                  isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    def close(self):
        with self.lock:
            self.db.close()

    def _tx(self):
        return _Tx(self)

    # -- enqueue -----------------------------------------------------------
    def enqueue_many(self, units, now=None):
        """Insert units; existing ids are kept (idempotent). A pending unit
        is bumped to the higher of the two priorities."""
        now = now or _now()
        rows = []
        for u in units:
            if isinstance(u, dict):
                u = Unit.from_dict(u)
            if not u.program or not u.targets:
                continue
            rows.append((u.id, u.kind, json.dumps(u.targets), u.program,
                         u.root, int(u.priority), int(u.max or 0),
                         u.scope_version, now, now))
        if not rows:
            return 0
        with self._tx() as db:
            before = db.total_changes
            db.executemany(
                "INSERT INTO units(id,kind,targets,program,root,priority,max,"
                "scope_version,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET "
                "priority=max(units.priority, excluded.priority), "
                "updated_at=excluded.updated_at "
                "WHERE units.status='pending' AND excluded.priority>units.priority",
                rows,
            )
            return db.total_changes - before

    # -- claim / lease -----------------------------------------------------
    def claim(self, worker, kinds, max_units=1, lease_sec=900, now=None,
              boot_id=None):
        now = now or _now()
        kinds = [k for k in (kinds or []) if k]
        if not kinds or max_units <= 0:
            return []
        marks = ",".join(f":k{i}" for i in range(len(kinds)))
        due = ("((status='pending' AND not_before<=:now) OR "
               "(status='leased' AND lease_until<:now))")
        sql = (
            "UPDATE units SET status='leased', lease_owner=:w, lease_boot=:b, "
            "lease_until=:now+:lease, attempts=attempts+1, updated_at=:now "
            f"WHERE id IN (SELECT id FROM units WHERE kind IN ({marks}) "
            f"AND attempts<:maxatt AND {due} "
            "ORDER BY priority DESC, created_at, id LIMIT :lim) "
            f"AND {due} RETURNING *"
        )
        params = {"w": worker, "b": boot_id or "", "now": now,
                  "lease": int(lease_sec),
                  "maxatt": MAX_ATTEMPTS, "lim": int(max_units)}
        params.update({f"k{i}": k for i, k in enumerate(kinds)})
        with self._tx() as db:
            rows = [dict(r) for r in db.execute(sql, params).fetchall()]
            db.execute(
                "INSERT INTO workers(worker,boot_id,kinds,status,last_seen,claimed) "
                "VALUES(?,?,?,'online',?,?) "
                "ON CONFLICT(worker) DO UPDATE SET kinds=excluded.kinds, "
                "status='online', last_seen=excluded.last_seen, "
                "boot_id=COALESCE(NULLIF(excluded.boot_id,''), workers.boot_id), "
                "claimed=workers.claimed+excluded.claimed",
                (worker, boot_id or "", ",".join(kinds), now, len(rows)),
            )
        rows.sort(key=lambda r: (-r["priority"], r["created_at"], r["id"]))
        return [Unit.from_dict(r) for r in rows]

    def renew(self, unit_id, worker, lease_sec=900, now=None, boot_id=None):
        """Extend a lease; only the current holder (and boot) may renew."""
        now = now or _now()
        with self._tx() as db:
            cur = db.execute(
                "UPDATE units SET lease_until=?, updated_at=? "
                "WHERE id=? AND lease_owner=? AND status='leased' "
                "AND (?='' OR lease_boot=?)",
                (now + int(lease_sec), now, unit_id, worker,
                 boot_id or "", boot_id or ""),
            )
            db.execute("UPDATE workers SET last_seen=? WHERE worker=?",
                       (now, worker))
            return cur.rowcount == 1

    # -- worker sessions ---------------------------------------------------
    def register(self, worker, boot_id, kinds=(), now=None):
        """A worker (re)booted: leases held by its previous boots are
        returned to pending immediately (no backoff, attempts kept)."""
        now = now or _now()
        kinds = ",".join(kinds) if not isinstance(kinds, str) else kinds
        with self._tx() as db:
            n = db.execute(
                "UPDATE units SET status='pending', lease_owner=NULL, "
                "lease_boot=NULL, lease_until=NULL, not_before=0, "
                "last_error='worker rebooted', updated_at=? "
                "WHERE status='leased' AND lease_owner=? AND "
                "COALESCE(lease_boot,'')<>?", (now, worker, boot_id)).rowcount
            db.execute(
                "INSERT INTO workers(worker,boot_id,kinds,status,last_seen) "
                "VALUES(?,?,?,'online',?) ON CONFLICT(worker) DO UPDATE SET "
                "boot_id=excluded.boot_id, kinds=excluded.kinds, "
                "status='online', last_seen=excluded.last_seen",
                (worker, boot_id, kinds, now))
        return {"ok": True, "requeued": n}

    def heartbeat(self, worker, boot_id, stats=None, now=None):
        now = now or _now()
        with self._tx() as db:
            n = db.execute(
                "UPDATE workers SET last_seen=?, stats=?, status='online' "
                "WHERE worker=? AND boot_id=?",
                (now, json.dumps(stats or {}, sort_keys=True), worker,
                 boot_id)).rowcount
        return {"ok": n == 1, "stale_boot": n == 0}

    def offline(self, worker, boot_id, unit_ids=None, now=None):
        """Clean shutdown: release this boot's leases right away (only the
        named ones when `unit_ids` is given, as the D1 Worker does)."""
        now = now or _now()
        only = "" if unit_ids is None else (
            " AND id IN (SELECT value FROM json_each(?))")
        args = (now, worker, boot_id or "", boot_id or "")
        if unit_ids is not None:
            args += (json.dumps([str(u) for u in unit_ids]),)
        with self._tx() as db:
            n = db.execute(
                "UPDATE units SET status='pending', lease_owner=NULL, "
                "lease_boot=NULL, lease_until=NULL, not_before=0, "
                "last_error='worker offline', updated_at=? "
                "WHERE status='leased' AND lease_owner=? AND "
                "(?='' OR lease_boot=?)" + only, args).rowcount
            db.execute(
                "UPDATE workers SET status='offline', last_seen=? "
                "WHERE worker=? AND (?='' OR boot_id=?)",
                (now, worker, boot_id or "", boot_id or ""))
        return {"ok": True, "released": n}

    def expire_leases(self, now=None):
        """Leases past their deadline: retry with backoff, or fail."""
        now = now or _now()
        with self._tx() as db:
            rows = db.execute(
                "SELECT id, attempts FROM units "
                "WHERE status='leased' AND lease_until<?", (now,)
            ).fetchall()
            failed = requeued = 0
            for r in rows:
                if r["attempts"] >= MAX_ATTEMPTS:
                    db.execute(
                        "UPDATE units SET status='failed', lease_until=NULL, "
                        "lease_owner=NULL, lease_boot=NULL, "
                        "last_error='lease expired', updated_at=? WHERE id=?",
                        (now, r["id"]))
                    failed += 1
                else:
                    db.execute(
                        "UPDATE units SET status='pending', lease_until=NULL, "
                        "lease_owner=NULL, lease_boot=NULL, not_before=?, "
                        "last_error='lease expired', updated_at=? WHERE id=?",
                        (now + backoff(r["attempts"]), now, r["id"]))
                    requeued += 1
            return {"expired": len(rows), "requeued": requeued, "failed": failed}

    # -- results -----------------------------------------------------------
    def complete(self, unit_id, worker, status="done", counts=None,
                 artifact=None, error=None, now=None):
        """Record a result. Idempotent: the first result for a unit wins."""
        now = now or _now()
        if status == "failed":
            return self.fail(unit_id, worker, error or "failed", now=now)
        if status == "cancelled":
            n = self.cancel_ids([unit_id], error or "out of scope", now=now)
            return {"ok": True, "cancelled": n}
        with self._tx() as db:
            unit = db.execute("SELECT status FROM units WHERE id=?",
                              (unit_id,)).fetchone()
            if unit is None:
                return {"ok": False, "error": "unknown unit"}
            cur = db.execute(
                "INSERT OR IGNORE INTO results(unit_id,status,worker,counts,"
                "artifact_key,created_at) VALUES(?,?,?,?,?,?)",
                (unit_id, status, worker, json.dumps(counts or {}, sort_keys=True),
                 artifact, now),
            )
            if cur.rowcount == 0:
                return {"ok": True, "duplicate": True}
            if artifact:
                # a result naming an artifact means its upload finished
                db.execute(
                    "INSERT OR IGNORE INTO artifacts(key,unit_id,worker,size,"
                    "created_at) VALUES(?,?,?,0,?)",
                    (artifact, unit_id, worker, now))
            db.execute(
                "UPDATE units SET status='done', lease_until=NULL, "
                "lease_owner=?, lease_boot=NULL, updated_at=? "
                "WHERE id=? AND status!='cancelled'",
                (worker, now, unit_id))
            db.execute(
                "INSERT INTO workers(worker,last_seen,completed) VALUES(?,?,1) "
                "ON CONFLICT(worker) DO UPDATE SET last_seen=excluded.last_seen, "
                "completed=workers.completed+1", (worker, now))
            return {"ok": True, "duplicate": False}

    def fail(self, unit_id, worker, error, now=None):
        now = now or _now()
        with self._tx() as db:
            r = db.execute(
                "SELECT attempts, status, lease_owner FROM units WHERE id=?",
                (unit_id,)).fetchone()
            if r is None:
                return {"ok": False, "error": "unknown unit"}
            if r["status"] != "leased" or r["lease_owner"] != worker:
                return {"ok": True, "ignored": "not the lease holder"}
            if r["attempts"] >= MAX_ATTEMPTS:
                db.execute(
                    "UPDATE units SET status='failed', lease_until=NULL, "
                    "lease_owner=NULL, lease_boot=NULL, "
                    "last_error=?, updated_at=? WHERE id=?",
                    (str(error)[:500], now, unit_id))
                state = "failed"
            else:
                delay = backoff(r["attempts"])
                db.execute(
                    "UPDATE units SET status='pending', lease_until=NULL, "
                    "lease_owner=NULL, lease_boot=NULL, not_before=?, "
                    "last_error=?, updated_at=? WHERE id=?",
                    (now + delay, str(error)[:500], now, unit_id))
                state = "pending"
            db.execute(
                "INSERT INTO workers(worker,last_seen,failed) VALUES(?,?,1) "
                "ON CONFLICT(worker) DO UPDATE SET last_seen=excluded.last_seen, "
                "failed=workers.failed+1", (worker, now))
            return {"ok": True, "status": state}

    # -- cancellation ------------------------------------------------------
    def cancel_ids(self, ids, reason="cancelled", now=None):
        now = now or _now()
        with self._tx() as db:
            n = 0
            for uid in ids:
                n += db.execute(
                    "UPDATE units SET status='cancelled', lease_until=NULL, "
                    "lease_owner=NULL, lease_boot=NULL, "
                    "last_error=?, updated_at=? WHERE id=? AND status IN "
                    "('pending','leased')", (reason, now, uid)).rowcount
            return n

    def cancel_targets(self, program, hosts=(), roots=(), now=None):
        """Cancel active units of `program` touching removed hosts/roots."""
        hosts = {h.lower() for h in hosts if h}
        roots = {r.lower().removeprefix("*.") for r in roots if r}
        if not hosts and not roots:
            return 0
        with self.lock:
            rows = self.db.execute(
                "SELECT id, kind, targets, root FROM units WHERE program=? "
                "AND status IN ('pending','leased')", (program,)).fetchall()
        ids = []
        for r in rows:
            if r["root"] and r["root"].lower() in roots:
                ids.append(r["id"])
                continue
            for t in json.loads(r["targets"]):
                h = target_host(r["kind"], t)
                if h in hosts or any(h == x or h.endswith("." + x) for x in roots):
                    ids.append(r["id"])
                    break
        return self.cancel_ids(ids, "out of scope", now=now)

    # -- scope table -------------------------------------------------------
    def apply_scope(self, program, added=(), removed=(), version="", now=None):
        """Upsert/remove scope entries; log scope_events; cancel units for
        removed assets. Returns {"added","removed","cancelled"}."""
        now = now or _now()
        add_rows, rm_hosts, rm_roots = [], [], []
        with self._tx() as db:
            for a in added:
                pattern = (a.get("asset") or "").strip().lower()
                kind = a.get("kind") or "host"
                if not pattern or kind == "program":
                    continue
                in_scope = 0 if a.get("in_scope") in (0, False) else 1
                add_rows.append((program, pattern, kind, in_scope, now))
                db.execute(
                    "INSERT INTO scope_events(ts,program,action,asset,kind,detail) "
                    "VALUES(?,?,?,?,?,?)",
                    (now, program, "added" if in_scope else "excluded",
                     pattern, kind, version))
            db.executemany(
                "INSERT INTO scope(program,pattern,kind,in_scope,updated_at) "
                "VALUES(?,?,?,?,?) ON CONFLICT(program,pattern) DO UPDATE SET "
                "kind=excluded.kind, in_scope=excluded.in_scope, "
                "updated_at=excluded.updated_at", add_rows)
            for a in removed:
                pattern = (a.get("asset") or "").strip().lower()
                kind = a.get("kind") or "host"
                if not pattern:
                    continue
                db.execute("DELETE FROM scope WHERE program=? AND pattern=?",
                           (program, pattern))
                db.execute(
                    "INSERT INTO scope_events(ts,program,action,asset,kind,detail) "
                    "VALUES(?,?,?,?,?,?)",
                    (now, program, "removed", pattern, kind, version))
                if kind == "wildcard" or pattern.startswith("*."):
                    rm_roots.append(pattern)
                elif kind == "url":
                    rm_hosts.append(target_host("url", pattern))
                else:
                    rm_hosts.append(pattern)
            if version:
                db.execute(
                    "INSERT INTO cursors(name,value,updated_at) VALUES(?,?,?) "
                    "ON CONFLICT(name) DO UPDATE SET value=excluded.value, "
                    "updated_at=excluded.updated_at",
                    ("scope_version:" + program, version, now))
        cancelled = self.cancel_targets(program, rm_hosts, rm_roots, now=now)
        return {"added": len(add_rows), "removed": len(rm_hosts) + len(rm_roots),
                "cancelled": cancelled}

    def scope_delta(self, program, added=(), removed=(), version="",
                    enqueue=True, now=None):
        """POST /scope semantics: apply scope rows, cancel units of removed
        assets, enqueue units for added in-scope assets."""
        from .units import delta_units
        out = self.apply_scope(program, added, removed, version, now=now)
        out["enqueued"] = 0
        if enqueue:
            live = [a for a in added if a.get("in_scope", 1) not in (0, False)]
            out["enqueued"] = self.enqueue_many(
                ranked(delta_units(program, live, version), program,
                       recency=RECENCY_MAX), now=now)
        return out

    def scope_entries(self, program):
        with self.lock:
            rows = self.db.execute(
                "SELECT pattern, kind, in_scope FROM scope WHERE program=? "
                "ORDER BY pattern", (program,)).fetchall()
            ver = self.db.execute(
                "SELECT value FROM cursors WHERE name=?",
                ("scope_version:" + program,)).fetchone()
        return {"program": program, "version": ver[0] if ver else "",
                "entries": [dict(r) for r in rows]}

    # -- cursors -----------------------------------------------------------
    def get_cursor(self, name, default=None):
        with self.lock:
            r = self.db.execute("SELECT value FROM cursors WHERE name=?",
                                (name,)).fetchone()
        return r[0] if r else default

    def set_cursor(self, name, value, now=None):
        with self._tx() as db:
            db.execute(
                "INSERT INTO cursors(name,value,updated_at) VALUES(?,?,?) "
                "ON CONFLICT(name) DO UPDATE SET value=excluded.value, "
                "updated_at=excluded.updated_at",
                (name, str(value), now or _now()))

    # -- artifacts (reference store; CF uses R2) ---------------------------
    def artifact_path(self, key):
        safe = key.replace("/", "_").replace("..", "_")
        return os.path.join(self.artifact_dir, safe)

    def put_artifact(self, key, data, unit_id=None, worker=None, now=None,
                     record=True):
        os.makedirs(self.artifact_dir, exist_ok=True)
        path = self.artifact_path(key)
        tmp = path + ".part"
        with open(tmp, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
        if record:
            self.record_artifact(key, unit_id, worker, len(data), now=now)
        return key

    def record_artifact(self, key, unit_id=None, worker=None, size=0, now=None):
        with self._tx() as db:
            db.execute(
                "INSERT OR IGNORE INTO artifacts(key,unit_id,worker,size,created_at) "
                "VALUES(?,?,?,?,?)", (key, unit_id, worker, size, now or _now()))

    def get_artifact(self, key):
        path = self.artifact_path(key)
        if not os.path.exists(path):
            return None
        with open(path, "rb") as fh:
            return fh.read()

    def list_artifacts(self, after="", limit=500):
        """Artifacts ordered by key (keys start with a sortable timestamp)."""
        with self.lock:
            rows = self.db.execute(
                "SELECT key, unit_id, worker, size, created_at FROM artifacts "
                "WHERE key>? ORDER BY key LIMIT ?", (after or "", int(limit))
            ).fetchall()
        return [dict(r) for r in rows]

    # -- stats -------------------------------------------------------------
    def stats(self, now=None):
        now = now or _now()
        with self.lock:
            units = {}
            for r in self.db.execute(
                    "SELECT kind, status, count(*) n FROM units GROUP BY kind, status"):
                units.setdefault(r["kind"], {})[r["status"]] = r["n"]
            totals = {}
            for r in self.db.execute(
                    "SELECT status, count(*) n FROM units GROUP BY status"):
                totals[r["status"]] = r["n"]
            workers = [dict(r) for r in self.db.execute(
                "SELECT worker, boot_id, kinds, status, last_seen, stats, "
                "claimed, completed, failed "
                "FROM workers ORDER BY last_seen DESC LIMIT 50")]
            results = self.db.execute("SELECT count(*) FROM results").fetchone()[0]
            arts = self.db.execute("SELECT count(*) FROM artifacts").fetchone()[0]
            progs = self.db.execute(
                "SELECT count(DISTINCT program) FROM scope").fetchone()[0]
            events = self.db.execute(
                "SELECT count(*) FROM scope_events").fetchone()[0]
        return {"now": now, "units": units, "totals": totals,
                "results": results, "artifacts": arts, "workers": workers,
                "scope_programs": progs, "scope_events": events}

    # -- QueueClient-compatible surface (worker --local-db) ----------------
    def result(self, unit_id, worker, status, counts=None, artifact=None,
               error=None):
        return self.complete(unit_id, worker, status, counts, artifact, error)

    def scope_get(self, program):
        return self.scope_entries(program)

    def upload(self, key, data, unit_id=None, worker=None):
        return self.put_artifact(key, data, unit_id, worker)


class _Tx:
    """BEGIN IMMEDIATE ... COMMIT under the queue lock."""

    def __init__(self, q):
        self.q = q

    def __enter__(self):
        self.q.lock.acquire()
        self.q.db.execute("BEGIN IMMEDIATE")
        return self.q.db

    def __exit__(self, exc_type, exc, tb):
        try:
            self.q.db.execute("ROLLBACK" if exc_type else "COMMIT")
        finally:
            self.q.lock.release()
        return False


# ---------------------------------------------------------------------------
# HTTP client
# ---------------------------------------------------------------------------
class QueueError(RuntimeError):
    pass


class QueueUnavailable(QueueError):
    """The queue did not answer (network error, timeout or 5xx after
    retries), as opposed to refusing the request (4xx)."""


class QueueClient:
    """Client for serve.py and the Cloudflare Worker (same API)."""

    def __init__(self, base_url, token, timeout=30, retries=3, ssl_context=None):
        self.base = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.retries = retries
        self.ssl_context = ssl_context     # kratos: its own CA (see ssl_context())

    def _req(self, method, path, payload=None, headers=None, raw=None,
             auth=True, want_json=True):
        url = path if path.startswith("http") else self.base + path
        data = raw
        hdrs = dict(headers or {})
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        if auth and self.token and url.startswith(self.base):
            hdrs["Authorization"] = "Bearer " + self.token
        hdrs.setdefault("User-Agent", "massrecon-worker")
        last = None
        for attempt in range(self.retries):
            req = urllib.request.Request(url, data=data, method=method,
                                         headers=hdrs)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout,
                                            context=self.ssl_context) as resp:
                    body = resp.read()
                    ctype = resp.headers.get("Content-Type", "")
                    if "json" in ctype:
                        return json.loads(body or b"{}")
                    if want_json:
                        raise QueueError(
                            f"{method} {path}: not a massrecon queue "
                            f"(Content-Type {ctype or 'none'})")
                    return body
            except urllib.error.HTTPError as exc:
                body = exc.read()[:500]
                if exc.code < 500:
                    raise QueueError(f"{method} {path}: HTTP {exc.code} {body!r}")
                # keep the server's reason (e.g. D1's daily-quota error): it
                # is what the coordinator log and the dashboard show
                last = f"HTTP {exc.code} {body.decode('utf-8', 'replace')[:300]}"
            except (urllib.error.URLError, OSError, TimeoutError) as exc:
                last = exc
            if attempt + 1 < self.retries:
                time.sleep(1 + attempt * 2)
        raise QueueUnavailable(f"{method} {path}: {last}")

    def claim(self, worker, kinds, max_units=1, lease_sec=900, boot_id=None):
        out = self._req("POST", "/claim", {"worker": worker, "kinds": list(kinds),
                                           "max": max_units, "lease_sec": lease_sec,
                                           "boot_id": boot_id})
        return [Unit.from_dict(u) for u in out.get("units", [])]

    def register(self, worker, boot_id, kinds=()):
        return self._req("POST", "/worker/register", {
            "worker": worker, "boot_id": boot_id, "kinds": list(kinds)})

    def heartbeat(self, worker, boot_id, stats=None):
        return self._req("POST", "/worker/heartbeat", {
            "worker": worker, "boot_id": boot_id, "stats": stats or {}})

    def offline(self, worker, boot_id, unit_ids=None):
        body = {"worker": worker, "boot_id": boot_id}
        if unit_ids is not None:       # lets the Worker release by key, no scan
            body["unit_ids"] = [str(u) for u in unit_ids]
        return self._req("POST", "/worker/offline", body)

    def result(self, unit_id, worker, status, counts=None, artifact=None,
               error=None):
        return self._req("POST", "/result", {
            "unit_id": unit_id, "worker": worker, "status": status,
            "counts": counts or {}, "artifact": artifact, "error": error})

    def renew(self, unit_id, worker, lease_sec=900, boot_id=None):
        out = self._req("POST", "/renew", {"unit_id": unit_id, "worker": worker,
                                           "lease_sec": lease_sec,
                                           "boot_id": boot_id})
        return bool(out.get("ok"))

    def stats(self):
        return self._req("GET", "/stats")

    def scope_get(self, program):
        return self._req("GET", "/scope?program=" + urllib.parse.quote(program))

    def scope_post(self, secret, program, added=(), removed=(), version="",
                   enqueue=True):
        body = json.dumps({"program": program, "added": list(added),
                           "removed": list(removed), "version": version,
                           "enqueue": bool(enqueue)}).encode("utf-8")
        ts = _now()
        return self._req("POST", "/scope", raw=body, headers={
            "Content-Type": "application/json",
            "X-Timestamp": str(ts), "X-Signature": sign(secret, ts, body)})

    ENQUEUE_MAX_UNITS = 200
    ENQUEUE_MAX_BYTES = 2 * 1024 * 1024    # Worker rejects bodies > 8 MB

    def enqueue(self, units):
        """POST in batches of <= 200 units and <= 2 MB (lead units carry up
        to 5000 URLs, ~800 KB each)."""
        out = {"inserted": 0}
        batch, size = [], 0
        for u in units:
            d = u.to_dict() if isinstance(u, Unit) else u
            n = len(json.dumps(d)) + 2
            if batch and (len(batch) >= self.ENQUEUE_MAX_UNITS
                          or size + n > self.ENQUEUE_MAX_BYTES):
                r = self._req("POST", "/enqueue", {"units": batch})
                out["inserted"] += int(r.get("inserted", 0))
                batch, size = [], 0
            batch.append(d)
            size += n
        if batch:
            r = self._req("POST", "/enqueue", {"units": batch})
            out["inserted"] += int(r.get("inserted", 0))
        return out

    def upload(self, key, data, unit_id=None, worker=None):
        """Presigned PUT: ask the queue for a URL, PUT the bytes there."""
        grant = self._req("POST", "/upload", {"key": key, "unit_id": unit_id,
                                              "worker": worker,
                                              "size": len(data)})
        self._req("PUT", grant["url"], raw=data, auth=grant.get("auth", False),
                  headers={"Content-Type": "application/gzip"}, want_json=False)
        return grant.get("key", key)

    def list_artifacts(self, after="", limit=500):
        return self._req("GET", "/artifacts?after=" + urllib.parse.quote(after or "")
                         + f"&limit={int(limit)}").get("artifacts", [])

    def download(self, item):
        url = item.get("url") or ("/artifact/" + urllib.parse.quote(item["key"]))
        return self._req("GET", url, auth=not url.startswith("http"),
                         want_json=False)


def ssl_context(ca=None):
    """TLS context trusting the system CAs plus `ca` (PEM text, or a path to
    a PEM file): kratos serves a certificate from its own Caddy CA."""
    import ssl
    ctx = ssl.create_default_context()
    ca = (ca or "").strip()
    if ca:
        if "-----BEGIN" in ca:
            ctx.load_verify_locations(cadata=ca)
        else:
            ctx.load_verify_locations(cafile=os.path.expanduser(ca))
    return ctx


class FailoverQueue:
    """kratos (primary) first, the Cloudflare Worker + D1 (standby) while
    kratos does not answer. Same interface as QueueClient.

    - A unit goes back (result/renew/offline) to the queue that handed it out.
    - After a failover, kratos is tried again every RETRY_PRIMARY seconds.
    - The worker registers with whichever queue it is talking to.
    - Scope is written to both, so D1 can check claims during a failover;
      D1 gets it without enqueueing (kratos enqueues, or D1 when kratos is out).
    - Merge lists artifacts on kratos only: what D1 finished during a
      failover reaches kratos through its drain (kratos/server.mjs).
    - Recon dashboard data (PUT /recon/...) lives in R2, behind the Worker.
    """

    RETRY_PRIMARY = 300

    def __init__(self, primary, standby, log=None):
        self.primary, self.standby = primary, standby
        self.base = primary.base           # merge cursor key
        self.token = primary.token
        self.log = log or (lambda msg: None)
        self._down_until = 0.0
        self._origin = {}                  # unit id -> client that leased it
        self._reg = None                   # (worker, boot_id, kinds)
        self._registered = set()
        self._lock = threading.Lock()
        self._deferred = []                # results kratos could not take yet

    @property
    def active(self):
        return self.standby if time.time() < self._down_until else self.primary

    def _ensure_registered(self, c):
        if self._reg and id(c) not in self._registered:
            c.register(*self._reg)
            self._registered.add(id(c))

    DEFER_MAX = 5000

    def _flush(self):
        """Re-send results that failed while kratos was down. The queue's
        result is idempotent (the first one deletes the unit), so a unit that
        was requeued meanwhile is retired instead of run again."""
        with self._lock:
            todo, self._deferred = self._deferred, []
        for i, (args, kw) in enumerate(todo):
            try:
                self.primary.result(*args, **kw)
            except QueueUnavailable:
                with self._lock:
                    self._deferred = todo[i:] + self._deferred
                return
            except QueueError as exc:
                self.log(f"queue: deferred result {args[0]} refused: {exc}")

    def _call(self, name, *a, **kw):
        c = self.active
        if c is self.primary:
            try:
                self._ensure_registered(c)
                out = c, getattr(c, name)(*a, **kw)
                if self._deferred:
                    self._flush()
                return out
            except QueueUnavailable as exc:
                with self._lock:
                    if time.time() >= self._down_until:
                        self.log(f"queue: kratos unreachable ({exc}); using the "
                                 f"standby for {self.RETRY_PRIMARY}s")
                    self._down_until = time.time() + self.RETRY_PRIMARY
        c = self.standby
        self._ensure_registered(c)
        return c, getattr(c, name)(*a, **kw)

    # --- worker -------------------------------------------------------------
    def register(self, worker, boot_id, kinds=()):
        self._reg = None
        self._registered.clear()
        c, out = self._call("register", worker, boot_id, kinds)
        self._reg = (worker, boot_id, tuple(kinds))
        self._registered.add(id(c))
        return out

    def heartbeat(self, worker, boot_id, stats=None):
        return self._call("heartbeat", worker, boot_id, stats)[1]

    def claim(self, worker, kinds, max_units=1, lease_sec=900, boot_id=None):
        c, units = self._call("claim", worker, kinds, max_units, lease_sec, boot_id)
        for u in units:
            self._origin[u.id] = c
        return units

    def _owner(self, unit_id):
        return self._origin.get(unit_id) or self.active

    def result(self, unit_id, worker, status, counts=None, artifact=None, error=None):
        c = self._owner(unit_id)
        kw = dict(counts=counts, artifact=artifact, error=error)
        try:
            out = c.result(unit_id, worker, status, **kw)
        except QueueUnavailable:
            if c is not self.primary:
                raise
            with self._lock:               # kratos down: re-sent when it is back
                if len(self._deferred) < self.DEFER_MAX:
                    self._deferred.append(((unit_id, worker, status), kw))
            self._down_until = time.time() + self.RETRY_PRIMARY
            out = {"ok": True, "deferred": True}
        self._origin.pop(unit_id, None)
        return out

    def renew(self, unit_id, worker, lease_sec=900, boot_id=None):
        return self._owner(unit_id).renew(unit_id, worker, lease_sec, boot_id)

    def offline(self, worker, boot_id, unit_ids=None):
        # both when this process never registered (worker-ctl offline after a
        # run): the worker may have leases on either
        clients = [c for c in (self.primary, self.standby) if id(c) in self._registered]
        clients = clients or [self.primary, self.standby]
        out, errors = {"ok": True, "released": 0}, []
        for c in clients:
            ids = None if unit_ids is None else [
                str(u) for u in unit_ids if self._origin.get(str(u), self.primary) is c]
            try:
                r = c.offline(worker, boot_id, ids)
                out["released"] += int((r or {}).get("released", 0))
            except QueueError as exc:
                errors.append(exc)
                self.log(f"queue: offline on {c.base}: {exc}")
        if len(errors) == len(clients):
            raise errors[-1]
        return out

    def upload(self, key, data, unit_id=None, worker=None):
        c = self._origin.get(unit_id) if unit_id else None
        if c is not None:
            return c.upload(key, data, unit_id=unit_id, worker=worker)
        return self._call("upload", key, data, unit_id=unit_id, worker=worker)[1]

    # --- coordinator ----------------------------------------------------------
    def stats(self):
        return self._call("stats")[1]

    def scope_get(self, program):
        return self._call("scope_get", program)[1]

    def enqueue(self, units):
        return self._call("enqueue", units)[1]

    def scope_post(self, secret, program, added=(), removed=(), version="",
                   enqueue=True):
        c, out = self._call("scope_post", secret, program, added, removed, version,
                            enqueue)
        if c is self.primary:
            try:                       # D1 keeps scope current for failovers
                self.standby.scope_post(secret, program, added, removed, version,
                                        enqueue=False)
            except QueueError as exc:
                self.log(f"queue: scope copy to the standby failed: {exc}")
        return out

    def list_artifacts(self, after="", limit=500):
        return self.primary.list_artifacts(after=after, limit=limit)

    def download(self, item):
        return self.primary.download(item)

    def _req(self, method, path, *a, **kw):
        c = self.standby if path.startswith("/recon/") else self.primary
        return c._req(method, path, *a, **kw)


def gz(data):
    return gzip.compress(data, mtime=0)
