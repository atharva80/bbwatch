"""Atom's copy of the kratos queue database.

kratos (kratos/server.mjs) records every write to the queue tables in a
change log. This replays it into state/queue-replica.db:

- kratos up, atom up: atom follows within seconds (`massrecon replica`).
- atom down: kratos carries on alone; the log keeps 3 days.
- atom back: it replays what it missed; if that was pruned, it downloads a
  full snapshot first and continues from there.

The copy is what kratos is rebuilt from if its disk is lost
(DISTRIBUTED.md, "Queue: kratos + atom + D1").
"""
import gzip
import json
import os
import sqlite3
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCHEMA = os.path.join(ROOT, "worker", "schema.sql")
TABLES = {"units": ("id",), "arts": ("key",), "workers": ("worker",),
          "cursors": ("name",), "scope": ("program", "pattern")}
PAGE = 5000


class Replica:
    def __init__(self, path, client, log=None):
        self.path = path
        self.client = client           # QueueClient for kratos
        self.log = log or (lambda m: None)
        self.db = None
        self._open()

    def _open(self):
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        self.db = sqlite3.connect(self.path, timeout=30)
        self.db.execute("PRAGMA journal_mode=WAL")
        with open(SCHEMA, encoding="utf-8") as fh:
            self.db.executescript(fh.read())
        self.db.execute("CREATE TABLE IF NOT EXISTS rmeta (name TEXT PRIMARY KEY, value TEXT)")
        self.db.commit()
        self.cols = {t: [r[1] for r in self.db.execute(f"PRAGMA table_info({t})")]
                     for t in TABLES}

    def close(self):
        if self.db is not None:
            self.db.close()
            self.db = None

    def seq(self):
        r = self.db.execute("SELECT value FROM rmeta WHERE name='seq'").fetchone()
        return int(r[0]) if r else 0

    def _set(self, name, value):
        self.db.execute("INSERT INTO rmeta(name,value) VALUES(?,?) ON CONFLICT(name) "
                        "DO UPDATE SET value=excluded.value", (name, str(value)))

    def apply(self, c):
        t = c["tbl"]
        if t not in TABLES:
            return
        pk = TABLES[t]
        key = json.loads(c["pk"])
        if c["op"] == "d":
            where = " AND ".join(f'"{k}"=?' for k in pk)
            self.db.execute(f"DELETE FROM {t} WHERE {where}", key)
            return
        row = json.loads(c["row"])
        cols = [k for k in row if k in self.cols[t]]       # never trust names
        self.db.execute(
            f"INSERT OR REPLACE INTO {t}({','.join(chr(34) + k + chr(34) for k in cols)}) "
            f"VALUES({','.join('?' * len(cols))})", [row[k] for k in cols])

    def restore_snapshot(self):
        raw = self.client._req("GET", "/snapshot", want_json=False)
        tmp = self.path + ".snap"
        with open(tmp, "wb") as fh:
            fh.write(gzip.decompress(raw))
        snap = sqlite3.connect(tmp)
        try:
            r = snap.execute("SELECT seq FROM sqlite_sequence WHERE name='changelog'").fetchone()
            seq = int(r[0]) if r else 0
            # the copy keeps the queue tables only (kratos's change-log
            # triggers would write into a table the copy does not have)
            for (trg,) in snap.execute("SELECT name FROM sqlite_master WHERE type='trigger'"
                                       ).fetchall():
                snap.execute(f'DROP TRIGGER IF EXISTS "{trg}"')
            for t in ("changelog", "kmeta", "stats"):
                snap.execute(f"DROP TABLE IF EXISTS {t}")
            snap.execute("CREATE TABLE IF NOT EXISTS rmeta (name TEXT PRIMARY KEY, value TEXT)")
            snap.execute("INSERT OR REPLACE INTO rmeta(name,value) VALUES('seq',?)", (str(seq),))
            snap.execute("INSERT OR REPLACE INTO rmeta(name,value) VALUES('snapshot_at',?)",
                         (str(int(time.time())),))
            snap.commit()
        finally:
            snap.close()
        self.close()
        for ext in ("-wal", "-shm"):
            try:
                os.remove(self.path + ext)
            except FileNotFoundError:
                pass
        os.replace(tmp, self.path)
        self._open()
        self.log(f"replica: restored a snapshot at seq {seq}")
        return seq

    def sync_once(self, max_pages=100):
        applied, restored, last = 0, False, None
        for _ in range(max_pages):
            seq = self.seq()
            r = self.client._req("GET", f"/changes?after={seq}&limit={PAGE}")
            last = int(r.get("last") or 0)
            if r.get("gap") or seq > last:      # behind the log, or kratos rebuilt
                if restored:
                    raise RuntimeError("replica: still behind after a snapshot")
                self.restore_snapshot()
                restored = True
                continue
            changes = r.get("changes") or []
            if not changes:
                break
            with self.db:
                for c in changes:
                    self.apply(c)
                self._set("seq", changes[-1]["seq"])
                self._set("synced_at", int(time.time()))
            applied += len(changes)
            if len(changes) < PAGE:
                break
        seq = self.seq()
        with self.db:
            self._set("checked_at", int(time.time()))
        return {"applied": applied, "seq": seq, "lag": max(0, (last or seq) - seq),
                "snapshot": restored}

    def status(self):
        g = dict(self.db.execute("SELECT name, value FROM rmeta").fetchall())
        n = {t: self.db.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in TABLES}
        return {"seq": int(g.get("seq", 0)), "synced_at": int(g.get("synced_at", 0) or 0),
                "checked_at": int(g.get("checked_at", 0) or 0), "rows": n,
                "bytes": sum(os.path.getsize(p) for p in (self.path, self.path + "-wal")
                             if os.path.exists(p))}


def run(path, client, interval=30, once=False, status_path=None, log=print):
    rep = Replica(path, client, log=log)
    try:
        while True:
            try:
                r = rep.sync_once()
                if r["applied"] or r["snapshot"]:
                    log(f"replica: {json.dumps(r)}")
                st = {**rep.status(), "ok": True, "error": None, "lag": r["lag"]}
            except Exception as exc:        # kratos unreachable: retry next tick
                log(f"replica: {exc}")
                st = {**rep.status(), "ok": False, "error": str(exc)[:300]}
            if status_path:
                tmp = status_path + ".tmp"
                with open(tmp, "w", encoding="utf-8") as fh:
                    json.dump({**st, "at": int(time.time())}, fh)
                os.replace(tmp, status_path)
            if once:
                return st
            time.sleep(interval)
    finally:
        rep.close()
