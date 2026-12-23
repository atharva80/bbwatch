"""SQLite store for the massrecon continuous recon pipeline.

Schema v2 (compact):
* URLs keyed by 128-bit blake2b hash, WITHOUT ROWID, no duplicated
  path/query/timestamp columns.
* Parameters are not stored per-URL; they are derived from `urls` on export,
  with a tiny `param_names` rollup for fast name listings.
* Only bare artifact paths are stored; URL paths are derived on export.
* Text-key tables are WITHOUT ROWID, timestamps that no query used are gone.

One database, WAL, batched writes. Pending work is derived from timestamps
so every stage is resume-safe.
"""
import hashlib
import contextlib
import json
import os
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from .parsers import clean_url

HOME = os.environ.get("MASRECON_HOME") or os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)
DB_PATH = os.environ.get("MASRECON_DB") or os.path.join(HOME, "massrecon.db")
SCHEMA_VERSION = 2

UTC = timezone.utc


def now_iso():
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_ago(seconds=0, days=0, hours=0):
    return (
        datetime.now(UTC) - timedelta(seconds=seconds, days=days, hours=hours)
    ).strftime("%Y-%m-%dT%H:%M:%SZ")


def url_key(url):
    return hashlib.blake2b((url or "").encode("utf-8", "replace"),
                           digest_size=16).digest()


SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA busy_timeout=180000;
PRAGMA temp_store=FILE;
PRAGMA mmap_size=268435456;
PRAGMA cache_size=-131072;

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS program_runs (
    program_id TEXT PRIMARY KEY,
    last_run TEXT,
    status TEXT,
    counts TEXT
);

CREATE TABLE IF NOT EXISTS sources (
    name TEXT PRIMARY KEY,
    kind TEXT,
    path TEXT,
    imported_at TEXT,
    counts TEXT
);

CREATE TABLE IF NOT EXISTS programs (
    id TEXT PRIMARY KEY,
    platform TEXT,
    name TEXT,
    url TEXT,
    status TEXT,
    bounty INTEGER DEFAULT 0,
    min_reward REAL,
    max_reward REAL,
    first_seen TEXT,
    updated_at TEXT
);

CREATE TABLE IF NOT EXISTS assets (
    platform TEXT NOT NULL DEFAULT '',
    program_id TEXT NOT NULL DEFAULT '',
    program TEXT,
    asset TEXT NOT NULL,
    kind TEXT,
    host TEXT,
    url TEXT,
    in_scope INTEGER DEFAULT 1,
    bounty INTEGER DEFAULT 0,
    source TEXT,
    first_seen TEXT,
    last_seen TEXT,
    PRIMARY KEY (platform, program_id, asset)
);
CREATE INDEX IF NOT EXISTS idx_assets_scope ON assets(in_scope, host);

CREATE TABLE IF NOT EXISTS roots (
    root TEXT PRIMARY KEY,
    sources TEXT,
    in_scope INTEGER DEFAULT 0,
    first_seen TEXT,
    last_seen TEXT,
    last_passive TEXT
);

CREATE TABLE IF NOT EXISTS wildcards (
    pattern TEXT PRIMARY KEY,
    root TEXT,
    sources TEXT,
    in_scope INTEGER DEFAULT 0,
    first_seen TEXT,
    last_seen TEXT,
    last_enum TEXT,
    enum_count INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_wildcards_enum ON wildcards(in_scope, last_enum);

CREATE TABLE IF NOT EXISTS subdomains (
    host TEXT PRIMARY KEY,
    scoped INTEGER,
    resolved INTEGER,
    ip TEXT,
    last_dns TEXT
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_subdomains_scoped
    ON subdomains(last_dns) WHERE scoped=1;

CREATE TABLE IF NOT EXISTS hosts (
    host TEXT PRIMARY KEY,
    scheme TEXT,
    url TEXT,
    status INTEGER,
    final_url TEXT,
    title TEXT,
    server TEXT,
    tech TEXT,
    waf TEXT,
    content_type TEXT,
    length INTEGER,
    ip TEXT,
    cname TEXT,
    source TEXT,
    last_probe TEXT,
    probe_count INTEGER DEFAULT 0,
    last_crawl TEXT
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_hosts_probe ON hosts(last_probe);
CREATE INDEX IF NOT EXISTS idx_hosts_crawl ON hosts(last_crawl);
CREATE INDEX IF NOT EXISTS idx_hosts_status ON hosts(status);

CREATE TABLE IF NOT EXISTS urls (
    h BLOB PRIMARY KEY,
    url TEXT NOT NULL,
    host TEXT NOT NULL,
    source TEXT,
    status INTEGER,
    content_type TEXT,
    length INTEGER,
    title TEXT
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_urls_host ON urls(host);

CREATE TABLE IF NOT EXISTS param_names (
    name TEXT PRIMARY KEY,
    last_seen TEXT
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS params (
    name TEXT NOT NULL,
    h BLOB NOT NULL,
    PRIMARY KEY (name, h)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS cnames (
    host TEXT NOT NULL,
    cname TEXT NOT NULL,
    source TEXT,
    first_seen TEXT,
    last_seen TEXT,
    PRIMARY KEY (host, cname)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS dns (
    host TEXT NOT NULL,
    ip TEXT NOT NULL,
    source TEXT,
    first_seen TEXT,
    last_seen TEXT,
    PRIMARY KEY (host, ip)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS paths (
    path TEXT PRIMARY KEY,
    source TEXT
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS ips (
    ip TEXT PRIMARY KEY,
    sources TEXT,
    first_seen TEXT,
    last_seen TEXT
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    stage TEXT NOT NULL,
    started REAL,
    finished REAL,
    counts TEXT
);

-- distributed mode ---------------------------------------------------------
-- leads: offline classification (kind=lead), exposure checks (kind=check)
-- and safe validation results (kind=validate). k = param name or path.
CREATE TABLE IF NOT EXISTS leads (
    program TEXT NOT NULL,
    type TEXT NOT NULL,
    host TEXT NOT NULL,
    k TEXT NOT NULL,
    url TEXT,
    severity TEXT,
    source TEXT,
    status INTEGER,
    validated INTEGER DEFAULT 0,
    evidence TEXT,
    first_seen TEXT,
    last_checked TEXT,
    PRIMARY KEY (program, type, host, k)
) WITHOUT ROWID;

-- one row per merged artifact: makes `massrecon merge` re-runs a no-op
CREATE TABLE IF NOT EXISTS merged_artifacts (
    key TEXT PRIMARY KEY,
    unit_id TEXT,
    merged_at TEXT,
    counts TEXT
) WITHOUT ROWID;

-- targets handed to the queue, so the feeder does not enqueue them twice
CREATE TABLE IF NOT EXISTS dispatch (
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    ts TEXT NOT NULL,
    PRIMARY KEY (kind, target)
) WITHOUT ROWID;
"""


class Store:
    def __init__(self, path=DB_PATH):
        self.path = path
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self.db = sqlite3.connect(path, timeout=120, uri=True)
        self.db.row_factory = sqlite3.Row
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT)"
        )
        version = self.get_meta("schema")
        if version is not None and int(version) < SCHEMA_VERSION:
            raise RuntimeError(
                f"database schema v{version} needs migration: "
                f"run 'massrecon compact --out <new.db>'"
            )
        self.db.executescript(SCHEMA)
        cols = {r[1] for r in self.q("PRAGMA table_info(programs)")}
        if "status" not in cols:
            self.db.execute("ALTER TABLE programs ADD COLUMN status TEXT")
        if "first_seen" not in cols:
            self.db.execute("ALTER TABLE programs ADD COLUMN first_seen TEXT")
        if "active_at" not in cols:
            # last program activity per bbwatch (platform update, scope change,
            # listing): drives recon priority. Several services open the DB at
            # once: another may have added it first.
            try:
                self.db.execute("ALTER TABLE programs ADD COLUMN active_at TEXT")
            except sqlite3.OperationalError as exc:
                if "duplicate column" not in str(exc):
                    raise
        acols = {r[1] for r in self.q("PRAGMA table_info(assets)")}
        if "out_of_scope" not in acols:
            # removed from the program (scope delta) or listed as an
            # exclusion: deny-wins over any in_scope match
            self.db.execute(
                "ALTER TABLE assets ADD COLUMN out_of_scope INTEGER DEFAULT 0")
        if version is None:
            self.set_meta("schema", SCHEMA_VERSION)
        self.db.commit()

    def close(self):
        try:
            self.db.commit()
            self.db.close()
        except Exception:
            pass

    # -- low level ---------------------------------------------------------
    def q(self, sql, args=()):
        return self.db.execute(sql, args)

    def x(self, sql, rows):
        if rows:
            self.db.executemany(sql, rows)

    def commit(self):
        self.db.commit()
        self._last_commit = time.monotonic()

    def tick(self, every=1.0):
        """Commit if the open write transaction is older than `every` s. Long
        imports call this per row, so they never hold the DB's single write
        lock for minutes and block the feed/merge processes."""
        last = getattr(self, "_last_commit", None)
        now = time.monotonic()
        if last is None:
            self._last_commit = now
        elif now - last >= every and self.db.in_transaction:
            self.commit()

    def get_meta(self, key, default=None):
        row = self.q("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row[0] if row else default

    def set_meta(self, key, value):
        self.q(
            "INSERT INTO meta(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, str(value)),
        )

    def counts(self):
        tables = [
            "programs", "assets", "roots", "wildcards", "subdomains", "hosts",
            "urls", "params", "param_names", "cnames", "dns", "paths", "ips",
            "runs",
        ]
        out = {}
        for t in tables:
            try:
                out[t] = self.q(f"SELECT count(*) FROM {t}").fetchone()[0]
            except sqlite3.Error:
                out[t] = -1
        out["scoped_subdomains"] = self.q(
            "SELECT count(*) FROM subdomains WHERE scoped=1"
        ).fetchone()[0]
        return out

    def subdomain_count(self):
        return self.q("SELECT count(*) FROM subdomains").fetchone()[0]

    # -- provenance --------------------------------------------------------
    def add_source(self, name, kind, path, counts):
        self.q(
            "INSERT INTO sources(name,kind,path,imported_at,counts) VALUES(?,?,?,?,?) "
            "ON CONFLICT(name) DO UPDATE SET imported_at=excluded.imported_at, "
            "counts=excluded.counts, kind=excluded.kind, path=excluded.path",
            (name, kind, path, now_iso(), json.dumps(counts, sort_keys=True)),
        )

    @contextlib.contextmanager
    def run(self, stage):
        started = time.time()
        cur = self.q("INSERT INTO runs(stage,started) VALUES(?,?)", (stage, started))
        rid = cur.lastrowid
        counts = {}
        try:
            yield counts
        finally:
            self.q(
                "UPDATE runs SET finished=?, counts=? WHERE id=?",
                (time.time(), json.dumps(counts, sort_keys=True), rid),
            )
            self.commit()

    # -- scope -------------------------------------------------------------
    def add_root(self, root, source, in_scope=0):
        if not root:
            return
        self.q(
            "INSERT INTO roots(root,sources,in_scope,first_seen,last_seen) "
            "VALUES(?,?,?,?,?) ON CONFLICT(root) DO UPDATE SET "
            "last_seen=excluded.last_seen, "
            "in_scope=MAX(roots.in_scope, excluded.in_scope), "
            "sources=CASE WHEN instr(','||roots.sources||',', ','||excluded.sources||',')=0 "
            "AND length(roots.sources)<300 THEN roots.sources||','||excluded.sources "
            "ELSE roots.sources END",
            (root, source, 1 if in_scope else 0, now_iso(), now_iso()),
        )

    def add_wildcard(self, pattern, root, source, in_scope=0):
        if not pattern or not root:
            return
        self.q(
            "INSERT INTO wildcards(pattern,root,sources,in_scope,first_seen,last_seen) "
            "VALUES(?,?,?,?,?,?) ON CONFLICT(pattern) DO UPDATE SET "
            "last_seen=excluded.last_seen, "
            "in_scope=MAX(wildcards.in_scope, excluded.in_scope), "
            "root=COALESCE(wildcards.root, excluded.root), "
            "sources=CASE WHEN instr(','||wildcards.sources||',', ','||excluded.sources||',')=0 "
            "AND length(wildcards.sources)<300 THEN wildcards.sources||','||excluded.sources "
            "ELSE wildcards.sources END",
            (pattern, root, source, 1 if in_scope else 0, now_iso(), now_iso()),
        )

    def add_asset(self, platform, program_id, program, asset, kind, host, url,
                  in_scope, bounty, source):
        if not asset:
            return
        self.q(
            "INSERT INTO assets(platform,program_id,program,asset,kind,host,url,"
            "in_scope,bounty,source,first_seen,last_seen) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(platform,program_id,asset) DO UPDATE SET "
            "last_seen=excluded.last_seen, in_scope=MAX(assets.in_scope, excluded.in_scope), "
            "host=COALESCE(assets.host, excluded.host), url=COALESCE(assets.url, excluded.url)",
            (platform or "", program_id or "", program, asset, kind, host, url,
             1 if in_scope else 0, 1 if bounty else 0, source, now_iso(), now_iso()),
        )

    # -- bulk imports ------------------------------------------------------
    def upsert_subdomains(self, rows):
        """rows: (host, scoped, resolved, ip)"""
        self.x(
            "INSERT INTO subdomains(host,scoped,resolved,ip) VALUES(?,?,?,?) "
            "ON CONFLICT(host) DO UPDATE SET "
            "scoped=COALESCE(excluded.scoped, subdomains.scoped), "
            "resolved=COALESCE(excluded.resolved, subdomains.resolved), "
            "ip=COALESCE(excluded.ip, subdomains.ip)",
            rows,
        )

    def add_param_names(self, names):
        ts = now_iso()
        self.x(
            "INSERT INTO param_names(name,last_seen) VALUES(?,?) "
            "ON CONFLICT(name) DO UPDATE SET last_seen=excluded.last_seen",
            [(n, ts) for n in names if n],
        )

    def add_urls(self, rows):
        """rows: (url, host, source, status, content_type, length, title)"""
        data = []
        names = set()
        pairs = set()
        for url, host, source, status, ctype, length, title in rows:
            url = clean_url(url)
            h = url_key(url)
            data.append((h, url, host, source, status, ctype, length, title))
            if url and "?" in url:
                try:
                    query = urlsplit(url).query
                except ValueError:
                    query = ""
                seen = set()
                for part in query.split("&"):
                    name = part.split("=", 1)[0]
                    if name and name not in seen:
                        seen.add(name)
                        names.add(name)
                        pairs.add((name, h))
        self.x(
            "INSERT INTO urls(h,url,host,source,status,content_type,length,title) "
            "VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(h) DO UPDATE SET "
            "status=COALESCE(excluded.status, urls.status), "
            "content_type=COALESCE(excluded.content_type, urls.content_type), "
            "length=COALESCE(excluded.length, urls.length), "
            "title=COALESCE(excluded.title, urls.title), "
            "source=COALESCE(urls.source, excluded.source)",
            data,
        )
        if pairs:
            self.x(
                "INSERT OR IGNORE INTO params(name,h) VALUES(?,?)",
                pairs,
            )
        if names:
            self.add_param_names(names)

    def rebuild_params(self):
        """Backfill the compact params table from URLs. Idempotent."""
        cur = self.q("SELECT url FROM urls")
        total = 0
        while True:
            rows = cur.fetchmany(20000)
            if not rows:
                break
            pairs = set()
            for (url,) in rows:
                if not url or "?" not in url:
                    continue
                h = url_key(url)
                try:
                    query = urlsplit(url).query
                except ValueError:
                    continue
                seen = set()
                for part in query.split("&"):
                    name = part.split("=", 1)[0]
                    if name and name not in seen:
                        seen.add(name)
                        pairs.add((name, h))
            if pairs:
                before = self.db.total_changes
                self.x("INSERT OR IGNORE INTO params(name,h) VALUES(?,?)", pairs)
                total += self.db.total_changes - before
            self.commit()
        self.commit()
        return total

    def add_cnames(self, rows):
        """rows: (host, cname, source, first_seen, last_seen)"""
        self.x(
            "INSERT OR IGNORE INTO cnames(host,cname,source,first_seen,last_seen) "
            "VALUES(?,?,?,?,?)",
            rows,
        )

    def add_dns(self, rows):
        """rows: (host, ip, source, first_seen, last_seen)"""
        self.x(
            "INSERT OR IGNORE INTO dns(host,ip,source,first_seen,last_seen) "
            "VALUES(?,?,?,?,?)",
            rows,
        )

    def add_paths(self, paths, source):
        self.x(
            "INSERT OR IGNORE INTO paths(path,source) VALUES(?,?)",
            [(p, source) for p in paths],
        )

    def add_ips(self, ips, source):
        ts = now_iso()
        self.x(
            "INSERT INTO ips(ip,sources,first_seen,last_seen) VALUES(?,?,?,?) "
            "ON CONFLICT(ip) DO UPDATE SET last_seen=excluded.last_seen, "
            "sources=CASE WHEN instr(','||ips.sources||',', ','||excluded.sources||',')=0 "
            "AND length(ips.sources)<300 THEN ips.sources||','||excluded.sources "
            "ELSE ips.sources END",
            [(ip, source, ts, ts) for ip in ips],
        )

    # -- probe results -----------------------------------------------------
    def probe_host(self, row):
        ts = now_iso()
        self.q(
            "INSERT INTO hosts(host,scheme,url,status,final_url,title,server,tech,"
            "waf,content_type,length,ip,cname,source,last_probe,probe_count) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1) "
            "ON CONFLICT(host) DO UPDATE SET "
            "url=COALESCE(excluded.url, hosts.url), status=excluded.status, "
            "final_url=COALESCE(excluded.final_url, hosts.final_url), "
            "title=COALESCE(excluded.title, hosts.title), "
            "server=COALESCE(excluded.server, hosts.server), "
            "tech=COALESCE(excluded.tech, hosts.tech), "
            "content_type=COALESCE(excluded.content_type, hosts.content_type), "
            "length=COALESCE(excluded.length, hosts.length), "
            "ip=COALESCE(excluded.ip, hosts.ip), cname=COALESCE(excluded.cname, hosts.cname), "
            "scheme=COALESCE(excluded.scheme, hosts.scheme), "
            "last_probe=excluded.last_probe, "
            "probe_count=hosts.probe_count+1",
            (
                row.get("host"), row.get("scheme"), row.get("url"),
                row.get("status"), row.get("final_url"), row.get("title"),
                row.get("server"), row.get("tech"), row.get("waf"),
                row.get("content_type"), row.get("length"), row.get("ip"),
                row.get("cname"), row.get("source", "probe"),
                row.get("last_probe") or ts,
            ),
        )

    def mark_dead(self, hosts, ts=None):
        ts = ts or now_iso()
        self.x(
            "INSERT INTO hosts(host,source,last_probe,probe_count,status) "
            "VALUES(?, 'probe', ?, 1, 0) "
            "ON CONFLICT(host) DO UPDATE SET last_probe=excluded.last_probe, "
            "probe_count=hosts.probe_count+1",
            [(h, ts) for h in hosts],
        )

    # -- job selection -----------------------------------------------------
    def due_wildcards(self, cutoff, limit):
        return self.q(
            "SELECT pattern, root FROM wildcards WHERE in_scope=1 AND root IS NOT NULL "
            "AND (last_enum IS NULL OR last_enum < ?) "
            "ORDER BY last_enum, pattern LIMIT ?",
            (cutoff, limit),
        ).fetchall()

    def due_dns(self, cutoff, limit):
        return self.q(
            "SELECT host FROM subdomains WHERE scoped=1 AND "
            "(last_dns IS NULL OR last_dns < ?) "
            "ORDER BY last_dns, host LIMIT ?",
            (cutoff, limit),
        ).fetchall()

    def due_probe(self, cutoff, limit):
        return self.q(
            "SELECT s.host FROM subdomains s LEFT JOIN hosts h ON h.host=s.host "
            "WHERE s.scoped=1 AND (s.resolved IS NULL OR s.resolved=1) "
            "AND (h.last_probe IS NULL OR h.last_probe < ?) "
            "ORDER BY h.last_probe, s.host LIMIT ?",
            (cutoff, limit),
        ).fetchall()

    def due_crawl(self, cutoff, limit):
        return self.q(
            "SELECT h.url FROM hosts h JOIN subdomains s ON s.host=h.host "
            "WHERE s.scoped=1 AND h.status IN (200,201,202,203,204,301,302,303,307,308,401,403) "
            "AND h.url IS NOT NULL AND (h.last_crawl IS NULL OR h.last_crawl < ?) "
            "ORDER BY h.last_crawl, h.host LIMIT ?",
            (cutoff, limit),
        ).fetchall()

    def due_passive(self, cutoff, limit):
        return self.q(
            "SELECT root FROM roots WHERE in_scope=1 "
            "AND (last_passive IS NULL OR last_passive < ?) "
            "ORDER BY last_passive, root LIMIT ?",
            (cutoff, limit),
        ).fetchall()

    def mark_enum(self, pattern, found, ts=None):
        self.q(
            "UPDATE wildcards SET last_enum=?, enum_count=enum_count+? WHERE pattern=?",
            (ts or now_iso(), int(found), pattern),
        )

    def mark_dns(self, hosts, resolved=None, ts=None):
        ts = ts or now_iso()
        self.x(
            "UPDATE subdomains SET last_dns=?, resolved=COALESCE(?, resolved) WHERE host=?",
            [(ts, resolved, h) for h in hosts],
        )

    def mark_crawl(self, urls, ts=None):
        ts = ts or now_iso()
        self.x("UPDATE hosts SET last_crawl=? WHERE url=?", [(ts, u) for u in urls])

    def mark_passive(self, root, ts=None):
        self.q("UPDATE roots SET last_passive=? WHERE root=?", (ts or now_iso(), root))

    def mark_resolved(self, host, ip, ts=None):
        """An HTTP answer proves the name resolves (probe side effect)."""
        self.q(
            "UPDATE subdomains SET resolved=1, ip=COALESCE(ip,?), last_dns=? "
            "WHERE host=?",
            (ip, ts or now_iso(), host),
        )

    def mark_dns_result(self, host, ips, cnames, source="dnsx", ts=None):
        ts = ts or now_iso()
        self.q(
            "UPDATE subdomains SET last_dns=?, resolved=?, ip=COALESCE(?, ip) WHERE host=?",
            (ts, 1 if ips else 0, ips[0] if ips else None, host),
        )
        self.add_dns([(host, ip, source, ts, ts) for ip in ips])
        self.add_cnames([(host, c, source, ts, ts) for c in cnames])

    # -- leads / checks / validation ---------------------------------------
    def add_leads(self, rows, ts=None):
        """rows: dicts with program,type,host,k,url,severity,source,status,
        and optionally validated/evidence (validation results)."""
        ts = ts or now_iso()
        self.x(
            "INSERT INTO leads(program,type,host,k,url,severity,source,status,"
            "validated,evidence,first_seen,last_checked) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(program,type,host,k) DO UPDATE SET "
            "url=COALESCE(leads.url, excluded.url), "
            "status=COALESCE(excluded.status, leads.status), "
            "validated=MAX(leads.validated, excluded.validated), "
            "evidence=COALESCE(excluded.evidence, leads.evidence), "
            "last_checked=excluded.last_checked",
            [(r["program"], r["type"], r["host"], r.get("k") or "",
              r.get("url"), r.get("severity"), r.get("source"),
              r.get("status"), int(r.get("validated") or 0),
              r.get("evidence"), ts, ts) for r in rows],
        )

    def iter_export(self, sql, args=()):
        cur = self.q(sql, args)
        while True:
            rows = cur.fetchmany(5000)
            if not rows:
                break
            yield from rows
