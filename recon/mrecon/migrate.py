"""Rebuild a massrecon database into the compact v2 schema.

v1 -> v2 removes duplicated parameter rows, redundant URL path/query
columns, timestamp columns no query used, and text primary-key indexes;
URLs are keyed by a 128-bit blake2b hash and tables are WITHOUT ROWID.
"""
import os
import sqlite3
import time

from . import db as dbmod
from urllib.parse import urlsplit

from . import parsers




def _backfill_params(conn, batch=20000):
    """Build compact (name, url_hash) pairs from the URLs table."""
    cur = conn.execute("SELECT url FROM urls")
    total = 0
    while True:
        rows = cur.fetchmany(batch)
        if not rows:
            break
        pairs = set()
        for (url,) in rows:
            if not url or "?" not in url:
                continue
            h = dbmod.url_key(url)
            try:
                query = urlsplit(url).query
            except ValueError:
                continue
            for part in query.split("&"):
                name = part.split("=", 1)[0]
                if name:
                    pairs.add((name, h))
        if pairs:
            before = conn.total_changes
            conn.executemany(
                "INSERT OR IGNORE INTO params(name,h) VALUES(?,?)", pairs
            )
            total += conn.total_changes - before
    conn.commit()
    return total


def _version(conn, schema="main"):
    try:
        row = conn.execute(
            f"SELECT value FROM {schema}.meta WHERE key='schema'"
        ).fetchone()
    except sqlite3.Error:
        return None
    return int(row[0]) if row else None


def _insert_urls(conn, src_sql, batch=20000):
    cur = conn.execute(src_sql)
    total = 0
    while True:
        rows = cur.fetchmany(batch)
        if not rows:
            break
        data = []
        for url, host, source, status, ctype, length, title in rows:
            url = parsers.clean_url(url)
            if not url:
                continue
            data.append((
                dbmod.url_key(url), url, host, source, status, ctype, length, title
            ))
        conn.executemany(
            "INSERT OR IGNORE INTO urls(h,url,host,source,status,content_type,"
            "length,title) VALUES(?,?,?,?,?,?,?,?)",
            data,
        )
        total += len(data)
    return total


def compact(src, dst, force=False):
    src = os.path.abspath(os.path.expanduser(src))
    dst = os.path.abspath(os.path.expanduser(dst))
    if src == dst:
        raise SystemExit("source and destination are the same file")
    if not os.path.exists(src):
        raise SystemExit(f"source database not found: {src}")
    if os.path.exists(dst):
        if not force:
            raise SystemExit(f"destination exists: {dst} (use --force)")
        os.unlink(dst)
    parent = os.path.dirname(dst)
    if parent:
        os.makedirs(parent, exist_ok=True)
    started = time.time()
    src_size = os.path.getsize(src)

    ro = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
    version = _version(ro, "main")
    if version is not None and version >= dbmod.SCHEMA_VERSION:
        ro.execute("VACUUM INTO ?", (dst,))
        ro.close()
        conn = sqlite3.connect(dst)
        conn.executescript(dbmod.SCHEMA)
        added = 0
        if conn.execute("SELECT count(*) FROM params").fetchone()[0] == 0:
            added = _backfill_params(conn)
            conn.execute("VACUUM")
            conn.commit()
        counts = {}
        for table in ("subdomains", "hosts", "urls", "assets", "params"):
            counts[table] = conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
        counts["params_backfilled"] = added
        conn.close()
        return {
            "mode": "vacuum",
            "src": src,
            "dst": dst,
            "src_bytes": src_size,
            "dst_bytes": os.path.getsize(dst),
            "counts": counts,
            "elapsed_s": round(time.time() - started, 1),
        }

    conn = sqlite3.connect(dst, uri=True)
    conn.executescript("""
        PRAGMA journal_mode=OFF;
        PRAGMA synchronous=OFF;
        PRAGMA temp_store=MEMORY;
        PRAGMA cache_size=-262144;
        PRAGMA page_size=4096;
    """)
    conn.executescript(dbmod.SCHEMA)
    conn.executescript("""
        DROP INDEX IF EXISTS idx_assets_scope;
        DROP INDEX IF EXISTS idx_wildcards_enum;
        DROP INDEX IF EXISTS idx_subdomains_scoped;
        DROP INDEX IF EXISTS idx_hosts_probe;
        DROP INDEX IF EXISTS idx_hosts_crawl;
        DROP INDEX IF EXISTS idx_hosts_status;
        DROP INDEX IF EXISTS idx_urls_host;
    """)
    conn.execute("ATTACH DATABASE ? AS b", (f"file:{src}?mode=ro",))
    try:
        conn.execute("INSERT INTO meta SELECT * FROM b.meta")
        conn.execute(
            "INSERT INTO meta(key,value) VALUES('schema',?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (str(dbmod.SCHEMA_VERSION),),
        )
        conn.execute("INSERT OR IGNORE INTO sources SELECT * FROM b.sources")
        conn.execute("INSERT OR IGNORE INTO programs SELECT * FROM b.programs")
        conn.execute("INSERT OR IGNORE INTO assets SELECT * FROM b.assets")
        conn.execute("INSERT OR IGNORE INTO roots SELECT * FROM b.roots")
        conn.execute("INSERT OR IGNORE INTO wildcards SELECT * FROM b.wildcards")
        conn.execute("INSERT OR IGNORE INTO runs SELECT * FROM b.runs")
        conn.execute("INSERT OR IGNORE INTO cnames SELECT * FROM b.cnames")
        conn.execute("INSERT OR IGNORE INTO dns SELECT * FROM b.dns")
        conn.execute("INSERT OR IGNORE INTO ips SELECT * FROM b.ips")
        conn.execute("""
            INSERT OR IGNORE INTO subdomains(host,scoped,resolved,ip,last_dns)
            SELECT host,scoped,resolved,ip,last_dns FROM b.subdomains
        """)
        conn.execute("""
            INSERT OR IGNORE INTO hosts(host,scheme,url,status,final_url,title,
                server,tech,waf,content_type,length,ip,cname,source,last_probe,
                probe_count,last_crawl)
            SELECT host,scheme,url,status,final_url,title,server,tech,waf,
                content_type,length,ip,cname,source,last_probe,probe_count,
                last_crawl FROM b.hosts
        """)
        seen = {r[0] for r in conn.execute(
            "SELECT DISTINCT path FROM b.urls WHERE path IS NOT NULL"
        )}
        for path, source in conn.execute("SELECT path,source FROM b.paths"):
            path = parsers.norm_path(path)
            if path and path not in seen:
                conn.execute(
                    "INSERT OR IGNORE INTO paths(path,source) VALUES(?,?)",
                    (path, source),
                )
        conn.execute("""
            INSERT OR IGNORE INTO param_names(name,last_seen)
            SELECT name, MAX(last_seen) FROM b.params GROUP BY name
        """)
        conn.commit()
        nurls = _insert_urls(
            conn,
            "SELECT url,host,source,status,content_type,length,title FROM b.urls",
        )
        conn.commit()
        nparams = _backfill_params(conn)
    finally:
        try:
            conn.execute("DETACH DATABASE b")
        except sqlite3.Error:
            pass
    conn.executescript("""
        CREATE INDEX IF NOT EXISTS idx_assets_scope ON assets(in_scope, host);
        CREATE INDEX IF NOT EXISTS idx_wildcards_enum ON wildcards(in_scope, last_enum);
        CREATE INDEX IF NOT EXISTS idx_subdomains_scoped
            ON subdomains(last_dns) WHERE scoped=1;
        CREATE INDEX IF NOT EXISTS idx_hosts_probe ON hosts(last_probe);
        CREATE INDEX IF NOT EXISTS idx_hosts_crawl ON hosts(last_crawl);
        CREATE INDEX IF NOT EXISTS idx_hosts_status ON hosts(status);
        CREATE INDEX IF NOT EXISTS idx_urls_host ON urls(host);
    """)
    conn.commit()
    conn.execute("VACUUM")
    conn.execute("ANALYZE")
    conn.commit()
    counts = {}
    for table in ("assets", "subdomains", "scoped_subdomains", "hosts", "urls",
                  "params", "param_names", "paths"):
        if table == "scoped_subdomains":
            counts[table] = conn.execute(
                "SELECT count(*) FROM subdomains WHERE scoped=1"
            ).fetchone()[0]
        else:
            counts[table] = conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
    conn.close()
    ro.close()
    return {
        "mode": "rebuild",
        "src": src,
        "dst": dst,
        "src_bytes": src_size,
        "dst_bytes": os.path.getsize(dst),
        "counts": counts,
        "urls_copied": nurls,
        "params_backfilled": nparams,
        "elapsed_s": round(time.time() - started, 1),
    }
