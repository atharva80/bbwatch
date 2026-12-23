"""Import every recon artifact available on this box into one store.

Sources
-------
* bbpipe.db from massxss (hosts, urls, params, assets, programs)
* massxss targets/ (in-scope hosts, wildcards)
* bounty-targets-data/ (scopes + domains/wildcards)
* every recon-ish text/JSONL artifact under massxss/recon and BB/
"""
import ipaddress
import json
import os
import re
import time

from . import parsers
from .db import Store, iso_ago, now_iso

# where the hunting folders live; a machine without them (the Nitro) points
# this at an empty folder, so its own unrelated ones are never read
HOME = os.environ.get("MASRECON_SRC_HOME") or os.path.expanduser("~")
BBPIPE_DB = os.environ.get("MASRECON_BBPIPE_DB", os.path.join(HOME, "massxss/bbpipe.db"))
MASSXSS = os.path.join(HOME, "massxss")
BTD = os.path.join(HOME, "bounty-targets-data", "data")

DEFAULT_ARTIFACT_ROOTS = [
    os.path.join(MASSXSS, "recon"),
    os.path.join(HOME, "BB"),
    BTD,
    os.path.join(MASSXSS, "targets-paying"),
]

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "__pycache__", ".venv",
    "venv", "env", "site-packages", "dist", "build", "target", ".next",
    ".cache", "wordlists", "wordlist", "payloads", "dict", "dictionaries",
    "go", "pkg", "bin", "obj", ".idea", ".vscode",
}
NAME_HINTS = re.compile(
    r"(sub|host|live|url|uri|endpoint|param|cname|dns|resolv|httpx|scope|"
    r"target|wildcard|nuclei|katana|gau|wayback|amass|assetfinder|subfinder|"
    r"port|asn|cert|api|route|form|thirdparty|surface|fingerprint|loot|"
    r"page|auth|login|longtail|net|http|dork|path|js[-_]?end|secret)",
    re.I,
)
DIR_HINTS = {
    "recon", "loot", "tool_outputs", "deep-recon-results", "deep_dive",
    "outputs", "resolve", "subenum", "crawl", "httpx", "dnsx", "urls",
    "passive", "http", "pages", "fuzz", "dorks", "ports", "loom", "js",
    "js2", "static", "static2", "scripts", "disc",
}
EXT_OK = {
    ".txt", ".tsv", ".csv", ".jsonl", ".json", ".log", ".out", ".raw",
    ".lst", ".list", ".dat",
}
BAD_NAME = re.compile(
    r"(wordlist|words?\.|dict|payload|fuzz|\.stderr|\.cmd\.|"
    r"(^|/)(big|common|dirsearch|raft|all\.txt|permutations?)\b|"
    r"\.(js|ts|map|sol|java|py|go|rs|c|cpp|h|class|jar|zip|gz|tar|"
    r"png|jpe?g|gif|svg|ico|woff2?|ttf|pdf|mp4|xml)$)",
    re.I,
)
HEADER_HOST_RE = re.compile(r"^(?:https?://)?(\*\.)?([a-z0-9_.-]+\.[a-z]{2,})", re.I)
MULTI_SUFFIX = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.jp", "ne.jp", "or.jp", "co.nz", "org.nz", "co.in", "net.in",
    "org.in", "com.br", "net.br", "org.br", "com.mx", "com.ar", "com.tr",
    "com.sg", "com.hk", "com.tw", "co.za", "co.kr", "co.il", "com.cn",
    "com.ru", "com.ua", "co.id", "com.my", "com.ph", "com.vn", "com.pk",
}


def registrable(host):
    if not host or parsers.norm_ip(host):
        return host
    parts = host.rstrip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    if ".".join(parts[-2:]) in MULTI_SUFFIX:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def classify_asset(asset, kind=None):
    """Return (kind, host, url, pattern) for a scope/asset string."""
    if not asset:
        return None, None, None, None
    s = asset.strip()
    if "|" in s:
        prefix, rest = s.split("|", 1)
        if rest and (
            rest.startswith(("http://", "https://", "*."))
            or parsers.norm_host(rest)
            or parsers.norm_ip(rest)
        ):
            s = rest.strip()
            if prefix.lower() in ("wildcard", "domain", "url", "api", "ip", "cidr"):
                kind = prefix.lower()
    low = s.lower()
    if low.startswith("*."):
        root = parsers.norm_host(s[2:])
        return ("wildcard", root, None, "*." + root) if root else (None, None, None, None)
    if low.startswith("http://") or low.startswith("https://"):
        u = parsers.norm_url(s)
        if u:
            host, _, _ = parsers.split_url(u)
            return ("url", host, u, None)
        return None, None, None, None
    if "/" in s and not s.startswith("/"):
        try:
            net = ipaddress.ip_network(s, strict=False)
            return ("cidr", None, None, None) if net else (None, None, None, None)
        except ValueError:
            pass
    ip = parsers.norm_ip(s)
    if ip:
        return ("ip", ip, None, None)
    h = parsers.norm_host(s)
    if h:
        return ("domain", h, None, None)
    return None, None, None, None


# ---------------------------------------------------------------------------
# bbpipe.db (massxss)
# ---------------------------------------------------------------------------
def import_bbpipe(store, path=BBPIPE_DB):
    if not os.path.exists(path):
        return {"skipped": "missing", "path": path}
    before = store.counts()
    store.q("ATTACH DATABASE ? AS b", (f"file:{path}?mode=ro",))
    try:
        store.q(
            "INSERT OR IGNORE INTO programs(id,platform,name,url,status,bounty,min_reward,max_reward,first_seen,updated_at) "
            "SELECT id,platform,name,url,status,bounty,min_reward,max_reward,first_seen,updated_at FROM b.programs"
        )
        store.q(
            "INSERT OR IGNORE INTO assets(platform,program_id,program,asset,kind,host,url,"
            "in_scope,bounty,source,first_seen,last_seen) "
            "SELECT platform,program_id,NULL,asset,kind,host,url,in_scope,bounty,'bbpipe',"
            "first_seen,last_seen FROM b.assets"
        )
        store.q(
            "INSERT OR IGNORE INTO hosts(host,scheme,url,status,final_url,title,server,tech,"
            "waf,content_type,length,ip,cname,source,last_probe,probe_count) "
            "SELECT host,scheme,url,status,final_url,title,server,tech,waf,content_type,"
            "length,ip,NULL,'bbpipe:'||COALESCE(source,''),last_probe,0 "
            "FROM b.hosts WHERE host IS NOT NULL AND host<>'' "
            "AND host NOT LIKE '*%' AND host NOT LIKE '.%' AND host NOT LIKE '-%' "
            "AND host NOT LIKE '%*%' AND host NOT LIKE '% %' AND instr(host,'/')=0"
        )
        store.q(
            "INSERT OR IGNORE INTO subdomains(host,resolved,ip) "
            "SELECT host,CASE WHEN status>0 THEN 1 WHEN status=0 THEN 0 END,ip "
            "FROM b.hosts WHERE host IS NOT NULL AND host<>'' "
            "AND host NOT LIKE '*%' AND host NOT LIKE '.%' AND host NOT LIKE '-%' "
            "AND host NOT LIKE '%*%' AND host NOT LIKE '% %' AND instr(host,'/')=0"
        )
        store.q(
            "INSERT OR IGNORE INTO subdomains(host) "
            "SELECT DISTINCT host FROM b.urls WHERE host IS NOT NULL AND host<>''"
        )
        store.q(
            "INSERT OR IGNORE INTO param_names(name) SELECT DISTINCT name FROM b.params"
        )
        cutoff = store.get_meta("last_bbpipe_import") or "1970-01-01T00:00:00Z"
        url_cur = store.q(
            "SELECT url,host,source,status,content_type,length,title FROM b.urls "
            "WHERE COALESCE(last_seen,first_seen,'') >= ?", (cutoff,)
        )
        nurls = 0
        while True:
            batch = url_cur.fetchmany(20000)
            if not batch:
                break
            store.add_urls([tuple(r) for r in batch])
            nurls += len(batch)
        store.commit()
    finally:
        try:
            store.q("DETACH DATABASE b")
            store.commit()
        except Exception:
            store.db.rollback()
    after = store.counts()
    counts = {k: after[k] - before.get(k, 0) for k in after}
    store.add_source("bbpipe", "sqlite", path, counts)
    return counts


# ---------------------------------------------------------------------------
# scope files: massxss targets + bounty-targets-data
# ---------------------------------------------------------------------------
def import_targets(store):
    files = []
    for name in ("targets.tsv", "wildcards.tsv", "wildcards.txt"):
        files.append(os.path.join(MASSXSS, "targets-paying", name))
    files.append(os.path.join(MASSXSS, "targets", "targets.tsv"))
    files.append(os.path.join(MASSXSS, "targets", "wildcards.txt"))
    total = {"files": 0, "assets": 0, "wildcards": 0, "roots": 0}
    for path in files:
        if not os.path.exists(path):
            continue
        n = 0
        with open(path, errors="replace") as fh:
            for line in fh:
                store.tick()
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "\t" in line:
                    cols = line.split("\t")
                    host = cols[0].strip()
                    platform = cols[1].strip() if len(cols) > 1 else ""
                    program = cols[2].strip() if len(cols) > 2 else ""
                    kind = cols[3].strip() if len(cols) > 3 else None
                else:
                    host, platform, program, kind = line, "", "", None
                kind2, h, url, pattern = classify_asset(host, kind)
                if not kind2:
                    continue
                if pattern:
                    store.add_wildcard(pattern, h, "massxss:targets", 1)
                    store.add_root(h, "massxss:targets", 1)
                    total["wildcards"] += 1
                else:
                    store.add_asset(platform, program, program, host, kind2, h, url, 1, 0,
                                    "massxss:targets")
                    if kind2 == "domain":
                        store.add_root(h, "massxss:targets", 1)
                        total["roots"] += 1
                    total["assets"] += 1
                n += 1
        total["files"] += 1
        store.add_source("massxss:" + os.path.basename(path), "targets", path, {"lines": n})
    store.commit()
    return total


def _btd_program(platform, p):
    raw = str(p.get("handle") or p.get("id") or p.get("url") or p.get("name") or "")
    pid = f"{platform}:{raw}" if raw else ""
    name = p.get("name") or p.get("handle") or pid
    url = p.get("url") or ""
    bounty = 1 if (
        p.get("offers_bounties") or (p.get("max_payout") or 0) > 0
        or (isinstance(p.get("max_bounty"), dict) and (p["max_bounty"].get("value") or 0) > 0)
        or (isinstance(p.get("max_bounty"), (int, float)) and p["max_bounty"] > 0)
    ) else 0
    max_reward = p.get("max_payout")
    if isinstance(p.get("max_bounty"), dict):
        max_reward = p["max_bounty"].get("value") or max_reward
    elif isinstance(p.get("max_bounty"), (int, float)):
        max_reward = p["max_bounty"]
    return pid, name, url, bounty, max_reward


def _btd_target(item, platform):
    if not isinstance(item, dict):
        return None
    for key in ("asset_identifier", "target", "endpoint", "uri", "url", "name"):
        v = item.get(key)
        if isinstance(v, str) and v.strip():
            return v.strip(), item.get("asset_type") or item.get("type")
    return None


def import_btd(store):
    total = {"files": 0, "programs": 0, "assets": 0, "wildcards": 0, "domains": 0}
    if not os.path.isdir(BTD):
        return total
    for name in ("domains.txt", "wildcards.txt"):
        path = os.path.join(BTD, name)
        if not os.path.exists(path):
            continue
        n = 0
        with open(path, errors="replace") as fh:
            for line in fh:
                store.tick()
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                kind, h, url, pattern = classify_asset(line)
                if not kind:
                    continue
                if pattern:
                    store.add_wildcard(pattern, h, "btd", 1)
                    store.add_root(h, "btd", 1)
                    total["wildcards"] += 1
                elif kind == "domain":
                    store.add_root(h, "btd", 1)
                    total["domains"] += 1
                n += 1
        store.add_source("btd:" + name, "scope", path, {"lines": n})
        total["files"] += 1
    for platform in ("hackerone", "bugcrowd", "intigriti", "yeswehack"):
        path = os.path.join(BTD, f"{platform}_data.json")
        if not os.path.exists(path):
            continue
        try:
            with open(path, errors="replace") as fh:
                data = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            store.add_source("btd:" + platform, "scope", path, {"error": str(exc)})
            continue
        if not isinstance(data, list):
            data = [data]
        np = 0
        for p in data:
            store.tick()
            if not isinstance(p, dict):
                continue
            pid, name, url, bounty, max_reward = _btd_program(platform, p)
            if not pid:
                continue
            store.q(
                "INSERT INTO programs(id,platform,name,url,status,bounty,max_reward,first_seen,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name, "
                "url=excluded.url, status=excluded.status, "
                "bounty=MAX(programs.bounty, excluded.bounty), "
                "max_reward=COALESCE(excluded.max_reward, programs.max_reward), "
                "updated_at=excluded.updated_at",
                (pid, platform, name, url, p.get("submission_state") or "open",
                 bounty, max_reward, None, now_iso()),
            )
            np += 1
            targets = p.get("targets") or {}
            for scope, in_scope in (("in_scope", 1), ("out_of_scope", 0)):
                for item in targets.get(scope, []) or []:
                    bt = _btd_target(item, platform)
                    if not bt:
                        continue
                    raw, typ = bt
                    kind, h, u, pattern = classify_asset(raw, typ)
                    if not kind:
                        continue
                    if pattern:
                        store.add_wildcard(pattern, h, "btd:" + platform, in_scope)
                        if in_scope:
                            store.add_root(h, "btd:" + platform, 1)
                            total["wildcards"] += 1
                    else:
                        store.add_asset(platform, pid, name, raw, kind, h, u, in_scope,
                                        bounty, "btd:" + platform)
                        total["assets"] += 1
                        if in_scope and kind == "domain":
                            store.add_root(h, "btd:" + platform, 1)
                            total["domains"] += 1
        store.add_source("btd:" + platform, "scope", path,
                         {"programs": np, "assets": total["assets"]})
        total["files"] += 1
        total["programs"] += np
        store.commit()
    return total


def derive_roots(store):
    """Walk assets once and materialize roots/wildcards for enumeration."""
    n_root = n_wild = 0
    rows = store.q(
        "SELECT asset, kind, host, url, in_scope, source FROM assets"
    ).fetchall()
    for row in rows:
        store.tick()
        kind, h, u, pattern = classify_asset(row["asset"], row["kind"])
        if not kind:
            continue
        in_scope = row["in_scope"]
        src = row["source"] or "assets"
        if pattern:
            store.add_wildcard(pattern, h, src, in_scope)
            if in_scope:
                store.add_root(h, src, 1)
                n_wild += 1
        elif kind == "domain":
            store.add_root(h, src, in_scope)
            n_root += 1
        elif kind == "url" and h:
            store.add_root(h, src, in_scope)
            n_root += 1
    store.commit()
    return {"roots": n_root, "wildcards": n_wild}


# ---------------------------------------------------------------------------
# artifact walker
# ---------------------------------------------------------------------------
def _path_hinted(path):
    parent = os.path.dirname(path)
    names = []
    for _ in range(4):
        base = os.path.basename(parent)
        if not base:
            break
        names.append(base.lower())
        parent = os.path.dirname(parent)
    return any(n in DIR_HINTS for n in names)


def candidate_files(roots, max_bytes=1024 * 1024 * 1024):
    seen = set()
    for root in roots:
        if not os.path.exists(root):
            continue
        if os.path.isfile(root):
            yield root
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d.lower() not in SKIP_DIRS]
            for fn in filenames:
                ext = os.path.splitext(fn)[1].lower()
                if ext not in EXT_OK:
                    continue
                if BAD_NAME.search(fn) or BAD_NAME.search(dirpath):
                    continue
                hinted = bool(NAME_HINTS.search(fn)) or _path_hinted(
                    os.path.join(dirpath, fn)
                )
                if not hinted:
                    continue
                if ext == ".json" and not NAME_HINTS.search(fn):
                    continue
                path = os.path.join(dirpath, fn)
                if path in seen:
                    continue
                seen.add(path)
                try:
                    if os.path.getsize(path) > max_bytes:
                        continue
                except OSError:
                    continue
                yield path


def _source_label(path):
    try:
        rel = os.path.relpath(path, HOME)
    except ValueError:
        return "artifact"
    parts = rel.split(os.sep)
    if len(parts) >= 2 and parts[0] in ("BB", "massxss"):
        return "artifact:" + "/".join(parts[:2])
    return "artifact:" + parts[0]


def _flush(store, bufs, source, ts):
    n = 0
    if bufs["subdomains"]:
        store.upsert_subdomains(
            [
                (h, None, 1 if h in bufs["resolved"] else None,
                 bufs["host_ip"].get(h))
                for h in bufs["subdomains"]
            ]
        )
        n += len(bufs["subdomains"])
    if bufs["urls"]:
        rows = []
        for u in bufs["urls"]:
            host, _path, _query = parsers.split_url(u)
            rows.append((u, host, source, None, None, None, None))
        store.add_urls(rows)
        n += len(rows)
    if bufs["hosts"]:
        for row in bufs["hosts"].values():
            store.probe_host(row)
        n += len(bufs["hosts"])
    if bufs["dns"]:
        store.add_dns([(h, ip, source, ts, ts) for h, ip in bufs["dns"]])
        n += len(bufs["dns"])
    if bufs["cnames"]:
        store.add_cnames([(h, c, source, ts, ts) for h, c in bufs["cnames"]])
        n += len(bufs["cnames"])
    if bufs["paths"]:
        store.add_paths(bufs["paths"], source)
        n += len(bufs["paths"])
    if bufs["ips"]:
        store.add_ips(bufs["ips"], source)
        n += len(bufs["ips"])
    if bufs["wildcards"]:
        for pattern in bufs["wildcards"]:
            root = pattern[2:]
            store.add_wildcard(pattern, root, source, 0)
        n += len(bufs["wildcards"])
    store.commit()
    for key in bufs:
        bufs[key].clear()
    return n


def _new_bufs():
    return {
        "subdomains": set(), "urls": set(), "dns": set(), "cnames": set(),
        "paths": set(), "ips": set(), "wildcards": set(),
        "hosts": {}, "host_ip": {}, "resolved": set(),
    }


def ingest_artifacts(store, roots=None, max_bytes=1024 * 1024 * 1024,
                     batch=20000, progress=None):
    roots = roots or DEFAULT_ARTIFACT_ROOTS
    counts = {"files": 0, "skipped": 0, "lines": 0, "records": 0, "bytes": 0}
    for path in candidate_files(roots, max_bytes=max_bytes):
        try:
            st = os.stat(path)
            size = st.st_size
            prev_row = store.q(
                "SELECT counts FROM sources WHERE name=? AND kind='artifact'",
                (path,),
            ).fetchone()
            if prev_row:
                try:
                    prev = json.loads(prev_row[0])
                except (ValueError, TypeError):
                    prev = {}
                if prev.get("mtime") == int(st.st_mtime) and prev.get("size") == size:
                    counts["skipped"] += 1
                    continue
            with open(path, "rb") as probe:
                head = probe.read(8192)
            if b"\x00" in head:
                counts["skipped"] += 1
                continue
        except OSError:
            counts["skipped"] += 1
            continue
        source = _source_label(path)
        ts = now_iso()
        try:
            import datetime as _dt
            mtime = _dt.datetime.fromtimestamp(
                os.path.getmtime(path), _dt.timezone.utc
            ).strftime("%Y-%m-%dT%H:%M:%SZ")
        except OSError:
            mtime = ts
        bufs = _new_bufs()
        pending = 0
        fcount = {
            "hosts": 0, "urls": 0, "lines": 0,
            "mtime": int(st.st_mtime), "size": size,
        }
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    counts["lines"] += 1
                    fcount["lines"] += 1
                    p = parsers.parse_line(line)
                    if p is None:
                        continue
                    pending += 1
                    if p.hosts:
                        bufs["subdomains"].update(p.hosts)
                        fcount["hosts"] += len(p.hosts)
                    if p.urls:
                        bufs["urls"].update(p.urls)
                        fcount["urls"] += len(p.urls)
                    if p.dns_pairs:
                        bufs["dns"].update(p.dns_pairs)
                        for h, ip in p.dns_pairs:
                            bufs["host_ip"][h] = ip
                            bufs["resolved"].add(h)
                    if p.cname_pairs:
                        bufs["cnames"].update(p.cname_pairs)
                    if p.cnames:
                        bufs["subdomains"].update(p.cnames)
                    if p.ips:
                        bufs["ips"].update(p.ips)
                    if p.paths:
                        bufs["paths"].update(p.paths)
                    if p.wildcards:
                        bufs["wildcards"].update(p.wildcards)
                    if p.status is not None and p.host and parsers.norm_host(p.host):
                        bufs["hosts"][p.host] = {
                            "host": p.host,
                            "root": registrable(p.host),
                            "scheme": p.scheme or "https",
                            "url": (next(iter(p.urls)) if p.urls else None),
                            "status": p.status,
                            "title": p.title,
                            "server": p.server,
                            "tech": p.tech,
                            "content_type": p.content_type,
                            "length": p.length,
                            "ip": bufs["host_ip"].get(p.host),
                            "cname": next(iter(p.cnames), None) if p.cnames else None,
                            "source": source,
                            "last_probe": mtime,
                        }
                    if pending >= batch:
                        counts["records"] += _flush(store, bufs, source, ts)
                        pending = 0
        except OSError:
            counts["skipped"] += 1
            continue
        counts["records"] += _flush(store, bufs, source, ts)
        counts["files"] += 1
        counts["bytes"] += size
        store.add_source(path, "artifact", path, fcount)
        if counts["files"] % 100 == 0:
            store.commit()
            if progress:
                progress(counts, path)
    store.commit()
    store.set_meta("last_artifact_walk", now_iso())
    return counts


# ---------------------------------------------------------------------------
# scope pass
# ---------------------------------------------------------------------------
def _scope_sets(store):
    hosts = {
        r[0]
        for r in store.q(
            "SELECT DISTINCT host FROM assets WHERE in_scope=1 "
            "AND COALESCE(out_of_scope,0)=0 AND host IS NOT NULL"
        )
        if r[0]
    }
    wild_roots = {
        r[0]
        for r in store.q(
            "SELECT DISTINCT root FROM wildcards WHERE in_scope=1 AND root IS NOT NULL"
        )
        if r[0]
    }
    return hosts, wild_roots


def host_scoped(host, scope_hosts, wildcard_roots):
    if host in scope_hosts:
        return 1
    if not wildcard_roots:
        return 0
    parts = host.split(".")
    for i in range(1, len(parts) - 1):
        if ".".join(parts[i:]) in wildcard_roots:
            return 1
    return 0


def refresh_scope(store):
    from .scope import ScopeIndex
    scope_hosts, wild_roots = _scope_sets(store)
    # deny-wins: a host every granting program excludes is not scoped
    idx = ScopeIndex.from_store(store)
    deny = idx.has_denies()
    denied = 0
    total = 0
    changed = 0
    cur = store.q("SELECT host, scoped FROM subdomains")
    updated = []
    while True:
        rows = cur.fetchmany(10000)
        if not rows:
            break
        for row in rows:
            total += 1
            valid = bool(parsers.norm_host(row[0]) or parsers.norm_ip(row[0]))
            val = host_scoped(row[0], scope_hosts, wild_roots) if valid else 0
            if val and deny and idx.denied(row[0]) and not idx.programs_for(row[0]):
                val = 0
                denied += 1
            if row[1] != val:
                updated.append((val, row[0]))
        if updated:
            store.x("UPDATE subdomains SET scoped=? WHERE host=?", updated)
            changed += len(updated)
            updated.clear()
        store.commit()
    store.set_meta("scope_hosts", len(scope_hosts))
    store.set_meta("scope_wildcards", len(wild_roots))
    store.set_meta("scope_refreshed", now_iso())
    return {
        "subdomains": total,
        "scope_hosts": len(scope_hosts),
        "scope_wildcard_roots": len(wild_roots),
        "changed": changed,
        "denied": denied,
    }


# ---------------------------------------------------------------------------
# orchestration
# ---------------------------------------------------------------------------
def ingest_all(store=None, bbpipe=True, targets=True, btd=True, artifacts=True,
               roots=None, max_bytes=1024 * 1024 * 1024, progress=None):
    own = store is None
    store = store or Store()
    started = time.time()
    out = {}
    with store.run("ingest") as counts:
        if bbpipe:
            out["bbpipe"] = import_bbpipe(store)
            if progress:
                progress({"stage": "bbpipe", **out["bbpipe"]}, "")
        if targets:
            out["targets"] = import_targets(store)
            if progress:
                progress({"stage": "targets", **out["targets"]}, "")
        if btd:
            out["btd"] = import_btd(store)
            if progress:
                progress({"stage": "btd", **out["btd"]}, "")
        out["derived"] = derive_roots(store)
        if artifacts:
            out["artifacts"] = ingest_artifacts(
                store, roots=roots, max_bytes=max_bytes, progress=progress
            )
            out["derived2"] = derive_roots(store)
        out["scope"] = refresh_scope(store)
        counts.update({"elapsed_s": round(time.time() - started, 1)})
        counts.update(store.counts())
        store.set_meta("last_ingest", now_iso())
    out["db_counts"] = store.counts()
    if own:
        store.close()
    return out
