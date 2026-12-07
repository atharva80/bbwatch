"""Flat exports: the recon/ directory is the human/tool-facing surface.

The SQLite DB is canonical; every file here is a deterministic projection
written atomically (tmp + rename) so consumers never see a half file.
"""
import json
import os
import time
from urllib.parse import urlsplit

from . import parsers
from .db import now_iso


def _clean(v):
    if v is None:
        return ""
    s = str(v)
    if "\t" in s or "\n" in s or "\r" in s:
        s = s.replace("\t", " ").replace("\r", " ").replace("\n", " ")
    return s


def _atomic(path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    return tmp, path


def _writer(store, outdir, name, sql, cols, header=None, limit=None):
    tmp, final = _atomic(os.path.join(outdir, name))
    n = 0
    with open(tmp, "w", encoding="utf-8") as fh:
        if header:
            fh.write("\t".join(header) + "\n")
        for row in store.iter_export(sql):
            if limit and n >= limit:
                break
            fh.write("\t".join(_clean(row[c] if isinstance(c, str) else row[i])
                               for i, c in enumerate(cols)))
            fh.write("\n")
            n += 1
    os.replace(tmp, final)
    return {"rows": n, "bytes": os.path.getsize(final)}


def _single_column(store, outdir, name, sql):
    tmp, final = _atomic(os.path.join(outdir, name))
    n = 0
    with open(tmp, "w", encoding="utf-8") as fh:
        for row in store.iter_export(sql):
            if row[0]:
                fh.write(str(row[0]) + "\n")
                n += 1
    os.replace(tmp, final)
    return {"rows": n, "bytes": os.path.getsize(final)}




def _params_export(store, outdir, name):
    tmp, final = _atomic(os.path.join(outdir, name))
    n = 0
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write("host\tname\turl\tsource\n")
        for row in store.iter_export("SELECT url,host,source FROM urls"):
            u = row[0]
            if not u or "?" not in u:
                continue
            try:
                query = urlsplit(u).query
            except ValueError:
                continue
            seen = set()
            for part in query.split("&"):
                pname = part.split("=", 1)[0]
                if not pname or pname in seen:
                    continue
                seen.add(pname)
                fh.write(f"{row[1] or ''}\t{pname}\t{u}\t{row[2] or ''}\n")
                n += 1
    os.replace(tmp, final)
    return {"rows": n, "bytes": os.path.getsize(final)}


def _paths_export(store, outdir, name):
    paths = set()
    for row in store.iter_export("SELECT url FROM urls"):
        try:
            p = urlsplit(row[0]).path
        except (ValueError, TypeError):
            continue
        p = parsers.norm_path(p)
        if p:
            paths.add(p)
    for row in store.iter_export("SELECT path FROM paths"):
        p = parsers.norm_path(row[0])
        if p:
            paths.add(p)
    tmp, final = _atomic(os.path.join(outdir, name))
    with open(tmp, "w", encoding="utf-8") as fh:
        for p in sorted(paths):
            fh.write(p + "\n")
    os.replace(tmp, final)
    return {"rows": len(paths), "bytes": os.path.getsize(final)}


def export_all(store, outdir=None, progress=None):
    outdir = outdir or os.path.join(os.path.dirname(store.path), "recon")
    os.makedirs(outdir, exist_ok=True)
    started = time.time()
    files = {}

    def step(name, fn, *args):
        try:
            files[name] = fn(*args)
        except Exception as exc:  # keep exporting the rest
            files[name] = {"error": str(exc)[:300]}
        if progress:
            progress(name, files[name])

    step("subdomains.txt", _single_column, store, outdir, "subdomains.txt",
         "SELECT host FROM subdomains ORDER BY host")
    step("inscope-subdomains.txt", _single_column, store, outdir,
         "inscope-subdomains.txt",
         "SELECT host FROM subdomains WHERE scoped=1 ORDER BY host")
    step("wildcards.txt", _single_column, store, outdir, "wildcards.txt",
         "SELECT pattern FROM wildcards WHERE in_scope=1 ORDER BY pattern")
    step("live.txt", _single_column, store, outdir, "live.txt",
         "SELECT COALESCE(url,host) FROM hosts WHERE status IN "
         "(200,201,202,203,204,301,302,303,307,308,401,403) ORDER BY host")
    step("inscope-live.txt", _single_column, store, outdir, "inscope-live.txt",
         "SELECT COALESCE(h.url,h.host) FROM hosts h JOIN subdomains s "
         "ON s.host=h.host WHERE s.scoped=1 AND h.status IN "
         "(200,201,202,203,204,301,302,303,307,308,401,403) ORDER BY h.host")
    step("urls.txt", _single_column, store, outdir, "urls.txt",
         "SELECT url FROM urls ORDER BY url")
    step("paths.txt", _paths_export, store, outdir, "paths.txt")
    step("ips.txt", _single_column, store, outdir, "ips.txt",
         "SELECT ip FROM ips ORDER BY ip")
    step("param-names.txt", _single_column, store, outdir, "param-names.txt",
         "SELECT name FROM param_names ORDER BY name")

    step("hosts.tsv", _writer, store, outdir, "hosts.tsv",
         "SELECT host,status,title,server,tech,ip,cname,url,last_probe,source,length "
         "FROM hosts ORDER BY host",
         ["host", "status", "title", "server", "tech", "ip", "cname", "url",
          "last_probe", "source", "length"],
         ["host", "status", "title", "server", "tech", "ip", "cname", "url",
          "last_probe", "source", "length"])
    step("urls.tsv", _writer, store, outdir, "urls.tsv",
         "SELECT url,host,source,status,content_type,length,title FROM urls ORDER BY host,url",
         ["url", "host", "source", "status", "content_type", "length", "title"],
         ["url", "host", "source", "status", "content_type", "length", "title"])
    step("params.tsv", _params_export, store, outdir, "params.tsv")
    step("cnames.tsv", _writer, store, outdir, "cnames.tsv",
         "SELECT host,cname,source FROM cnames ORDER BY host",
         ["host", "cname", "source"], ["host", "cname", "source"])
    step("dns.tsv", _writer, store, outdir, "dns.tsv",
         "SELECT host,ip,source FROM dns ORDER BY host,ip",
         ["host", "ip", "source"], ["host", "ip", "source"])
    step("scopes.tsv", _writer, store, outdir, "scopes.tsv",
         "SELECT platform,program_id,program,asset,kind,host,url,in_scope,bounty,source "
         "FROM assets ORDER BY platform,program_id,asset",
         ["platform", "program_id", "program", "asset", "kind", "host", "url",
          "in_scope", "bounty", "source"],
         ["platform", "program_id", "program", "asset", "kind", "host", "url",
          "in_scope", "bounty", "source"])
    step("programs.tsv", _writer, store, outdir, "programs.tsv",
         "SELECT platform,id,name,url,status,bounty,max_reward FROM programs ORDER BY platform,name",
         ["platform", "id", "name", "url", "status", "bounty", "max_reward"],
         ["platform", "id", "name", "url", "status", "bounty", "max_reward"])

    db_bytes = os.path.getsize(store.path) if os.path.exists(store.path) else 0
    runs = [
        dict(r)
        for r in store.q(
            "SELECT id,stage,started,finished,counts FROM runs ORDER BY id DESC LIMIT 25"
        )
    ]
    sources = [
        dict(r)
        for r in store.q(
            "SELECT name,kind,imported_at,counts FROM sources "
            "ORDER BY imported_at DESC LIMIT 500"
        )
    ]
    inventory = {
        "generated_at": now_iso(),
        "db": os.path.abspath(store.path),
        "db_bytes": db_bytes,
        "counts": store.counts(),
        "scope": {
            "hosts": store.get_meta("scope_hosts"),
            "wildcard_roots": store.get_meta("scope_wildcards"),
            "refreshed": store.get_meta("scope_refreshed"),
        },
        "meta": {
            "last_ingest": store.get_meta("last_ingest"),
            "last_artifact_walk": store.get_meta("last_artifact_walk"),
            "last_export": now_iso(),
        },
        "exports": {k: v for k, v in files.items()},
        "runs": runs,
        "sources": sources,
        "elapsed_s": round(time.time() - started, 1),
    }
    tmp, final = _atomic(os.path.join(outdir, "inventory.json"))
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(inventory, fh, indent=1, sort_keys=True)
    os.replace(tmp, final)
    store.set_meta("last_export", now_iso())
    store.commit()
    return inventory
