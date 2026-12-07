"""Program-scoped pipeline: recon -> surface -> leads -> safe validation.

Runs against bbwatch scope imported by `scope-sync`. Attribution is by
explicit asset host or wildcard suffix, so every discovered subdomain maps
back to its program(s).
"""
import collections
import json
import os
import re
import sqlite3
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from . import active, parsers
from .db import DB_PATH, now_iso

OUT_ROOT = os.path.join(os.path.dirname(DB_PATH), "programs")
TMP_DIR = os.path.join(os.path.dirname(DB_PATH), "tmp")
INTERESTING_RE = re.compile(
    r"(/api/|/graphql|/swagger|/openapi|/api-docs|/actuator|/admin|/debug|"
    r"/console|/phpinfo|/server-status|/\.git|/\.env|/oauth|/sso|/login|"
    r"/upload|/export|/download|/invite|/reset|/password|/token|/internal|"
    r"/config|/backup|/v[0-9]+/)", re.I
)
RISKY = {
    "redirect": {
        "url", "uri", "redirect", "redirect_uri", "redirecturl", "next",
        "return", "returnurl", "return_url", "continue", "callback",
        "callbackurl", "dest", "destination", "checkout_url", "success_url",
        "failure_url", "r", "goto",
    },
    "ssrf": {
        "url", "uri", "host", "domain", "ip", "webhook", "callback", "fetch",
        "proxy", "image", "image_url", "avatar", "avatar_url", "file_url",
        "target", "endpoint", "site",
    },
    "idor": {
        "id", "uid", "user", "userid", "user_id", "account", "account_id",
        "order", "order_id", "invoice", "invoice_id", "doc", "document",
        "document_id", "file", "file_id", "path", "tenant", "tenant_id",
        "org", "org_id", "customer", "customer_id", "project", "project_id",
    },
    "xss": {
        "q", "query", "search", "s", "keyword", "name", "title", "comment",
        "message", "bio", "description", "lang", "callback", "error",
    },
    "lfi": {
        "file", "filename", "path", "page", "template", "view", "include",
        "download", "doc", "folder",
    },
    "upload": {"upload", "file", "filename", "attachment", "avatar"},
}
PARAM_TYPE = {}
for _typ, _names in RISKY.items():
    for _n in _names:
        PARAM_TYPE.setdefault(_n, []).append(_typ)
SEVERITY = {"redirect": "medium", "ssrf": "medium", "idor": "medium",
            "xss": "medium", "lfi": "medium", "upload": "low"}


def param_names(query):
    """Normalised, de-duplicated parameter names of a query string."""
    out, seen = [], set()
    for part in (query or "").split("&"):
        name = urllib.parse.unquote(part.split("=", 1)[0]).strip("[]")
        if name.lower().startswith("params[") and name.endswith("]"):
            name = name[7:-1]
        if not name or name in seen or len(name) > 80:
            continue
        seen.add(name)
        out.append(name)
    return out


def classify_url(url):
    """Offline lead classification for one URL (no network).

    Returns [{"type","severity","host","k","url"}]: one row per risky
    parameter type, plus a `surface` row for interesting paths.
    """
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return []
    host = (parts.hostname or "").lower()
    if not host:
        return []
    out = []
    for name in param_names(parts.query):
        for typ in PARAM_TYPE.get(name.lower(), ()):
            out.append({"type": typ, "severity": SEVERITY.get(typ, "low"),
                        "host": host, "k": name, "url": url})
    path = parts.path or "/"
    if INTERESTING_RE.search(path):
        out.append({"type": "surface", "severity": "info", "host": host,
                    "k": path[:200], "url": url})
    return out


def slugify(pid, name):
    base = re.sub(r"[^a-z0-9._-]+", "-", (name or pid).lower()).strip("-")
    return base[:80] or re.sub(r"[^a-z0-9._-]+", "-", pid.lower())[:80]


def select(store, names=None, status="open", bounty_only=False, new_days=0,
           limit=20, platforms=None):
    sql = ("SELECT id,platform,name,status,bounty,max_reward,first_seen "
           "FROM programs WHERE 1=1")
    args = []
    if status:
        sql += " AND status=?"
        args.append(status)
    if bounty_only:
        sql += " AND bounty=1"
    if platforms:
        marks = ",".join("?" for _ in platforms)
        sql += f" AND platform IN ({marks})"
        args.extend(platforms)
    rows = [dict(r) for r in store.q(sql, args)]
    if new_days:
        cutoff = time.time() - new_days * 86400
        rows = [r for r in rows
                if r.get("first_seen") and _epoch(r["first_seen"]) >= cutoff]
    if names:
        wanted = [n.strip().lower() for n in names if n.strip()]
        picked, seen = [], set()
        ids = {(r.get("id") or "").lower(): r for r in rows}
        for w in wanted:
            if w in ids:
                matches = [ids[w]]
            else:
                matches = [r for r in rows
                           if w in ((r.get("name") or "") + " " +
                                    (r.get("id") or "")).lower()]
            for r in matches:
                if r["id"] not in seen:
                    seen.add(r["id"])
                    picked.append(r)
        rows = picked
    rows.sort(key=lambda r: (-(r.get("bounty") or 0), r.get("name") or ""))
    return rows[:limit] if limit else rows


def select_due(store, limit=5, hours=24, bounty_only=True, platforms=None):
    cutoff = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                           time.gmtime(time.time() - hours * 3600))
    sql = ("SELECT p.id,p.platform,p.name,p.status,p.bounty,p.max_reward,"
           "p.first_seen FROM programs p "
           "WHERE p.status='open' AND EXISTS "
           "(SELECT 1 FROM assets a WHERE a.program_id=p.id) "
           "AND NOT EXISTS (SELECT 1 FROM program_runs r WHERE r.program_id=p.id "
           "AND r.status='done' AND r.last_run > ?)")
    args = [cutoff]
    if bounty_only:
        sql += " AND p.bounty=1"
    if platforms:
        marks = ",".join("?" for _ in platforms)
        sql += f" AND p.platform IN ({marks})"
        args.extend(platforms)
    sql += " ORDER BY p.bounty DESC, p.first_seen DESC, p.name LIMIT ?"
    args.append(limit)
    return [dict(r) for r in store.q(sql, args)]


def record_run(store, pid, counts, status="done"):
    sql = (
        "INSERT INTO program_runs(program_id,last_run,status,counts) "
        "VALUES(?,?,?,?) ON CONFLICT(program_id) DO UPDATE SET "
        "last_run=excluded.last_run, status=excluded.status, counts=excluded.counts"
    )
    for attempt in range(4):
        try:
            store.q(sql, (pid, now_iso(), status,
                          json.dumps(counts, sort_keys=True)))
            store.commit()
            return True
        except sqlite3.OperationalError:
            time.sleep(2 + attempt * 2)
    return False


def _epoch(iso):
    try:
        import calendar
        return calendar.timegm(time.strptime(iso, "%Y-%m-%dT%H:%M:%SZ"))
    except (ValueError, TypeError):
        return 0


def scope_for(store, pid):
    explicit, roots = set(), set()
    for row in store.q(
        "SELECT asset,kind,host,url FROM assets WHERE program_id=?", (pid,)
    ):
        kind = (row["kind"] or "").lower()
        host = (row["host"] or "").lower()
        asset = (row["asset"] or "").lower()
        if kind == "wildcard" or asset.startswith("*."):
            root = host or asset[2:]
            if root:
                roots.add(root)
        elif host:
            explicit.add(host)
        elif asset:
            h = parsers.norm_host(asset)
            if h:
                explicit.add(h)
    return explicit, roots


def attribute(store, scopes):
    explicit_map = {}
    root_map = {}
    for pid, (hosts, roots) in scopes.items():
        for h in hosts:
            explicit_map.setdefault(h, set()).add(pid)
        for r in roots:
            root_map.setdefault(r, set()).add(pid)
    host_pids = {h: set(p) for h, p in explicit_map.items()}
    for (host,) in store.q("SELECT host FROM subdomains WHERE scoped=1"):
        pids = set(explicit_map.get(host, ()))
        parts = host.split(".")
        for i in range(1, len(parts) - 1):
            pids |= root_map.get(".".join(parts[i:]), set())
        if pids:
            host_pids.setdefault(host, set()).update(pids)
    return host_pids


# ---------------------------------------------------------------------------
# recon
# ---------------------------------------------------------------------------
def recon_program(store, pid, scope, max_roots=30, max_dns=5000,
                  max_probe=1000, timeout=600, progress=None):
    explicit, roots = scope
    counts = {"enum": 0, "new": 0, "dns": 0, "live": 0}
    roots = sorted(roots)[:max_roots]
    discovered = set()
    if roots:
        exe = active.tool("subfinder")
        if exe:
            tmp = None
            try:
                import tempfile
                os.makedirs(TMP_DIR, exist_ok=True)
                tmp = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False,
                                                  dir=TMP_DIR)
                tmp.write("\n".join(roots) + "\n")
                tmp.close()
                cmd = [exe, "-dL", tmp.name, "-all", "-silent", "-timeout", "10",
                       "-t", "10", "-rl", "10"]
                stats = {}
                for line in active.stream_tool(
                    cmd, timeout=timeout, max_lines=50000,
                    max_bytes=256 * 1024 * 1024, stats=stats,
                ):
                    h = parsers.norm_host(line)
                    if h and any(h == r or h.endswith("." + r) for r in roots):
                        discovered.add(h)
                counts["enum"] = len(discovered)
                if stats.get("truncated"):
                    counts["truncated"] = 1
            finally:
                if tmp:
                    try:
                        os.unlink(tmp.name)
                    except OSError:
                        pass
    if discovered:
        before = store.q("SELECT count(*) FROM subdomains").fetchone()[0]
        store.upsert_subdomains([(h, 1, None, None) for h in discovered])
        store.commit()
        after = store.q("SELECT count(*) FROM subdomains").fetchone()[0]
        counts["new"] = after - before

    targets = sorted(explicit | discovered)[:max_dns]
    if targets:
        exe = active.tool("dnsx")
        if exe:
            cmd = [exe, "-silent", "-a", "-cname", "-resp", "-threads", "100",
                   "-timeout", "5"]
            rc, out, err, to = active.run_tool(
                cmd, stdin_text="\n".join(targets) + "\n", timeout=timeout)
            by_host = {}
            for line in out.splitlines():
                m = active.DNS_LINE.match(line.strip())
                if not m:
                    continue
                host = parsers.norm_host(m.group(1))
                if not host:
                    continue
                entry = by_host.setdefault(host, {"ips": [], "cnames": []})
                if m.group(2).upper() in ("A", "AAAA"):
                    entry["ips"].append(parsers.norm_ip(m.group(3)) or "")
                else:
                    entry["cnames"].append(m.group(3).rstrip(".").lower())
            for host in targets:
                entry = by_host.get(host)
                if entry:
                    store.mark_dns_result(host, [i for i in entry["ips"] if i],
                                          entry["cnames"])
                else:
                    store.mark_dns([host], resolved=0)
            store.commit()
            counts["dns"] = len(by_host)

    # probe explicit + resolved discovered, capped
    probe_targets = targets[:max_probe]
    if probe_targets:
        exe = active.tool("httpx")
        if exe:
            import tempfile
            os.makedirs(TMP_DIR, exist_ok=True)
            tmp = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False,
                                              dir=TMP_DIR)
            try:
                tmp.write("\n".join(probe_targets) + "\n")
                tmp.close()
                cmd = [exe, "-l", tmp.name, "-silent", "-json", "-sc", "-title",
                       "-td", "-server", "-cname", "-threads", "50", "-rl", "50",
                       "-timeout", "8", "-retries", "0", "-nc"]
                rc, out, err, to = active.run_tool(cmd, timeout=timeout)
                ts = now_iso()
                seen = set()
                url_rows = []
                for line in out.splitlines():
                    if not line.startswith("{"):
                        continue
                    try:
                        obj = json.loads(line)
                    except (ValueError, json.JSONDecodeError):
                        continue
                    row = active._httpx_row(obj)
                    if not row:
                        continue
                    seen.add(row["host"])
                    store.probe_host(row)
                    if row["url"]:
                        host, _p, _q = parsers.split_url(row["url"])
                        url_rows.append((row["url"], host, f"pipeline:{pid}",
                                         row["status"], row["content_type"],
                                         row["length"], row["title"]))
                if url_rows:
                    store.add_urls(url_rows)
                store.commit()
                counts["live"] = len(seen)
            finally:
                try:
                    os.unlink(tmp.name)
                except OSError:
                    pass
    try:
        counts.update(_crawl_passive(store, pid, roots, probe_targets,
                                     max_crawl=max_probe and 20))
    except Exception:
        pass
    if progress:
        progress(pid, counts)
    store.set_meta(f"pipeline:{pid}:recon", now_iso())
    return counts




def _crawl_passive(store, pid, roots, probe_targets, max_crawl=20,
                   max_passive=3, timeout=120):
    counts = {"urls": 0, "crawl_files": 0}
    live = []
    for i in range(0, len(probe_targets), 500):
        chunk = probe_targets[i:i + 500]
        marks = ",".join("?" for _ in chunk)
        live.extend(r[0] for r in store.q(
            f"SELECT url FROM hosts WHERE url IS NOT NULL AND host IN ({marks}) "
            "AND status IN (200,201,202,203,204,301,302,303,307,308,401,403) "
            "LIMIT ?", (*chunk, max_crawl)))
    live = sorted(set(live))[:max_crawl]
    kt = active.tool("katana")
    if live and kt:
        import tempfile
        os.makedirs(TMP_DIR, exist_ok=True)
        tmp = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False,
                                          dir=TMP_DIR)
        try:
            tmp.write("\n".join(live) + "\n")
            tmp.close()
            cmd = [kt, "-list", tmp.name, "-jsonl", "-silent", "-d", "2",
                   "-jc", "-kf", "all", "-fs", "fqdn", "-rl", "20", "-c", "5",
                   "-timeout", "10", "-fsu", "-ob", "-or"]
            ts = now_iso()
            rows = []
            for line in active.stream_tool(cmd, timeout=timeout,
                                           max_lines=50000, stats={}):
                if not line.startswith("{"):
                    continue
                try:
                    obj = json.loads(line)
                except (ValueError, json.JSONDecodeError):
                    continue
                u = parsers.norm_url((obj.get("request") or {}).get("endpoint") or "")
                if not u:
                    continue
                host, _p, _q = parsers.split_url(u)
                rows.append((u, host, f"pipeline:{pid}", None, None, None, None))
                if len(rows) >= 5000:
                    store.add_urls(rows)
                    counts["urls"] += len(rows)
                    rows.clear()
            if rows:
                store.add_urls(rows)
                counts["urls"] += len(rows)
            store.commit()
            counts["crawl_files"] = len(live)
        finally:
            try:
                os.unlink(tmp.name)
            except OSError:
                pass
    gau = active.tool("gau")
    if roots and gau:
        for root in roots[:max_passive]:
            cmd = [gau, "--threads", "4", "--timeout", "15", "--retries", "1", root]
            rows = []
            for line in active.stream_tool(cmd, timeout=min(timeout, 45),
                                           max_lines=30000, stats={}):
                u = parsers.norm_url(line)
                if not u:
                    continue
                host, _p, _q = parsers.split_url(u)
                rows.append((u, host, f"pipeline:{pid}", None, None, None, None))
                if len(rows) >= 5000:
                    store.add_urls(rows)
                    counts["urls"] += len(rows)
                    rows.clear()
            if rows:
                store.add_urls(rows)
                counts["urls"] += len(rows)
            store.commit()
    return counts

# ---------------------------------------------------------------------------
# aggregate surface + leads
# ---------------------------------------------------------------------------
def build(store, programs, out_root=None, progress=None):
    out_root = out_root or OUT_ROOT
    scopes = {p["id"]: scope_for(store, p["id"]) for p in programs}
    host_pids = attribute(store, scopes)
    stats = {}
    for p in programs:
        pid = p["id"]
        slug = slugify(pid, p.get("name"))
        outdir = os.path.join(out_root, slug)
        os.makedirs(outdir, exist_ok=True)
        stats[pid] = {
            "program": p, "slug": slug, "dir": outdir,
            "hosts": [], "statuses": collections.Counter(),
            "tech": collections.Counter(), "urls": 0,
            "params": collections.Counter(), "param_samples": {},
            "interesting": [], "leads": [], "lead_keys": set(),
            "url_fh": open(os.path.join(outdir, "urls.txt"), "w",
                           encoding="utf-8"),
            "param_fh": open(os.path.join(outdir, "params.tsv"), "w",
                             encoding="utf-8"),
        }
        stats[pid]["param_fh"].write("host\tname\turl\n")
        explicit, roots = scopes[pid]
        with open(os.path.join(outdir, "scope.txt"), "w", encoding="utf-8") as fh:
            fh.write("# explicit\n")
            for h in sorted(explicit):
                fh.write(h + "\n")
            fh.write("# wildcards\n")
            for r in sorted(roots):
                fh.write("*." + r + "\n")

    for row in store.q(
        "SELECT host,status,title,server,tech,url,length FROM hosts"
    ):
        for pid in host_pids.get(row["host"], ()):
            st = stats.get(pid)
            if not st or len(st["hosts"]) >= 5000:
                continue
            st["hosts"].append(dict(row))
            st["statuses"][row["status"]] += 1
            if row["tech"]:
                for t in str(row["tech"]).split(","):
                    if t:
                        st["tech"][t.strip()] += 1

    for row in store.q(
        "SELECT url,host,source,status,content_type,length,title FROM urls"
    ):
        pids = host_pids.get(row["host"])
        if not pids:
            continue
        url = row["url"]
        try:
            path = urllib.parse.urlsplit(url).path or "/"
            qs = urllib.parse.urlsplit(url).query
        except ValueError:
            continue
        for pid in pids:
            st = stats.get(pid)
            if not st:
                continue
            st["urls"] += 1
            st["url_fh"].write(url + "\n")
            if qs:
                seen = set()
                for part in qs.split("&"):
                    name = urllib.parse.unquote(part.split("=", 1)[0])
                    name = name.strip("[]")
                    if name.lower().startswith("params[") and name.endswith("]"):
                        name = name[7:-1]
                    if not name or name in seen or len(name) > 80:
                        continue
                    seen.add(name)
                    st["params"][name] += 1
                    st["param_samples"].setdefault(name, url)
                    st["param_fh"].write(f"{row['host']}\t{name}\t{url}\n")
                    for typ in PARAM_TYPE.get(name.lower(), ()):
                        key = (typ, row["host"], name)
                        if key in st["lead_keys"] or len(st["leads"]) >= 1500:
                            continue
                        st["lead_keys"].add(key)
                        st["leads"].append({
                            "program": pid, "type": typ,
                            "severity": SEVERITY.get(typ, "low"),
                            "host": row["host"], "url": url,
                            "param": name, "source": row["source"],
                            "status": row["status"],
                        })
            if INTERESTING_RE.search(path):
                key = ("endpoint", row["host"], path)
                if key not in st["lead_keys"] and len(st["interesting"]) < 500:
                    st["lead_keys"].add(key)
                    st["interesting"].append({"host": row["host"], "path": path,
                                              "url": url, "status": row["status"]})
                    st["leads"].append({
                        "program": pid, "type": "surface",
                        "severity": "info", "host": row["host"], "url": url,
                        "param": None, "source": row["source"],
                        "status": row["status"],
                    })

    for pid, st in stats.items():
        for fh in (st["url_fh"], st["param_fh"]):
            fh.close()
        leads_path = os.path.join(st["dir"], "leads.jsonl")
        with open(leads_path, "w", encoding="utf-8") as fh:
            for lead in st["leads"]:
                fh.write(json.dumps(lead, sort_keys=True) + "\n")
        with open(os.path.join(st["dir"], "surface.md"), "w",
                  encoding="utf-8") as fh:
            p = st["program"]
            fh.write(f"# {p.get('name')} (`{pid}`)\n\n")
            fh.write(f"- platform: {p.get('platform')}\n")
            fh.write(f"- status: {p.get('status')} · bounty: {p.get('bounty')}\n")
            fh.write(f"- scope: {len(scopes[pid][0])} explicit hosts, "
                     f"{len(scopes[pid][1])} wildcard roots\n")
            fh.write(f"- probed hosts: {len(st['hosts'])} · URLs: {st['urls']}\n")
            fh.write(f"- params: {len(st['params'])} names · leads: {len(st['leads'])}\n\n")
            fh.write("## Status mix\n\n")
            for k, v in st["statuses"].most_common(12):
                fh.write(f"- {k}: {v}\n")
            fh.write("\n## Tech\n\n")
            for k, v in st["tech"].most_common(15):
                fh.write(f"- {k}: {v}\n")
            fh.write("\n## Top parameters\n\n")
            for k, v in st["params"].most_common(30):
                fh.write(f"- `{k}`: {v} URLs\n")
            fh.write("\n## Interesting endpoints\n\n")
            for item in st["interesting"][:80]:
                fh.write(f"- {item['status']} https://{item['host']}{item['path']}\n")
            fh.write("\n## Leads\n\n")
            for lead in st["leads"][:100]:
                fh.write(f"- **{lead['type']}** {lead['severity']} "
                         f"`{lead.get('param') or ''}` {lead['url']}\n")
        if progress:
            progress(pid, {"hosts": len(st["hosts"]), "urls": st["urls"],
                           "leads": len(st["leads"])})
    return stats


# ---------------------------------------------------------------------------
# safe validation -> POCs
# ---------------------------------------------------------------------------
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _get(url, timeout=8):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(
        _NoRedirect(), urllib.request.HTTPSHandler(context=ctx)
    )
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (massrecon; authorized bug-bounty testing)",
    })
    try:
        resp = opener.open(req, timeout=timeout)
        return resp.status, dict(resp.headers), resp.read(4096).decode(
            "utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read(4096).decode(
            "utf-8", "replace")
    except Exception as exc:
        return 0, {}, str(exc)


def _replace_param(url, param, value):
    try:
        parts = urllib.parse.urlsplit(url)
        q = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        q = [(k, value if k == param else v) for k, v in q]
        return urllib.parse.urlunsplit((
            parts.scheme, parts.netloc, parts.path,
            urllib.parse.urlencode(q), parts.fragment,
        ))
    except ValueError:
        return None


MARKER_BASE = "ompXSS7117"
REDIRECT_MARKER_HOST = "omp.example"


def validate_candidate(lead, get=None):
    """One safe check for a redirect/xss lead; returns a POC dict or None.

    redirect: Location host must equal the marker host exactly.
    xss:      a unique marker + '"><b>' must be reflected raw.
    Nothing else is ever sent. `get` is injectable for tests.
    """
    get = get or _get
    url, param = lead.get("url"), lead.get("param") or lead.get("k")
    if not url or not param:
        return None
    if lead["type"] == "redirect":
        probe = _replace_param(url, param, f"https://{REDIRECT_MARKER_HOST}/")
        if not probe:
            return None
        status, headers, body = get(probe)
        loc = headers.get("Location") or headers.get("location") or ""
        try:
            loc_host = (urllib.parse.urlsplit(loc).hostname or "").lower()
        except ValueError:
            loc_host = ""
        if status in (301, 302, 303, 307, 308) and loc_host == REDIRECT_MARKER_HOST:
            return {"type": "open_redirect", "url": probe,
                    "evidence": f"{status} Location: {loc}", "original": url}
    elif lead["type"] == "xss":
        marker = MARKER_BASE + str(int(time.time()))[-4:]
        payload = marker + '\"><b>'
        probe = _replace_param(url, param, payload)
        if not probe:
            return None
        status, headers, body = get(probe)
        if status == 200 and payload in body:
            idx = body.find(payload)
            snippet = body[max(0, idx - 80):idx + len(payload) + 80]
            return {"type": "reflected_xss", "url": probe,
                    "evidence": f"{status}; raw payload reflected: {snippet!r}",
                    "original": url}
    return None


def validate(stats, max_per_program=20, progress=None):
    for pid, st in stats.items():
        candidates = [l for l in st["leads"]
                      if l["type"] in ("xss", "redirect")][:max_per_program]
        pocs = []
        for lead in candidates:
            if not lead.get("param"):
                continue
            poc = validate_candidate(lead)
            if poc:
                pocs.append(poc)
            time.sleep(0.5)
        with open(os.path.join(st["dir"], "pocs.md"), "w",
                  encoding="utf-8") as fh:
            fh.write(f"# Candidate POCs — {st['program'].get('name')}\n\n")
            fh.write("Reflection/redirect validation only. No exploit payloads.\n\n")
            if not pocs:
                fh.write("No safely-confirmed POCs in this run.\n")
            for poc in pocs:
                fh.write(f"## {poc['type']}\n\n")
                fh.write(f"- request: `{poc['url']}`\n")
                fh.write(f"- origin: `{poc['original']}`\n")
                fh.write(f"- evidence: {poc['evidence']}\n\n")
        st["pocs"] = len(pocs)
        if progress:
            progress(pid, {"pocs": st["pocs"]})
    return stats
