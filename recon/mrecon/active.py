"""Active recon stages: enum, dns, probe, urls, passive (+ check, lead,
validate, export for distributed units).

Each kind has one `run_<kind>(store, targets, program, timeout)` that owns
the tool logic. The local loop calls it through `<stage>_stage` with due-*
targets; the distributed worker calls it with a unit's targets and a
Recorder in place of the Store.

All stages are bounded, resume-safe and only touch in-scope assets
(subdomains.scoped=1). Tools are the local ProjectDiscovery binaries;
outputs are parsed with the same validators as the artifact importer.
"""
import json
import os
import re
import resource
import shutil
import subprocess
import tempfile
import time

from . import parsers
from .db import iso_ago, now_iso

HOME = os.path.expanduser("~")
TOOL_CANDIDATES = {
    "subfinder": ["/home/axrva/go/bin/subfinder", "subfinder"],
    "assetfinder": ["/home/axrva/go/bin/assetfinder", "assetfinder"],
    "dnsx": ["/home/axrva/go/bin/dnsx", "dnsx"],
    "httpx": ["/home/axrva/go/bin/httpx", "/home/axrva/argus-base/external-binaries/pd-httpx", "httpx"],
    "katana": ["/home/axrva/go/bin/katana", "katana"],
    "gau": ["/home/axrva/go/bin/gau", "gau"],
    "waybackurls": ["/home/axrva/go/bin/waybackurls", "waybackurls"],
}
DNS_LINE = re.compile(r"^(\S+)\s+\[([A-Za-z0-9]+)\]\s+\[([^\]]+)\]")
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP_DIR = os.environ.get("MASRECON_TMP") or os.path.join(PROJECT_ROOT, "tmp")


def _tmpfile(suffix=".txt"):
    os.makedirs(TMP_DIR, exist_ok=True)
    return tempfile.NamedTemporaryFile(
        "w", suffix=suffix, delete=False, dir=TMP_DIR)


def cleanup_tmp(max_age=86400):
    """Remove stale stage temp files left by a kill -9."""
    if not os.path.isdir(TMP_DIR):
        return 0
    now = time.time()
    removed = 0
    for name in os.listdir(TMP_DIR):
        path = os.path.join(TMP_DIR, name)
        try:
            if os.path.isfile(path) and now - os.path.getmtime(path) > max_age:
                os.unlink(path)
                removed += 1
        except OSError:
            pass
    return removed


def tool(name):
    override = os.environ.get("MASRECON_" + name.upper())
    if override and os.path.exists(override):
        return override
    for cand in TOOL_CANDIDATES.get(name, [name]):
        if os.path.isabs(cand):
            if os.path.exists(cand):
                return cand
        else:
            found = shutil.which(cand)
            if found:
                return found
    return None


def run_tool(cmd, stdin_text=None, timeout=600, max_output_bytes=None):
    """Run a recon binary, returning (rc, stdout, stderr, timed_out)."""
    preexec_fn = None
    if max_output_bytes:
        def preexec_fn():
            resource.setrlimit(resource.RLIMIT_FSIZE,
                               (max_output_bytes, max_output_bytes))
    try:
        p = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, preexec_fn=preexec_fn,
        )
    except OSError as exc:
        return 127, "", str(exc), False
    timed_out = False
    try:
        out, err = p.communicate(stdin_text, timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        p.kill()
        try:
            out, err = p.communicate(timeout=10)
        except Exception:
            out, err = "", ""
    return p.returncode, out or "", err or "", timed_out


TIMEOUT_BIN = shutil.which("timeout") or "/usr/bin/timeout"


def stream_tool(cmd, timeout=600, max_lines=200000,
                max_bytes=512 * 1024 * 1024, stats=None):
    """Yield stdout lines with a hard line/byte cap and timeout.

    Used for crawlers whose output can be unbounded. The child is killed when
    the cap is hit, so Python never buffers gigabytes of JSONL.
    """
    stats = stats if stats is not None else {}
    stats.update({"lines": 0, "bytes": 0, "truncated": False,
                  "timed_out": False, "rc": None})
    have_timeout = os.path.exists(TIMEOUT_BIN)
    wrapped = ([TIMEOUT_BIN, "-k", "5", str(int(timeout))] + cmd
               if have_timeout else cmd)
    try:
        p = subprocess.Popen(
            wrapped, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, bufsize=1,
        )
    except OSError as exc:
        stats["error"] = str(exc)
        return
    timer = None
    if not have_timeout:
        # minimal runtimes (Lambda) may lack coreutils `timeout`
        import threading

        def _expire():
            stats["timer_fired"] = True
            p.kill()
        timer = threading.Timer(timeout, _expire)
        timer.daemon = True
        timer.start()
    try:
        for line in p.stdout:
            stats["lines"] += 1
            stats["bytes"] += len(line)
            yield line
            if stats["lines"] >= max_lines or stats["bytes"] >= max_bytes:
                stats["truncated"] = True
                p.kill()
                break
    finally:
        if timer:
            timer.cancel()
        try:
            rc = p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()
            rc = -9
        stats["rc"] = rc
        stats["timed_out"] = rc == 124 or bool(stats.get("timer_fired"))
        try:
            p.stdout.close()
        except Exception:
            pass


def _emit(progress, **kw):
    if progress:
        progress(kw)


# ---------------------------------------------------------------------------
# rate limiting (python-side requests: check / validate)
# ---------------------------------------------------------------------------
class Limiter:
    """Token pacing: <= per_host req/s per host and <= global_rps overall.

    Thread-safe; `wait(host)` blocks until a request to host is allowed.
    """

    def __init__(self, global_rps=150, per_host=3):
        import threading
        self.global_gap = 1.0 / max(1, global_rps)
        self.host_gap = 1.0 / max(1, per_host)
        self.lock = threading.Lock()
        self.next_global = 0.0
        self.next_host = {}

    def wait(self, host):
        while True:
            with self.lock:
                now = time.monotonic()
                ready = max(self.next_global, self.next_host.get(host, 0.0))
                if ready <= now:
                    self.next_global = now + self.global_gap
                    self.next_host[host] = now + self.host_gap
                    if len(self.next_host) > 50000:
                        self.next_host = {h: t for h, t in self.next_host.items()
                                          if t > now}
                    return
                delay = ready - now
            time.sleep(min(delay, 1.0))


def _rate_split(rate, hosts):
    """Global tool rate, capped at 3 req/s per distinct host."""
    return max(1, min(int(rate), 3 * max(1, len(hosts))))


# ---------------------------------------------------------------------------
# subdomain enumeration
# ---------------------------------------------------------------------------
def run_enum(store, targets, program=None, timeout=600, patterns=None):
    """subfinder over wildcard roots. targets: roots ("example.com")."""
    exe = tool("subfinder")
    if not exe:
        raise RuntimeError("subfinder not found")
    roots = {}
    for t in targets:
        r = t.lower().removeprefix("*.")
        if r:
            roots[r] = (patterns or {}).get(r, "*." + r)
    counts = {"domains": 0, "found": 0, "new": 0, "timed_out": 0}
    if not roots:
        return counts
    with _tmpfile(".txt") as fh:
        fh.write("\n".join(roots) + "\n")
        list_path = fh.name
    count_fn = getattr(store, "subdomain_count", None)
    try:
        cmd = [exe, "-dL", list_path, "-all", "-silent", "-timeout", "10",
               "-t", "10", "-rl", "10"]
        stats = {}
        found_by_root = {}
        ts = now_iso()
        batch = []

        def flush():
            before = count_fn() if count_fn else 0
            store.upsert_subdomains(batch)
            if count_fn:
                counts["new"] += count_fn() - before
            batch.clear()
            store.commit()

        for line in stream_tool(
            cmd, timeout=timeout, max_lines=50000,
            max_bytes=256 * 1024 * 1024, stats=stats,
        ):
            h = parsers.norm_host(line)
            if not h:
                continue
            root = next(
                (r for r in roots if h == r or h.endswith("." + r)), None
            )
            if not root:
                continue
            found_by_root[root] = found_by_root.get(root, 0) + 1
            batch.append((h, 1, None, None))
            if len(batch) >= 5000:
                flush()
        if batch:
            flush()
        counts["found"] = sum(found_by_root.values())
        counts["domains"] = len(roots)
        counts["timed_out"] = 1 if stats.get("timed_out") else 0
        counts["truncated"] = 1 if stats.get("truncated") else 0
        for root, pattern in roots.items():
            store.mark_enum(pattern, found_by_root.get(root, 0), ts=ts)
        store.commit()
    finally:
        try:
            os.unlink(list_path)
        except OSError:
            pass
    return counts


def enum_stage(store, limit=2, days=7, timeout=600, progress=None):
    rows = store.due_wildcards(iso_ago(days=days), limit)
    if not rows:
        return {"domains": 0, "found": 0, "new": 0, "timed_out": 0}
    patterns = {row["root"].lower(): row["pattern"] for row in rows}
    counts = run_enum(store, list(patterns), timeout=timeout, patterns=patterns)
    _emit(progress, stage="enum", **counts)
    return counts


# ---------------------------------------------------------------------------
# DNS resolution
# ---------------------------------------------------------------------------
def run_dns(store, targets, program=None, timeout=600):
    """dnsx A/AAAA + CNAME. targets: hosts.

    `-nc` matters: dnsx colours its output even into a pipe, and the
    coloured lines never match DNS_LINE (every host used to be marked
    unresolved and dropped from probing).
    """
    exe = tool("dnsx")
    if not exe:
        raise RuntimeError("dnsx not found")
    hosts = [h for h in targets if h]
    counts = {"hosts": len(hosts), "resolved": 0, "ips": 0, "cnames": 0,
              "timed_out": 0}
    if not hosts:
        return counts
    hostset = set(hosts)
    cmd = [exe, "-silent", "-nc", "-a", "-cname", "-resp", "-threads", "200",
           "-timeout", "5", "-retry", "1"]
    rc, out, err, timed_out = run_tool(
        cmd, stdin_text="\n".join(hosts) + "\n", timeout=timeout
    )
    seen = set()
    by_host = {}
    ts = now_iso()
    for line in out.splitlines():
        m = DNS_LINE.match(ANSI_RE.sub("", line).strip())
        if not m:
            continue
        host = parsers.norm_host(m.group(1))
        rtype = m.group(2).upper()
        value = m.group(3).strip()
        if not host or host not in hostset:
            continue
        seen.add(host)
        entry = by_host.setdefault(host, {"ips": [], "cnames": []})
        if rtype in ("A", "AAAA"):
            ip = parsers.norm_ip(value)
            if ip:
                entry["ips"].append(ip)
                counts["ips"] += 1
        elif rtype in ("CNAME", "ANAME"):
            c = value.rstrip(".").lower()
            if c:
                entry["cnames"].append(c)
                counts["cnames"] += 1
    counts["resolved"] = len(seen)
    if rc != 0 and not out:
        counts["error"] = (err or "dnsx failed")[:300]
        return counts
    unresolved = []
    for host in hosts:
        entry = by_host.get(host)
        if entry:
            store.mark_dns_result(host, entry["ips"], entry["cnames"], ts=ts)
        elif not timed_out:
            # only a completed run proves a name does not resolve
            unresolved.append(host)
    if unresolved:
        store.mark_dns(unresolved, resolved=0, ts=ts)
    store.commit()
    counts["timed_out"] = 1 if timed_out else 0
    return counts


def dns_stage(store, limit=5000, days=3, timeout=600, progress=None):
    rows = store.due_dns(iso_ago(days=days), limit)
    counts = run_dns(store, [r[0] for r in rows], timeout=timeout)
    if rows:
        _emit(progress, stage="dns", **counts)
    return counts


# ---------------------------------------------------------------------------
# HTTP probe
# ---------------------------------------------------------------------------
def _httpx_row(obj):
    host = parsers.norm_host(obj.get("host") or obj.get("input") or "")
    url = obj.get("url") or obj.get("final_url")
    if not host and url:
        host, _, _ = parsers.split_url(url or "")
    if not host:
        return None
    status = obj.get("status_code")
    if status is None:
        return None
    ips = obj.get("a") or obj.get("aaaa") or []
    ip = parsers.norm_ip(obj.get("host_ip") or "")
    if not ip and isinstance(ips, list) and ips:
        ip = parsers.norm_ip(ips[0])
    cname = obj.get("cname")
    if isinstance(cname, list):
        cname = cname[0] if cname else None
    tech = obj.get("tech")
    if isinstance(tech, list):
        tech = ",".join(str(x) for x in tech[:6])
    return {
        "host": host,
        "scheme": obj.get("scheme") or (url.split(":", 1)[0] if url else "https"),
        "url": url,
        "status": int(status),
        "final_url": obj.get("final_url"),
        "title": (obj.get("title") or None),
        "server": obj.get("webserver"),
        "tech": tech or None,
        "waf": obj.get("cdn_name"),
        "content_type": obj.get("content_type"),
        "length": obj.get("content_length"),
        "ip": ip,
        "cname": cname.rstrip(".") if isinstance(cname, str) else cname,
        "source": "probe:httpx",
    }


def run_probe(store, targets, program=None, timeout=600, threads=50, rate=100):
    """httpx probe. targets: hosts. httpx sends <= 2 requests per host
    (https, then http), so the per-host rate stays well under 3 req/s."""
    exe = tool("httpx")
    if not exe:
        raise RuntimeError("httpx not found (ProjectDiscovery)")
    hosts = [h for h in targets if h]
    counts = {"hosts": len(hosts), "live": 0, "urls": 0, "params": 0,
              "timed_out": 0}
    if not hosts:
        return counts
    with _tmpfile(".txt") as fh:
        fh.write("\n".join(hosts) + "\n")
        list_path = fh.name
    try:
        cmd = [exe, "-l", list_path, "-silent", "-json", "-sc", "-title",
               "-td", "-server", "-cname", "-threads", str(threads),
               "-rl", str(rate), "-timeout", "8", "-retries", "0", "-nc"]
        rc, out, err, timed_out = run_tool(cmd, timeout=timeout)
        seen = set()
        url_rows = []
        ts = now_iso()
        for line in out.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except (json.JSONDecodeError, ValueError):
                continue
            row = _httpx_row(obj)
            if not row:
                continue
            row["last_probe"] = ts
            seen.add(row["host"])
            counts["live"] += 1
            store.probe_host(row)
            if row["url"]:
                host, _path, _query = parsers.split_url(row["url"])
                url_rows.append((row["url"], host, "probe:httpx", row["status"],
                                 row["content_type"], row["length"], row["title"]))
                if "?" in row["url"]:
                    counts["params"] += 1
            if row["ip"]:
                store.mark_resolved(row["host"], row["ip"], ts=ts)
        if rc == 0 and not timed_out:
            dead = [h for h in hosts if h not in seen]
            if dead:
                store.mark_dead(dead, ts=ts)
        if url_rows:
            store.add_urls(url_rows)
            counts["urls"] = len(url_rows)
        store.commit()
        counts["timed_out"] = 1 if timed_out else 0
        counts["dead"] = len(hosts) - len(seen) if not timed_out else 0
    finally:
        try:
            os.unlink(list_path)
        except OSError:
            pass
    return counts


def probe_stage(store, limit=1000, days=7, threads=50, rate=100,
                timeout=600, progress=None):
    rows = store.due_probe(iso_ago(days=days), limit)
    counts = run_probe(store, [r[0] for r in rows], timeout=timeout,
                       threads=threads, rate=rate)
    if rows:
        _emit(progress, stage="probe", **counts)
    return counts


# ---------------------------------------------------------------------------
# active crawl (katana)
# ---------------------------------------------------------------------------
def run_crawl(store, targets, program=None, timeout=300, depth=2, rate=30,
              concurrency=5, max_urls=100000,
              max_output_bytes=256 * 1024 * 1024):
    """katana crawl. targets: live URLs."""
    exe = tool("katana")
    if not exe:
        raise RuntimeError("katana not found")
    targets = [t for t in targets if t]
    counts = {"hosts": len(targets), "urls": 0, "params": 0, "timed_out": 0,
              "truncated": 0}
    if not targets:
        return counts
    hosts = {parsers.split_url(t)[0] for t in targets}
    with _tmpfile(".txt") as fh:
        fh.write("\n".join(targets) + "\n")
        in_path = fh.name
    try:
        cmd = [exe, "-list", in_path, "-jsonl", "-silent", "-d", str(depth),
               "-jc", "-kf", "all", "-fs", "fqdn",
               "-rl", str(_rate_split(rate, hosts)),
               "-c", str(concurrency), "-timeout", "10", "-fsu", "-ob",
               "-or"]
        ts = now_iso()
        url_rows = []
        stats = {}
        for line in stream_tool(
            cmd, timeout=timeout, max_lines=max_urls,
            max_bytes=max_output_bytes, stats=stats,
        ):
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except (json.JSONDecodeError, ValueError):
                continue
            req = obj.get("request") or {}
            endpoint = req.get("endpoint") or obj.get("url") or ""
            u = parsers.norm_url(endpoint)
            if not u:
                continue
            host, _path, _query = parsers.split_url(u)
            if not host:
                continue
            url_rows.append((u, host, "crawl:katana", None, None, None, None))
            if "?" in u:
                counts["params"] += 1
            if len(url_rows) >= 5000:
                store.add_urls(url_rows)
                counts["urls"] += len(url_rows)
                url_rows.clear()
                store.commit()
        if url_rows:
            store.add_urls(url_rows)
            counts["urls"] += len(url_rows)
        store.mark_crawl(targets, ts=ts)
        store.commit()
        counts["timed_out"] = 1 if stats.get("timed_out") else 0
        counts["truncated"] = 1 if stats.get("truncated") else 0
    finally:
        try:
            os.unlink(in_path)
        except OSError:
            pass
    return counts


def urls_stage(store, limit=10, days=7, depth=2, rate=30, concurrency=5,
               timeout=300, max_urls=100000, max_output_bytes=256 * 1024 * 1024,
               progress=None):
    rows = store.due_crawl(iso_ago(days=days), limit)
    counts = run_crawl(store, [r[0] for r in rows], timeout=timeout,
                       depth=depth, rate=rate, concurrency=concurrency,
                       max_urls=max_urls, max_output_bytes=max_output_bytes)
    if rows:
        _emit(progress, stage="urls", **counts)
    return counts


# ---------------------------------------------------------------------------
# passive URL sources (gau / waybackurls)
# ---------------------------------------------------------------------------
def run_passive(store, targets, program=None, timeout=60, max_urls=50000,
                max_output_bytes=256 * 1024 * 1024, progress=None,
                per_root=None):
    """gau (or waybackurls) per root. targets: roots. Archive traffic only.
    `timeout` bounds the whole call; `per_root` bounds each root."""
    exe = tool("gau")
    roots = [t.lower().removeprefix("*.") for t in targets if t]
    counts = {"roots": len(roots), "urls": 0, "params": 0, "timed_out": 0,
              "truncated": 0}
    deadline = time.monotonic() + timeout
    for root in roots:
        left = int(deadline - time.monotonic())
        if left < 5:
            counts["timed_out"] += 1
            break
        if per_root:
            left = min(left, int(per_root))
        if exe:
            cmd = [exe, "--threads", "4", "--timeout", "20", "--retries", "1", root]
        else:
            wb = tool("waybackurls")
            if not wb:
                raise RuntimeError("gau/waybackurls not found")
            cmd = [wb, root]
        url_rows = []
        stats = {}
        ts = now_iso()
        for line in stream_tool(
            cmd, timeout=left, max_lines=max_urls,
            max_bytes=max_output_bytes, stats=stats,
        ):
            u = parsers.norm_url(line)
            if not u:
                continue
            host, _path, _query = parsers.split_url(u)
            if not host:
                continue
            url_rows.append((u, host, "passive:gau", None, None, None, None))
            if "?" in u:
                counts["params"] += 1
            if len(url_rows) >= 5000:
                store.add_urls(url_rows)
                counts["urls"] += len(url_rows)
                url_rows.clear()
                store.commit()
        if url_rows:
            store.add_urls(url_rows)
            counts["urls"] += len(url_rows)
        store.mark_passive(root, ts=ts)
        store.commit()
        counts["timed_out"] += 1 if stats.get("timed_out") else 0
        counts["truncated"] += 1 if stats.get("truncated") else 0
        _emit(progress, stage="passive", root=root, **counts)
    return counts


def passive_stage(store, limit=2, days=7, timeout=60, max_urls=50000,
                  max_output_bytes=256 * 1024 * 1024, progress=None,
                  total_timeout=None):
    """`timeout` is per root; `total_timeout` (loop --deadline) caps all."""
    rows = store.due_passive(iso_ago(days=days), limit)
    total = timeout * max(1, len(rows))
    if total_timeout:
        total = min(total, int(total_timeout))
    return run_passive(store, [r[0] for r in rows], timeout=total,
                       per_root=timeout, max_urls=max_urls,
                       max_output_bytes=max_output_bytes, progress=progress)


# ---------------------------------------------------------------------------
# exposure checks (stdlib, 6 fixed paths, signature match only)
# ---------------------------------------------------------------------------
# (name, path, severity, matcher(status, body_bytes)). Only the fact of a
# match is stored, never the response body (no secrets leave the target).
CHECK_PATHS = (
    ("git", "/.git/HEAD", "medium",
     lambda s, b: s == 200 and b.startswith(b"ref: refs/")),
    ("env", "/.env", "medium",
     lambda s, b: s == 200 and b"<html" not in b[:512].lower()
     and re.search(rb"(?m)^[A-Z][A-Z0-9_]{2,}=", b) is not None),
    ("ds_store", "/.DS_Store", "low",
     lambda s, b: s == 200 and b[4:8] == b"Bud1"),
    ("server_status", "/server-status", "low",
     lambda s, b: s == 200 and b"Apache Server Status" in b),
    ("actuator", "/actuator/health", "info",
     lambda s, b: s == 200 and b'"status"' in b
     and (b'"UP"' in b or b'"DOWN"' in b)),
    ("openapi", "/swagger.json", "info",
     lambda s, b: s == 200 and (b'"swagger"' in b or b'"openapi"' in b)),
)


def _fetch(url, timeout=8, limit=4096):
    """GET without following redirects. -> (status, body bytes)."""
    import ssl
    import urllib.error
    import urllib.request

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(
        _NoRedirect(), urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (massrecon; authorized bug-bounty testing)"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read(limit)
    except urllib.error.HTTPError as exc:
        return exc.code, b""
    except Exception:
        return 0, b""


def run_check(store, targets, program=None, timeout=600, rate=150,
              limiter=None, fetch=None, threads=20):
    """6 exposure paths per host over https (http fallback if https never
    connects). Matches become `leads` rows of type exposure:<name>."""
    from concurrent.futures import ThreadPoolExecutor
    fetch = fetch or _fetch
    limiter = limiter or Limiter(global_rps=rate, per_host=3)
    hosts = [h for h in targets if h]
    counts = {"hosts": len(hosts), "requests": 0, "hits": 0, "unreachable": 0,
              "timed_out": 0}
    deadline = time.monotonic() + timeout
    ts = now_iso()
    rows = []

    def one(host):
        hits, reqs = [], 0
        base = None
        for scheme in ("https", "http"):
            if time.monotonic() > deadline:
                return hits, reqs, "timeout"
            limiter.wait(host)
            status, body = fetch(f"{scheme}://{host}{CHECK_PATHS[0][1]}")
            reqs += 1
            if status:
                base = f"{scheme}://{host}"
                first = (status, body)
                break
        if not base:
            return hits, reqs, "unreachable"
        for i, (name, path, sev, match) in enumerate(CHECK_PATHS):
            if time.monotonic() > deadline:
                return hits, reqs, "timeout"
            if i == 0:
                status, body = first
            else:
                limiter.wait(host)
                status, body = fetch(base + path)
                reqs += 1
            if match(status, body):
                hits.append({"program": program or "", "type": "exposure:" + name,
                             "host": host, "k": path, "url": base + path,
                             "severity": sev, "source": "check", "status": status,
                             "validated": 1,
                             "evidence": f"{status}; signature matched; "
                                         f"{len(body)} bytes read"})
        return hits, reqs, None

    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        for hits, reqs, why in pool.map(one, hosts):
            counts["requests"] += reqs
            counts["hits"] += len(hits)
            rows.extend(hits)
            if why == "unreachable":
                counts["unreachable"] += 1
            elif why == "timeout":
                counts["timed_out"] = 1
    if rows:
        store.add_leads(rows, ts=ts)
    store.commit()
    return counts


# ---------------------------------------------------------------------------
# leads (offline) and safe validation
# ---------------------------------------------------------------------------
def run_lead(store, targets, program=None, timeout=60):
    """Classify URLs into typed leads. No network."""
    from .pipeline import classify_url
    counts = {"urls": 0, "leads": 0}
    rows = []
    ts = now_iso()
    for url in targets:
        counts["urls"] += 1
        for lead in classify_url(url):
            lead.update(program=program or "", source="lead")
            rows.append(lead)
    if rows:
        store.add_leads(rows, ts=ts)
        counts["leads"] = len(rows)
    store.commit()
    return counts


def run_validate(store, targets, program=None, timeout=300, rate=150,
                 limiter=None, get=None, max_per_url=3):
    """Marker reflection / redirect-Location host equality on redirect- and
    xss-shaped parameters of the given URLs. Nothing else is sent."""
    from .pipeline import classify_url, validate_candidate
    limiter = limiter or Limiter(global_rps=rate, per_host=3)
    counts = {"urls": len(targets), "candidates": 0, "requests": 0,
              "confirmed": 0, "timed_out": 0}
    deadline = time.monotonic() + timeout
    ts = now_iso()
    rows = []
    for url in targets:
        cands = [l for l in classify_url(url)
                 if l["type"] in ("redirect", "xss")][:max_per_url]
        for lead in cands:
            if time.monotonic() > deadline:
                counts["timed_out"] = 1
                break
            counts["candidates"] += 1
            limiter.wait(lead["host"])
            counts["requests"] += 1
            poc = validate_candidate(lead, get=get)
            row = dict(lead, program=program or "", source="validate",
                       validated=1 if poc else 0,
                       evidence=(poc or {}).get("evidence"))
            if poc:
                counts["confirmed"] += 1
                row["type"] = poc["type"]
                row["url"] = poc["url"]
            rows.append(row)
    if rows:
        store.add_leads(rows, ts=ts)
    store.commit()
    return counts


def run_export(store, targets=None, program=None, timeout=600):
    """Flat export of the full local DB (laptop only)."""
    from . import export
    if not hasattr(store, "iter_export"):
        raise RuntimeError("export needs the full local DB")
    inv = export.export_all(store)
    return {"elapsed_s": inv.get("elapsed_s"), "counts": inv.get("counts")}


RUNNERS = {
    "enum": run_enum,
    "dns": run_dns,
    "probe": run_probe,
    "crawl": run_crawl,
    "passive": run_passive,
    "check": run_check,
    "lead": run_lead,
    "validate": run_validate,
    "export": run_export,
}


# ---------------------------------------------------------------------------
# handoff
# ---------------------------------------------------------------------------
def scoped_targets(store, live_only=False, limit=None):
    sql = (
        "SELECT s.host, h.status, h.url, h.title, h.tech FROM subdomains s "
        "LEFT JOIN hosts h ON h.host=s.host WHERE s.scoped=1"
    )
    if live_only:
        sql += " AND h.status IN (200,201,202,203,204,301,302,303,307,308,401,403)"
    sql += " ORDER BY s.host"
    if limit:
        sql += f" LIMIT {int(limit)}"
    return store.q(sql).fetchall()
