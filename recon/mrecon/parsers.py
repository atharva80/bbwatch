"""Line/JSONL parsers for recon artifacts.

Everything is validated: hostnames, IPv4/IPv6, URLs, paths. Unrecognized
tokens are dropped instead of polluting the store. One parser used by both
the artifact importer and the live stages keeps semantics identical.
"""
import ipaddress
import json
import re
from urllib.parse import urlsplit, urlunsplit

HOST_RE = re.compile(
    r"^(?=.{1,253}\.?$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+"
    r"[a-z][a-z0-9-]{0,62}\.?$",
    re.I,
)
URL_START_RE = re.compile(r"^https?://[^\s\"'<>]+", re.I)
LINE_URL_RE = re.compile(r"^https?://[^\s,\"'<>|]+", re.I)
URL_ANY_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)
CSV_TAIL_RE = re.compile(r",(?:\d{4}-\d{2}-\d{2}T|(?:katana|path|liveness|probe|gau|passive|bbpipe|artifact|h1|bugcrowd|intigriti|ywh))", re.I)
BAD_PATH_CHARS = set('"\'`()[]\\,;=?&<>|#')
PATH_RE = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/{}$:-]+$")
IP_RE = re.compile(
    r"^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-f:]{3,45}$", re.I
)

# TLDs that are overwhelmingly file extensions in recon dumps, not real hosts.
FILE_TLDS = {
    "js", "mjs", "cjs", "ts", "tsx", "jsx", "map", "json", "jsonl", "md",
    "html", "htm", "css", "scss", "less", "png", "jpg", "jpeg", "gif", "svg",
    "ico", "woff", "woff2", "ttf", "eot", "pdf", "mp4", "webm", "mp3", "txt",
    "log", "py", "pyc", "go", "rb", "java", "class", "jar", "sol", "rs", "c",
    "cpp", "h", "hpp", "sh", "bash", "zsh", "yml", "yaml", "toml", "ini",
    "cfg", "conf", "xml", "csv", "tsv", "sql", "db", "sqlite", "zip", "gz",
    "tgz", "tar", "rar", "7z", "exe", "dll", "bin", "apk", "ipa", "dmg",
    "iso", "img", "bak", "old", "tmp", "lock", "min", "bundle", "chunk",
    "wasm", "sample", "reference", "mdx",
}
URL_KEYS = {
    "url", "uri", "endpoint", "matched-at", "matched_at", "matchedat",
    "final_url", "final-url", "location", "request_url",
}
HOST_KEYS = {
    "host", "hostname", "domain", "subdomain", "fqdn", "name", "value",
    "input", "target", "asset", "asset_identifier", "asset-identifier",
    "host_name", "site",
}
IP_KEYS = {"ip", "ip_address", "ipaddress", "remote_ip", "addr"}
IP_LIST_KEYS = {"a", "aaaa", "ips", "addresses", "ipv4", "ipv6"}
CNAME_KEYS = {"cname", "cnames", "canonical_name", "canonical-name"}
MAX_LINE = 2 * 1024 * 1024


class Parsed:
    __slots__ = (
        "hosts", "urls", "ips", "cnames", "paths", "wildcards", "dns_pairs",
        "cname_pairs", "params", "status", "title", "server", "tech", "length",
        "content_type", "host", "scheme",
    )

    def __init__(self):
        self.hosts = set()
        self.urls = set()
        self.ips = set()
        self.cnames = set()
        self.paths = set()
        self.wildcards = set()
        self.dns_pairs = set()
        self.cname_pairs = set()
        self.params = set()
        self.status = None
        self.title = None
        self.server = None
        self.tech = None
        self.length = None
        self.content_type = None
        self.host = None
        self.scheme = None

    def any(self):
        return bool(
            self.hosts or self.urls or self.ips or self.cnames or self.paths
            or self.wildcards or self.dns_pairs or self.cname_pairs
        )


def clean_url(url):
    """Trim a CSV/TSV record tail accidentally glued onto a URL."""
    if not isinstance(url, str) or "," not in url:
        return url
    idx = url.find(",")
    if CSV_TAIL_RE.search(url[idx:]):
        return url[:idx]
    return url


def norm_path(token):
    if not token or not isinstance(token, str):
        return None
    p = token.strip()
    if not p.startswith("/") or p.startswith("//") or len(p) < 2 or len(p) > 500:
        return None
    if any(ch in BAD_PATH_CHARS for ch in p) or any(ch.isspace() for ch in p):
        return None
    if "*" in p or ".." in p:
        return None
    if not re.search(r"[A-Za-z0-9_]", p):
        return None
    return p


def norm_host(token):
    if not token or not isinstance(token, str):
        return None
    t = token.strip().strip("\"'`,;()[]{}<>").strip().lower()
    t = t.rstrip(".")
    if not t or len(t) > 253 or " " in t or "/" in t or "*" in t or "@" in t:
        return None
    if t.startswith(".") or t.endswith("."):
        return None
    if t.count(".") < 1:
        return None
    if not HOST_RE.match(t):
        return None
    tld = t.rsplit(".", 1)[-1].lower()
    if tld in FILE_TLDS or not tld.strip("-"):
        return None
    return t


def norm_ip(token):
    if not token or not isinstance(token, str):
        return None
    t = token.strip().strip("\"'`,;()[]<>").strip()
    try:
        return str(ipaddress.ip_address(t))
    except ValueError:
        return None


def norm_url(token):
    if not token or not isinstance(token, str):
        return None
    t = token.strip().strip("\"'`,;()[]<>").rstrip(".,;:)")
    if t.startswith("//"):
        t = "https:" + t
    m = URL_START_RE.match(t)
    if not m:
        return None
    u = m.group(0)
    try:
        p = urlsplit(u)
    except ValueError:
        return None
    host = norm_host(p.hostname or "")
    if not host:
        return None
    try:
        port = p.port
    except ValueError:
        port = None
    netloc = host if not port else f"{host}:{port}"
    path = p.path or "/"
    return urlunsplit((p.scheme.lower(), netloc, path, p.query, ""))


def split_url(url):
    try:
        p = urlsplit(url)
    except ValueError:
        return None, "/", ""
    return (p.hostname or "").lower(), (p.path or "/"), (p.query or "")


def _tl(p, url):
    host, path, query = split_url(url)
    if host:
        p.hosts.add(host)
    if url:
        p.urls.add(url)
    if query:
        for part in query.split("&"):
            name = part.split("=", 1)[0]
            if name and len(name) <= 200:
                p.params.add(name)


def add_host(p, token):
    h = norm_host(token)
    if h:
        p.hosts.add(h)
        if p.host is None:
            p.host = h
        if not p.scheme:
            p.scheme = "https"
    return h


def add_url(p, token):
    u = norm_url(token)
    if u:
        _tl(p, u)
        host, _, _ = split_url(u)
        if host and p.host is None:
            p.host = host
            p.scheme = u.split(":", 1)[0]
    return u


def add_cname(p, host, cname):
    h = norm_host(host)
    c = (cname or "").strip().strip("\"'`,;()[]<>").rstrip(".").lower()
    if h and c and c != h and "." in c and len(c) <= 253 and " " not in c:
        p.cnames.add(c)
        p.cname_pairs.add((h, c))


def add_dns(p, host, ip):
    h = norm_host(host)
    i = norm_ip(ip)
    if h and i:
        p.dns_pairs.add((h, i))
        p.ips.add(i)


def _brackets(rest):
    return [g.strip() for g in re.findall(r"\[([^\]]*)\]", rest)]


def _status_from(s):
    if not s:
        return None
    s = s.strip()
    if "," in s:
        parts = [x.strip() for x in s.split(",") if x.strip()]
        if parts and parts[-1].isdigit():
            return int(parts[-1])
    return int(s) if s.isdigit() else None


def parse_httpx_plain(line, p):
    m = LINE_URL_RE.match(line)
    if not m:
        return False
    add_url(p, m.group(0))
    groups = _brackets(line[m.end():])
    if groups:
        p.status = _status_from(groups[0])
        if len(groups) > 1 and groups[1]:
            p.title = groups[1][:300]
        if len(groups) > 2 and groups[2]:
            p.server = groups[2][:120]
        if len(groups) > 3 and groups[3]:
            p.tech = groups[3][:300]
    return True


def _json_extract(obj, p, depth=0):
    if isinstance(obj, dict):
        # Katana: {"request":{"endpoint":...},"response":{"status_code":...},...}
        req = obj.get("request")
        if isinstance(req, dict) and "endpoint" in req:
            add_url(p, req.get("endpoint"))
            resp = obj.get("response")
            if isinstance(resp, dict):
                if p.status is None:
                    p.status = _status_from(str(resp.get("status_code") or ""))
                ct = resp.get("headers", {}) if isinstance(resp.get("headers"), dict) else {}
                if p.content_type is None:
                    p.content_type = ct.get("Content-Type") or ct.get("content-type")
            return
        for k, v in obj.items():
            if v is None:
                continue
            lk = k.lower()
            if isinstance(v, str):
                if lk in URL_KEYS or v.startswith(("http://", "https://")):
                    add_url(p, v)
                elif lk in HOST_KEYS:
                    add_host(p, v)
                elif lk in IP_KEYS:
                    ip = norm_ip(v)
                    if ip:
                        p.ips.add(ip)
                elif lk in CNAME_KEYS:
                    target = (p.host or "")
                    c = v.strip().rstrip(".")
                    if target:
                        add_cname(p, target, c)
                    else:
                        p.cnames.add(c.lower())
                elif lk == "scheme":
                    p.scheme = v.lower().strip()
            elif isinstance(v, list):
                if lk in IP_LIST_KEYS:
                    for x in v:
                        if isinstance(x, str):
                            ip = norm_ip(x)
                            if ip:
                                p.ips.add(ip)
                        elif isinstance(x, dict):
                            for kk in ("ip", "address", "addr"):
                                if isinstance(x.get(kk), str):
                                    ip = norm_ip(x[kk])
                                    if ip:
                                        p.ips.add(ip)
                elif lk in CNAME_KEYS:
                    for x in v:
                        if isinstance(x, str):
                            c = x.strip().rstrip(".")
                            if c and "." in c:
                                p.cnames.add(c.lower())
            elif isinstance(v, (int, float)):
                if lk in ("status_code", "status", "statuscode") and p.status is None:
                    p.status = int(v)
                elif lk in ("content_length", "length", "size") and p.length is None:
                    try:
                        p.length = int(v)
                    except (TypeError, ValueError):
                        pass
            elif isinstance(v, dict):
                if lk in ("request", "response"):
                    continue
                if lk == "addresses":
                    for kk in ("ip", "address", "addr"):
                        val = v.get(kk)
                        if isinstance(val, str):
                            ip = norm_ip(val)
                            if ip:
                                p.ips.add(ip)
                elif depth < 1 and lk in ("data", "attributes", "result", "results"):
                    _json_extract(v, p, depth + 1)
        # scalar metadata
        for key, attr in (("title", "title"), ("technologies", "tech"),
                          ("tech", "tech"), ("webserver", "server"),
                          ("server", "server"), ("content_type", "content_type"),
                          ("content-type", "content_type")):
            val = obj.get(key)
            if isinstance(val, str) and val:
                cur = getattr(p, attr)
                if cur is None:
                    setattr(p, attr, val[:300])
            elif isinstance(val, list) and attr == "tech":
                if p.tech is None:
                    p.tech = ",".join(str(x) for x in val if x)[:300]
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, (dict, list)):
                _json_extract(item, p, depth + 1)
            elif isinstance(item, str):
                if item.startswith(("http://", "https://")):
                    add_url(p, item)
                else:
                    add_host(p, item)
    elif isinstance(obj, str):
        if obj.startswith(("http://", "https://")):
            add_url(p, obj)
        else:
            add_host(p, obj)


def parse_line(line):
    """Parse one artifact line. Returns Parsed or None."""
    if not line:
        return None
    line = line.strip()
    if not line or line[0] in "#;!%":
        return None
    p = Parsed()
    if len(line) > MAX_LINE:
        if line[0] == "{" and '"endpoint"' in line[:65536]:
            m = re.search(r'"endpoint"\s*:\s*"([^"]+)"', line[:65536])
            if m:
                add_url(p, m.group(1))
                return p if p.any() else None
        line = line[:MAX_LINE]
    if line[0] in "{[":
        try:
            obj = json.loads(line)
        except (json.JSONDecodeError, ValueError, RecursionError):
            return None
        _json_extract(obj, p)
        return p if p.any() or p.status else None
    if line[:8].lower().startswith(("http://", "https://")):
        parse_httpx_plain(line, p)
        return p if p.any() or p.status else None
    if line.startswith("//") and "." in line[:40]:
        add_url(p, line)
        return p if p.any() else None
    if line.startswith("*.") and " " not in line:
        base = norm_host(line[2:])
        if base:
            p.wildcards.add("*." + base)
            p.hosts.add(base)
        return p if p.any() else None
    if line.startswith("/") and " " not in line and not line.startswith("//"):
        path = norm_path(line)
        if path:
            p.paths.add(path)
            return p
        return None

    # DNS-style: host [A] [ip] / host [CNAME] [target]
    m = re.match(r"^(\S+)\s+\[([A-Za-z0-9]+)\]\s+\[([^\]]+)\]", line)
    if m:
        host, rtype, value = m.group(1), m.group(2).upper(), m.group(3)
        if rtype in ("A", "AAAA"):
            add_dns(p, host, value)
        elif rtype in ("CNAME", "ANAME"):
            add_cname(p, host, value)
        else:
            add_host(p, host)
        return p if p.any() else None

    # "host ip" / "host -> cname" / "host CNAME cname"
    if " -> " in line:
        a, b = line.split(" -> ", 1)
        add_cname(p, a.strip(), b.strip())
        return p if p.any() else None
    toks = line.replace("\t", " ").replace("|", " ").replace(",", " ").split()
    if not toks:
        return None
    # sketchfab-style pipe record: host|status|server|length|
    if "|" in line and len(toks) >= 2:
        raw = [c.strip() for c in line.split("|")]
        first = raw[0]
        if norm_host(first) or norm_ip(first):
            if norm_host(first):
                p.hosts.add(norm_host(first))
                p.host = norm_host(first)
            st = _status_from(raw[1]) if len(raw) > 1 else None
            if st is not None:
                p.status = st
            if len(raw) > 2 and raw[2] and not raw[2].isdigit():
                p.server = raw[2][:120]
            if len(raw) > 3 and raw[3].isdigit():
                p.length = int(raw[3])
            return p if p.any() or p.status else None
    for i, tok in enumerate(toks):
        if tok.startswith(("http://", "https://")):
            add_url(p, tok)
        elif tok.startswith("*."):
            base = norm_host(tok[2:])
            if base:
                p.wildcards.add("*." + base)
        elif i == 0 and len(toks) == 1:
            h = norm_host(tok)
            if h:
                p.hosts.add(h)
                p.host = h
            else:
                ip = norm_ip(tok)
                if ip:
                    p.ips.add(ip)
        elif i == 1 and len(toks) == 2:
            # host ip or host cname
            first = norm_host(toks[0])
            if first:
                ip = norm_ip(toks[1])
                if ip:
                    add_dns(p, first, ip)
                elif norm_host(toks[1]):
                    add_cname(p, first, toks[1])
                else:
                    p.hosts.add(first)
    if p.hosts or p.urls:
        for h in list(p.hosts)[:50]:
            if p.host is None:
                p.host = h
    return p if p.any() or p.status else None


def extract_params(url):
    _, _, query = split_url(url)
    out = set()
    if not query:
        return out
    for part in query.split("&"):
        name = part.split("=", 1)[0]
        if name and len(name) <= 200:
            out.add(name)
    return out
