"""JS call-site flows: a read-only extraction pass over a saved JS corpus.

For each .js file, every DOM/eval call-site match becomes one `flows` row, tagged
with the nearest client-input reader and a literal key name nearby. Per host,
`host_fences` records whether the JS ships DOMPurify (and which version). No
network requests: only files already on disk are read.

The output is its own SQLite file, rebuilt into `<out>.tmp` and swapped in with
os.replace. A consumer that opens it with mode=ro&immutable=1 therefore never
sees a file being written; it reopens to pick up a rebuild.

Which file belongs to which host comes from an optional index (TSV:
name, url[, host]). Without one, host and js_url are NULL and only js_file is set.
"""
import os
import re
import sqlite3
import time
from urllib.parse import urlsplit

SCHEMA = """
CREATE TABLE flows(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  host           TEXT,
  js_url         TEXT,
  js_file        TEXT,
  call_site      TEXT,
  reader         TEXT,
  key_hint       TEXT,
  origin_checked INTEGER DEFAULT 0,
  line           INTEGER,
  snippet        TEXT
);
CREATE TABLE host_fences(
  host              TEXT PRIMARY KEY,
  csp_mode          TEXT,     -- NULL: the corpus holds no response headers
  sanitizer         INTEGER DEFAULT 0,
  sanitizer_version TEXT
);
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
"""
INDEXES = """
CREATE INDEX flows_host ON flows(host);
CREATE INDEX flows_site ON flows(call_site, reader);
"""

CALL_SITES = [
    ("innerHTML", r"\.innerHTML\s*=(?!=)"),
    ("outerHTML", r"\.outerHTML\s*=(?!=)"),
    ("insertAdjacentHTML", r"\.insertAdjacentHTML\s*\("),
    ("document.write", r"document\.write(?:ln)?\s*\("),
    ("dangerously", r"dangerouslySetInnerHTML"),
    ("eval", r"\beval\s*\("),
    ("new-function", r"\bnew\s+Function\s*\("),
    ("settimeout-string", r"set(?:Timeout|Interval)\s*\(\s*['\"`]"),
    ("script.src", r"\.src\s*=(?!=)"),
    ("location-assign", r"location\s*\.\s*(?:href|assign|replace)"),
    ("jquery-html", r"\$\([^)]*\)\s*\.\s*(?:html|append|prepend|after|before)\s*\("),
    ("message-listener", r"addEventListener\s*\(\s*['\"`]message"),
]
CALL_SITES = [(name, re.compile(rx)) for name, rx in CALL_SITES]

READERS = [
    ("location.hash", r"location\.hash"),
    ("location.search", r"location\.search"),
    ("URLSearchParams", r"URLSearchParams|\.searchParams"),
    ("document.referrer", r"document\.referrer"),
    ("window.name", r"window\.name"),
    ("event.data", r"\b(?:event|e|evt|msg)\.data"),
    ("cookie", r"document\.cookie"),
    ("storage", r"(?:local|session)Storage"),
]
READERS = [(name, re.compile(rx)) for name, rx in READERS]

KEY_HINTS = [re.compile(rx) for rx in (
    r"\.get\(\s*['\"]([\w.-]{1,40})['\"]",
    r"['\"]([\w.-]{1,40})['\"]\s*\]",
    r"\.data\.(\w{1,40})",
)]

ORIGIN_RE = re.compile(r"\.origin\b")
DOMPURIFY_RE = re.compile(r"DOMPurify")
DOMPURIFY_VERSION = [re.compile(rx) for rx in (
    r"@license DOMPurify (\d+\.\d+\.\d+)",
    r"dompurify@(\d+\.\d+\.\d+)",
    r"DOMPurify[\s\S]{0,4000}?\.version\s*=\s*['\"](\d+\.\d+\.\d+)['\"]",
)]

READER_WINDOW = 400
KEY_WINDOW = 200
ORIGIN_WINDOW = 600
SNIPPET = 80          # chars each side of the match (~160 total)
MAX_PER_SITE = 500    # rows per (file, call_site): caps pathological bundles
MAX_FILE = 8 << 20


def _nearest(patterns, text, lo, hi, pos):
    """First pattern (list order) with a match in text[lo:hi]; of its
    matches, the one closest to pos. -> (name_or_group, distance) or None."""
    for name, rx in patterns:
        best = None
        for m in rx.finditer(text, lo, hi):
            d = abs(m.start() - pos)
            if best is None or d < best[1]:
                best = (name if name is not None else m.group(1), d)
        if best:
            return best[0]
    return ""


def scan_text(text):
    """-> list of dicts (call_site, reader, key_hint, origin_checked, line, snippet)."""
    out = []
    n = len(text)
    for site, rx in CALL_SITES:
        count = 0
        for m in rx.finditer(text):
            if count >= MAX_PER_SITE:
                break
            count += 1
            pos = m.start()
            reader = _nearest(READERS, text, max(0, pos - READER_WINDOW),
                              min(n, m.end() + READER_WINDOW), pos)
            key = _nearest([(None, k) for k in KEY_HINTS], text,
                           max(0, pos - KEY_WINDOW), min(n, m.end() + KEY_WINDOW), pos)
            origin = 0
            if site == "message-listener":
                origin = 1 if ORIGIN_RE.search(text, m.end(), min(n, m.end() + ORIGIN_WINDOW)) else 0
            snip = text[max(0, pos - SNIPPET):min(n, m.end() + SNIPPET)]
            out.append({
                "call_site": site, "reader": reader, "key_hint": key,
                "origin_checked": origin, "line": text.count("\n", 0, pos) + 1,
                "snippet": re.sub(r"\s+", " ", snip),
            })
    return out


def sanitizer(text):
    """-> (has_dompurify, version or None)"""
    if not DOMPURIFY_RE.search(text):
        return 0, None
    for rx in DOMPURIFY_VERSION:
        m = rx.search(text)
        if m:
            return 1, m.group(1)
    return 1, None


def load_index(path):
    """TSV name<TAB>url[<TAB>host] -> {name_without_ext: (url, host)}."""
    idx = {}
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 2 or not parts[0]:
                continue
            name = os.path.basename(parts[0])
            name = name.rsplit(".", 1)[0] if name.endswith((".js", ".mjs")) else name
            url = parts[1] or None
            host = (parts[2] if len(parts) > 2 and parts[2] else
                    (urlsplit(url).hostname if url else None))
            idx[name] = (url, host.lower() if host else None)
    return idx


def _vkey(v):
    return tuple(int(x) for x in v.split("."))


def build(corpus, out, index=None, progress=None):
    """Scan every non-empty .js in `corpus` into a fresh `out`. -> stats dict."""
    idx = load_index(index) if index else {}
    tmp = out + ".tmp"
    if os.path.exists(tmp):
        os.remove(tmp)
    db = sqlite3.connect(tmp)
    db.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;" + SCHEMA)
    fences = {}
    st = {"files": 0, "empty": 0, "skipped_large": 0, "rows": 0,
          "mapped_files": 0, "unmapped_files": 0}
    names = sorted(f for f in os.listdir(corpus) if f.endswith((".js", ".mjs")))
    for i, fname in enumerate(names):
        path = os.path.join(corpus, fname)
        size = os.path.getsize(path)
        if size == 0:
            st["empty"] += 1
            continue
        if size > MAX_FILE:
            st["skipped_large"] += 1
            continue
        with open(path, "rb") as fh:
            text = fh.read().decode("utf-8", errors="replace")
        st["files"] += 1
        url, host = idx.get(fname.rsplit(".", 1)[0], (None, None))
        st["mapped_files" if host else "unmapped_files"] += 1
        rows = scan_text(text)
        db.executemany(
            "INSERT INTO flows(host,js_url,js_file,call_site,reader,key_hint,origin_checked,line,snippet)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            [(host, url, fname, r["call_site"], r["reader"], r["key_hint"],
              r["origin_checked"], r["line"], r["snippet"]) for r in rows])
        st["rows"] += len(rows)
        if host:
            has, ver = sanitizer(text)
            f = fences.setdefault(host, [0, None])
            if has:
                f[0] = 1
                if ver and (f[1] is None or _vkey(ver) > _vkey(f[1])):
                    f[1] = ver
        if progress and i % 500 == 0:
            progress(i, len(names))
    db.executemany("INSERT INTO host_fences(host,csp_mode,sanitizer,sanitizer_version) VALUES(?,NULL,?,?)",
                   [(h, v[0], v[1]) for h, v in fences.items()])
    db.executescript(INDEXES)
    db.executemany("INSERT INTO meta VALUES(?,?)", [
        ("built_at", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
        ("corpus", os.path.abspath(corpus)), ("index", os.path.abspath(index) if index else ""),
        ("csp_mode", "not recorded: the corpus has no response headers"),
    ] + [("stat:" + k, str(v)) for k, v in st.items()])
    db.commit()
    db.close()
    os.replace(tmp, out)
    return st
