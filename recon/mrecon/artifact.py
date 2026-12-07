"""Unit artifacts: NDJSON (gzip) op logs written by workers, replayed by merge.

A worker runs `run_<kind>` against a Recorder instead of the Store. Every
Store write becomes one record {"op": <method>, ...kwargs}; `replay()`
calls the same Store method with the same arguments on the laptop. Only
whitelisted ops are replayed, and `scoped` flags from remote workers are
never trusted (merge recomputes them from local scope).

Line 1 is always the header:
  {"op":"header","v":1,"unit":{...},"worker":"gha-123","boot_id":"..",
   "started":"...Z"}
"""
import gzip
import io
import json

FORMAT_VERSION = 1

# op -> argument names (positional order of the Store method)
OPS = {
    "upsert_subdomains": ("rows",),
    "add_urls": ("rows",),
    "probe_host": ("row",),
    "mark_dead": ("hosts", "ts"),
    "mark_dns_result": ("host", "ips", "cnames", "source", "ts"),
    "mark_dns": ("hosts", "resolved", "ts"),
    "mark_enum": ("pattern", "found", "ts"),
    "mark_crawl": ("urls", "ts"),
    "mark_passive": ("root", "ts"),
    "mark_resolved": ("host", "ip", "ts"),
    "add_leads": ("rows", "ts"),
}


class Recorder:
    """Store stand-in for workers: records writes to a gzip NDJSON file."""

    def __init__(self, path, header):
        self.path = path
        self.records = 0
        self.fh = gzip.open(path, "wt", encoding="utf-8", compresslevel=6)
        self._w(dict(header, op="header", v=FORMAT_VERSION))

    def _w(self, rec):
        self.fh.write(json.dumps(rec, separators=(",", ":"), default=str) + "\n")
        self.records += 1

    def _op(self, op, *args, **kwargs):
        names = OPS[op]
        rec = {"op": op}
        for name, val in zip(names, args):
            rec[name] = val
        rec.update(kwargs)
        self._w(rec)

    def upsert_subdomains(self, rows):
        self._op("upsert_subdomains", [list(r) for r in rows])

    def add_urls(self, rows):
        self._op("add_urls", [list(r) for r in rows])

    def probe_host(self, row):
        self._op("probe_host", dict(row))

    def mark_dead(self, hosts, ts=None):
        self._op("mark_dead", list(hosts), ts)

    def mark_dns_result(self, host, ips, cnames, source="dnsx", ts=None):
        self._op("mark_dns_result", host, list(ips), list(cnames), source, ts)

    def mark_dns(self, hosts, resolved=None, ts=None):
        self._op("mark_dns", list(hosts), resolved, ts)

    def mark_enum(self, pattern, found, ts=None):
        self._op("mark_enum", pattern, int(found), ts)

    def mark_crawl(self, urls, ts=None):
        self._op("mark_crawl", list(urls), ts)

    def mark_passive(self, root, ts=None):
        self._op("mark_passive", root, ts)

    def mark_resolved(self, host, ip, ts=None):
        self._op("mark_resolved", host, ip, ts)

    def add_leads(self, rows, ts=None):
        self._op("add_leads", [dict(r) for r in rows], ts)

    def commit(self):
        self.fh.flush()

    def close(self):
        if self.fh:
            self.fh.close()
            self.fh = None


def iter_records(data):
    """Yield records from gzip (or plain) NDJSON bytes."""
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    for line in io.BytesIO(data):
        line = line.strip()
        if line:
            yield json.loads(line)


def replay(store, data, scoper=None, dry_run=False):
    """Apply an artifact to `store`. Returns (header, counts).

    scoper(host) -> 0/1 overrides the scoped flag of every subdomain row.
    The caller owns the transaction (commit after recording the cursor).
    """
    header, counts = None, {"records": 0, "errors": 0}
    for rec in iter_records(data):
        op = rec.pop("op", None)
        if op == "header":
            if rec.get("v") != FORMAT_VERSION:
                raise ValueError(f"unsupported artifact version {rec.get('v')}")
            header = rec
            continue
        if header is None:
            raise ValueError("artifact without header")
        if op not in OPS:
            counts["errors"] += 1
            continue
        counts["records"] += 1
        counts[op] = counts.get(op, 0) + 1
        kwargs = {k: rec.get(k) for k in OPS[op] if k in rec}
        if op == "upsert_subdomains":
            rows = []
            for r in kwargs.get("rows") or []:
                if not r or not isinstance(r[0], str):
                    continue
                host = r[0]
                scoped = scoper(host) if scoper else None
                rows.append((host, scoped, r[2] if len(r) > 2 else None,
                             r[3] if len(r) > 3 else None))
            kwargs["rows"] = rows
        elif op == "add_urls":
            kwargs["rows"] = [tuple(r) for r in kwargs.get("rows") or []
                              if isinstance(r, list) and len(r) == 7]
        if dry_run:
            continue
        try:
            getattr(store, op)(**{k: v for k, v in kwargs.items()
                                  if v is not None or k == "resolved"})
        except Exception:
            counts["errors"] += 1
            raise
    if header is None:
        raise ValueError("empty artifact")
    return header, counts
