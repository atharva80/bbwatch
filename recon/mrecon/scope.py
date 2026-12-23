"""bbwatch scope import, scope deltas, and the per-program scope index.

Scope rules (shared by the loop, worker, merge and serve):
* "*.root" allows root and every subdomain (matches refresh_scope, where
  a wildcard asset's host column has always put the apex in scope).
* explicit hosts allow exactly that host.
* out-of-scope entries (bbwatch rows with in_scope=0, or assets removed
  from a program) deny the host, or the root and everything under it.
* deny wins, per program. A unit's targets must be allowed for the unit's
  own program; nothing is ever executed on another program's authority.
"""
import glob
import hashlib
import json
import os
import re
import urllib.parse
from datetime import datetime, timezone

from .db import now_iso

# never apply removals if one sync drops more than this share of a
# program set (a truncated pull must not cancel the whole queue)
# The distributed queue's scope is owned by bbwatch (the laptop and the
# scope Lambda both derive it from bbwatch state, which carries the
# out-of-scope rows). Assets known only from other sources (bounty-targets-
# data, bbpipe, artifacts) stay with the local loop.
DIST_SOURCES = ("bbwatch", "bbwatch:oos")
# only programs that currently accept reports are scanned by the fleet
DIST_STATUSES = ("open",)
# Policy: distributed recon covers bounty-paying programs only. Not a flag:
# feed, scope bootstrap/deltas, the scope webhook and worker-side local
# scope all enforce it, so a VDP target can never be claimed and run.
DIST_BOUNTY_ONLY = True
# ...and only on these platforms (HackerOne, YesWeHack, Intigriti, Bugcrowd;
# both id prefixes bbwatch uses). Immunefi, HackenProof, Cantina, Sherlock
# and every other platform are never recon'd by the distributed system.
DIST_PLATFORMS = ("h1", "hackerone", "ywh", "yeswehack", "intigriti", "bugcrowd")


def platform_allowed(program):
    return (program or "").split(":", 1)[0].lower() in DIST_PLATFORMS


def catalog_pays(p):
    """A catalog row (bbwatch dashboard.py) counts as paying: bounty flag AND at least one in-scope
    bounty-eligible target (np); unknown scope (na=0) trusts the flag. VDPs and bounty programs whose
    targets are all ineligible get no recon (user rule, 2026-12-09)."""
    return bool(p.get("b")) and (int(p.get("np") or 0) > 0 or not int(p.get("na") or 0))


def bounty_program_ids(store=None, catalog_path=None):
    """Open, bounty-paying program ids on DIST_PLATFORMS, from the local DB
    or a bbwatch catalog.json; None when neither is available."""
    if store is not None:
        return {r[0] for r in store.q(
            "SELECT id FROM programs WHERE bounty=1 AND status='open'")
                if platform_allowed(r[0])}
    if catalog_path and os.path.exists(catalog_path):
        with open(catalog_path, "r", encoding="utf-8") as fh:
            cat = json.load(fh)
        return {p["id"] for p in cat.get("programs", [])
                if p.get("id") and catalog_pays(p) and (p.get("s") or "open") == "open"
                and platform_allowed(p["id"])}
    return None

MAX_REMOVED_FRACTION = 0.2
MIN_REMOVED_GUARD = 50


def _reward_num(p):
    for key in ("usd", "mx", "mn"):
        val = p.get(key)
        if isinstance(val, (int, float)):
            return float(val)
        if isinstance(val, str):
            digits = "".join(ch for ch in val if ch.isdigit())
            if digits:
                return float(digits)
    return None


def _iso_from_epoch(epoch):
    if not epoch:
        return None
    try:
        return datetime.fromtimestamp(int(epoch), timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    except (ValueError, OSError):
        return None


# ---------------------------------------------------------------------------
# pattern normalisation
# ---------------------------------------------------------------------------
def normalize(pattern):
    """-> ("root", "example.com") | ("host", "a.example.com") | (None, None)"""
    p = (pattern or "").strip().lower()
    if not p:
        return None, None
    if "://" in p:
        try:
            p = urllib.parse.urlsplit(p).hostname or ""
        except ValueError:
            return None, None
    else:
        p = p.split("/", 1)[0].strip()
    if p.startswith("*."):
        root = p[2:].split(":", 1)[0].strip(".")
        return ("root", root) if "." in root and "*" not in root else (None, None)
    if "*" in p:
        return None, None
    host = p.split(":", 1)[0].strip(".") if p.count(":") <= 1 else p
    return ("host", host) if host else (None, None)


# bbwatch scope row categories that name network targets; "other" and
# "network" rows are free text, used only when they are nothing but hosts
WEB_CATS = ("web", "wildcard", "ip", "api", "url")
TEXT_CATS = ("other", "network")
# an in-scope URL *path* on one of these does not put the shared host in scope
SHARED_HOSTS = frozenset((
    "github.com", "gist.github.com", "gitlab.com", "bitbucket.org", "apps.apple.com",
    "itunes.apple.com", "play.google.com", "chrome.google.com", "chromewebstore.google.com",
    "addons.mozilla.org", "marketplace.atlassian.com", "marketplace.visualstudio.com",
    "microsoftedge.microsoft.com", "apps.microsoft.com", "www.microsoft.com",
    "www.npmjs.com", "npmjs.com", "pypi.org", "hub.docker.com", "docs.google.com",
    "drive.google.com", "bugcrowd.com", "hackerone.com", "etherscan.io", "wordpress.org",
    "www.postman.com", "t.me", "www.youtube.com", "www.facebook.com", "www.linkedin.com"))
_HOST_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\.)+"
                      r"(?:[a-z][a-z0-9-]*[a-z0-9])$")
_IP_RE = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]*:[0-9a-f:]+)$")
_TOKEN_RE = re.compile(r"(?:https?://)?(?:[a-z0-9*_-]*\*[a-z0-9*_-]*\.|[a-z0-9_-]+\.)+"
                       r"(?:\*|[a-z][a-z0-9-]*[a-z0-9])(?::\d+)?(?:/[^\s,|;]*)?")
_APP_ID_RE = re.compile(r"^(?:\*\.)?(?:com|net|org|io|app|co|de|be|eu|fr|uk)\.[a-z0-9_-]+\.")


def _one(token):
    """One token -> "host" | "*.root" | a glob ("api-*.x.com") | None."""
    kind, value = normalize(token)
    if kind and (_HOST_RE.match(value) or _IP_RE.match(value)):
        return ("*." if kind == "root" else "") + value
    t = token.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].strip(" .")
    if "*" in t and "." in t and re.fullmatch(r"[a-z0-9*._-]+", t) and \
            re.search(r"[a-z0-9]{2}", t):
        return t
    return None


def row_patterns(row):
    """Host patterns named by a bbwatch scope row [target, category, type,
    in_scope, ...]. Out-of-scope rows are read generously (lists, prose that
    names hosts, globs): missing one means scanning what a program excluded.
    In-scope rows only count when they are plainly hosts, never globs."""
    if len(row) < 4 or row[1] not in WEB_CATS + TEXT_CATS:
        return []
    text, deny = (row[0] or "").strip().lower(), not row[3]
    # "[*.]x.com", "(yoursubdomain).x.com", "<tenant>.x.com" all mean *.x.com
    text = re.sub(r"\[\*\.\]", "*.", text)
    text = re.sub(r"(?:\([a-z0-9 _-]+\)|<[a-z0-9 _-]+>|\{[a-z0-9 _-]+\})\.", "*.", text)
    whole = None if re.search(r"[\s,|;]", text) else _one(text)
    if whole:
        toks = [text]
    else:
        toks = [m.group(0) for m in _TOKEN_RE.finditer(text)]
        rest = _TOKEN_RE.sub(" ", text)
        listing = not re.search(r"[a-z0-9]", re.sub(r"\b(?:and|or|oos)\b", " ", rest))
        if not listing and not (deny and row[1] in WEB_CATS):
            return []
    out = []
    for tok in toks:
        p = _one(tok)
        if not p:
            continue
        if not deny:
            path = tok.split("://", 1)[-1].partition("/")[2].strip("/*")
            if "*" in p.removeprefix("*.") or (path and p in SHARED_HOSTS):
                continue
        if row[1] in TEXT_CATS and _APP_ID_RE.match(p):
            continue                      # an app id, not a host
        if p not in out:
            out.append(p)
    return out


def _glob_re(pattern):
    return re.compile("".join(".*" if c == "*" else re.escape(c) for c in pattern) + r"\Z")


def load_state_scope(scope_dir):
    """bbwatch scope-*.json -> (allow, deny, programs): sets of
    (program, pattern), and every program id the files describe."""
    allow, deny, programs = set(), set(), set()
    for path in sorted(glob.glob(os.path.join(scope_dir or "", "scope-*.json"))):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            continue
        for pid, entry in (data.get("programs") or {}).items():
            programs.add(pid)
            for row in entry.get("a") or []:
                for p in row_patterns(row):
                    (allow if row[3] else deny).add((pid, p))
    return allow, deny, programs


def asset_kind(asset, kind=None):
    """Delta kind of a scope asset: wildcard | url | host."""
    a = (asset or "").strip().lower()
    if a.startswith("*.") or kind == "wildcard":
        return "wildcard"
    if "://" in a and urllib.parse.urlsplit(a).path not in ("", "/"):
        return "url"
    return "host"


class ScopeIndex:
    """Per-program allow/deny index."""

    def __init__(self):
        self.allow_hosts, self.allow_roots = {}, {}
        self.deny_hosts, self.deny_roots = {}, {}
        self.deny_globs = {}              # program -> {pattern: regex}
        self._entries = {}

    def add(self, program, pattern, in_scope=True):
        kind, value = normalize(pattern)
        if not in_scope and program and not kind and "*" in (pattern or ""):
            p = pattern.strip().lower()
            self.deny_globs.setdefault(program, {})[p] = _glob_re(p)
            self._entries.setdefault(program, set()).add((p, 0))
            return
        if not kind or not program:
            return
        if in_scope:
            m = self.allow_roots if kind == "root" else self.allow_hosts
        else:
            m = self.deny_roots if kind == "root" else self.deny_hosts
        m.setdefault(value, set()).add(program)
        self._entries.setdefault(program, set()).add(
            (("*." if kind == "root" else "") + value, 1 if in_scope else 0))

    # -- builders ----------------------------------------------------------
    @classmethod
    def from_store(cls, store, programs=None, sources=None, statuses=None,
                   bounty_only=False):
        """statuses/bounty_only filter by the owning program (distributed
        mode only scans programs that are open)."""
        idx = cls()
        sql = ("SELECT a.program_id, a.asset, a.kind, a.host, a.in_scope, "
               "COALESCE(a.out_of_scope,0) oos FROM assets a")
        where, args = [], []
        if statuses or bounty_only:
            sql += " JOIN programs p ON p.id=a.program_id"
            if statuses:
                where.append("p.status IN (" + ",".join("?" for _ in statuses) + ")")
                args += list(statuses)
            if bounty_only:
                where.append("p.bounty=1")
        if sources:
            where.append("a.source IN (" + ",".join("?" for _ in sources) + ")")
            args += list(sources)
        if where:
            sql += " WHERE " + " AND ".join(where)
        dropped = []
        for r in store.q(sql, args):
            pid = r["program_id"]
            if not pid or (programs and pid not in programs):
                continue
            if bounty_only and not platform_allowed(pid):
                continue                  # distributed policy: platforms too
            asset = r["asset"] or ""
            if asset.startswith("oos:"):
                pattern = asset[4:]
            elif r["kind"] == "wildcard" or asset.startswith("*."):
                pattern = "*." + (r["host"] or asset[2:])
            else:
                pattern = r["host"] or asset
            if r["oos"] and r["kind"] != "exclude" and pattern.startswith("*."):
                dropped.append((pid, pattern))
            elif r["oos"]:
                idx.add(pid, pattern, in_scope=False)
            elif r["in_scope"]:
                idx.add(pid, pattern, in_scope=True)
        # a withdrawn wildcard denies its subtree, unless the program still
        # lists something in it (then only what is listed is in scope)
        kept = {}
        for pid, items in idx._entries.items():
            for p, ok in items:
                if ok:
                    labels = p.removeprefix("*.").split(".")
                    kept.setdefault(pid, set()).update(
                        ".".join(labels[i:]) for i in range(len(labels) - 1))
        for pid, pattern in dropped:
            if pattern[2:] not in kept.get(pid, ()):
                idx.add(pid, pattern, in_scope=False)
        return idx

    @classmethod
    def from_entries(cls, program, entries, idx=None):
        """entries: [{"pattern","kind","in_scope"}] (queue scope table)."""
        idx = idx or cls()
        for e in entries:
            idx.add(program, e.get("pattern") or e.get("asset"),
                    in_scope=bool(e.get("in_scope", 1)))
        return idx

    @classmethod
    def from_bbwatch_state(cls, directory, bounty_only=False):
        """bbwatch state branch scope-*.json: programs -> {"a": rows},
        row = [target, category, type, in_scope, bounty, sev, tier, date, k].
        bounty_only: keep only open bounty programs per catalog.json in the
        same directory; no catalog -> nothing (default deny)."""
        idx = cls()
        keep = None
        if bounty_only:
            keep = bounty_program_ids(
                catalog_path=os.path.join(directory, "catalog.json")) or set()
        allow, deny, _ = load_state_scope(directory)
        for rows, ok in ((allow, True), (deny, False)):
            for pid, pattern in rows:
                if keep is None or pid in keep:
                    idx.add(pid, pattern, in_scope=ok)
        return idx

    # -- queries -----------------------------------------------------------
    @staticmethod
    def _lookup(host, hmap, rmap, include_apex):
        out = set(hmap.get(host, ()))
        parts = host.split(".")
        start = 0 if include_apex else 1
        for i in range(start, len(parts) - 1):
            out |= rmap.get(".".join(parts[i:]), set())
        return out

    def denied(self, host):
        return self._lookup(host, self.deny_hosts, self.deny_roots, True)

    def programs_for(self, host):
        host = (host or "").lower().strip(".")
        allow = self._lookup(host, self.allow_hosts, self.allow_roots, True)
        if not allow:
            return allow
        allow = allow - self.denied(host)
        if self.deny_globs:
            allow = {p for p in allow if not any(
                rx.match(host) for rx in self.deny_globs.get(p, {}).values())}
        return allow

    def allowed(self, program, host):
        return program in self.programs_for(host)

    def root_allowed(self, program, root):
        """enum/passive on root: '*.root' itself, or root inside a wider
        allowed wildcard, or root listed explicitly."""
        root = (root or "").lower().removeprefix("*.").strip(".")
        if program in self.denied(root):
            return False
        return (program in self.allow_roots.get(root, ())
                or self.allowed(program, root))

    def check(self, program, kind, target):
        from .queue import target_host
        from .units import ROOT_KINDS
        if not program or not target:
            return False
        if kind in ROOT_KINDS:
            return self.root_allowed(program, target)
        return self.allowed(program, target_host(kind, target))

    def version(self, program):
        """'<program>@<hash of its entries>': unit ids differ per program
        and change whenever that program's scope changes."""
        items = sorted(self._entries.get(program, ()))
        return program + "@" + hashlib.sha1(
            json.dumps(items).encode()).hexdigest()[:12]

    def programs(self):
        return sorted(self._entries)

    def has_denies(self):
        return bool(self.deny_hosts or self.deny_roots or self.deny_globs)


# ---------------------------------------------------------------------------
# bbwatch sync with delta
# ---------------------------------------------------------------------------
def _current(store):
    """Active bbwatch assets: {(platform, pid, asset): kind}."""
    return {
        (r[0], r[1], r[2]): r[3]
        for r in store.q(
            "SELECT platform, program_id, asset, kind FROM assets "
            "WHERE source='bbwatch' AND in_scope=1 AND COALESCE(out_of_scope,0)=0")
    }


def sync(store, catalog_path, targets_path, wildcards_path, scope_dir=None,
         delta_path=None, apply_removals=True):
    """Import bbwatch scope and return counts + delta.

    delta = {"added": [...], "removed": [...], "changed": [...],
             "new_programs": [...], "excluded": n, "guard": str|None}
    each asset item: {"program","platform","asset","kind"}.
    """
    with open(catalog_path, "r", encoding="utf-8") as fh:
        cat = json.load(fh)
    progs = {p["id"]: p for p in cat.get("programs", []) if p.get("id")}
    counts = {"programs": 0, "assets": 0, "wildcards": 0, "open_bounty": 0}

    known = {r[0] for r in store.q("SELECT id FROM programs")}
    before = _current(store)
    after = {}

    for pid, p in progs.items():
        bounty = 1 if catalog_pays(p) else 0      # paying = >=1 bounty-eligible target
        status = p.get("s") or "unknown"
        active = max(int(p.get(k) or 0) for k in ("U", "S", "L"))
        store.q(
            "INSERT INTO programs(id,platform,name,url,status,bounty,max_reward,"
            "first_seen,updated_at,active_at) VALUES(?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(id) DO UPDATE SET platform=excluded.platform, "
            "name=excluded.name, url=excluded.url, status=excluded.status, "
            "bounty=excluded.bounty, max_reward=excluded.max_reward, "
            "first_seen=COALESCE(programs.first_seen, excluded.first_seen), "
            "updated_at=excluded.updated_at, "
            "active_at=COALESCE(excluded.active_at, programs.active_at)",
            (pid, p.get("p"), p.get("n"), p.get("u"), status, bounty,
             _reward_num(p), _iso_from_epoch(p.get("L")), now_iso(),
             _iso_from_epoch(active)),
        )
        counts["programs"] += 1
        if status == "open" and bounty:
            counts["open_bounty"] += 1
    store.commit()

    # bbwatch's own scope files are the source; the extracted .tsv lists (no
    # out-of-scope rows, app ids mixed in) are only a fallback without them
    allow, deny, described = load_state_scope(scope_dir)
    if described:
        targets_path = wildcards_path = os.devnull
    for pid, pattern in sorted(allow):
        p = progs.get(pid)
        if not p:
            continue
        plat, wild = pid.split(":", 1)[0], pattern.startswith("*.")
        host = pattern[2:] if wild else pattern
        kind = "wildcard" if wild else "ip" if _IP_RE.match(host) else "web"
        if wild:
            store.add_wildcard(pattern, host, "bbwatch", 1)
            counts["wildcards"] += 1
        store.add_asset(plat, pid, p.get("n"), pattern, kind, host, None, 1,
                        p.get("b") == 1, "bbwatch")
        after[(plat, pid, pattern)] = before.get((plat, pid, pattern), kind)
        counts["assets"] += 1
        if counts["assets"] % 5000 == 0:
            store.commit()
    store.commit()

    with open(targets_path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            cols = line.split("\t")
            if len(cols) < 4:
                continue
            host, platform, pid_list, kind = cols[0], cols[1], cols[2], cols[3]
            for pid in pid_list.split(","):
                pid = pid.strip()
                if not pid:
                    continue
                p = progs.get(pid, {})
                store.add_asset(
                    platform, pid, p.get("n"), host, kind, host, None, 1,
                    p.get("b") == 1, "bbwatch",
                )
                after[(platform or "", pid, host)] = kind
                counts["assets"] += 1
            if counts["assets"] % 5000 == 0:
                store.commit()

    with open(wildcards_path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            cols = line.split("\t")
            if len(cols) < 3:
                continue
            domain, platform, pid_list = cols[0], cols[1], cols[2]
            pattern = "*." + domain
            store.add_wildcard(pattern, domain, "bbwatch", 1)
            counts["wildcards"] += 1
            for pid in pid_list.split(","):
                pid = pid.strip()
                if not pid:
                    continue
                p = progs.get(pid, {})
                store.add_asset(
                    platform, pid, p.get("n"), pattern, "wildcard", domain,
                    None, 1, p.get("b") == 1, "bbwatch",
                )
                after[(platform or "", pid, pattern)] = "wildcard"
            if counts["wildcards"] % 1000 == 0:
                store.commit()
    store.commit()

    # -- delta -------------------------------------------------------------
    def item(key, kind):
        plat, pid, asset = key
        return {"program": pid, "platform": plat, "asset": asset,
                "kind": asset_kind(asset, kind)}

    # the old lists stored a host shared by several platforms once, under a
    # joined label ("bugcrowd,h1"): same grant, new key. Drop the old row; it
    # is neither an addition nor a removal (a removal would deny the host).
    now_has = {k[1:] for k in after}
    had_pairs = {k[1:] for k in before}
    relabelled = [k for k in before if k not in after and k[1:] in now_has]
    store.x("DELETE FROM assets WHERE platform=? AND program_id=? AND asset=? "
            "AND source='bbwatch'", relabelled)
    added_keys = [k for k in after if k not in before and k[1:] not in had_pairs]
    removed_keys = [k for k in before if k not in after and k[1:] not in now_has]
    changed = [dict(item(k, after[k]), old_kind=before[k])
               for k in after if k in before and before[k] != after[k]]
    guard = None
    if removed_keys and len(removed_keys) > max(
            MIN_REMOVED_GUARD, MAX_REMOVED_FRACTION * len(before)):
        guard = (f"refused to remove {len(removed_keys)} of {len(before)} "
                 f"assets in one sync (> {int(MAX_REMOVED_FRACTION*100)}%)")
    if not apply_removals:
        guard = guard or "removals disabled"

    # re-added assets lose their out_of_scope mark
    store.x("UPDATE assets SET out_of_scope=0 WHERE platform=? AND "
            "program_id=? AND asset=? AND out_of_scope=1",
            [k for k in after if k not in before])
    # an asset another importer saw first keeps that importer's label; the
    # distributed scope is selected by label, so bbwatch takes ownership
    store.x("UPDATE assets SET source='bbwatch', in_scope=1 WHERE platform=? AND "
            "program_id=? AND asset=? AND source<>'bbwatch'",
            [k for k in after if k not in before])
    if not guard:
        store.x("UPDATE assets SET out_of_scope=1 WHERE platform=? AND "
                "program_id=? AND asset=?", removed_keys)
        # a wildcard nobody grants any more leaves the wildcard table scope
        for plat, pid, asset in removed_keys:
            if asset.startswith("*."):
                still = store.q(
                    "SELECT 1 FROM assets WHERE asset=? AND in_scope=1 AND "
                    "COALESCE(out_of_scope,0)=0 LIMIT 1", (asset,)).fetchone()
                if not still:
                    store.q("UPDATE wildcards SET in_scope=0 WHERE pattern=?",
                            (asset,))

    # exclusions: mirror bbwatch's out-of-scope rows (deny wins everywhere)
    denied, undenied = [], []
    if described:
        had = {(r[0], r[1], r[2][4:]) for r in store.q(
            "SELECT platform, program_id, asset FROM assets WHERE source='bbwatch:oos'")}
        want = {(pid.split(":", 1)[0], pid, pat) for pid, pat in deny if pid in progs}
        for plat, pid, pattern in sorted(want - had):
            store.add_asset(plat, pid, progs[pid].get("n"), "oos:" + pattern, "exclude",
                            normalize(pattern)[1], None, 0, 0, "bbwatch:oos")
        store.x("UPDATE assets SET out_of_scope=1 WHERE platform=? AND program_id=? "
                "AND asset=?", [(a, b, "oos:" + c) for a, b, c in want - had])
        # lifted only for programs these files describe (never on a partial pull)
        gone = {k for k in had - want if k[1] in described}
        store.x("DELETE FROM assets WHERE source='bbwatch:oos' AND platform=? AND "
                "program_id=? AND asset=?", [(a, b, "oos:" + c) for a, b, c in gone])
        # the queue's table holds hosts and *.roots; globs are enforced by the
        # feed and by every worker with a local scope
        denied = [k for k in sorted(want - had) if normalize(k[2])[0]]
        undenied = [k for k in sorted(gone) if k not in after and normalize(k[2])[0]]
        counts["excluded"] = len(want)
    store.commit()

    new_programs = sorted({k[1] for k in added_keys} - known)
    delta = {
        "generated": now_iso(),
        "added": [item(k, after[k]) for k in added_keys],
        "removed": [] if guard else [item(k, before[k]) for k in removed_keys],
        "changed": changed,
        "new_programs": new_programs,
        "denied": [dict(item(k, None), in_scope=0) for k in denied],
        "undenied": [item(k, None) for k in undenied],
        "excluded": counts.get("excluded", 0),
        "guard": guard,
        "pending_removals": len(removed_keys) if guard else 0,
    }
    counts["delta"] = {k: (len(v) if isinstance(v, list) else v)
                       for k, v in delta.items() if k != "generated"}
    store.add_source("bbwatch:state", "scope", catalog_path, counts)
    store.set_meta("bbwatch_synced", now_iso())
    store.commit()
    if delta_path:
        os.makedirs(os.path.dirname(os.path.abspath(delta_path)), exist_ok=True)
        tmp = delta_path + ".part"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(delta, fh, indent=1, sort_keys=True)
        os.replace(tmp, delta_path)
    counts["_delta"] = delta
    return counts


def delta_by_program(delta):
    """{program: {"added": [...], "removed": [...]}} for publishing."""
    out = {}
    # denies after allows: the queue keeps one row per pattern, last one wins
    for src, key in (("added", "added"), ("denied", "added"),
                     ("removed", "removed"), ("undenied", "removed")):
        for a in delta.get(src, []):
            row = {"asset": a["asset"], "kind": a["kind"]}
            if "in_scope" in a:
                row["in_scope"] = a["in_scope"]
            out.setdefault(a["program"], {"added": [], "removed": []})[key].append(row)
    for pid in delta.get("new_programs", []):
        out.setdefault(pid, {"added": [], "removed": []})["added"].insert(
            0, {"asset": pid, "kind": "program"})
    return out


def publish(queue, delta, store=None, secret=None, enqueue=True):
    """Push a delta into a LocalQueue (direct) or QueueClient (POST /scope,
    HMAC-signed). The server applies scope rows, cancels units of removed
    assets and enqueues units for added ones."""
    idx = (ScopeIndex.from_store(store, sources=DIST_SOURCES)
           if store is not None else None)
    # bounty-only: additions for other programs are dropped (removals still
    # go through: cancelling is always safe)
    paid = bounty_program_ids(store) if (DIST_BOUNTY_ONLY and store is not None) else None
    out = {"programs": 0, "enqueued": 0, "cancelled": 0, "skipped_not_bounty": 0}
    for pid, d in sorted(delta_by_program(delta).items()):
        if paid is not None and pid not in paid:
            if not d["removed"]:
                out["skipped_not_bounty"] += 1
                continue
            d = {"added": [], "removed": d["removed"]}
        version = idx.version(pid) if idx else ""
        if hasattr(queue, "scope_delta"):
            r = queue.scope_delta(pid, d["added"], d["removed"], version,
                                  enqueue=enqueue)
        else:
            if not secret:
                raise RuntimeError("remote /scope needs MASRECON_SCOPE_SECRET")
            r = queue.scope_post(secret, pid, d["added"], d["removed"],
                                 version, enqueue=enqueue)
        out["programs"] += 1
        out["enqueued"] += int(r.get("enqueued", 0))
        out["cancelled"] += int(r.get("cancelled", 0))
    return out


def full_scope(store, programs=None, sources=DIST_SOURCES,
               statuses=DIST_STATUSES, bounty_only=DIST_BOUNTY_ONLY):
    """Every active scope row as an 'added' delta (bootstrap a new queue).
    Default: bbwatch-owned rows of open programs only."""
    added = []
    sql = ("SELECT a.platform, a.program_id, a.asset, a.kind, a.host, a.in_scope, "
           "COALESCE(a.out_of_scope,0) oos FROM assets a "
           "JOIN programs p ON p.id=a.program_id WHERE a.program_id<>''")
    args = []
    if sources:
        sql += " AND a.source IN (" + ",".join("?" for _ in sources) + ")"
        args += list(sources)
    if statuses:
        sql += " AND p.status IN (" + ",".join("?" for _ in statuses) + ")"
        args += list(statuses)
    if bounty_only or DIST_BOUNTY_ONLY:
        sql += " AND p.bounty=1"
    for r in store.q(sql, args):
        if programs and r["program_id"] not in programs:
            continue
        if not platform_allowed(r["program_id"]):
            continue
        asset = r["asset"]
        if asset.startswith("oos:"):
            asset = asset[4:]
        if r["oos"] or not r["in_scope"]:
            if r["kind"] != "exclude" or not normalize(asset)[0]:
                continue
            added.append({"program": r["program_id"], "platform": r["platform"],
                          "asset": asset, "kind": asset_kind(asset),
                          "in_scope": 0})
            continue
        added.append({"program": r["program_id"], "platform": r["platform"],
                      "asset": asset, "kind": asset_kind(asset, r["kind"])})
    added.sort(key=lambda a: a.get("in_scope", 1), reverse=True)   # denies last
    return {"added": added, "removed": [], "new_programs": []}
