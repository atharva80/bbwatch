#!/usr/bin/env python3
"""bbwatch — near-real-time bug-bounty program & scope watcher -> ntfy.

Polls every platform's own public endpoints directly, each on its own thread
and cadence, diffs each program and its scope against the last snapshot, and
pushes one ntfy notification per changed program — naming the exact assets.

  H1         45s   hackerone.com/graphql       all teams + structured scopes
  Bugcrowd   60s   bugcrowd.com/engagements    listing; brief changelog on rotation (~12 min sweep)
  Intigriti  30s   Algolia programs index      lastUpdatedAt -> detail refetch (+ rotation)
  YesWeHack  45s   api.yeswehack.com/programs  last_update_at -> detail refetch (+ rotation)
  Immunefi   30s   immunefi.com/public-api     full feed, ETag-conditional (304s)
  Cantina    60s   cantina.xyz/api/v0          bounties (scope inline) + competitions
  HackenProof 60s  hackenproof.com/programs-api  bounties + audit contests; updated_at -> scope refetch
  Sherlock   60s   mainnet-contest.sherlock.xyz  contests + bug bounties (last_updated -> scope)
  Code4rena  2m    code4rena.com/api/v1/audits   contests
  CodeHawks  60s   codehawks.cyfrin.io/trpc      competitive audits + first flights
  Standoff   3m    api.standoff365.com           bug bounties (RUB; scope is prose only)
  IssueHunt  2m    api.issuehunt.io/programs     bounties + VDPs (JPY), scope inline
  Bugrap     2m    api.bugrap.io                 web3 bounties (no structured scope)
  BugBase    2m    bugbase.ai/api/hacktivity     hosted programs + assets
  huntr      10m   huntr.com/challenges (RSC)    AI red-team challenges
  Mirror     5m    arkadiyt/bounty-targets-data — independent scrape used as a
                   cross-check: assets it has that we don't force a direct refetch

Modes:
  python3 watch.py                   one poll of each source, then exit
  python3 watch.py --loop            poll forever
  python3 watch.py --loop --for 5h40m
  python3 watch.py --test            send one test push and exit

Env:
  NTFY_TOPIC        required — ntfy topic(s) to publish to, comma-separated
  NTFY_SERVER       optional — default https://ntfy.sh
  NTFY_TOKEN        optional — bearer token for a protected topic
  STATE_DIR         optional — snapshot directory (default .state)
  STATE_SYNC_CMD    optional — shell command run after state is saved
  HEALTHCHECK_URL   optional — pinged at most every 5 min while polls succeed
  GITHUB_TOKEN      optional — raises the mirror's GitHub API rate limit
  INTERVAL          optional — override every direct source's interval (seconds)
  SOURCES           optional — comma list (default: all; see SOURCES at the bottom of the sources)
  MIN_PRIORITY      optional — drop pushes below this priority (default 2)
  DRY_RUN=1         optional — print pushes instead of sending them
  BBWATCH_TEST=1    optional — same as --test
"""

import argparse
import base64
import gzip
import hashlib
import json
import os
import queue
import re
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0 Safari/537.36"
STATE_DIR = os.environ.get("STATE_DIR", ".state")
STATE_FILE = os.path.join(STATE_DIR, "state.json.gz")
STATUS_FILE = os.path.join(STATE_DIR, "status.json")
# Rolling change log for the dashboard, published alongside status.json by
# sync-state.sh. Presentation data only: the push dedup lives in state.json.gz,
# so a lost or corrupt log costs a dashboard row, never a notification.
CHANGES_FILE = os.path.join(STATE_DIR, "changes.json")
CHANGES_KEEP = 2000
# Every in-scope target the watcher saw appear (new program, added to scope, became
# bounty-eligible), one row per asset: the dashboard's "Latest targets" feed. Same
# contract as the change log — presentation only, never on the notification path.
TARGETS_FILE = os.path.join(STATE_DIR, "targets.json")
TARGETS_KEEP = 5000
TARGETS_PER_PROGRAM = 150  # a big launch logs its first N targets, not thousands
NTFY_SERVER = os.environ.get("NTFY_SERVER", "https://ntfy.sh").rstrip("/")
DRY_RUN = bool(os.environ.get("DRY_RUN"))
# 3: pushes are for new paying programs, scope that grew, reopenings and bounty raises. Pauses, scope
# reductions, delistings and VDP changes (priority 2) still land in the dashboard's Activity feed.
MIN_PRIORITY = int(os.environ.get("MIN_PRIORITY", "3"))

GONE_AFTER = 3        # consecutive polls a program must be missing before it counts as removed
GONE_MIN = 45 * 60    # ...and for at least this long: paginated listings drop programs for a poll or two
TOMB_KEEP = 30 * 86400  # a delisted program is remembered this long, so its return is not "new"
STATE_HOLD = 12 * 3600  # a program must stay paused/closed this long before that is announced
ASSET_HOLD = 6 * 3600   # a target re-added within this long of its removal is not "new scope"
FAIL_ALERT = 5        # consecutive failed polls before a source-health push
MAX_PUSHES = 8        # individual pushes per poll; the rest collapse into one digest
MAX_LINES = 12        # asset/detail lines per push
SYNC_EVERY = 600      # seconds between state syncs when nothing happened
SYNC_ON_CHANGE = 120  # ...and at most this often when something changed but nothing was pushed
SHORT_ACCEPT = 1200   # a listing that stays <80% of last time this long is real, not a hiccup
DEDUP_FOR = 12 * 3600
H1_RPS = float(os.environ.get("H1_RPS", "4"))        # H1's documented cap is 5/s; leave headroom
H1_WORKERS = int(os.environ.get("H1_WORKERS", "4"))

STOP = threading.Event()


def log(msg):
    print(f"{datetime.now(timezone.utc):%H:%M:%S} {msg}", flush=True)


# ---------- http ----------

def fetch(url, data=None, headers=None, timeout=45, tries=3):
    """GET (or POST when data is given) -> (status, text, headers).

    304 comes back as a status; 5xx/429/network errors are retried; any other
    HTTP error raises immediately.
    """
    hdrs = {"User-Agent": UA, "Accept": "application/json", "Accept-Encoding": "gzip"}
    hdrs.update(headers or {})
    if data is not None and not isinstance(data, bytes):
        data = json.dumps(data).encode()
        hdrs.setdefault("Content-Type", "application/json")
    for attempt in range(tries):
        try:
            req = urllib.request.Request(url, data=data, headers=hdrs)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = r.read()
                if r.headers.get("Content-Encoding") == "gzip":
                    raw = gzip.decompress(raw)
                return r.status, raw.decode("utf-8", "replace"), r.headers
        except urllib.error.HTTPError as e:
            if e.code == 304:
                return 304, "", e.headers
            if (e.code < 500 and e.code != 429) or attempt == tries - 1:
                raise
        except OSError:  # URLError, timeouts, resets
            if attempt == tries - 1:
                raise
        time.sleep(3 * (attempt + 1))


def get_json(url, **kw):
    return json.loads(fetch(url, **kw)[1])


def q(s):
    return urllib.parse.quote(str(s), safe="")


def _at(lst, i):
    return lst[i] if isinstance(i, int) and 0 <= i < len(lst) else str(i)


SYMBOLS = {"USD": "$", "USDC": "$", "USDT": "$", "DAI": "$", "EUR": "€", "GBP": "£", "JPY": "¥", "RUB": "₽"}


def money(v, cur="USD"):
    v = float(v)
    v = int(v) if v.is_integer() else round(v, 2)
    sym = SYMBOLS.get(str(cur or "").upper())
    return f"{sym}{v:,}" if sym else f"{v:,} {str(cur or '').upper()}".strip()


def to_dt(v):
    """ISO string, unix seconds/millis or "17 Nov 2025" -> aware datetime (None if unparseable)."""
    if v in (None, ""):
        return None
    try:
        if isinstance(v, (int, float)):
            return datetime.fromtimestamp(v / 1000 if v > 1e12 else v, timezone.utc)
        s = str(v).strip()
        try:
            d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            d = datetime.strptime(s, "%d %b %Y")
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def when(start, end=None):
    """Contest window for humans: "Oct 3 → Oct 17"."""
    a, b = to_dt(start), to_dt(end)
    f = lambda d: f"{d:%b} {d.day}"
    if a and b:
        return f"{f(a)} → {f(b)}"
    return f"from {f(a)}" if a else (f"until {f(b)}" if b else None)


def contest_state(start, end, finished=False):
    if finished:
        return "ended"
    now, a, b = datetime.now(timezone.utc), to_dt(start), to_dt(end)
    if a and now < a:
        return "upcoming"
    if b and now >= b:
        return "judging"
    return "active"


def _num(v):
    try:
        return float(re.sub(r"[^\d.]", "", str(v)) or 0)
    except ValueError:
        return 0.0


# ---------- normalized records ----------
#
# program: {name, url, state, bounty, max, sig, assets, [tags], [ref], [ver]}
#   state   "open" | "paused" | "closed" | platform-specific lowercase
#   sig     listing-level change signal; a change triggers a scope refetch
#   assets  {"<type>|<identifier>": [in_scope, bounty_eligible|None, severity|None]}
#           or None when the scope is not known (never diffed, never erases)

def program(name, url, state, bounty, max_=None, sig=None, assets=None, tags=None, ref=None,
            contest=False, window=None, listed=None, updated=None, min_=None, meta=None, added=None,
            aupd=None, tier=None, rtab=None):
    p = {"name": " ".join(str(name or "?").split()), "url": url, "state": state, "bounty": bool(bounty),
         "max": max_, "sig": sig, "assets": assets}
    if tags:
        p["tags"] = tags
    if ref:
        p["ref"] = ref
    if contest:
        p["contest"] = True
    if window:
        p["when"] = window  # shown in messages, never diffed
    # Presentation only, never diffed: when the platform listed it, last updated it, the low end of
    # its reward range, small facts a hunter filters on (rep, fee, reports…), per-asset added/updated
    # dates, per-asset tier labels and the program's reward table. An explicitly empty tier/rtab is
    # kept, so a program that dropped its tiers doesn't inherit the old ones from the previous poll.
    for field, val in (("listed", listed), ("updated", updated), ("min", min_), ("meta", meta), ("added", added),
                       ("aupd", aupd), ("tier", tier), ("rtab", rtab)):
        if val is not None and val != "" and (val != {} or field in ("tier", "rtab")):
            p[field] = val
    return p


def money_range(lo, hi, cur="USD"):
    """"$3,800 – $8,000", "$8,000" or "" for a reward-table cell."""
    lo, hi = _num(lo) if lo not in (None, "") else 0, _num(hi) if hi not in (None, "") else 0
    if hi and lo and lo != hi:
        return f"{money(lo, cur)} – {money(hi, cur)}"
    return money(hi or lo, cur) if (hi or lo) else ""


SEVERITIES = ("critical", "high", "medium", "low")


TEST_LISTING = re.compile(r"^\s*\[?\s*test\b", re.I)


PLACEHOLDER_HOST = re.compile(
    r"^(?:[a-z][a-z0-9+.-]*://)?(?:[^/@\s]*@)?(?:\*\.)?(?:localhost|[^/:\s]*\.(?:invalid|test|example|localhost|local|lab|"
    r"internal|lan|home|corp))(?::\d+)?(?:[/?#]|$)", re.I)


def placeholder_scope(assets):
    """True when every in-scope target is a host nobody outside can reach (localhost, *.invalid, *.lab…):
    platform fixtures and training sandboxes, not programs."""
    ins = [k.partition("|")[2].strip() for k, v in (assets or {}).items() if v and v[0]]
    return bool(ins) and all(PLACEHOLDER_HOST.match(i) for i in ins)


def is_test_listing(*names):
    """Platforms sometimes publish their own QA fixtures ("[TEST-R2] …" on IssueHunt); they are not programs."""
    return any(TEST_LISTING.match(str(n or "")) for n in names)


def add_asset(assets, ident, typ, in_scope=True, bounty=None, sev=None, added=None, at=None):
    """Record one asset; `added`/`at` keep the platform's own "added to scope" date when it has one."""
    ident = str(ident or "").strip()
    if not ident:
        return None
    k = f"{str(typ or 'other').strip().lower()}|{ident}"
    old = assets.get(k)
    if old:  # the same asset listed twice: the widest entry wins
        in_scope, bounty, sev = old[0] or in_scope, old[1] or bounty, old[2] or sev
    assets[k] = [bool(in_scope), bounty, sev]
    if added is not None and at and (k not in added or str(at) < str(added[k])):
        added[k] = at
    return k


# ---------- sources ----------

DEAD = {"ended", "closed", "archived", "finished"}


class Source:
    name = label = ""
    every = 60    # seconds between polls
    rotate = 0    # programs re-checked per poll even without a change signal
    workers = 4
    detail = None  # detail(key, program): fill program["assets"] (and "ver")

    def __init__(self):
        self.lock = threading.Lock()
        self.force = set()  # keys to refetch next poll (set by the mirror cross-check)

    def take_force(self):
        with self.lock:
            keys, self.force = self.force, set()
        return keys

    def listing(self, prev, book):
        raise NotImplementedError

    def poll(self, prev, book):
        progs = self.listing(prev, book)
        if len(prev) > 10 and len(progs) < 0.8 * len(prev):
            # One short listing is a platform hiccup; one that stays short is the platform's new size.
            # Rejecting it forever wedged IssueHunt for days after a single inflated count.
            since = book.setdefault("short_since", time.time())
            if time.time() - since < SHORT_ACCEPT:
                raise RuntimeError(f"partial listing: {len(progs)} programs vs {len(prev)} last time")
            log(f"{self.label}: listing stayed at {len(progs)} (was {len(prev)}) for "
                f"{int((time.time() - since) // 60)} min — accepting it as the new size")
            book["rebase"] = len(prev)
        book.pop("short_since", None)
        for k, p in progs.items():  # fields only a rotated detail fetch fills survive polls that skip it
            o = prev.get(k)
            if o is not None:
                for f in ("listed", "updated", "added", "aupd", "tier", "rtab"):
                    if f not in p and o.get(f):
                        p[f] = o[f]
        if self.detail is None:
            return self.clean(progs)
        want = {k for k in self.take_force() if k in progs}
        for k, p in progs.items():
            o = prev.get(k)
            if o is not None and p["assets"] is None:
                p["assets"] = o.get("assets")
                if "ver" in o:
                    p["ver"] = o["ver"]
            if p["state"] in DEAD:
                continue
            if o is None or o.get("assets") is None or o.get("sig") != p.get("sig"):
                want.add(k)
        keys = sorted(k for k in progs if progs[k]["state"] not in DEAD)  # don't spend requests on ended programs
        if self.rotate and keys:
            i = book.get("rot", 0) % len(keys)
            want.update((keys + keys)[i:i + min(self.rotate, len(keys))])
            book["rot"] = i + self.rotate
        failed = []

        def one(k):
            try:
                self.detail(k, progs[k])
            except urllib.error.HTTPError as e:
                if e.code in (401, 403, 404):  # scope not public (e.g. application-only): don't hammer it
                    return
                failed.append(f"{k}: {e}")
                progs[k]["sig"] = (prev.get(k) or {}).get("sig")
            except Exception as e:  # keep the old scope; retry next poll
                failed.append(f"{k}: {e}")
                progs[k]["sig"] = (prev.get(k) or {}).get("sig")

        with ThreadPoolExecutor(self.workers) as ex:
            list(ex.map(one, sorted(want)))
        if failed:
            log(f"{self.label}: {len(failed)}/{len(want)} scope fetches failed (e.g. {failed[0][:160]})")
        return self.clean(progs)

    def clean(self, progs):
        """Drop fixture programs whose whole scope is unreachable placeholder hosts."""
        return {k: p for k, p in progs.items() if not placeholder_scope(p.get("assets"))}


def _b64(n):
    return base64.b64encode(str(n).encode()).decode().rstrip("=")


class HostLimiter:
    """Serialize request starts for one host: H1's limit is 5 req/s, and its pages run in parallel."""

    def __init__(self, rps):
        self.interval = 1.0 / max(0.1, float(rps))
        self.lock = threading.Lock()
        self.next = 0.0

    def wait(self):
        with self.lock:
            now = time.time()
            delay = max(0.0, self.next - now)
            self.next = max(now, self.next) + self.interval
        if delay:
            time.sleep(delay)


class HackerOne(Source):
    name, label = "h1", "H1"
    FIELDS = "asset_identifier asset_type eligible_for_submission eligible_for_bounty max_severity created_at updated_at"
    # All public teams, open or not, so pauses and re-opens show up as status
    # changes instead of fake removals/new programs. ASC keeps page offsets
    # stable while new programs are appended at the end.
    # 50 teams a page: 100 (with up to 100 inline scopes each) times out server-side on ~20% of
    # the teams every poll; 50 returns all of them (measured 2026-12-09: 752/752 vs ~600/752).
    PAGE = 50
    TEAMS = """query($after: String) {
  teams(first: 50, after: $after, secure_order_by: {started_accepting_at: {_direction: ASC}},
        where: {_and: [{_not: {external_program: {}}}, {state: {_neq: sandboxed}}, {state: {_neq: soft_launched}}]}) {
    total_count
    pageInfo { endCursor hasNextPage }
    nodes {
      handle name offers_bounties submission_state launched_at started_accepting_at currency
      minimum_bounty_table_value maximum_bounty_table_value resolved_report_count response_efficiency_percentage
      bounty_table { bounty_table_rows(first: 10) { nodes { id low medium high critical } } }
      structured_scopes(first: 100, archived: false) { total_count pageInfo { hasNextPage } nodes { %s } }
    }
  }
}""" % FIELDS
    SCOPES = """query($handle: String!, $after: String) {
  team(handle: $handle) {
    structured_scopes(first: 1000, after: $after, archived: false) { pageInfo { endCursor hasNextPage } nodes { %s } }
  }
}""" % FIELDS

    # Which bounty-table row (tier) each asset pays from. Only programs with several rows need it, and
    # it is too heavy for the 45 s listing, so those few programs are fetched a handful per poll.
    TIERS = """query($handle: String!) {
  team(handle: $handle) {
    structured_scopes(first: 1000, archived: false) { nodes { asset_identifier asset_type bounty_table_rows(first: 1) { nodes { id } } } }
  }
}"""
    TIER_ROTATE = 6

    every = 45
    BIG_ROTATE = 8  # >100-scope teams fully refetched per poll even when their scope count is unchanged

    def __init__(self):
        super().__init__()
        self.csrf = self.cookie = None
        self.csrf_at = 0
        self.limiter = HostLimiter(H1_RPS)

    def session(self):
        if self.csrf and time.time() - self.csrf_at < 1800:
            return
        self.limiter.wait()
        _, body, h = fetch("https://hackerone.com/directory/programs", headers={"Accept": "text/html"})
        m = re.search(r'name="csrf-token"\s+content="([^"]+)"', body)
        if not m:
            raise RuntimeError("no csrf token on the directory page")
        self.csrf, self.csrf_at = m.group(1), time.time()
        self.cookie = "; ".join(c.split(";", 1)[0] for c in (h.get_all("Set-Cookie") or []))

    def gql(self, query, variables):
        self.limiter.wait()
        _, body, _ = fetch("https://hackerone.com/graphql", data={"query": query, "variables": variables},
                           headers={"X-Csrf-Token": self.csrf or "", "Cookie": self.cookie or ""}, timeout=60)
        d = json.loads(body)
        errors = d.get("errors") or []
        if errors:
            # H1 returns partial data with per-node timeout errors. Keep the usable nodes;
            # listing() filters nulls and preserves previous programs for the gaps.
            log(f"H1: {len(errors)} GraphQL errors (first: {str(errors[0].get('message'))[:120]})")
        if not d.get("data"):
            self.csrf = None  # a stale session is the usual cause: re-handshake next poll
            raise RuntimeError(f"graphql: {str(d.get('errors'))[:200]}")
        return d["data"]

    def pages(self, offsets):
        def one(off):
            try:
                return off, (self.gql(self.TEAMS, {"after": _b64(off) if off else None}).get("teams") or {})
            except Exception as e:
                # One timed-out page must not throw away every other page's usable programs.
                log(f"H1: page at offset {off} failed: {type(e).__name__}: {str(e)[:120]}")
                return off, None
        with ThreadPoolExecutor(H1_WORKERS) as ex:
            return dict(ex.map(one, offsets))

    def listing(self, prev, book):
        self.session()
        # Offset cursors (base64 of the offset): fire every page at once, sized by last poll's total.
        pages = self.pages(range(0, (book.get("total") or 0) + self.PAGE, self.PAGE))
        first = pages.get(0) or {}
        total = int(first.get("total_count") or 0)
        if total <= 0:
            raise RuntimeError("H1 listing returned no teams")
        page_info = first.get("pageInfo") or {}
        first_nodes = first.get("nodes") or []
        if page_info.get("hasNextPage") and page_info.get("endCursor") != _b64(len(first_nodes)):
            raise RuntimeError(f"H1 cursor format changed ({page_info.get('endCursor')!r})")
        pages.update(self.pages([o for o in range(0, total, self.PAGE) if o not in pages]))
        # GraphQL timeouts come back as null nodes; drop them before touching fields.
        nodes = [n for off in sorted(pages) if pages[off]
                 for n in (pages[off].get("nodes") or []) if n and n.get("handle")]
        book["total"] = total

        # Teams with >100 scopes only carry their first 100 inline. Refetch them in full when the
        # scope count moved, when the mirror says we're behind, or on rotation; else reuse last poll's.
        big = sorted((n for n in nodes
                      if ((n.get("structured_scopes") or {}).get("pageInfo") or {}).get("hasNextPage")),
                     key=lambda n: n["handle"])
        forced = self.take_force()
        rot = book.get("big_rot", 0) % max(1, len(big))
        pick = {n["handle"] for n in (big + big)[rot:rot + min(self.BIG_ROTATE, len(big))]} | forced
        book["big_rot"] = rot + self.BIG_ROTATE
        refetch = []
        for n in big:
            o = prev.get(n["handle"])
            ss = n.get("structured_scopes") or {}
            if (o and o.get("assets") is not None and o.get("sig") == ss.get("total_count")
                    and n["handle"] not in pick):
                n["reuse"], n["reuse_added"], n["reuse_aupd"] = o["assets"], o.get("added"), o.get("aupd")
            else:
                refetch.append(n)
        with ThreadPoolExecutor(8) as ex:
            list(ex.map(self.all_scopes, refetch))

        out = {}
        for n in nodes:
            ss = n.get("structured_scopes") or {}
            ss_nodes = ss.get("nodes")
            ss_page = ss.get("pageInfo") or {}
            ss_total = ss.get("total_count") or 0
            assets, added, aupd = n.get("reuse"), n.get("reuse_added"), n.get("reuse_aupd")
            # H1 sometimes returns timed-out blank scopes: treat the team's scope as unknown.
            # Only build an empty scope when the server actually says the team has zero assets.
            if assets is None and ss_nodes is not None and not ss_page.get("hasNextPage") \
                    and ss_total == len(ss_nodes) \
                    and all(s and s.get("asset_identifier") for s in ss_nodes):
                assets, added, aupd = {}, {}, {}
                for s in ss_nodes:
                    k = add_asset(assets, s["asset_identifier"], s["asset_type"], s["eligible_for_submission"],
                                  s["eligible_for_bounty"], s["max_severity"], added, s.get("created_at"))
                    if k and s.get("updated_at") and s["updated_at"] != s.get("created_at"):
                        aupd[k] = s["updated_at"]
            state = {"disabled": "closed"}.get(n.get("submission_state"), n.get("submission_state"))
            cur = n.get("currency") or "usd"
            lo, hi = n.get("minimum_bounty_table_value"), n.get("maximum_bounty_table_value")
            meta = {k: v for k, v in (("reports", n.get("resolved_report_count")),
                                      ("resp", n.get("response_efficiency_percentage"))) if v}
            # GraphQL timeouts can leave null rows inside an otherwise valid bounty table.
            rows = [r for r in ((n.get("bounty_table") or {}).get("bounty_table_rows") or {}).get("nodes") or []
                    if r]
            rows.sort(key=lambda r: -(r.get("critical") or r.get("high") or r.get("medium") or r.get("low") or 0))
            rtab = [[f"Tier {i}" if len(rows) > 1 else "All in-scope assets"]
                    + [money(r[sv], cur) if r.get(sv) else "" for sv in SEVERITIES] + [r.get("id")]
                    for i, r in enumerate(rows, 1)]
            out[n["handle"]] = program(n.get("name") or n["handle"],
                                       f"https://hackerone.com/{n['handle']}", state,
                                       bool(n.get("offers_bounties")),
                                       money(hi, cur) if hi else None, sig=ss_total,
                                       assets=assets, listed=n.get("launched_at") or n.get("started_accepting_at"),
                                       min_=money(lo, cur) if lo else None, meta=meta or None, added=added or None,
                                       aupd=aupd or None, rtab=rtab)
            if len(rows) <= 1:
                out[n["handle"]]["tier"] = {}  # one table for everything: no per-asset tier
        if len(out) < total:
            # A partial GraphQL response must not look like N removed programs.
            got, kept = len(out), 0
            for k, p in prev.items():
                if k not in out:
                    out[k] = dict(p)
                    kept += 1
            if kept:
                log(f"H1: partial listing {got}/{total}; preserved {kept} previous programs")
        self.fetch_tiers(out, prev, book)
        if len(out) < 0.9 * total:
            raise RuntimeError(f"partial listing: {len(out)}/{total}")
        return out

    def fetch_tiers(self, out, prev, book):
        """Refresh per-asset tier rows for multi-tier programs: those never fetched first, then a rotation."""
        multi = sorted(h for h, p in out.items() if len(p.get("rtab") or []) > 1)
        if not multi:
            return
        rot = book.get("tier_rot", 0) % len(multi)
        book["tier_rot"] = rot + self.TIER_ROTATE
        pick = [h for h in multi if not (prev.get(h) or {}).get("tier")][:self.TIER_ROTATE]
        pick += [h for h in (multi + multi)[rot:rot + self.TIER_ROTATE] if h not in pick]
        with ThreadPoolExecutor(4) as ex:
            for h, tiers in zip(pick, ex.map(self.scope_tiers, pick)):
                if tiers is not None:
                    out[h]["tier"] = tiers

    def scope_tiers(self, handle):
        try:
            nodes = self.gql(self.TIERS, {"handle": handle})["team"]["structured_scopes"]["nodes"]
        except Exception as e:
            log(f"H1: tier fetch failed for {handle}: {e}")
            return None
        tiers = {}
        for s in nodes or []:
            if not s:
                continue
            row = ((s.get("bounty_table_rows") or {}).get("nodes") or [None])[0]
            ident = str(s.get("asset_identifier") or "").strip()
            if row and ident:
                tiers[f"{str(s.get('asset_type') or 'other').strip().lower()}|{ident}"] = row["id"]
        return tiers

    def all_scopes(self, n):
        """Refetch a big team's whole scope in pages of 1000 (usually one call); failure = unknown scope."""
        nodes, after = [], None
        try:
            while True:
                ss = self.gql(self.SCOPES, {"handle": n["handle"], "after": after})["team"]["structured_scopes"]
                nodes += [s for s in (ss.get("nodes") or []) if s]
                page_info = ss.get("pageInfo") or {}
                if not page_info.get("hasNextPage"):
                    break
                after = page_info.get("endCursor")
        except Exception as e:
            log(f"H1: full scope fetch failed for {n['handle']}: {e}")
            return
        n["structured_scopes"]["nodes"] = nodes
        n["structured_scopes"]["pageInfo"]["hasNextPage"] = False


class Bugcrowd(Source):
    name, label = "bugcrowd", "Bugcrowd"
    rotate = 25
    LIST = "https://bugcrowd.com/engagements.json?category=bug_bounty&sort_by=starts&sort_direction=desc&page={}"

    def listing(self, prev, book):
        first = get_json(self.LIST.format(1))
        meta = first.get("paginationMeta") or {}
        pages = -(-int(meta.get("totalCount") or 0) // max(1, int(meta.get("limit") or 24)))
        rows = list(first.get("engagements") or [])
        with ThreadPoolExecutor(4) as ex:
            for d in ex.map(lambda n: get_json(self.LIST.format(n)), range(2, pages + 1)):
                rows.extend(d.get("engagements") or [])
        out = {}
        for e in rows:
            if e.get("isDemo") or not e.get("briefUrl"):
                continue
            path = e["briefUrl"].rstrip("/")
            rs = e.get("rewardSummary") or {}
            mx = rs.get("maxReward")
            out[path.rsplit("/", 1)[-1]] = program(
                e.get("name"), "https://bugcrowd.com" + path, str(e.get("accessStatus") or "open").lower(),
                "$" in str(mx or ""), mx, sig=f"{mx}|{e.get('accessStatus')}", ref=path,
                min_=rs.get("minReward") if "$" in str(rs.get("minReward") or "") else None)
        return out

    def detail(self, key, p):
        base = "https://bugcrowd.com" + p["ref"]
        logs = get_json(base + "/changelog.json").get("changelogs") or []
        stamps = sorted(c["publishedAt"] for c in logs if c.get("publishedAt"))
        if stamps:  # Bugcrowd's only dates: first published brief ≈ listing, newest = last scope update
            p["listed"], p["updated"] = stamps[0], stamps[-1]
        latest = next((c for c in logs if c.get("changelogState") == "Latest"), logs[0] if logs else None)
        if latest is None or (latest["id"] == p.get("ver") and p.get("assets") is not None and "tier" in p):
            return
        brief = get_json(f"{base}/changelog/{latest['id']}.json")["data"]
        assets, tiers, rtab = {}, {}, []
        for g in brief.get("scope") or []:
            in_scope = bool(g.get("inScope"))
            rr = g.get("rewardRangeData") or {}
            paid = in_scope and any((v or {}).get("max") for v in rr.values())
            group = " ".join(str(g.get("name") or "").split())
            if paid and group:  # P1..P4 = critical..low
                rtab.append([group] + [money_range((rr.get(str(i)) or {}).get("min"), (rr.get(str(i)) or {}).get("max"))
                                       for i in (1, 2, 3, 4)])
            for t in g.get("targets") or []:
                k = add_asset(assets, t.get("uri") or t.get("name") or t.get("ipAddress"), t.get("category"),
                              in_scope, paid)
                if k and group and in_scope:
                    tiers[k] = group
        p["assets"], p["ver"], p["tier"], p["rtab"] = assets, latest["id"], tiers, rtab


class Intigriti(Source):
    name, label = "intigriti", "Intigriti"
    every = 30
    rotate = 8
    STATUS = ["_", "wizard", "draft", "open", "suspended", "closing", "closed", "archived"]
    CONF = ["_", "invite-only", "application", "registered", "public"]
    TYPES = ["_", "url", "android", "ios", "iprange", "device", "other", "wildcard"]
    TIER = {1: "No bounty", 2: "Tier 3", 3: "Tier 2", 4: "Tier 1"}
    ALGOLIA = ("https://aazuksyar4-dsn.algolia.net/1/indexes/*/queries"
               "?x-algolia-api-key=70d8a3400477311f27ce002ec953aeb0&x-algolia-application-id=AAZUKSYAR4")

    def listing(self, prev, book):
        d = get_json(self.ALGOLIA, headers={"Referer": "https://www.intigriti.com/"},
                     data={"requests": [{"indexName": "programs_prod", "hitsPerPage": 1000, "page": 0, "query": ""}]})
        out = {}
        for h in d["results"][0]["hits"]:
            mx, mn = h.get("maxBounty") or {}, h.get("minBounty") or {}
            val, lo = mx.get("value") or 0, mn.get("value") or 0
            conf = _at(self.CONF, h.get("confidentialityLevel"))
            tags = [t for t, on in ((conf, conf != "public"), ("T&C", h.get("tacRequired")),
                                    ("2FA", h.get("twoFactorRequired"))) if on]
            ch, hd = h["companyHandle"], h["handle"]
            out[h["programId"]] = program(
                h.get("name"), f"https://www.intigriti.com/programs/{q(ch)}/{q(hd)}/detail",
                _at(self.STATUS, h.get("status")), val > 0,
                money(val, mx.get("currency")) if val else None,
                sig=h.get("lastUpdatedAt"), tags=tags, ref=[ch, hd], listed=h.get("createdAt"),
                updated=h.get("lastUpdatedAt"), min_=money(lo, mn.get("currency")) if lo else None)
        return out

    def detail(self, key, p):
        ch, hd = p["ref"]
        d = get_json(f"https://app.intigriti.com/api/core/public/programs/{q(ch)}/{q(hd)}")
        coll = max(d.get("assetsCollection") or [], key=lambda c: c.get("createdAt") or 0, default=None)
        assets, tiers = {}, {}
        for t in ((coll or {}).get("content") or {}).get("assetsAndGroups") or []:
            for a in (t["assets"] if "assets" in t else [t]):
                tier = a.get("bountyTierId")  # 1 no bounty, 2-4 tier 3..1, 5 out of scope
                k = add_asset(assets, a.get("name"), _at(self.TYPES, a.get("typeId")), tier != 5, tier in (2, 3, 4))
                if k and tier in self.TIER:
                    tiers[k] = self.TIER[tier]
        # bounty table per tier, amounts per CVSS band: 9.0+ critical, 7.0 high, 4.0 medium, below that low
        table = max(d.get("bountyTables") or [], key=lambda c: c.get("createdAt") or 0, default=None)
        content = (table or {}).get("content") or {}
        rtab = []
        for row in sorted(content.get("bountyRows") or [], key=lambda r: -(r.get("bountyTierId") or 0)):
            if row.get("bountyTierId") not in (2, 3, 4):
                continue
            band = {sv: [] for sv in SEVERITIES}
            for rg in row.get("bountyRanges") or []:
                lo = rg.get("minScore") or 0
                sv = "critical" if lo >= 9 else "high" if lo >= 7 else "medium" if lo >= 4 else "low"
                band[sv] += [(rg.get("minBounty") or {}).get("value"), (rg.get("maxBounty") or {}).get("value")]
            cells = []
            for sv in SEVERITIES:
                vals = [v for v in band[sv] if v]
                cells.append(money_range(min(vals), max(vals), content.get("currency")) if vals else "")
            if any(cells):
                rtab.append([self.TIER[row["bountyTierId"]]] + cells)
        p["assets"], p["tier"], p["rtab"] = assets, tiers, rtab


class YesWeHack(Source):
    name, label = "ywh", "YesWeHack"
    every = 45
    rotate = 5

    def listing(self, prev, book):
        rows, page, pages = [], 1, 1
        while page <= pages:
            d = get_json(f"https://api.yeswehack.com/programs?page={page}&resultsPerPage=100")
            rows += d.get("items") or []
            pages = int((d.get("pagination") or {}).get("nb_pages") or 1)
            page += 1
        out = {}
        for r in rows:
            if r.get("demo"):
                continue
            if r.get("disabled") or r.get("archived"):
                state = "closed"
            else:
                state = "open" if r.get("status") == "V" else str(r.get("status")).lower()
            mx, lo = r.get("bounty_reward_max") or 0, r.get("bounty_reward_min") or 0
            cur = r.get("currency") or "EUR"
            fee = _num(r.get("report_submission_cost"))
            meta = {k: v for k, v in (("fee", money(fee, cur) if fee else None),
                                      ("reports", r.get("reports_count"))) if v}
            out[r["slug"]] = program(
                r.get("title"), f"https://yeswehack.com/programs/{r['slug']}", state, r.get("bounty"),
                money(mx, cur) if mx else None,
                sig=f"{r.get('last_update_at')}|{r.get('scopes_count')}",
                tags=["VDP"] if r.get("vdp") else None, updated=r.get("last_update_at"),
                min_=money(lo, cur) if lo else None, meta=meta or None)
        return out

    def detail(self, key, p):
        d = get_json(f"https://api.yeswehack.com/programs/{q(key)}")
        assets = {}
        for s in d.get("scopes") or []:
            add_asset(assets, s.get("scope"), s.get("scope_type"), True, p["bounty"], s.get("asset_value"))
        oos = d.get("out_of_scope")
        for s in oos if isinstance(oos, list) else []:
            if isinstance(s, dict):
                add_asset(assets, s.get("scope"), s.get("scope_type"), False)
            else:
                add_asset(assets, s, "other", False)
        p["assets"] = assets


class Immunefi(Source):
    name, label = "immunefi", "Immunefi"
    every = 30
    URL = "https://immunefi.com/public-api/bounties.json"

    # Bump when the records gain fields: a 304 would otherwise keep serving the old shape until
    # Immunefi happens to change its feed, so the ETag only counts for records of the current shape.
    SCHEMA = 2

    def listing(self, prev, book):
        fresh_shape = book.get("schema") == self.SCHEMA
        hdrs = {"If-None-Match": book["etag"]} if prev and book.get("etag") and fresh_shape else {}
        status, body, h = fetch(self.URL, headers=hdrs, timeout=90)
        if status == 304:
            return {k: dict(v) for k, v in prev.items()}
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        out = {}
        for b in json.loads(body):
            slug = b.get("slug") or str(b.get("id"))
            state = "paused" if b.get("isPaused") else "open"
            if b.get("endDate") and b["endDate"] < now:
                state = "ended"
            mx = b.get("maxBounty") or 0
            assets, added, tiers, cells = {}, {}, {}, {}
            for a in b.get("assets") or []:
                k = add_asset(assets, a.get("url"), a.get("type"), True, True, added=added, at=a.get("addedAt"))
                if k and a.get("type"):
                    tiers[k] = a["type"]
            for r in b.get("rewards") or []:
                cell = money_range(r.get("minReward"), r.get("maxReward"))
                if not cell and r.get("rewardCalculationPercentage"):
                    cell = f"{r['rewardCalculationPercentage']}% of funds at risk"
                cells.setdefault(r.get("assetType") or "other", {})[str(r.get("severity") or "").lower()] = cell
            rtab = [[at] + [c.get(sv, "") for sv in SEVERITIES] for at, c in cells.items() if any(c.values())]
            tags = [t for t, on in (("invite-only", b.get("inviteOnly")), ("KYC", b.get("kyc")),
                                    ("boost", b.get("endDate"))) if on]
            out[slug] = program(b.get("project") or slug, f"https://immunefi.com/bug-bounty/{slug}/", state,
                                mx > 0, money(mx) if mx else None, sig=b.get("updatedDate"), assets=assets,
                                tags=tags, listed=b.get("launchDate"), updated=b.get("updatedDate"),
                                added=added or None, tier=tiers, rtab=rtab)
        book["etag"], book["schema"] = h.get("ETag"), self.SCHEMA
        return out


def guess_type(*hints):
    """Asset type from free text (group names, URLs) for platforms without a type field."""
    h = " ".join(str(x or "") for x in hints).lower()
    for needle, typ in (("smart contract", "smart_contract"), ("contract", "smart_contract"),
                        ("etherscan", "smart_contract"), ("scan.", "smart_contract"), ("0x", "smart_contract"),
                        ("github.com", "source_code"), ("play.google", "android"), ("apps.apple", "ios"),
                        ("android", "android"), ("ios", "ios"), ("api", "api"), ("*.", "wildcard"),
                        ("http", "url"), ("web", "url"), ("blockchain", "blockchain"), ("protocol", "blockchain")):
        if needle in h:
            return typ
    return "other"


class Cantina(Source):
    name, label = "cantina", "Cantina"
    every = 60
    CONTEST = {"upcoming": "upcoming", "live": "active", "judging": "judging", "escalations": "judging",
               "escalations_ended": "judging", "complete": "ended", "published": "ended", "draft": "upcoming"}

    def listing(self, prev, book):
        out = {}
        for kind in ("bounties", "competitions"):
            for b in get_json(f"https://cantina.xyz/api/v0/{kind}", timeout=60):
                contest = "contest" in str(b.get("kind") or kind)
                st = str(b.get("status") or "").lower()
                pot = _num(b.get("totalRewardPot"))
                t = b.get("timeframe") or {}
                assets, tiers, rtab = None, {}, []
                if b.get("assetGroups"):
                    assets = {}

                    def walk(groups):
                        for g in groups or []:
                            paid = any(_num(r.get("maxReward")) for r in g.get("rewards") or [])
                            group = " ".join(str(g.get("name") or "").split())
                            if paid and group and not g.get("outOfScope"):
                                rw = {str(r.get("severity") or "").lower(): r for r in g.get("rewards") or []}
                                rtab.append([group] + [money_range((rw.get(sv) or {}).get("minReward"),
                                                                   (rw.get(sv) or {}).get("maxReward"), b.get("currencyCode"))
                                                       for sv in SEVERITIES])
                            for a in g.get("assets") or []:
                                if a.get("hidden"):
                                    continue
                                desc = str(a.get("description") or "").strip()
                                ident = desc if desc.startswith(("http", "0x")) else (a.get("name") or desc)
                                k = add_asset(assets, ident, guess_type(g.get("name"), ident), not g.get("outOfScope"),
                                              paid or None)
                                if k and group and not g.get("outOfScope"):
                                    tiers[k] = group
                            walk(g.get("subGroups"))
                    walk(b["assetGroups"])
                tags = (["private"] if str(b.get("kind", "")).startswith("private") else []) + \
                       (["KYC"] if b.get("kycRequired") else [])
                if contest:
                    state = self.CONTEST.get(st, st)
                else:  # a bounty past "live" is over (judging/escalations/complete)
                    state = {"live": "open", "upcoming": "upcoming", "draft": "upcoming"}.get(st, "closed")
                out[b["id"]] = program(
                    b.get("name") or (b.get("company") or {}).get("name"), b.get("url"), state, pot > 0,
                    money(pot, b.get("currencyCode")) if pot else None, assets=assets, tags=tags,
                    contest=contest, window=when(t.get("start"), t.get("end")) if contest else None,
                    listed=t.get("start"), tier=tiers, rtab=rtab)
        return out


class HackenProof(Source):
    name, label = "hackenproof", "HackenProof"
    every = 60
    rotate = 10
    workers = 3  # 5 parallel detail fetches trip its 429s

    def listing(self, prev, book):
        rows, page = [], 1
        while page:
            d = get_json(f"https://hackenproof.com/programs-api/programs?page={page}&per_page=100", timeout=60)
            rows += d.get("programs") or []
            page = d.get("next_page")
        out = {}
        for r in rows:
            audit = bool(r.get("audit_program"))
            st = str((r.get("status") or {}).get("name") or "").lower()
            if r.get("state") == "paused":
                state = "paused"
            elif audit:
                state = contest_state(r.get("start_date"), None, st == "completed")
            else:
                state = "open" if st == "active" else ("closed" if st == "completed" else st or "open")
            mx, lo, fee = _num(r.get("max_bounty")), _num(r.get("min_bounty")), _num(r.get("submission_cost"))
            meta = {}
            if r.get("min_reputation_points") is not None:  # 0 matters: "anyone can submit"
                meta["rep"] = int(_num(r["min_reputation_points"]))
            if fee:
                meta["fee"] = money(fee)
            if r.get("submitted_reports"):
                meta["reports"] = r["submitted_reports"]
            out[r["slug"]] = program(
                r.get("title"), f"https://hackenproof.com/programs/{r['slug']}", state, mx > 0,
                money(mx) if mx else None, sig=f"{r.get('updated_at')}|{r.get('max_bounty')}",
                tags=["KYC"] if r.get("kyc_required") else None, contest=audit,
                window=when(r.get("start_date"), r.get("end_date")) if audit else None,
                listed=r.get("published_date") or r.get("start_date"), updated=r.get("updated_at"),
                min_=money(lo) if lo else None, meta=meta or None)
        return out

    def detail(self, key, p):
        d = get_json(f"https://hackenproof.com/programs-api/programs/{q(key)}", timeout=60)
        assets = {}
        for s in d.get("scopes") or []:
            crit = str(s.get("criticality") or "").lower()
            add_asset(assets, s.get("target"), s.get("title"), not s.get("out_of_scope"),
                      p["bounty"] and crit not in ("none", ""), None if crit in ("none", "") else crit)
        p["assets"] = assets


class Sherlock(Source):
    name, label = "sherlock", "Sherlock"
    every = 60
    API = "https://mainnet-contest.sherlock.xyz"
    STATES = {"CREATED": "upcoming", "RUNNING": "active", "SHERLOCK_JUDGING": "judging", "JUDGING": "judging",
              "ESCALATING": "judging", "FINISHED": "ended"}

    def listing(self, prev, book):
        out = {}
        for c in get_json(f"{self.API}/contests?page=1&per_page=1000&order_by_date=true", timeout=60).get("items") or []:
            pot = _num(c.get("prize_pool"))
            tags = [c["type_label"]] if c.get("type_label") and c["type_label"] != "Public" else []
            out[f"c{c['id']}"] = program(
                c.get("title"), f"https://audits.sherlock.xyz/contests/{c['id']}",
                self.STATES.get(c.get("status"), str(c.get("status")).lower()), pot > 0,
                money(pot, c.get("token")) if pot else None, tags=tags, contest=True,
                window=when(c.get("starts_at"), c.get("ends_at")), listed=c.get("starts_at"))
        for b in get_json(f"{self.API}/bug_bounties?page=1&per_page=100", timeout=60).get("items") or []:
            pay = _num(b.get("payout"))
            out[f"b{b['id']}"] = program(
                b.get("title"), f"https://audits.sherlock.xyz/bug-bounties/{b['id']}",
                "open" if b.get("is_ready", True) else "paused", pay > 0,
                money(pay, b.get("display_currency")) if pay else None, sig=b.get("last_updated"),
                updated=b.get("last_updated"))
        return out

    def detail(self, key, p):
        if not key.startswith("b"):
            return  # contests: no structured scope in the API before they start
        d = get_json(f"{self.API}/bug_bounties/{key[1:]}", timeout=60)
        assets = {}
        for s in d.get("covered_scope") or []:
            if s.get("address"):
                add_asset(assets, s["address"], "smart_contract", True, True)
            elif s.get("repo_name"):  # per-file entries collapse to their repo
                add_asset(assets, f"github.com/{s['repo_name']}", "source_code", True, True)
        for u in d.get("url_scope") or []:
            add_asset(assets, u.get("url") if isinstance(u, dict) else u, "url", True, True)
        p["assets"] = assets


class Code4rena(Source):
    name, label = "code4rena", "Code4rena"
    every = 120
    OPEN = {"Booking": "upcoming", "Pre-Audit": "upcoming", "Active": "active", "LiveJudging": "active",
            "Completed": "ended", "Lost Deal": "closed"}

    def listing(self, prev, book):
        url = "https://code4rena.com/api/v1/audits?perPage=100&sortBy=startTime&sortOrder=desc&page={}"
        first = get_json(url.format(1), timeout=60)
        rows = first["data"]["audits"]
        last = int((first.get("pagination") or {}).get("lastPage") or 1)
        with ThreadPoolExecutor(4) as ex:
            for d in ex.map(lambda n: get_json(url.format(n), timeout=60), range(2, last + 1)):
                rows += d["data"]["audits"]
        out = {}
        for a in rows:
            st = self.OPEN.get(a.get("status"), "judging")
            if st == "active":
                st = contest_state(a.get("startTime"), a.get("endTime"))
            amt = str(a.get("formattedAmount") or "")
            assets = {f"source_code|{a['repo']}": [True, True, None]} if a.get("repo") else None
            tags = [t for t in (a.get("league"), a.get("auditType") if a.get("auditType") != "Audit" else None,
                                "private code" if a.get("codeAccess") not in (None, "public") else None) if t]
            out[a["uid"]] = program(
                a.get("title") or (a.get("org") or {}).get("name"), f"https://code4rena.com/audits/{a['slug']}", st,
                _num(amt.split(" in ")[0]) > 0, amt.split(" in ")[0] or None, assets=assets, tags=tags, contest=True,
                window=when(a.get("startTime"), a.get("endTime")), listed=a.get("startTime"))
        return out


class CodeHawks(Source):
    name, label = "codehawks", "CodeHawks"
    every = 60

    def listing(self, prev, book):
        d = get_json("https://codehawks.cyfrin.io/trpc/competitions.getCompetitions,competitions.getFirstFlights"
                     "?batch=1&input=%7B%7D", timeout=60)
        out = {}
        for part, first_flight in ((d[0], False), (d[1], True)):
            for c in part["result"]["data"]:
                cur = str(c.get("currency") or "").upper()
                pot = _num(c.get("reward"))
                prize = (money(pot, cur) if cur in SYMBOLS else f"{pot:g} {cur}") if pot else None
                tags = [t for t, on in (("First Flight", first_flight), ("invite-only", c.get("inviteOnly")),
                                        ("KYC", c.get("requiresKyc")),
                                        (f"{c['nsloc']} nSLOC", c.get("nsloc"))) if on]
                out[c["id"]] = program(
                    c.get("name"), f"https://codehawks.cyfrin.io/c/{c.get('urlSlug')}",
                    contest_state(c.get("startDate"), c.get("endDate"), bool(c.get("finalised"))), pot > 0, prize,
                    assets={f"source_code|{c['githubUrl']}": [True, pot > 0, None]} if c.get("githubUrl") else None,
                    tags=tags, contest=True, window=when(c.get("startDate"), c.get("endDate")), listed=c.get("startDate"))
        return out


class Standoff(Source):
    name, label = "standoff", "Standoff 365"
    every = 180

    def listing(self, prev, book):
        d = get_json("https://api.standoff365.com/api/bug-bounty/ui/program?page=1&pagesize=500", timeout=90)
        out = {}
        for r in d.get("items") or []:
            if r.get("finished"):
                state = "ended"
            elif r.get("status") == "published":
                state = "open"
            else:
                state = "closed" if r.get("status") in ("archived", "finished") else str(r.get("status"))
            rub = (((r.get("statistics") or {}).get("rewards") or {}).get("rub") or {}).get("max") or 0
            tags = ["application"] if r.get("visibility") == "with_confirmation" else None
            vendor = (r.get("vendor") or {}).get("name")
            name = r.get("name") if not vendor or vendor.lower() in str(r.get("name")).lower() else f"{vendor} {r.get('name')}"
            out[r["slug"]] = program(name, f"https://bugbounty.standoff365.com/en-US/programs/{r['slug']}", state,
                                     rub > 0, money(rub, "RUB") if rub else None, sig=r.get("updatedAt"), tags=tags,
                                     listed=r.get("publishedAt") or r.get("createdAt"), updated=r.get("updatedAt"))
        return out


class IssueHunt(Source):
    name, label = "issuehunt", "IssueHunt"
    every = 120

    def listing(self, prev, book):
        out, page = {}, 1
        while True:
            d = get_json(f"https://api.issuehunt.io/programs?page={page}", timeout=60)
            rows = d.get("data") or []
            for r in rows:
                org = (r.get("organization") or {}).get("name")
                if r.get("type") == "internal" or is_test_listing(r.get("name"), org):
                    continue  # internal programs aren't open to outside researchers; test fixtures aren't programs
                paid = r.get("type") == "bounty"
                crit = ((r.get("rewards") or {}).get("criticalityRewards") or {})
                mx = max([_num((v or {}).get("to")) for v in crit.values()] or [0])
                assets = {}
                for g in r.get("scopeGroups") or []:
                    typ = (g.get("type") or ["other"])[0]
                    for ident in re.split(r"[,\s]+", str(g.get("identifier") or "")):
                        add_asset(assets, ident, typ, True, paid or None)
                if r.get("deleted") or not r.get("activated"):
                    state = "closed"
                else:
                    state = "paused" if r.get("frozen") else "open"
                out[r["id"]] = program(org or r.get("name"), f"https://issuehunt.io/programs/{r.get('slug') or r['id']}",
                                       state, paid and mx > 0, money(mx, "JPY") if mx else None, assets=assets,
                                       tags=["application"] if r.get("visibility") == "application" else None,
                                       listed=r.get("firstActivated"))
            if len(rows) < int(d.get("perPage") or 100):
                return out
            page += 1


class Bugrap(Source):
    name, label = "bugrap", "Bugrap"
    every = 120

    def listing(self, prev, book):
        url = "https://api.bugrap.io/api/v1/companies?page={}&pageSize=10&sort=id,desc"
        first = get_json(url.format(1))
        if str(first.get("code")) != "10000":
            raise RuntimeError(f"api code {first.get('code')}")
        rows = list(first["data"]["list"])
        with ThreadPoolExecutor(3) as ex:
            for d in ex.map(lambda n: get_json(url.format(n)), range(2, int(first["data"]["last_page"]) + 1)):
                rows += d["data"]["list"]
        out = {}
        for r in rows:
            mx = _num(r.get("max_reward"))
            cat = (r.get("category") or {}).get("name")
            out[str(r["id"])] = program(r.get("name"), f"https://bugrap.io/bounties/{q(r.get('name'))}", "open",
                                        mx > 0, money(mx, r.get("reward_symbol")) if mx else None,
                                        tags=[cat] if cat else None)
        return out


class BugBase(Source):
    name, label = "bugbase", "BugBase"
    every = 120

    def listing(self, prev, book):
        d = get_json("https://bugbase.ai/api/hacktivity?current_page=1&limit=500&search_term=&filter=", timeout=60)
        out = {}
        for r in d.get("companies") or []:
            if r.get("isExternal") or r.get("isPrivate"):
                continue  # placeholder profiles of companies not on BugBase
            mx = _num(r.get("maxBounty"))
            paid = r.get("programType") == "bugbounty" and mx > 0
            out[r["programUsername"]] = program(
                r.get("programName"), f"https://bugbase.ai/programs/{r['programUsername']}",
                "open" if r.get("isAcceptingBugs") else "paused", paid, money(mx) if paid else None,
                sig=hashlib.sha1(json.dumps([r.get("scopeGroups"), r.get("bountyVals")], sort_keys=True,
                                            default=str).encode()).hexdigest()[:12], listed=r.get("createdAt"))
        return out

    def detail(self, key, p):
        d = get_json(f"https://bugbase.ai/api/hacktivity/get-program-assets/{q(key)}"
                     "?current_page=1&limit=100&search_term=", timeout=60)
        assets = {}
        for a in d.get("assets") or []:
            add_asset(assets, a.get("url") or a.get("assetName"), a.get("assetType"),
                      str(a.get("status") or "active").lower() not in ("inactive", "out_of_scope", "archived"),
                      p["bounty"] or None)
        p["assets"] = assets


class Huntr(Source):
    name, label = "huntr", "huntr"
    every = 600
    RE = re.compile(r'\{"id":"[0-9a-f-]{36}","title".*?"filteredStage":[^}]*\}')

    def listing(self, prev, book):
        _, body, _ = fetch("https://huntr.com/challenges", headers={"RSC": "1", "Accept": "*/*"}, timeout=60)
        out = {}
        for m in self.RE.finditer(body):
            try:
                c = json.loads(m.group(0))
            except ValueError:
                continue
            stage = str(c.get("stage") or "").lower()
            pot = _num(c.get("total_prize_amount"))
            out[c["id"]] = program(c.get("title"), f"https://huntr.com/challenges/{c['id']}/v1/rules",
                                   {"closed": "ended"}.get(stage, stage), pot > 0, money(pot) if pot else None,
                                   contest=True, window=when(c.get("start_date"), c.get("end_date")),
                                   listed=c.get("start_date"))
        if not out:
            raise RuntimeError("no challenges parsed from the RSC payload (page format changed?)")
        return out


class Mirror(Source):
    """arkadiyt/bounty-targets-data: an independent scrape of the same platforms (every ~30 min).

    Never notifies by itself. It is a cross-check: any in-scope asset the mirror has that our
    snapshot lacks forces a direct refetch of that program, so a scope change our change
    signals missed still surfaces (from the direct source, with full detail).
    """
    name, label = "mirror", "Mirror"
    every = 300
    REPO = "arkadiyt/bounty-targets-data"
    FILES = {  # our source -> (mirror file, key field, in-scope identifier field)
        "h1": ("hackerone_data.json", "handle", "asset_identifier"),
        "bugcrowd": ("bugcrowd_data.json", "url", "target"),
        "intigriti": ("intigriti_data.json", "id", "endpoint"),
        "ywh": ("yeswehack_data.json", "id", "target"),
    }

    def __init__(self, names):
        super().__init__()
        self.names = [n for n in self.FILES if n in names]

    def poll(self, prev, book):
        hdrs = {"Accept": "application/vnd.github+json"}
        if os.environ.get("GITHUB_TOKEN"):
            hdrs["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"
        sha = get_json(f"https://api.github.com/repos/{self.REPO}/commits?path=data&per_page=1", headers=hdrs)[0]["sha"]
        if sha == book.get("sha"):
            return None
        out = {}
        for name in self.names:
            fname, keyf, identf = self.FILES[name]
            rows = json.loads(fetch(f"https://raw.githubusercontent.com/{self.REPO}/{sha}/data/{fname}", timeout=180)[1])
            progs = {}
            for r in rows:
                k = str(r.get(keyf) or "")
                if name == "bugcrowd":
                    k = k.rstrip("/").rsplit("/", 1)[-1]
                progs[k] = {str(t.get(identf) or "").strip().lower()
                            for t in (r.get("targets") or {}).get("in_scope") or [] if isinstance(t, dict)} - {""}
            out[name] = progs
        book["sha"] = sha
        return out


def reconcile(state, mirror, by_name):
    """Mirror result -> force refetches of programs where the mirror knows assets we don't."""
    for name, theirs in mirror.items():
        src = by_name.get(name)
        ours = ((state.get("sources") or {}).get(name) or {}).get("programs") or {}
        if src is None or not ours:
            continue
        behind = set()
        for k, idents in theirs.items():
            p = ours.get(k)
            if p is None or p.get("assets") is None:
                continue
            if idents - {a.split("|", 1)[1].strip().lower() for a in p["assets"]}:
                behind.add(k)
        with src.lock:
            src.force |= behind
        log(f"Mirror: {src.label}: {len(theirs)} programs cross-checked, {len(behind)} behind the mirror"
            + (f" -> refetching {', '.join(sorted(behind)[:5])}{' …' if len(behind) > 5 else ''}" if behind else ""))


SOURCES = {s.name: s for s in (HackerOne, Bugcrowd, Intigriti, YesWeHack, Immunefi, Cantina, HackenProof, Sherlock,
                                Code4rena, CodeHawks, Standoff, IssueHunt, Bugrap, BugBase, Huntr, Mirror)}


# ---------- messages ----------
#
# Phone-first: the title says who and what; the first body lines are the change itself
# (what shows in a collapsed notification); the program summary comes last.
#
#   🔭 1win · H1 — 2 new targets
#   ➕ 1w.cash — Web · bounty · critical
#   ➕ Deposit/Withdraw — Other · bounty · critical
#   ➖ old.1win.com — removed from scope
#
#   Open · pays bounties

LIVE = {"open", "active", "live", "upcoming"}  # states where a hunter can (soon) submit

TYPE_NAMES = {
    "Web": ("url", "website", "web-application", "websites_and_applications", "web", "application", "domain",
            "web app", "webapp"),
    "Wildcard": ("wildcard",),
    "API": ("api",),
    "Android app": ("android", "google_play_app_id", "mobile-application-android", "other_apk", "android app"),
    "iOS app": ("ios", "apple_store_app_id", "mobile-application-ios", "testflight", "other_ipa", "ios app"),
    "Mobile app": ("mobile-application", "mobile"),
    "Desktop app": ("downloadable_executables", "windows_app_store_app_id", "executable", "desktop"),
    "Source code": ("source_code", "github", "repository", "repo", "8"),  # 8 = Intigriti's source-code type id
    "Smart contract": ("smart_contract", "smart-contract", "contract", "smart contract", "smart contracts"),
    "Blockchain": ("blockchain_dlt", "blockchain", "protocol", "bridge", "blockchain/dlt"),
    "IP": ("ip_address", "ip"),
    "IP range": ("cidr", "iprange", "ip_range"),
    "Network": ("network",),
    "Hardware/IoT": ("hardware", "iot", "device"),
    "AI model": ("ai_model", "ai-model"),
}
TYPE_NAME = {raw: nice for nice, raws in TYPE_NAMES.items() for raw in raws}
STATE_NAMES = {"open": "Open", "paused": "Paused", "closed": "Closed", "ended": "Ended", "suspended": "Suspended",
               "closing": "Closing", "archived": "Archived", "upcoming": "Upcoming", "active": "Live",
               "live": "Live", "judging": "Judging"}
STATE_MEANING = {"open": "accepting reports again", "active": "submissions open", "live": "submissions open",
                 "paused": "not accepting reports", "suspended": "not accepting reports",
                 "closed": "closed", "ended": "ended", "judging": "submissions closed, judging",
                 "upcoming": "starting soon"}


def paid(a, p):
    return a[1] is True or (a[1] is None and p["bounty"])


def pays(p):
    """A program worth pushing: it pays bounties and at least one in-scope target is bounty-eligible
    (unknown scope trusts the bounty flag). VDPs and all-ineligible scopes stay on the dashboard only."""
    if not p or not p.get("bounty"):
        return False
    a = p.get("assets")
    return a is None or any(v and v[0] and paid(v, p) for v in a.values())


def nice_state(s):
    return STATE_NAMES.get(s, str(s).replace("_", " ").capitalize())


def asset_line(mark, k, a, p, note="", extra=""):
    typ, ident = k.split("|", 1)
    ident = " ".join(ident.split())
    if len(ident) > 64:
        ident = ident[:63] + "…"
    bits = [TYPE_NAME.get(typ, "Other" if typ.isdigit() else typ.replace("_", " ").capitalize())]
    if p["bounty"] and not p.get("contest"):
        bits.append("bounty" if paid(a, p) else "no bounty")
    if a[2] and str(a[2]).lower() not in ("none", "null"):
        bits.append(str(a[2]).lower().replace("_", " "))
    if extra:
        bits.append(extra)
    return f"{mark} {ident} — {note or ' · '.join(bits)}"


def summary(p):
    bits = [nice_state(p["state"])]
    if p.get("contest"):
        bits.append(f"prize pool {p['max']}" if p.get("max") else "no prize pool")
        if p.get("when"):
            bits.append(p["when"])
    elif p["bounty"]:
        bits.append(f"pays up to {p['max']}" if p.get("max") else "pays bounties")
    else:
        bits.append("no bounty (VDP)")
    bits += p.get("tags") or []
    return " · ".join(bits)


def event(src, p, kind, prio, what, lines, emoji):
    if len(lines) > MAX_LINES:
        lines = lines[:MAX_LINES - 1] + [f"… and {len(lines) - MAX_LINES + 1} more"]
    return {"kind": kind, "prio": prio, "url": p.get("url"), "tag": src.name, "name": p["name"], "what": what,
            "title": f"{emoji} {p['name']} · {src.label} — {what}",
            "body": "\n".join(lines + ["", summary(p)])}


def plural(n, word):
    return f"{n} {word}{'' if n == 1 else 's'}"


LATE_AFTER = 36 * 3600  # a target the platform created longer ago than this is reported as found late


def platform_added(p, k):
    """When the platform says it created asset k (H1/Intigriti publish this), or None."""
    return to_dt((p.get("added") or {}).get(k))


def late_note(p, k, now=None):
    d = platform_added(p, k)
    if d and (now or time.time()) - d.timestamp() > LATE_AFTER:
        return f"on {d:%b} {d.day}"
    return ""


def pay_suffix(p, keys, pa):
    """' · no bounty (VDP)' / ' · none bounty-eligible' / ' · 2 bounty-eligible' / '' (all paid): the
    headline must say when new scope pays nothing, which a bare 'N new targets' hides."""
    if p.get("contest"):
        return ""
    if not p["bounty"]:
        return " · no bounty (VDP)"
    n = sum(paid(pa[k], p) for k in keys)
    return "" if n == len(keys) else " · none bounty-eligible" if n == 0 else f" · {n} bounty-eligible"


def new_event(src, key, p):
    live = p["state"] in LIVE
    prio = 5 if live and p["bounty"] else 2
    a = p.get("assets")
    if a is None:
        lines = ["Scope not published yet — open the program page."]
    else:
        ins = sorted((k for k in a if a[k][0]), key=lambda k: (not paid(a[k], p), k))
        lines = [f"{plural(len(ins), 'target')} in scope:"] + [asset_line("•", k, a[k], p) for k in ins]
    e = event(src, p, "NEW", prio, f"new {'contest' if p.get('contest') else 'program'}", lines, "🆕")
    e["pays"] = pays(p)
    return e


def diff_program(src, key, o, p, now_iso=None, adds=None, removed=None):
    kinds, lines = [], []
    live = p["state"] in LIVE
    oa, pa = o.get("assets"), p.get("assets")
    fresh = []
    if oa is not None and pa is not None and oa != pa:
        fresh = sorted((k for k in pa if pa[k][0] and not (k in oa and oa[k][0])),
                       key=lambda k: (not paid(pa[k], p), k))
        if removed is not None:  # back within ASSET_HOLD of being dropped: a flap, not new scope
            fresh = [k for k in fresh if time.time() - removed.get(k, 0) > ASSET_HOLD]
        now_paid = sorted(k for k in pa if k in oa and pa[k][0] and oa[k][0] and paid(pa[k], p) and not paid(oa[k], o))
        # the reverse: still in scope but no longer bounty-eligible (a whole program dropping bounties is
        # the BOUNTY change below, so only within a program whose bounty status did not change)
        now_unpaid = sorted(k for k in pa if k in oa and pa[k][0] and oa[k][0] and o["bounty"] == p["bounty"]
                            and paid(oa[k], o) and not paid(pa[k], p))
        sev = sorted(k for k in pa if k in oa and pa[k][0] and oa[k][0] and pa[k][2] != oa[k][2])
        gone = sorted(k for k in oa if oa[k][0] and not (k in pa and pa[k][0]))
        if removed is not None:
            removed.update((k, time.time()) for k in gone)
        if fresh or now_paid:
            if now_iso:
                p["scope_changed"] = now_iso  # assets added/became eligible — the catalog's "new scope" date
            if adds is not None:
                adds += [(k, "added") for k in fresh] + [(k, "paid") for k in now_paid]
            hot = any(paid(pa[k], p) for k in fresh + now_paid)
            if fresh:
                what = plural(len(fresh), "new target") + pay_suffix(p, fresh, pa)
                if all(late_note(p, k) for k in fresh):  # all predate this poll by days: not news from today
                    first = min(platform_added(p, k) for k in fresh)
                    what += f" (added {first:%b} {first.day})"
            else:
                what = plural(len(now_paid), "target") + " now paid"
            # new scope nobody pays for is worth a quiet note, not a buzz
            kinds.append(((4 if hot else 2) if live and p["bounty"] else 2, "SCOPE", what, "🔭"))
        elif now_unpaid:
            kinds.append((3 if live and p["bounty"] else 2, "SCOPE-",
                          plural(len(now_unpaid), "target") + " no longer bounty-eligible", "💸"))
        elif gone or sev:
            kinds.append((2, "SCOPE-", "scope changed" if sev else plural(len(gone), "target") + " removed", "✂️"))
        lines += [asset_line("➕", k, pa[k], p, extra=late_note(p, k) and f"added {late_note(p, k)}") for k in fresh]
        lines += [asset_line("💵", k, pa[k], p, "now bounty-eligible") for k in now_paid]
        lines += [asset_line("💸", k, pa[k], p, "no longer bounty-eligible") for k in now_unpaid]
        lines += [asset_line("⚖️", k, pa[k], p, f"severity {oa[k][2] or '?'} → {pa[k][2] or '?'}".lower()) for k in sev]
        lines += [asset_line("➖", k, oa[k], o, "removed from scope") for k in gone]
    if o["state"] != p["state"]:
        meaning = STATE_MEANING.get(p["state"], "")
        lines.append(f"🚦 {nice_state(o['state'])} → {nice_state(p['state'])}" + (f" ({meaning})" if meaning else ""))
        if live:
            kinds.append((4 if p["bounty"] else 3, "OPEN", "reopened" if p["state"] == "open" else nice_state(p["state"]).lower(), "🟢"))
        else:
            kinds.append((2, "STATE", nice_state(p["state"]).lower(), "🚦"))
    if o["bounty"] != p["bounty"]:
        lines.append("💰 Now pays bounties" if p["bounty"] else "💰 Stopped paying bounties (now VDP)")
        kinds.append((4, "BOUNTY", "now pays bounties", "💰") if p["bounty"] else (2, "BOUNTY", "bounties dropped", "💰"))
    elif o.get("max") and p.get("max") and _num(o["max"]) != _num(p["max"]):
        up = _num(p["max"]) > _num(o["max"])
        lines.append(f"💰 Max bounty {'raised' if up else 'lowered'}: {o['max']} → {p['max']}")
        kinds.append((4 if up else 2, "BOUNTY", f"max bounty {'up' if up else 'down'}", "💰"))
    if not kinds:
        return None
    prio, kind, what, emoji = max(kinds, key=lambda k: k[0])
    e = event(src, p, kind, prio, what, lines, emoji)
    e["pays"] = pays(p) or pays(o)  # a program that just stopped paying is worth one last push
    return e


def gone_event(src, p):
    e = event(src, p, "GONE", 2, "no longer listed",
              ["⚠️ Gone from the public directory (closed, made private, or deleted)."], "⚠️")
    e["pays"] = pays(p)
    return e


# ---------- diffing ----------

def public_scope(p):
    """In-scope targets that identify a program (URLs, hosts, addresses), not generic labels like "Smart Contracts"."""
    return {k for k, v in (p.get("assets") or {}).items()
            if v and v[0] and any(c in k.partition("|")[2] for c in "./:")}


def find_rename(p, candidates):
    """The vanished program `p` most likely is under a new name: same platform, mostly the same targets."""
    mine, best = public_scope(p), (0.0, None)
    if not mine:
        return None
    for key, rec in candidates.items():
        theirs = public_scope(rec)
        if theirs:
            j = len(mine & theirs) / len(mine | theirs)
            if j >= 0.6 and j > best[0]:
                best = (j, key)
    return best[1]


def diff_source(src, prev, new, book):
    """-> (state to keep, events).

    Built to say nothing a hunter would call a false positive:
    - a program must be missing GONE_AFTER polls and GONE_MIN seconds before it is "gone", and is then kept
      as a tombstone for TOMB_KEEP; coming back restores it (same first-seen date, normal diff), never "new";
    - a "new" program with the targets of one that just vanished is that program renamed;
    - pausing/closing is announced only once it has held STATE_HOLD, so a reverted flap says nothing,
      while reopening after an announced pause is said right away;
    - a target dropped and re-added within ASSET_HOLD is not new scope.
    """
    events, merged = [], dict(new)
    now, now_iso = time.time(), datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    missing, since = book.setdefault("missing", {}), book.setdefault("missing_since", {})
    tomb, pending = book.setdefault("tomb", {}), book.setdefault("pending_state", {})
    removed_all = book.setdefault("removed", {})
    for k in [k for k, t in tomb.items() if now - t.get("at", 0) > TOMB_KEEP]:
        del tomb[k]
    for k in [k for k, ts_ in removed_all.items() if now - max(ts_.values(), default=0) > ASSET_HOLD]:
        del removed_all[k]
    for k in prev.keys() - new.keys():
        missing[k] = missing.get(k, 0) + 1
        since.setdefault(k, now)
        if missing[k] >= GONE_AFTER and now - since[k] >= GONE_MIN:
            del missing[k], since[k]
            tomb[k] = {"rec": prev[k], "at": now}
            if not is_test_listing(prev[k].get("name")):  # a filtered-out fixture leaves silently
                events.append(gone_event(src, prev[k]))
        else:
            merged[k] = prev[k]
    for k, p in new.items():
        missing.pop(k, None)
        since.pop(k, None)
        o = prev.get(k)
        renamed_from = None
        if o is None and k in tomb:  # back after being delisted: the same program, not a new one
            o = tomb.pop(k)["rec"]
        if o is None:  # a new key holding a vanished program's targets is a rename
            vanished = {mk: merged[mk] for mk in missing if mk in merged}
            vanished.update((tk, t["rec"]) for tk, t in tomb.items())
            old_key = find_rename(p, vanished)
            if old_key:
                o = vanished[old_key]
                renamed_from = o.get("name")
                tomb.pop(old_key, None)
                if old_key in missing:
                    missing.pop(old_key, None), since.pop(old_key, None), merged.pop(old_key, None)
        if o is None:
            p["first_seen"] = now_iso  # when bbwatch first saw it — the catalog's "added" date
            p["ann"] = p["state"]
            events.append(new_event(src, k, p))
            note_targets(src, k, p, [(a, "new") for a, v in (p.get("assets") or {}).items() if v[0]], now_iso)
            continue
        if o.get("first_seen"):  # a fresh poll record has none; carry the originals forward
            p["first_seen"] = o["first_seen"]
        if o.get("scope_changed"):
            p["scope_changed"] = o["scope_changed"]
        if p.get("assets") is None and o.get("assets") is not None:  # unknown scope never erases a known one
            p["assets"] = o["assets"]
        # the state the hunter was last told about, and whether this poll's state is ready to be told
        ann, base = o.get("ann", o["state"]), p["state"]
        if p["state"] == ann:
            pending.pop(k, None)
        elif p["state"] in LIVE and ann not in LIVE:  # reopened after an announced pause: say it now
            pending.pop(k, None)
            base, ann = ann, p["state"]
        else:
            pend = pending.get(k)
            if not pend or pend.get("to") != p["state"]:
                pend = pending[k] = {"to": p["state"], "since": now}
            if now - pend["since"] >= STATE_HOLD:
                pending.pop(k, None)
                base, ann = ann, p["state"]
        p["ann"] = ann
        adds = []
        rm = removed_all.get(k, {})
        e = diff_program(src, k, dict(o, state=base), p, now_iso, adds, rm)
        if rm:
            removed_all[k] = rm
        if renamed_from and renamed_from != p.get("name"):
            ev = e or dict(event(src, p, "META", 2, f"renamed from {renamed_from}", [], "✏️"), pays=pays(p))
            if e:
                ev["body"] = f"✏️ Renamed from {renamed_from}\n" + ev["body"]
            e = ev
        if e:
            events.append(e)
        note_targets(src, k, p, adds, now_iso)
    return merged, events


PENDING_TARGETS = []  # rows for the targets log, filled by diff_source, flushed by deliver (main thread only)


def note_targets(src, key, p, adds, ts):
    pa = p.get("assets") or {}
    for k, why in adds[:TARGETS_PER_PROGRAM]:
        typ, _, ident = k.partition("|")
        PENDING_TARGETS.append({"ts": ts, "src": src.name, "key": key, "name": p["name"], "url": p.get("url"),
                                "asset": ident, "type": typ, "paid": bool(k in pa and paid(pa[k], p)),
                                "why": why, "max": p.get("max")})


# ---------- merging one source's poll ----------

def health(title, body, prio, tag):
    return {"kind": "HEALTH", "prio": prio, "url": None, "tag": tag, "title": title, "body": body}


def process(src, progs, err, dt, state, by_name):
    """Merge one finished poll into state -> events. Runs on the main thread only."""
    slot = state["sources"][src.name]
    book = slot["book"]
    events = []
    if err is not None:
        book["fails"] = book.get("fails", 0) + 1
        book["err"] = f"{type(err).__name__}: {err}"[:300]
        log(f"{src.label}: FAILED ({dt:.1f}s, {book['fails']}x in a row): {book['err']}")
        if book["fails"] == FAIL_ALERT:
            events.append(health(f"⚠️ bbwatch: {src.label} source failing",
                                 f"{FAIL_ALERT} polls in a row failed.\n{book['err']}", 3, "warning"))
        return events
    if book.get("fails", 0) >= FAIL_ALERT:
        events.append(health(f"✅ bbwatch: {src.label} source recovered",
                             f"back after {book['fails']} failed polls", 2, "white_check_mark"))
    down_since = book.get("ok_at") if book.get("fails", 0) else None
    book["fails"], book["ok_at"] = 0, int(time.time())
    book.pop("err", None)
    if isinstance(src, Mirror):
        if progs is None:
            log(f"Mirror: no new mirror commit ({dt:.1f}s)")
        else:
            reconcile(state, progs, by_name)
        return events
    rebased = book.pop("rebase", None)
    if not book.get("baselined"):
        slot["programs"], book["baselined"] = progs, True
        log(f"{src.label}: baseline {len(progs)} programs ({dt:.1f}s)")
        return events
    if rebased:
        # A sustained shrink is a listing change, not N separate closures: drop the vanished programs
        # silently and say so once, instead of one "no longer listed" push per program.
        slot["programs"] = {k: v for k, v in slot["programs"].items() if k in progs}
        book["missing"] = {}
        events.append(health(f"⚠️ bbwatch: {src.label} listing shrank",
                             f"{rebased} → {len(progs)} programs, and it stayed that way: new baseline.",
                             2, "warning"))
    slot["programs"], evs = diff_source(src, slot["programs"], progs, book)
    if down_since and time.time() - down_since > CATCHUP_AFTER:
        catch_up(evs, src, down_since)
    log(f"{src.label}: {len(progs)} programs, {len(evs)} events ({dt:.1f}s)")
    return events + evs


CATCHUP_AFTER = 2 * 3600  # a source down longer than this: its first good poll reports a backlog


def catch_up(evs, src, since):
    """Changes found on the first good poll after an outage may be days old: say so on each one,
    instead of presenting a backlog as news from right now."""
    d = datetime.fromtimestamp(since, timezone.utc)
    note = (f"⏪ Found on the first good {src.label} poll after it was unreachable for "
            f"{fmt_gap(int(time.time() - since))}: this happened some time since {d:%b} {d.day}.")
    for e in evs:
        if e and e.get("kind") != "HEALTH":
            e["body"] = note + "\n" + e["body"]
            e["what"] = (e.get("what") or "") + " · catch-up"
            e["title"] = e["title"] + " (catch-up)"
            e["prio"] = min(e.get("prio", 3), 3)


SLOW_AFTER = 60     # consecutive failures: past this the platform is blocking us, not hiccuping
SLOW_EVERY = 1800   # ... so poll it at most every 30 min until it answers again


def next_wait(every, fails):
    """Seconds between polls: the cadence, doubled per failure up to x8, and at least SLOW_EVERY
    once a source has failed SLOW_AFTER times in a row (e.g. a bot checkpoint answering 429)."""
    wait = every * min(8, 2 ** min(fails, 3))
    return max(wait, SLOW_EVERY) if fails >= SLOW_AFTER else wait


def worker(src, slot, results, loop, every):
    """One thread per source, each on its own cadence: a slow platform never delays the others.

    The thread hands each result to the main thread and waits for it to be merged before
    polling again, so it never reads its slot while the main thread is writing it.
    """
    while not STOP.is_set():
        t = time.time()
        try:
            progs, err = src.poll(slot["programs"], slot["book"]), None
        except Exception as e:
            progs, err = None, e
        ack = threading.Event()
        results.put((src, progs, err, time.time() - t, ack))
        ack.wait()
        if not loop:
            return
        # A source that keeps failing should back off, not hammer the endpoint every interval.
        fails = int((slot.get("book") or {}).get("fails") or 0)
        STOP.wait(max(1.0, next_wait(every, fails) - (time.time() - t)))


# ---------- delivery ----------

def topics():
    return [t.strip() for t in os.environ.get("NTFY_TOPIC", "").split(",") if t.strip()]


def publish(msg):
    if DRY_RUN:
        print("DRY_RUN push:\n" + json.dumps(msg, indent=2, ensure_ascii=False), flush=True)
        return
    tok = os.environ.get("NTFY_TOKEN")
    fetch(NTFY_SERVER, data=msg, headers={"Authorization": f"Bearer {tok}"} if tok else None, timeout=20, tries=2)
    time.sleep(0.4)


def to_push(e):
    m = {"title": e["title"], "message": e["body"], "priority": e["prio"], "tags": [e["tag"]]}
    if e.get("url"):
        m["click"] = e["url"]
        m["actions"] = [{"action": "view", "label": "Open program", "url": e["url"]}]
    return m


def record_changes(events):
    """Append this cycle's events to the rolling change log.

    Best-effort by design: the watcher's job is to notify, and a dashboard that
    fails to record must never take the notification path down with it. Entries
    are deduplicated by the same hash the push path uses, so a replayed poll
    (restored older state) does not double-log.
    """
    try:
        doc = {"generated": None, "entries": []}
        if os.path.exists(CHANGES_FILE):
            with open(CHANGES_FILE) as f:
                doc = json.load(f)
        entries = doc.get("entries") or []
        seen = {e.get("id") for e in entries}
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        for e in events:
            eid = hashlib.sha1(f"{e['title']}\n{e['body']}".encode()).hexdigest()[:16]
            if eid in seen:
                continue
            seen.add(eid)
            entries.insert(0, {
                "id": eid,
                "ts": stamp,
                "kind": e.get("kind"),
                "prio": e.get("prio"),
                "tag": e.get("tag"),
                "url": e.get("url"),
                "title": e.get("title"),
                "name": e.get("name"),
                "what": e.get("what"),
                "body": (e.get("body") or "")[:600],
            })
        doc["entries"] = entries[:CHANGES_KEEP]
        doc["generated"] = stamp
        os.makedirs(STATE_DIR, exist_ok=True)
        with open(CHANGES_FILE + ".tmp", "w") as f:
            json.dump(doc, f, ensure_ascii=False)
        os.replace(CHANGES_FILE + ".tmp", CHANGES_FILE)
    except Exception as e:  # never fatal
        log(f"change log write failed: {e}")


def record_targets():
    """Flush PENDING_TARGETS into the rolling targets log (newest first). Best-effort, like the change log."""
    if not PENDING_TARGETS:
        return
    rows = PENDING_TARGETS[:]
    PENDING_TARGETS.clear()
    try:
        doc = {"generated": None, "entries": []}
        if os.path.exists(TARGETS_FILE):
            with open(TARGETS_FILE) as f:
                doc = json.load(f)
        entries = doc.get("entries") or []
        seen = {(e.get("src"), e.get("key"), e.get("asset"), e.get("why")) for e in entries}
        fresh = [r for r in rows if (r["src"], r["key"], r["asset"], r["why"]) not in seen]
        doc["entries"] = (fresh[::-1] + entries)[:TARGETS_KEEP]
        doc["generated"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        os.makedirs(STATE_DIR, exist_ok=True)
        with open(TARGETS_FILE + ".tmp", "w") as f:
            json.dump(doc, f, ensure_ascii=False)
        os.replace(TARGETS_FILE + ".tmp", TARGETS_FILE)
    except Exception as e:  # never fatal
        log(f"targets log write failed: {e}")


def deliver(state, events):
    now = int(time.time())
    sent = {k: v for k, v in (state.get("sent") or {}).items() if now - v < DEDUP_FOR}
    fresh = []
    # pushes: paying programs only (events without the flag — health, armed — always go)
    for e in sorted((e for e in events if e["prio"] >= MIN_PRIORITY and e.get("pays", True)),
                    key=lambda e: -e["prio"]):
        eid = hashlib.sha1(f"{e['title']}\n{e['body']}".encode()).hexdigest()[:16]
        if eid not in sent:  # a replayed poll (restored older state) must not re-push
            sent[eid] = now
            fresh.append(e)
    state["sent"] = sent
    if len(fresh) > MAX_PUSHES:
        head, rest = fresh[:MAX_PUSHES - 1], fresh[MAX_PUSHES - 1:]
        fresh = head + [{"prio": min(3, rest[0]["prio"]), "url": None, "tag": "satellite",
                         "title": f"📡 bbwatch: +{len(rest)} more changes",
                         "body": "\n".join(e["title"] for e in rest[:25]) + ("\n…" if len(rest) > 25 else "")}]
    outbox = (state.get("outbox") or []) + [dict(to_push(e), topic=t) for e in fresh for t in topics() or [""]]
    keep = []
    for m in outbox:
        if not keep:
            try:
                publish(m)
                continue
            except Exception as e:  # ntfy down: queue this and everything after it, retry next merge
                log(f"ntfy publish failed: {e}")
        keep.append(m)
    state["outbox"] = keep[-100:]
    if keep:  # since when pushes have been waiting: /healthz fails if that drags on
        state.setdefault("outbox_since", int(time.time()))
    else:
        state.pop("outbox_since", None)
    record_changes(events)
    record_targets()
    return len(fresh)


# ---------- state ----------

def load_state():
    if not os.path.exists(STATE_FILE):
        return {"v": 2}
    with gzip.open(STATE_FILE, "rt") as f:
        return json.load(f)


def save_state(state):
    os.makedirs(STATE_DIR, exist_ok=True)
    state["saved_at"] = int(time.time())
    raw = json.dumps(state, separators=(",", ":"), sort_keys=True).encode()
    with open(STATE_FILE + ".tmp", "wb") as f, gzip.GzipFile(fileobj=f, mode="wb", mtime=0) as g:
        g.write(raw)
    os.replace(STATE_FILE + ".tmp", STATE_FILE)
    status = {"updated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "sources": {
        name: {"programs": len(s["programs"]), "fails": s["book"].get("fails", 0), "error": s["book"].get("err"),
               "ok_at": s["book"].get("ok_at")}
        for name, s in (state.get("sources") or {}).items()}, "outbox": len(state.get("outbox") or []),
        "outbox_since": state.get("outbox_since")}
    with open(STATUS_FILE + ".tmp", "w") as f:
        json.dump(status, f, indent=2)
        f.write("\n")
    os.replace(STATUS_FILE + ".tmp", STATUS_FILE)


def sync_state():
    cmd = os.environ.get("STATE_SYNC_CMD")
    if not cmd:
        return
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=120)
        if r.returncode:
            log(f"state sync failed ({r.returncode}): {(r.stderr or r.stdout).strip()[-300:]}")
    except subprocess.TimeoutExpired:
        log("state sync timed out")


def ping(url):
    try:
        urllib.request.urlopen(url, timeout=15).read()
    except Exception as e:
        log(f"healthcheck ping failed: {e}")


def samples():
    """One of every notification kind, from fake programs, through the real builders."""
    h1, imm, bc, inti = (SOURCES[n] for n in ("h1", "immunefi", "bugcrowd", "intigriti"))
    url = "https://hackerone.com/directory/programs"
    p = program("Example Corp", url, "open", True, "$10,000", assets={
        "wildcard|*.example.com": [True, True, "critical"], "api|api.example.com": [True, True, "high"],
        "ios|com.example.app": [True, False, "medium"], "url|legacy.example.com": [True, True, "critical"]})
    new = dict(p, assets={k: v for k, v in p["assets"].items() if k != "url|legacy.example.com"})
    new["assets"].update({"url|pay.example.com": [True, True, "critical"], "ios|com.example.app": [True, True, "high"],
                          "api|graphql.example.com": [True, True, "critical"]})
    vdp = program("Example Health VDP", url, "open", False, assets={"url|portal.examplehealth.org": [True, None, None]})
    web3 = program("Example Protocol", "https://immunefi.com/bug-bounty/", "open", True, "$250,000",
                   tags=["KYC"], assets={"smart_contract|0x1f98…F984": [True, True, None]})
    contest = program("Example Lending", "https://code4rena.com/audits", "upcoming", True, "$50,000",
                      assets={"source_code|https://github.com/code-423n4/2026-10-example-lending": [True, True, None]},
                      tags=["Ethereum"], contest=True, window="Oct 3 → Oct 17")
    ev = [
        new_event(h1, "x", p),
        diff_program(h1, "x", p, new),
        diff_program(imm, "y", dict(web3, state="paused"), web3),
        diff_program(bc, "z", dict(p, max="$5,000"), p),
        diff_program(inti, "w", vdp, dict(vdp, bounty=True, max="€2,500")),
        new_event(bc, "v", vdp),
        diff_program(h1, "x", p, dict(p, state="paused")),
        diff_program(h1, "x", p, dict(p, assets={k: v for k, v in p["assets"].items() if k != "url|legacy.example.com"})),
        gone_event(imm, web3),
        new_event(SOURCES["code4rena"], "c", contest),
        diff_program(SOURCES["code4rena"], "c", contest, dict(contest, state="active")),
        health("⚠️ bbwatch: Bugcrowd source failing", f"{FAIL_ALERT} polls in a row failed.\nHTTPError: HTTP Error 403: Forbidden",
               3, "warning"),
        health("✅ bbwatch: Bugcrowd source recovered", "back after 7 failed polls", 2, "white_check_mark"),
        health("🩺 bbwatch resumed after 1h12m offline", "The watcher was not running. Everything that changed "
               "meanwhile is diffed against the last snapshot on this first poll, so nothing is lost.", 2, "stethoscope"),
        {"prio": 3, "url": None, "tag": "eyes", "title": "👁️ bbwatch armed",
         "body": "Baseline recorded — changes from here on are pushed.\nH1: 751 programs\nBugcrowd: 287 programs"},
        {"prio": 3, "url": None, "tag": "satellite", "title": "📡 bbwatch: +9 more changes",
         "body": "🔭 Example Corp · H1 — 2 new targets\n🟢 Example Protocol · Immunefi — reopened\n…"},
    ]
    return [e for e in ev if e]


# ---------- main ----------

def parse_duration(s):
    total = sum(int(n) * {"h": 3600, "m": 60, "s": 1, "": 1}[u] for n, u in re.findall(r"(\d+)([hms]?)", s))
    return total or None


def fmt_gap(sec):
    return f"{sec // 3600}h{sec % 3600 // 60:02d}m" if sec >= 3600 else f"{sec // 60}m"


def main():
    ap = argparse.ArgumentParser(description="bug-bounty program & scope watcher -> ntfy")
    ap.add_argument("--loop", action="store_true", help="keep polling, each source on its own interval")
    ap.add_argument("--for", dest="duration", default="", help="with --loop: stop after e.g. 5h40m")
    ap.add_argument("--interval", type=int, default=int(os.environ["INTERVAL"]) if os.environ.get("INTERVAL") else None,
                    help="override every source's poll interval (seconds; the mirror keeps its own)")
    ap.add_argument("--sources", default=os.environ.get("SOURCES") or ",".join(SOURCES))
    ap.add_argument("--test", action="store_true", help="send one test push and exit")
    args = ap.parse_args()

    if not topics() and not DRY_RUN:
        sys.exit("NTFY_TOPIC is required")
    if args.test or os.environ.get("BBWATCH_TEST", "").lower() in ("1", "true", "yes"):
        evs = samples()
        intro = health(f"🧪 bbwatch test — {len(evs)} sample notifications follow",
                       "One of every kind bbwatch sends, built by the real message code.\n"
                       "\"Example …\" programs are fake. Priorities are real: 5 buzzes, 4 high, 3 normal, 2 quiet.",
                       3, "test_tube")
        for e in [intro] + evs:
            for t in topics() or [""]:
                publish(dict(to_push(e), topic=t))
            time.sleep(1.5)  # keep them in order on the phone
        return
    names = [s for s in args.sources.split(",") if s]
    unknown = [s for s in names if s not in SOURCES]
    if unknown:
        sys.exit(f"unknown sources: {', '.join(unknown)} (known: {', '.join(SOURCES)})")
    sources = [SOURCES[s](names) if s == "mirror" else SOURCES[s]() for s in names]
    by_name = {s.name: s for s in sources}
    direct = [s for s in sources if not isinstance(s, Mirror)]

    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: STOP.set())
    hc = os.environ.get("HEALTHCHECK_URL")
    duration = parse_duration(args.duration) if args.duration else None
    deadline = time.time() + duration if duration else float("inf")
    state = load_state()
    slots = state.setdefault("sources", {})
    for s in sources:
        slots.setdefault(s.name, {"programs": {}, "book": {}})
    log("bbwatch: " + ", ".join(
        f"{s.label}/{s.every if isinstance(s, Mirror) or not args.interval else args.interval}s" for s in sources)
        + ((f" for {args.duration}" if duration else " forever") if args.loop else " (one poll each)"))

    events = []
    gap = int(time.time()) - state["saved_at"] if state.get("saved_at") else 0
    if gap > 20 * 60:
        events.append(health(f"🩺 bbwatch resumed after {fmt_gap(gap)} offline",
                             "The watcher was not running. Everything that changed meanwhile is diffed "
                             "against the last snapshot on this first poll, so nothing is lost.", 2, "stethoscope"))
    armed_pending = not all(slots[s.name]["book"].get("baselined") for s in direct)

    results = queue.Queue()
    threads = []
    for s in sources:
        every = s.every if isinstance(s, Mirror) or not args.interval else args.interval
        t = threading.Thread(target=worker, args=(s, slots[s.name], results, args.loop, every),
                             name=s.name, daemon=True)
        t.start()
        threads.append(t)

    last_sync = last_ping = last_ok = 0.0

    def handle(item):
        nonlocal last_sync, last_ok, armed_pending
        src, progs, err, dt, ack = item
        try:
            evs = process(src, progs, err, dt, state, by_name)
            if err is None:
                last_ok = time.time()
            if armed_pending and all(slots[s.name]["book"].get("baselined") for s in direct):
                armed_pending = False
                evs.append({"kind": "ARMED", "prio": 3, "url": None, "tag": "eyes", "title": "👁️ bbwatch armed",
                            "body": "Baseline recorded — changes from here on are pushed.\n" + "\n".join(
                                f"{s.label}: {len(slots[s.name]['programs'])} programs" for s in direct)})
            pushed = deliver(state, events + evs)
            events.clear()
            save_state(state)
            since = time.time() - last_sync
            if pushed or since >= SYNC_EVERY or (evs and since >= SYNC_ON_CHANGE):
                sync_state()
                last_sync = time.time()
        except Exception as e:  # never let one bad merge kill the watcher
            log(f"merge of {src.label} failed: {type(e).__name__}: {e}")
        finally:
            ack.set()

    while not STOP.is_set() and time.time() < deadline:
        if not args.loop and not any(t.is_alive() for t in threads) and results.empty():
            break
        try:
            handle(results.get(timeout=1))
        except queue.Empty:
            pass
        if hc and last_ok and time.time() - last_ok < 300 and time.time() - last_ping >= 300:
            ping(hc)
            last_ping = time.time()

    # Stop: let in-flight polls finish and merge them, so the saved state is as fresh as possible.
    STOP.set()
    until = time.time() + 90
    while (any(t.is_alive() for t in threads) or not results.empty()) and time.time() < until:
        try:
            handle(results.get(timeout=1))
        except queue.Empty:
            pass
    if events:
        deliver(state, events)
    save_state(state)
    sync_state()
    log("bbwatch: stopped")


if __name__ == "__main__":
    main()
