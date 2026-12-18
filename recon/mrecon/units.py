"""Work units for the distributed queue.

One unit = one bounded tool run over a fixed target list, owned by exactly
one program. Units are deterministic: the id is a hash of kind, the sorted
targets and the program's scope version, so enqueueing the same work twice
is a no-op everywhere (local queue, serve.py, Cloudflare D1).

The id function is mirrored byte-for-byte in worker/src/index.js and
lambda/lambda_scope.py; tests pin a known vector.
"""
import hashlib
import json
from datetime import datetime, timezone
from dataclasses import asdict, dataclass, field

KINDS = ("enum", "dns", "probe", "crawl", "passive", "check", "lead",
         "validate", "export")

# targets per unit
SIZES = {
    "enum": 1,        # wildcard roots
    "dns": 2000,      # hosts
    "probe": 500,     # hosts
    "crawl": 10,      # live URLs
    "passive": 1,     # roots
    "check": 200,     # hosts x CHECK_PATHS
    "lead": 5000,     # URLs (offline classification)
    "validate": 50,   # URLs with redirect/xss-shaped params
    "export": 1,
}

PRIORITY = {
    "new_program": 100,
    "new_wildcard": 95,
    "new_host": 80,
    "new_url": 60,
    "validate_url": 55,
    "stale": 50,
    "recheck": 20,
}

# which kinds each worker class may run (ARCHITECTURE.md §3.2)
WORKER_KINDS = {
    "laptop": KINDS,
    "instabox": tuple(k for k in KINDS if k != "export"),
    "gha": ("probe", "check", "dns", "passive"),
    "lambda": ("dns", "lead", "validate"),
    # residential-IP heavy box: enum/crawl are the kinds GHA never runs
    "nitro": ("enum", "crawl"),
}

# kinds whose targets are roots (scope check: "*.root" must be in scope)
ROOT_KINDS = ("enum", "passive")
# kinds whose targets are URLs (scope check on the URL host)
URL_KINDS = ("crawl", "lead", "validate")

MAX_ATTEMPTS = 3
BACKOFF = (30, 120, 600)


def unit_id(kind, targets, scope_version=""):
    """Stable id: '<kind>:' + sha1(kind|sorted targets joined by \\n|version).

    scope_version is '<program>@<scope hash>' (or just the program)."""
    body = "|".join([kind, "\n".join(sorted(targets)), scope_version or ""])
    return kind + ":" + hashlib.sha1(body.encode("utf-8")).hexdigest()


def backoff(attempts):
    """Delay before retry number `attempts` (1-based)."""
    if attempts <= 0:
        return 0
    return BACKOFF[min(attempts, len(BACKOFF)) - 1]


@dataclass
class Unit:
    id: str
    kind: str
    targets: list
    program: str
    root: str = ""
    priority: int = 50
    max: int = 0
    attempts: int = 0
    lease_until: float = None
    scope_version: str = ""
    status: str = "pending"
    worker: str = None
    extra: dict = field(default_factory=dict)

    @classmethod
    def make(cls, kind, targets, program, root="", priority=50,
             scope_version="", **extra):
        if kind not in KINDS:
            raise ValueError(f"unknown kind {kind!r}")
        if not program:
            raise ValueError("unit needs a program")
        targets = sorted({t for t in targets if t})
        if not targets:
            raise ValueError("unit needs targets")
        # the version always names the program, so identical target lists
        # of two programs are two units (cancelling one never hits the other)
        scope_version = scope_version or program
        return cls(
            id=unit_id(kind, targets, scope_version), kind=kind,
            targets=targets, program=program, root=root or "",
            priority=int(priority), max=SIZES.get(kind, len(targets)),
            scope_version=scope_version or "", extra=extra,
        )

    def to_dict(self):
        d = asdict(self)
        if not d["extra"]:
            d.pop("extra")
        return d

    def to_json(self):
        return json.dumps(self.to_dict(), sort_keys=True)

    @classmethod
    def from_dict(cls, d):
        targets = d.get("targets") or []
        if isinstance(targets, str):
            targets = json.loads(targets)
        return cls(
            id=d["id"], kind=d["kind"], targets=list(targets),
            program=d.get("program") or "", root=d.get("root") or "",
            priority=int(d.get("priority") or 0), max=int(d.get("max") or 0),
            attempts=int(d.get("attempts") or 0),
            lease_until=d.get("lease_until"),
            scope_version=d.get("scope_version") or "",
            status=d.get("status") or "pending",
            worker=d.get("lease_owner") or d.get("worker"),
            extra=d.get("extra") or {},
        )

    @classmethod
    def from_json(cls, s):
        return cls.from_dict(json.loads(s))


def chunk(kind, targets, program, root="", priority=50, scope_version="",
          size=None):
    """Split targets into units of SIZES[kind] (or `size`)."""
    size = size or SIZES.get(kind, 100)
    targets = sorted({t for t in targets if t})
    return [
        Unit.make(kind, targets[i:i + size], program, root=root,
                  priority=priority, scope_version=scope_version)
        for i in range(0, len(targets), size)
    ]


def delta_units(program, added, scope_version=""):
    """Units for newly added scope assets (scope-diff rules).

    added: iterable of {"asset": str, "kind": "wildcard"|"host"|"url"}
      wildcard -> enum (95; 100 if the program itself is new)
      host     -> dns (80), probe (80)
      url      -> lead (60), validate (55)
    """
    new_program = False
    roots, hosts, urls = set(), set(), set()
    for a in added:
        if a.get("kind") == "program":
            new_program = True
            continue
        asset = (a.get("asset") or "").strip().lower()
        kind = a.get("kind")
        if not asset:
            continue
        if kind == "wildcard":
            roots.add(asset[2:] if asset.startswith("*.") else asset)
        elif kind == "url":
            urls.add(a.get("asset").strip())
        else:
            hosts.add(asset)
    out = []
    wprio = PRIORITY["new_program"] if new_program else PRIORITY["new_wildcard"]
    for r in sorted(roots):
        out.append(Unit.make("enum", [r], program, root=r, priority=wprio,
                             scope_version=scope_version))
    hprio = PRIORITY["new_host"]
    out += chunk("dns", hosts, program, priority=hprio,
                 scope_version=scope_version)
    out += chunk("probe", hosts, program, priority=hprio,
                 scope_version=scope_version)
    out += chunk("lead", urls, program, priority=PRIORITY["new_url"],
                 scope_version=scope_version)
    out += chunk("validate", urls, program, priority=PRIORITY["validate_url"],
                 scope_version=scope_version)
    return out


def stale_priority(last_iso, live=True, now_iso_str=None, days_stale=7,
                   days_recheck=30):
    """Priority for (re)running work last done at `last_iso`, or None if
    not due yet.

    never done            -> new_host (80)
    live/useful, >= 7 d   -> stale (50)
    dead/empty,  >= 30 d  -> recheck (20)
    """
    if not last_iso:
        return PRIORITY["new_host"]
    from datetime import datetime, timezone
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    try:
        last = datetime.strptime(last_iso, fmt).replace(tzinfo=timezone.utc)
    except ValueError:
        return PRIORITY["stale"]
    now = (datetime.strptime(now_iso_str, fmt).replace(tzinfo=timezone.utc)
           if now_iso_str else datetime.now(timezone.utc))
    age = (now - last).total_seconds() / 86400
    if live and age >= days_stale:
        return PRIORITY["stale"]
    if not live and age >= days_recheck:
        return PRIORITY["recheck"]
    return None


# -- program ranking ----------------------------------------------------------
# Recon order: platform first (HackerOne > YesWeHack > Intigriti > Bugcrowd >
# others), then the most recently active programs (bbwatch: platform update,
# scope change, listing), then the base priority above (<= 100, tie-break).
#   priority = platform * 2000 + recency * 150 + base
PLATFORM_RANK = {"h1": 4, "hackerone": 4, "ywh": 3, "yeswehack": 3,
                 "intigriti": 2, "bugcrowd": 1}
RECENCY_DAYS = (365, 180, 90, 60, 30, 14, 7, 3, 1)   # -> recency 1..9
RECENCY_MAX = len(RECENCY_DAYS)


def recency_score(active_iso, now=None):
    if not active_iso:
        return 0
    try:
        t = datetime.strptime(active_iso[:19], "%Y-%m-%dT%H:%M:%S").replace(
            tzinfo=timezone.utc)
    except ValueError:
        return 0
    age = ((now or datetime.now(timezone.utc)) - t).total_seconds() / 86400
    return sum(1 for d in RECENCY_DAYS if age < d)


def program_boost(program, active_iso=None, recency=None):
    platform = (program or "").split(":", 1)[0].lower()
    r = recency_score(active_iso) if recency is None else recency
    return PLATFORM_RANK.get(platform, 0) * 2000 + r * 150


def ranked(units, program, active_iso=None, recency=None):
    """Add the program boost to units built with base priorities."""
    boost = program_boost(program, active_iso, recency)
    for u in units:
        u.priority = int(u.priority) + boost
    return units
