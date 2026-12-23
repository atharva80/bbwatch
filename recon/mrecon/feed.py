"""Feeder: turn the local DB backlog into queue units.

Every target is attributed to one program that allows it (ScopeIndex,
deny-wins); unattributable targets stay with the local loop. Targets handed
to the queue are recorded in `dispatch`, so they are not enqueued again
until `redispatch_hours` pass (by then merge has normally moved their
last_* timestamps and they are no longer due).
"""
from .db import iso_ago, now_iso
from .scope import DIST_BOUNTY_ONLY, DIST_SOURCES, DIST_STATUSES, ScopeIndex
from .units import PRIORITY, SIZES, chunk, program_boost, stale_priority

LIVE = (200, 201, 202, 203, 204, 301, 302, 303, 307, 308, 401, 403)
_LIVE_SQL = ",".join(str(s) for s in LIVE)


def _candidates(store, kind, n, redispatch):
    """-> [(target, last_iso, live_flag)] ordered oldest first."""
    d = ("LEFT JOIN dispatch d ON d.kind=? AND d.target={col} "
         "WHERE (d.ts IS NULL OR d.ts < ?) AND ")
    if kind == "dns":
        sql = ("SELECT s.host, s.last_dns, COALESCE(s.resolved,1) FROM subdomains s "
               + d.format(col="s.host") +
               "s.scoped=1 AND (s.last_dns IS NULL OR s.last_dns < ?) "
               "ORDER BY s.last_dns, s.host LIMIT ?")
        args = ("dns", redispatch, iso_ago(days=3), n)
    elif kind == "probe":
        sql = ("SELECT s.host, h.last_probe, "
               f"CASE WHEN h.status IN ({_LIVE_SQL}) THEN 1 ELSE 0 END "
               "FROM subdomains s LEFT JOIN hosts h ON h.host=s.host "
               + d.format(col="s.host") +
               "s.scoped=1 AND (s.resolved IS NULL OR s.resolved=1) "
               "AND (h.last_probe IS NULL OR h.last_probe < ?) "
               "ORDER BY h.last_probe, s.host LIMIT ?")
        args = ("probe", redispatch, iso_ago(days=7), n)
    elif kind == "crawl":
        sql = ("SELECT h.url, h.last_crawl, 1 FROM hosts h "
               "JOIN subdomains s ON s.host=h.host "
               + d.format(col="h.url") +
               f"s.scoped=1 AND h.status IN ({_LIVE_SQL}) AND h.url IS NOT NULL "
               "AND (h.last_crawl IS NULL OR h.last_crawl < ?) "
               "ORDER BY h.last_crawl, h.host LIMIT ?")
        args = ("crawl", redispatch, iso_ago(days=7), n)
    elif kind == "check":
        sql = ("SELECT h.host, d.ts, 1 FROM hosts h "
               "JOIN subdomains s ON s.host=h.host "
               + d.format(col="h.host") +
               f"s.scoped=1 AND h.status IN ({_LIVE_SQL}) "
               "ORDER BY d.ts, h.host LIMIT ?")
        args = ("check", iso_ago(days=30), n)
    elif kind == "passive":
        sql = ("SELECT r.root, r.last_passive, 1 FROM roots r "
               + d.format(col="r.root") +
               "r.in_scope=1 AND (r.last_passive IS NULL OR r.last_passive < ?) "
               "ORDER BY r.last_passive, r.root LIMIT ?")
        args = ("passive", redispatch, iso_ago(days=7), n)
    elif kind == "enum":
        sql = ("SELECT w.root, w.last_enum, 1 FROM wildcards w "
               + d.format(col="w.root") +
               "w.in_scope=1 AND w.root IS NOT NULL "
               "AND (w.last_enum IS NULL OR w.last_enum < ?) "
               "ORDER BY w.last_enum, w.pattern LIMIT ?")
        args = ("enum", redispatch, iso_ago(days=7), n)
    elif kind == "validate":
        sql = ("SELECT l.url, NULL, 1 FROM leads l "
               + d.format(col="l.url") +
               "l.type IN ('redirect','xss') AND l.validated=0 "
               "AND l.source='lead' ORDER BY l.first_seen LIMIT ?")
        args = ("validate", iso_ago(days=30), n)
    elif kind == "lead":
        sql = ("SELECT u.url, NULL, 1 FROM urls u "
               + d.format(col="u.url") +
               "u.url LIKE '%?%' ORDER BY u.h LIMIT ?")
        args = ("lead", iso_ago(days=3650), n)
    else:
        return []
    return store.q(sql, args).fetchall()


def build_units(store, kind, max_units=10, size=None, idx=None,
                redispatch_hours=24, skipped=None):
    """-> (units, dispatched_targets, stats)
    skipped: optional list; targets no queue program allows are appended so
    the caller can park them (see PARK_HOURS)."""
    size = size or SIZES[kind]
    idx = idx or ScopeIndex.from_store(store)
    # wide window: most rows belong to programs the queue has no scope for
    # (bounty-only) or to lower-ranked programs; ranking happens below
    rows = _candidates(store, kind, min(max(max_units * size * 8, 5000), WINDOW_MAX),
                       iso_ago(hours=redispatch_hours))
    groups = {}
    active = _active_at(store)
    stats = {"candidates": len(rows), "no_program": 0}
    for target, last, live in rows:
        pids = sorted(_programs(idx, kind, target))
        if not pids:
            stats["no_program"] += 1
            if skipped is not None:
                skipped.append(target)
            continue
        prio = (PRIORITY["new_url"] if kind == "lead"
                else PRIORITY["validate_url"] if kind == "validate"
                else stale_priority(last, live=bool(live))
                or PRIORITY["recheck"])
        pid = _best_program(pids, active)
        prio += program_boost(pid, active.get(pid))
        groups.setdefault((pid, prio), []).append(target)
    units, taken = [], []
    for (pid, prio), targets in sorted(groups.items(), key=lambda kv: -kv[0][1]):
        version = idx.version(pid)
        if kind in ("enum", "passive"):
            batch = [u for t in targets for u in chunk(
                kind, [t], pid, root=t, priority=prio, scope_version=version, size=1)]
        else:
            batch = chunk(kind, targets, pid, priority=prio,
                          scope_version=version, size=size)
        for u in batch:
            if len(units) >= max_units:
                break
            units.append(u)
            taken.extend(u.targets)
    stats["units"] = len(units)
    stats["targets"] = len(taken)
    return units, taken, stats


WINDOW_MAX = 400000
# Targets no queue program allows (VDP / non-bounty) are the *oldest* rows
# forever, since nothing ever scans them; left alone they fill the whole
# candidate window and starve eligible targets behind them. Park them in
# `dispatch` with a future ts so the window moves past them; they are
# re-checked after PARK_HOURS (+ redispatch_hours) in case scope changed.
PARK_HOURS = 48


def _active_at(store):
    try:
        return {r[0]: r[1] for r in store.q(
            "SELECT id, active_at FROM programs WHERE active_at IS NOT NULL")}
    except Exception:
        return {}


def _best_program(pids, active):
    """A target in several programs is attributed to the highest-ranked one."""
    return max(sorted(pids), key=lambda p: program_boost(p, active.get(p)))


def _programs(idx, kind, target):
    if kind in ("enum", "passive"):
        return {p for p in idx.allow_roots.get(target, ())
                if idx.root_allowed(p, target)} or {
                    p for p in idx.programs_for(target)}
    from .queue import target_host
    return idx.programs_for(target_host(kind, target))


def feed(store, queue, kinds, max_units=10, size=None, dry_run=False,
         redispatch_hours=24, sources=DIST_SOURCES, statuses=DIST_STATUSES,
         bounty_only=False, local_kinds=()):
    """Enqueue up to max_units per kind into a LocalQueue or QueueClient.
    Attribution uses the same (bbwatch) scope the queue holds, so workers
    never receive units whose program scope they cannot verify.

    max_units: int (same for every kind) or {kind: n} (from plan_topup).
    local_kinds: kinds run here, in-process, instead of being enqueued
    (lead: offline classification of URLs only this DB holds)."""
    idx = ScopeIndex.from_store(store, sources=sources, statuses=statuses,
                                bounty_only=bounty_only or DIST_BOUNTY_ONLY)
    out = {}
    for kind in kinds:
        n = max_units.get(kind, 0) if isinstance(max_units, dict) else max_units
        if n <= 0:
            continue
        skipped = []
        units, taken, stats = build_units(store, kind, n, size, idx,
                                          redispatch_hours, skipped=skipped)
        if skipped and not dry_run:
            park = iso_ago(hours=-PARK_HOURS)
            store.x("INSERT INTO dispatch(kind,target,ts) VALUES(?,?,?) "
                    "ON CONFLICT(kind,target) DO UPDATE SET ts=excluded.ts",
                    [(kind, t, park) for t in skipped])
            store.commit()
            stats["parked"] = len(skipped)
        if units and not dry_run:
            if kind in local_kinds:
                from . import active
                stats["local"] = 0
                for u in units:
                    active.RUNNERS[kind](store, u.targets, program=u.program)
                    stats["local"] += 1
            elif hasattr(queue, "enqueue_many"):
                stats["inserted"] = queue.enqueue_many(units)
            else:
                stats["inserted"] = queue.enqueue(units).get("inserted", 0)
            ts = now_iso()
            store.x("INSERT INTO dispatch(kind,target,ts) VALUES(?,?,?) "
                    "ON CONFLICT(kind,target) DO UPDATE SET ts=excluded.ts",
                    [(kind, t, ts) for t in taken])
            store.commit()
        out[kind] = stats
    return out


def export_unit():
    """Daily export unit for the laptop (no network, no scope targets)."""
    from .units import Unit
    day = now_iso()[:10]
    return Unit.make("export", ["export:" + day], "local", priority=10)


# -- demand-driven top-up -----------------------------------------------------
# Workers come and go: Lambda X1/X2 tick every 5/30 min (always on, small),
# GHA runs 5 h bursts, a worker can die any time, the
# laptop is on whenever it is on. Instead of a fixed N units per cycle the
# coordinator keeps each kind's *pending* pile sized to how fast it is being
# drained right now, so bursts get fed and idle periods do not pile up rows
# in D1 (free: 100k rows written + 5M read per day, account-wide; ~7 writes
# per unit end to end with worker/schema.sql v2).
TOPUP_MIN = {"dns": 30, "probe": 40, "check": 20, "passive": 15, "enum": 20,
             "crawl": 20, "validate": 10, "lead": 20}
TOPUP_MAX = {"dns": 400, "probe": 2000, "check": 1000, "passive": 600,
             "enum": 600, "crawl": 1000, "validate": 300, "lead": 60}
LOOKAHEAD = 48         # keep ~12 h (48 cycles of 15 min) of observed drain
                       # pending: the laptop is the only feeder, and remote
                       # workers must not run dry while it is off
DAILY_UNITS = 9000     # enqueued units per UTC day on D1: 9000 x ~7 = ~63k
                       # row writes, leaving room for heartbeats, renewals,
                       # scope deltas and pruning under the 100k/day cap
PRIMARY_DAILY_UNITS = 60000   # on the kratos primary (no quota): bounded by
                              # what the workers drain, not by the database


def daily_cap(stats):
    """The feed's daily budget for the queue that answered /stats: kratos
    reports mode "primary"; D1 (standby/failover) keeps the free-tier cap."""
    return PRIMARY_DAILY_UNITS if (stats or {}).get("mode") == "primary" else DAILY_UNITS


def _finished(by_status):
    return sum(int(by_status.get(s, 0)) for s in ("done", "failed", "cancelled"))


def lookahead_for(interval):
    """Cycles of observed drain to keep pending: ~12 h whatever the interval."""
    return max(4, int(43200 // max(60, int(interval or 900))))


def plan_topup(units_stats, kinds, prev, enqueued_today=0, local_kinds=(),
               daily=DAILY_UNITS, lookahead=LOOKAHEAD):
    """units_stats: queue /stats 'units' ({kind: {status: n}}); prev: the
    previous cycle's {kind: finished}. -> ({kind: n_to_add}, {kind: finished})

    target = clamp(drain_last_cycle * LOOKAHEAD, TOPUP_MIN, TOPUP_MAX)
    add    = target - pending, only once pending fell below target/2
    Local kinds (lead) never touch the queue: always TOPUP_MIN per cycle."""
    plan, seen = {}, {}
    budget = max(0, daily - enqueued_today)
    for kind in kinds:
        if kind in local_kinds:
            plan[kind] = TOPUP_MIN.get(kind, 10)
            continue
        st = units_stats.get(kind) or {}
        fin = _finished(st)
        seen[kind] = fin
        drained = max(0, fin - prev.get(kind, fin))
        pending = int(st.get("pending", 0))
        target = min(TOPUP_MAX.get(kind, 50),
                     max(TOPUP_MIN.get(kind, 5), drained * lookahead))
        n = target - pending if pending < target / 2 else 0
        n = max(0, min(n, budget))
        budget -= n
        if n:
            plan[kind] = n
    return plan, seen
