"""Distributed worker: claim -> scope check -> execute -> upload -> result.

    massrecon worker --queue URL --token T --kinds dns,probe \\
        --max-units 60 --deadline 19200 --concurrency 4 \\
        --worker-id gha-123 --boot-id <uuid>

* register(worker, boot) first: leases left by an earlier boot of the same
  worker (Instabox refresh, killed CI job) go back to pending at once.
* every unit's targets are checked against the unit's program scope from
  the queue (and the local scope, if given); out-of-scope targets are
  dropped, a unit with none left is cancelled, never retried.
* leases are renewed and a heartbeat sent every 5 min.
* at the deadline no new unit is claimed; running tools get
  min(kind timeout, time left - reserve) so they finish before it.
* on exit (normal, deadline, SIGTERM) /worker/offline releases whatever
  this boot still holds.
"""
import json
import os
import signal
import sys
import socket
import threading
import time
import traceback
import uuid

from . import active
from .artifact import Recorder
from .db import now_iso
from .scope import DIST_BOUNTY_ONLY, DIST_STATUSES, ScopeIndex
from .units import ROOT_KINDS

KIND_TIMEOUT = {"enum": 600, "dns": 600, "probe": 900, "crawl": 600,
                "passive": 300, "check": 900, "lead": 120, "validate": 600,
                "export": 900}
# don't start a unit with less than this left on the clock
MIN_START = {"lead": 10, "export": 120}
DEFAULT_MIN_START = 20
RESERVE = 10            # seconds kept back for upload + result
LEASE_SEC = 900
RENEW_EVERY = 300
CLAIM_MAX = 8           # units per /claim call (the idle slots' share)
IDLE_MAX = 120          # s: empty-queue backoff cap (poll, 2x, 4x, ... 120)
# D1 free tier bills every row a claim reads: one claimer per process hands
# a batch to the idle slots, and an empty queue is polled with backoff
# instead of by every slot every `poll` seconds.
OFFLINE_KINDS = ("lead", "export")   # no network to targets


def default_worker_id():
    return socket.gethostname().split(".")[0]


def new_boot_id():
    return str(uuid.uuid4())


def _log(msg):
    print(f"{now_iso()} {msg}", flush=True)


class ScopeGuard:
    """Default-deny target filter: queue scope AND local scope (if any)."""

    def __init__(self, queue, local=None, ttl=600):
        self.queue, self.local, self.ttl = queue, local, ttl
        self.cache = {}
        self.lock = threading.Lock()

    def _remote(self, program):
        with self.lock:
            hit = self.cache.get(program)
            if hit and time.monotonic() - hit[0] < self.ttl:
                return hit[1]
        data = self.queue.scope_get(program) or {}
        idx = ScopeIndex.from_entries(program, data.get("entries") or [])
        with self.lock:
            self.cache[program] = (time.monotonic(), idx)
        return idx

    def filter(self, unit):
        if unit.kind == "export":
            return list(unit.targets), []
        if not unit.program:
            return [], list(unit.targets)
        remote = self._remote(unit.program)
        ok, dropped = [], []
        for t in unit.targets:
            if remote.check(unit.program, unit.kind, t) and (
                    self.local is None or self.local.check(unit.program, unit.kind, t)):
                ok.append(t)
            else:
                dropped.append(t)
        return ok, dropped


def artifact_key(unit, worker):
    ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    kind, _, h = unit.id.partition(":")
    safe = "".join(c if c.isalnum() or c in "-_." else "-" for c in worker)
    return f"{ts}_{safe}_{kind}_{h[:20]}.ndjson.gz"


class Worker:
    def __init__(self, queue, kinds, worker_id=None, boot_id=None,
                 max_units=0, deadline=0, concurrency=4, rate=150,
                 local_store=None, local_scope=None, artifact_dir=None,
                 idle_exit=0, poll=15, keep_artifacts=False, runners=None,
                 renew_every=RENEW_EVERY, lease_sec=LEASE_SEC):
        self.q = queue
        self.kinds = list(kinds)
        self.worker = worker_id or default_worker_id()
        self.boot = boot_id or new_boot_id()
        self.max_units = int(max_units or 0)
        self.deadline = time.monotonic() + deadline if deadline else None
        self.concurrency = max(1, int(concurrency))
        self.rate = int(rate)
        self.local_store = local_store
        self.guard = ScopeGuard(queue, local_scope)
        self.artifact_dir = artifact_dir or os.path.join(active.TMP_DIR, "artifacts")
        os.makedirs(self.artifact_dir, exist_ok=True)
        self.idle_exit = idle_exit
        self.poll = poll
        self.keep = keep_artifacts
        self.runners = runners or active.RUNNERS
        self.renew_every = renew_every
        self.lease_sec = lease_sec
        self.limiter = active.Limiter(global_rps=self.rate, per_host=3)
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.inflight = {}
        self.claimed = 0
        self.stats = {"claimed": 0, "done": 0, "failed": 0, "cancelled": 0,
                      "dropped_targets": 0}
        self.last_work = time.monotonic()
        # shared claimer state (guarded by self.cv)
        self.cv = threading.Condition(self.lock)
        self.buffer = []          # claimed, not started yet (handed to idle slots)
        self.waiting = 0          # slots waiting for a unit
        self.claiming = False     # one /claim in flight per process
        self.idle_until = 0.0     # empty queue: next claim not before this
        self.empty_streak = 0
        self.claim_calls = 0

    # -- time --------------------------------------------------------------
    def remaining(self):
        return self.deadline - time.monotonic() if self.deadline else 10 ** 9

    def _can_start(self):
        if self.stop.is_set():
            return False
        if self.remaining() < DEFAULT_MIN_START:
            return False
        with self.lock:
            if self.max_units and self.claimed >= self.max_units:
                return False
            self.claimed += 1
        return True

    def _release_slot(self):
        with self.lock:
            self.claimed -= 1

    def _idle_wait(self):
        """Empty queue: back off poll, 2*poll, 4*poll ... IDLE_MAX (caller
        holds self.cv)."""
        self.empty_streak += 1
        delay = min(IDLE_MAX, self.poll * (2 ** (self.empty_streak - 1)))
        self.idle_until = time.monotonic() + max(1, min(delay, self.remaining()))

    def _next_unit(self):
        """A unit for this slot, or None (stop / idle exit / no more budget).
        Idle slots queue up; one of them claims for all of them at once."""
        with self.cv:
            self.waiting += 1
            try:
                while True:
                    if self.stop.is_set():
                        return None
                    if self.buffer:
                        return self.buffer.pop(0)
                    if self.idle_exit and self.empty_streak and \
                            time.monotonic() - self.last_work > self.idle_exit:
                        _log("idle: no work, exiting")
                        self.stop.set()
                        self.cv.notify_all()
                        return None
                    wait = self.idle_until - time.monotonic()
                    if not self.claiming and wait <= 0:
                        break
                    self.cv.wait(timeout=max(0.2, min(wait, 5)) if wait > 0 else 5)
                self.claiming = True
                # every waiting slot already reserved its max_units budget in
                # _can_start: claiming one unit per waiting slot stays inside it
                want = max(1, min(self.waiting, CLAIM_MAX))
            finally:
                self.waiting -= 1
        units, error = [], None
        try:
            self.claim_calls += 1
            units = self.q.claim(self.worker, self.kinds, want, self.lease_sec,
                                 boot_id=self.boot)
        except Exception as exc:
            error = exc
        with self.cv:
            self.claiming = False
            if units:
                self.empty_streak = 0
                self.idle_until = 0.0
                extra = units[1:]
                for u in extra:
                    self.inflight[u.id] = u        # renewed while it waits
                self.buffer.extend(extra)
            else:
                if error is not None:
                    _log(f"claim error: {error}")
                self._idle_wait()
            self.cv.notify_all()
        return units[0] if units else False

    # -- execution ---------------------------------------------------------
    def kwargs_for(self, kind):
        per_unit = max(5, self.rate // self.concurrency)
        if kind == "probe":
            return {"rate": per_unit, "threads": 50}
        if kind == "crawl":
            return {"rate": min(30, per_unit)}
        if kind in ("check", "validate"):
            return {"limiter": self.limiter}
        return {}

    def execute(self, unit):
        t0 = time.monotonic()
        if unit.kind not in self.kinds or unit.kind not in self.runners:
            self.q.result(unit.id, self.worker, "failed",
                          error=f"kind {unit.kind} not runnable here")
            return "failed"
        targets, dropped = self.guard.filter(unit)
        if dropped:
            with self.lock:
                self.stats["dropped_targets"] += len(dropped)
        if not targets:
            self.q.result(unit.id, self.worker, "cancelled",
                          counts={"dropped": len(dropped)},
                          error="no target in scope")
            _log(f"cancel {unit.id} {unit.program}: 0/{len(unit.targets)} in scope")
            return "cancelled"
        left = self.remaining() - RESERVE
        timeout = int(max(10, min(KIND_TIMEOUT.get(unit.kind, 600), left)))
        fn = self.runners[unit.kind]
        if unit.kind == "export":
            if self.local_store is None:
                self.q.result(unit.id, self.worker, "failed",
                              error="export needs --db with the full store")
                return "failed"
            counts = fn(self.local_store, targets, unit.program, timeout)
            self.q.result(unit.id, self.worker, "done", counts=counts)
            return "done"
        key = artifact_key(unit, self.worker)
        # recreated per unit: a session cleanup (e.g. an old Instabox boot's
        # exit trap) may delete tmp/ under a running worker, and failing
        # units for that would burn their attempts
        os.makedirs(self.artifact_dir, exist_ok=True)
        os.makedirs(active.TMP_DIR, exist_ok=True)
        path = os.path.join(self.artifact_dir, key)
        rec = Recorder(path, {"unit": unit.to_dict(), "worker": self.worker,
                              "boot_id": self.boot, "started": now_iso(),
                              "targets": len(targets), "dropped": len(dropped)})
        try:
            counts = fn(rec, targets, unit.program, timeout,
                        **self.kwargs_for(unit.kind))
        finally:
            rec.close()
        counts = dict(counts or {}, dropped=len(dropped),
                      elapsed_s=round(time.monotonic() - t0, 1))
        with open(path, "rb") as fh:
            data = fh.read()
        stored = self.q.upload(key, data, unit_id=unit.id, worker=self.worker)
        self.q.result(unit.id, self.worker, "done", counts=counts,
                      artifact=stored or key)
        if not self.keep:
            try:
                os.unlink(path)
            except OSError:
                pass
        _log(f"done {unit.id} {unit.program} {json.dumps(counts, sort_keys=True)}")
        return "done"

    def _loop(self):
        while self._can_start():
            unit = self._next_unit()
            if unit is False:              # empty/failed claim: try again
                self._release_slot()
                continue
            if unit is None:
                self._release_slot()
                break
            self.last_work = time.monotonic()
            with self.lock:
                self.inflight[unit.id] = unit
                self.stats["claimed"] += 1
            try:
                state = self.execute(unit)
            except Exception as exc:
                state = "failed"
                _log(f"fail {unit.id}: {exc}")
                traceback.print_exc()
                try:
                    self.q.result(unit.id, self.worker, "failed",
                                  error=f"{type(exc).__name__}: {exc}"[:500])
                except Exception as exc2:
                    _log(f"result error: {exc2}")
            finally:
                with self.lock:
                    self.inflight.pop(unit.id, None)
                    self.stats[state] = self.stats.get(state, 0) + 1
                self.last_work = time.monotonic()

    def held(self):
        """Units this process holds a lease on (running or buffered)."""
        with self.lock:
            return sorted(set(self.inflight) | {u.id for u in self.buffer})

    def _renewer(self):
        while not self.stop.wait(self.renew_every):
            with self.lock:
                ids = list(self.inflight)
                stats = dict(self.stats, inflight=len(ids),
                             claim_calls=self.claim_calls)
            for uid in ids:
                try:
                    if not self.q.renew(uid, self.worker, self.lease_sec,
                                        boot_id=self.boot):
                        _log(f"lease lost: {uid}")
                except Exception as exc:
                    _log(f"renew error {uid}: {exc}")
            try:
                self.q.heartbeat(self.worker, self.boot, stats)
            except Exception as exc:
                _log(f"heartbeat error: {exc}")

    def run(self):
        reg = self.q.register(self.worker, self.boot, self.kinds)
        _log(f"worker {self.worker} boot={self.boot} kinds={','.join(self.kinds)} "
             f"concurrency={self.concurrency} rate={self.rate} "
             f"requeued={reg.get('requeued', 0)}")
        renewer = threading.Thread(target=self._renewer, daemon=True)
        renewer.start()
        threads = [threading.Thread(target=self._loop, daemon=True)
                   for _ in range(self.concurrency)]
        for t in threads:
            t.start()
        try:
            for t in threads:
                while t.is_alive():
                    t.join(1)
                    if self.deadline and self.remaining() <= 0:
                        self.stop.set()
        finally:
            self.stop.set()
            try:
                off = self.q.offline(self.worker, self.boot, self.held())
                _log(f"offline: released {off.get('released', 0)} leases")
            except Exception as exc:
                _log(f"offline error: {exc}")
        _log(f"worker stop {json.dumps(self.stats, sort_keys=True)}")
        return self.stats


STOP_GRACE = 45   # s after SIGTERM: in-flight units may finish, then their
                  # leases are released (systemd/GHA/Instabox kill at 60 s)


def install_signals(worker, grace=STOP_GRACE):
    def abandon():
        # still busy after the grace: hand the leases back now (another worker
        # picks the units up at once) and exit cleanly instead of being killed
        try:
            r = worker.q.offline(worker.worker, worker.boot, worker.held())
            _log(f"stop grace over: released {r.get('released', 0) if isinstance(r, dict) else '?'}"
                 " leases; exiting")
        except Exception as exc:
            _log(f"stop grace over: offline failed ({exc}); exiting")
        sys.stdout.flush()
        os._exit(0)

    def handler(signum, frame):
        if worker.stop.is_set():
            abandon()
        _log(f"signal {signum}: no new claims; finishing in-flight units "
             f"(up to {grace}s)")
        worker.stop.set()
        t = threading.Timer(grace, abandon)
        t.daemon = True
        t.start()
    signal.signal(signal.SIGTERM, handler)
    signal.signal(signal.SIGINT, handler)


def local_scope_from(store=None, scope_dir=None):
    """Local scope = second opinion next to the queue's (bounty programs
    only). A requested local scope that comes up empty is an error, not
    "deny all": every claimed unit would be cancelled, and cancelled units
    are never retried."""
    if scope_dir:
        idx = (ScopeIndex.from_bbwatch_state(scope_dir, bounty_only=DIST_BOUNTY_ONLY)
               if os.path.isdir(scope_dir) else None)
        if idx is None or not idx.programs():
            raise SystemExit(f"--scope-dir {scope_dir}: no bounty scope loaded "
                             "(missing catalog.json/scope-*.json); refusing to run")
        return idx
    if store is not None:
        idx = ScopeIndex.from_store(store, statuses=DIST_STATUSES,
                                    bounty_only=DIST_BOUNTY_ONLY)
        if not idx.programs():
            raise SystemExit("--db-scope: local DB has no open bounty scope; "
                             "refusing to run")
        return idx
    return None


def kinds_check(kinds):
    from .units import KINDS
    bad = [k for k in kinds if k not in KINDS]
    if bad:
        raise SystemExit(f"unknown kinds: {','.join(bad)}")
    return kinds


__all__ = ["Worker", "ScopeGuard", "ROOT_KINDS", "install_signals",
           "local_scope_from", "new_boot_id", "default_worker_id"]
