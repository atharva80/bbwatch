"""massrecon command line."""
import argparse
import json
import os
import sys
import time

from . import active, export, ingest, pipeline, scope
from .db import DB_PATH, Store, now_iso


def _store(args):
    return Store(getattr(args, "db", None) or DB_PATH)


def _compact(step, *_):
    if not isinstance(step, dict):
        return
    keys = ("stage", "files", "skipped", "lines", "hosts", "domains", "found",
            "new", "resolved", "live", "urls", "params", "records", "elapsed_s")
    print("  " + json.dumps({k: step[k] for k in keys if k in step},
                            sort_keys=True), file=sys.stderr, flush=True)


def _print_json(obj):
    print(json.dumps(obj, indent=1, sort_keys=True, default=str))


def cmd_init(args):
    store = _store(args)
    print(store.path)
    store.close()
    return 0


def cmd_status(args):
    store = _store(args)
    counts = store.counts()
    size = os.path.getsize(store.path) if os.path.exists(store.path) else 0
    if args.json:
        runs = [dict(r) for r in store.q(
            "SELECT id,stage,started,finished,counts FROM runs ORDER BY id DESC LIMIT 10"
        )]
        _print_json({
            "db": store.path, "bytes": size, "counts": counts,
            "meta": {r[0]: r[1] for r in store.q("SELECT key,value FROM meta")},
            "last_runs": runs,
        })
        store.close()
        return 0
    print(f"db        {store.path}  ({size/1024/1024:.1f} MiB)")
    print(f"generated {now_iso()}")
    order = ["programs", "assets", "roots", "wildcards", "subdomains",
             "scoped_subdomains", "hosts", "urls", "params", "param_names",
             "cnames", "dns", "paths", "ips"]
    for k in order:
        print(f"{k:<18}{counts.get(k, 0):>10}")
    print(f"scope_hosts       {store.get_meta('scope_hosts') or 0:>10}")
    print(f"scope_wildcards   {store.get_meta('scope_wildcards') or 0:>10}")
    for key in ("last_ingest", "last_artifact_walk", "last_export",
                "last_btd_import", "last_bbpipe_import"):
        print(f"{key:<18}{store.get_meta(key) or '-':>10}")
    print("\nrecent runs:")
    for r in store.q(
        "SELECT stage,started,finished,counts FROM runs ORDER BY id DESC LIMIT 10"
    ):
        dur = f"{r['finished']-r['started']:.1f}s" if r["finished"] else "running"
        print(f"  {r['stage']:<10} {dur:>8}  {r['counts'] or ''}")
    store.close()
    return 0


def cmd_ingest(args):
    store = _store(args)
    roots = args.roots or None
    out = ingest.ingest_all(
        store,
        bbpipe=not args.no_bbpipe,
        targets=not args.no_targets,
        btd=not args.no_btd,
        artifacts=not (args.no_artifacts or args.fast),
        roots=roots,
        max_bytes=args.max_file_mb * 1024 * 1024,
        progress=_compact,
    )
    if not args.no_export:
        inv = export.export_all(store, outdir=args.export_dir,
                                progress=lambda n, v: None)
        out["export"] = {"dir": args.export_dir or os.path.join(
            os.path.dirname(store.path), "recon")}
        out["export"]["counts"] = inv["counts"]
    _print_json(out)
    store.close()
    return 0


def cmd_export(args):
    store = _store(args)
    inv = export.export_all(store, outdir=args.dir)
    _print_json({"generated_at": inv["generated_at"], "counts": inv["counts"],
                 "exports": inv["exports"], "dir": args.dir or "recon"})
    store.close()
    return 0


def cmd_scope(args):
    store = _store(args)
    _print_json(ingest.refresh_scope(store))
    store.close()
    return 0


def cmd_targets(args):
    store = _store(args)
    rows = active.scoped_targets(store, live_only=args.live, limit=args.limit)
    for r in rows:
        if args.format == "tsv":
            print(f"{r['host']}\t{r['status'] or ''}\t{r['url'] or ''}\t"
                  f"{r['title'] or ''}\t{r['tech'] or ''}")
        elif args.live and r["url"]:
            print(r["url"])
        else:
            print(r["host"])
    store.close()
    return 0


def cmd_stage(args, name):
    store = _store(args)
    fn = getattr(active, name + "_stage")
    kwargs = {"limit": args.limit}
    if name == "enum":
        kwargs["days"] = args.days
    elif name == "dns":
        kwargs["days"] = args.days
    elif name == "probe":
        kwargs.update(days=args.days, threads=args.threads, rate=args.rate)
    elif name == "urls":
        kwargs.update(days=args.days, depth=args.depth, rate=args.rate,
                      concurrency=args.concurrency)
    elif name == "passive":
        kwargs["days"] = args.days
    _print_json(fn(store, progress=_compact, **kwargs))
    store.close()
    return 0


def cmd_cycle(args):
    from . import loop as loopmod
    store = _store(args)
    out = loopmod.cycle(
        store,
        budgets={"enum": args.enum, "dns": args.dns, "probe": args.probe,
                 "urls": args.urls, "passive": args.passive},
        artifacts=not args.no_artifacts,
        artifact_hours=args.artifact_hours,
        btd_hours=args.btd_hours,
        bbpipe_hours=args.bbpipe_hours,
        export_hours=args.export_hours,
        )
    _print_json(out)
    store.close()
    return 0


def cmd_loop(args):
    from . import loop as loopmod
    store = _store(args)
    return loopmod.loop(
        store,
        interval=args.interval,
        budgets={"enum": args.enum, "dns": args.dns, "probe": args.probe,
                 "urls": args.urls, "passive": args.passive},
        artifacts=not args.no_artifacts,
        artifact_hours=args.artifact_hours,
        btd_hours=args.btd_hours,
        bbpipe_hours=args.bbpipe_hours,
        export_hours=args.export_hours,
        once=args.once,
        deadline_seconds=args.deadline,
        max_cycles=args.max_cycles,
        scale=args.scale,
        ingest_only=args.ingest_only,
    )


def _queue_path(args):
    return getattr(args, "local_db", None) or os.path.join(
        os.path.dirname(os.path.abspath(args.db)), "state", "queue.db")


def _queue(args, required=True):
    """QueueClient for --queue URL, else the LocalQueue (--local-db)."""
    from .queue import LocalQueue, QueueClient
    url = getattr(args, "queue", None)
    if url:
        token = getattr(args, "token", None) or os.environ.get("MASRECON_QUEUE_TOKEN")
        if not token:
            raise SystemExit("--token or MASRECON_QUEUE_TOKEN required")
        primary = os.environ.get("MASRECON_PRIMARY", "").strip()
        if primary and primary.rstrip("/") != url.rstrip("/"):
            from .queue import FailoverQueue, ssl_context
            kq = QueueClient(primary, token, timeout=15, retries=2,
                             ssl_context=ssl_context(os.environ.get("MASRECON_PRIMARY_CA")))
            return FailoverQueue(kq, QueueClient(url, token),
                                 log=lambda m: print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                                     m, file=sys.stderr, flush=True))
        return QueueClient(url, token)
    if required or getattr(args, "local_db", None):
        return LocalQueue(_queue_path(args))
    return None


def _queue_args(s, local_help="local SQLite queue (default state/queue.db)"):
    s.add_argument("--queue", default=os.environ.get("MASRECON_QUEUE"),
                   help="queue URL (serve.py or Cloudflare Worker)")
    s.add_argument("--token", default=None,
                   help="bearer token (default $MASRECON_QUEUE_TOKEN)")
    s.add_argument("--local-db", default=None, help=local_help)


def cmd_scope_sync(args):
    store = _store(args)
    delta_path = os.path.join(os.path.dirname(store.path), "state",
                              "scope-delta.json")
    out = scope.sync(store, args.catalog, args.targets, args.wildcards,
                     scope_dir=args.scope_dir, delta_path=delta_path,
                     apply_removals=not args.no_removals)
    delta = out.pop("_delta")
    if args.diff:
        print(json.dumps({k: delta[k] for k in (
            "added", "removed", "changed", "new_programs", "excluded", "guard",
            "pending_removals")}, indent=1, sort_keys=True))
    if not args.no_publish:
        q = _queue(args)
        secret = os.environ.get("MASRECON_SCOPE_SECRET")
        if args.push_full:
            out["published"] = scope.publish(q, scope.full_scope(store), store,
                                             secret=secret, enqueue=False)
        out["published_delta"] = scope.publish(
            q, delta, store, secret=secret, enqueue=not args.no_enqueue)
    if not args.diff:
        _print_json(out)
    store.close()
    return 0


def cmd_scope_push(args):
    """Bootstrap a queue's scope table from the local DB (no enqueue)."""
    store = _store(args)
    progs = [p.strip() for p in (args.programs or "").split(",") if p.strip()]
    q = _queue(args)
    full = scope.full_scope(store, programs=progs or None,
                            sources=None if args.all_sources else scope.DIST_SOURCES,
                            bounty_only=args.bounty_only)
    if args.dry_run:
        from collections import Counter
        per = Counter(a["program"] for a in full["added"])
        _print_json({"programs": len(per), "rows": len(full["added"]),
                     "largest": per.most_common(5)})
        store.close()
        return 0
    out = scope.publish(q, full, store,
                        secret=os.environ.get("MASRECON_SCOPE_SECRET"),
                        enqueue=False)
    _print_json(out)
    store.close()
    return 0


def cmd_serve(args):
    from .serve import serve
    return serve(_queue_path(args), host=args.host, port=args.port,
                 token=args.token, log=not args.quiet)


def cmd_worker(args):
    from . import worker as wmod
    kinds = wmod.kinds_check([k.strip() for k in args.kinds.split(",") if k.strip()])
    q = _queue(args)
    local_store = None
    if "export" in kinds or args.db_scope:
        local_store = _store(args)
    local_scope = wmod.local_scope_from(local_store if args.db_scope else None,
                                        args.scope_dir)
    w = wmod.Worker(
        q, kinds, worker_id=args.worker_id, boot_id=args.boot_id,
        max_units=args.max_units, deadline=args.deadline,
        concurrency=args.concurrency, rate=args.rate, local_store=local_store,
        local_scope=local_scope, artifact_dir=args.artifact_dir,
        idle_exit=args.idle_exit, keep_artifacts=args.keep_artifacts,
    )
    wmod.install_signals(w)
    stats = w.run()
    if args.summary:
        with open(args.summary, "w", encoding="utf-8") as fh:
            json.dump(dict(stats, worker=w.worker, boot_id=w.boot,
                           finished=now_iso()), fh, indent=1, sort_keys=True)
    return 0


def cmd_worker_ctl(args):
    q = _queue(args)
    if args.action == "register":
        kinds = [k for k in (args.kinds or "").split(",") if k]
        _print_json(q.register(args.worker_id, args.boot_id, kinds))
    elif args.action == "offline":
        _print_json(q.offline(args.worker_id, args.boot_id))
    else:
        _print_json(q.heartbeat(args.worker_id, args.boot_id, {}))
    return 0


def cmd_enqueue(args):
    from . import feed
    store = _store(args)
    q = _queue(args)
    kinds = [k.strip() for k in args.kinds.split(",") if k.strip()]
    out = feed.feed(store, q, kinds, max_units=args.max_units, size=args.size,
                    dry_run=args.dry_run, redispatch_hours=args.redispatch_hours,
                    sources=None if args.all_sources else scope.DIST_SOURCES,
                    bounty_only=args.bounty_only)
    if args.export and not args.dry_run:
        u = feed.export_unit()
        out["export"] = (q.enqueue_many([u]) if hasattr(q, "enqueue_many")
                         else q.enqueue([u]).get("inserted", 0))
    _print_json(out)
    store.close()
    return 0


def cmd_merge(args):
    from . import merge as mmod
    store = _store(args)
    if args.dir:
        source = args.dir
    elif args.queue:
        source = _queue(args)
    else:
        from .queue import LocalQueue
        source = LocalQueue(_queue_path(args)).artifact_dir
    out = mmod.merge(store, source, dry_run=args.dry_run, limit=args.limit,
                     progress=(lambda r: print(json.dumps(r), file=sys.stderr))
                     if args.verbose else None)
    _print_json(out)
    store.close()
    return 0


def cmd_coordinate(args):
    """Laptop control loop: feed the queue from the local backlog, merge
    finished artifacts back, repeat."""
    from . import feed, merge as mmod
    store = _store(args)
    q = _queue(args)
    kinds = [k.strip() for k in args.kinds.split(",") if k.strip()]
    local = [k.strip() for k in args.local_kinds.split(",") if k.strip()]
    stop_at = time.time() + args.deadline if args.deadline else None
    # finished-unit counts from the last snapshot, kept across restarts so the
    # first cycle after the laptop comes back sizes the buffer from real drain
    try:
        prev = json.loads(store.get_meta("topup_prev") or "{}")
    except ValueError:
        prev = {}
    last_snap = None
    last_full = 0.0
    while True:
        # feed, merge and publish fail independently: a queue outage (e.g. the
        # D1 daily quota) must not stop the dashboard from showing it, and
        # merge must not wait on the feed
        try:
            if args.no_feed:
                raise _Skip()
            if args.max_units:            # fixed size per kind (old behaviour)
                plan = args.max_units
            else:                          # sized to observed drain
                day = now_iso()[:10]
                today = int(store.get_meta("enqueued:" + day, 0) or 0)
                # cached /stats (Worker cron, every 15 min): a full live count
                # per cycle would eat D1's free read quota
                st = q.stats() or {}
                # cached_at identifies the Worker's stats snapshot ("now" is
                # the request time, different on every call)
                snap = st.get("cached_at") or st.get("now")
                if snap is not None and snap == last_snap:
                    # same snapshot as last cycle: feeding again would double
                    # count; only the local kinds run
                    plan = {k: feed.TOPUP_MIN.get(k, 10) for k in local}
                else:
                    plan, prev = feed.plan_topup(st.get("units") or {}, kinds,
                                                 prev, today, local,
                                                 daily=feed.daily_cap(st),
                                                 lookahead=feed.lookahead_for(args.interval))
                    store.set_meta("topup_prev", json.dumps(prev))
                    store.commit()
                    last_snap = snap
            fed = feed.feed(store, q, kinds, max_units=plan,
                            bounty_only=args.bounty_only, local_kinds=local)
            if not args.max_units:
                sent = sum(int(v.get("units", 0)) for k, v in fed.items()
                           if k not in local)
                store.set_meta("enqueued:" + day, today + sent)
                store.commit()
            print(f"{now_iso()} feed {json.dumps(fed, sort_keys=True)}", flush=True)
        except _Skip:
            pass
        except Exception as exc:
            print(f"{now_iso()} coordinate error: feed: {exc}", flush=True)
            _release(store)
        try:
            if args.no_merge:
                raise _Skip()
            src = q if args.queue else q.artifact_dir
            merged = mmod.merge(store, src)
            print(f"{now_iso()} merge {json.dumps(merged, sort_keys=True)}", flush=True)
        except _Skip:
            pass
        except Exception as exc:
            print(f"{now_iso()} coordinate error: merge: {exc}", flush=True)
            _release(store)
        if args.queue and not args.no_publish:
            # dashboard data: infra every cycle (it carries the errors above),
            # full summary hourly. R2 via the Worker: works while D1 is down.
            from . import publish as pub
            full = time.time() - last_full >= args.publish_every
            try:
                r = pub.publish(store, q, os.path.dirname(os.path.abspath(store.path)),
                                full=full)
                if full:
                    last_full = time.time()
                print(f"{now_iso()} publish {json.dumps(r, sort_keys=True)}", flush=True)
            except Exception as exc:
                print(f"{now_iso()} publish error: {exc}", flush=True)
        if args.once or (stop_at and time.time() + args.interval > stop_at):
            break
        time.sleep(args.interval)
    store.close()
    return 0


def cmd_workspaces(args):
    """Scan ~/BB + ~/massxss/recon workspaces -> state/workspaces.json
    (recon facts per program; publish merges them into the dashboard)."""
    from . import workspaces as ws
    store = _store(args)
    if args.import_hosts:
        print(json.dumps(ws.import_hosts(store, args.import_hosts)))
        store.close()
        return 0
    root = os.path.dirname(os.path.abspath(store.path))
    data = ws.build(store, progress=(lambda d, p, h: print(f"  {d} -> {p or '-'} ({h})",
                                                         flush=True)) if args.verbose else None)
    path = ws.save(data, os.path.join(root, "state"))
    mapped = [r for r in data["report"] if r["program"]]
    print(json.dumps({"saved": path, "build_s": data["build_s"],
                      "workspaces": len(data["report"]), "mapped": len(mapped),
                      "programs": len(data["programs"]),
                      "subdomains": sum(p["subdomains"] for p in data["programs"].values()),
                      "live": sum(p["live"] for p in data["programs"].values())}, indent=1))
    store.close()
    return 0


class _Skip(Exception):
    """A coordinator step turned off by --no-feed / --no-merge."""


def _release(store):
    """After a failed step: end any transaction it left open. A dangling one pins
    an old WAL snapshot, and every later write of this long-lived process then
    fails with 'database is locked' (2026-12-17: 2.5 h of failed cycles)."""
    try:
        store.db.rollback()
    except Exception:
        pass


def cmd_flows(args):
    """Scan a JS corpus into a standalone flows.db (see flows.py)."""
    from . import flows
    st = flows.build(args.corpus, args.out, index=args.index,
                     progress=lambda i, n: print(f"flows: {i}/{n} files", flush=True))
    print(json.dumps(st))


def cmd_replica(args):
    """Follow the kratos queue into state/queue-replica.db (see replica.py)."""
    from . import replica
    from .queue import QueueClient, ssl_context
    url = args.primary or os.environ.get("MASRECON_PRIMARY")
    token = os.environ.get("MASRECON_QUEUE_TOKEN")
    if not url or not token:
        raise SystemExit("replica needs MASRECON_PRIMARY and MASRECON_QUEUE_TOKEN")
    client = QueueClient(url, token, timeout=60, retries=2,
                         ssl_context=ssl_context(os.environ.get("MASRECON_PRIMARY_CA")))
    state = os.path.join(os.path.dirname(os.path.abspath(args.db)), "state")
    st = replica.run(os.path.join(state, "queue-replica.db"), client,
                     interval=args.interval, once=args.once,
                     status_path=os.path.join(state, "replica.json"),
                     log=lambda m: print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                         m, flush=True))
    if args.once:
        _print_json(st)
        return 0 if st.get("ok") else 1
    return 0


def cmd_publish(args):
    from . import publish as pub
    if not args.queue:
        raise SystemExit("publish needs --queue (or $MASRECON_QUEUE)")
    store = _store(args)
    r = pub.publish(store, _queue(args), os.path.dirname(os.path.abspath(store.path)),
                    full=not args.infra_only)
    _print_json(r)
    store.close()
    return 0


def cmd_pipeline(args):
    store = _store(args)
    names = [x.strip() for x in (args.programs or "").split(",") if x.strip()]
    platforms = [x.strip() for x in (args.platforms or "").split(",") if x.strip()]
    if args.next:
        rows = pipeline.select_due(
            store, limit=args.limit, hours=args.hours,
            bounty_only=args.bounty_only, platforms=platforms,
        )
    else:
        rows = pipeline.select(
            store, names=names, status=args.status, bounty_only=args.bounty_only,
            new_days=args.new_days, limit=args.limit, platforms=platforms,
        )
    if not rows:
        print(json.dumps({"selected": 0, "hint": "no programs matched"},
                         indent=1))
        store.close()
        return 1
    print(json.dumps({"selected": [{"id": p["id"], "name": p.get("name"),
                                    "status": p.get("status")} for p in rows]},
                     indent=1), file=sys.stderr)
    for p in rows:
        sc = pipeline.scope_for(store, p["id"])
        if not args.no_recon:
            try:
                pipeline.recon_program(
                    store, p["id"], sc, max_roots=args.max_roots,
                    max_probe=args.max_probe, timeout=args.timeout,
                    progress=lambda pid, c: print(
                        f"  recon {pid}: {json.dumps(c)}", file=sys.stderr),
                )
            except Exception as exc:
                print(f"  recon {p['id']} ERROR: {exc}", file=sys.stderr)
    stats = pipeline.build(
        store, rows, out_root=args.out,
        progress=lambda pid, c: print(
            f"  surface {pid}: {json.dumps(c)}", file=sys.stderr),
    )
    if args.validate:
        pipeline.validate(
            stats, max_per_program=args.max_pocs,
            progress=lambda pid, c: print(
                f"  validate {pid}: {json.dumps(c)}", file=sys.stderr),
        )
    summary = []
    for pid, st in stats.items():
        item = {"id": pid, "slug": st["slug"], "hosts": len(st["hosts"]),
                "urls": st["urls"], "leads": len(st["leads"]),
                "pocs": st.get("pocs", 0), "dir": st["dir"]}
        summary.append(item)
        recon_done = bool(store.get_meta(f"pipeline:{pid}:recon"))
        if not pipeline.record_run(
            store, pid, item,
            status="done" if (recon_done or not args.no_recon) else "surface",
        ):
            print(f"  record {pid}: locked, will retry next run",
                  file=sys.stderr)
    _print_json({"programs": summary})
    store.close()
    return 0


def cmd_params_build(args):
    store = _store(args)
    with store.run("params") as counts:
        n = store.rebuild_params()
        total = store.q("SELECT count(*) FROM params").fetchone()[0]
        counts.update({"pairs_added": n, "params": total})
    _print_json({"pairs_added": n, "params": total})
    store.close()
    return 0


def cmd_compact(args):
    from .migrate import compact
    src = os.path.abspath(args.db)
    dst = os.path.abspath(args.out or (src + ".compact"))
    print(json.dumps(compact(src, dst, force=args.force), indent=1,
                     sort_keys=True, default=str))
    return 0


def _budget_args(p, only_common=True):
    p.add_argument("--enum", type=int, default=2, help="wildcards per cycle")
    p.add_argument("--dns", type=int, default=2000, help="hosts per cycle")
    p.add_argument("--probe", type=int, default=1000, help="hosts per cycle")
    p.add_argument("--urls", type=int, default=10, help="hosts to crawl per cycle")
    p.add_argument("--passive", type=int, default=2, help="roots per cycle")


def build_parser():
    p = argparse.ArgumentParser(
        prog="massrecon",
        description="Unified recon store + continuous recon pipeline",
    )
    p.add_argument("--db", default=os.environ.get("MASRECON_DB") or DB_PATH,
                   help="SQLite database path (default: %(default)s)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="create the database")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("status", help="show store counts and recent runs")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_status)

    s = sub.add_parser("ingest", help="import all available recon data")
    s.add_argument("--no-bbpipe", action="store_true")
    s.add_argument("--no-targets", action="store_true")
    s.add_argument("--no-btd", action="store_true")
    s.add_argument("--no-artifacts", action="store_true")
    s.add_argument("--fast", action="store_true", help="skip artifact walk")
    s.add_argument("--roots", nargs="*", help="artifact roots to walk")
    s.add_argument("--max-file-mb", type=int, default=1024)
    s.add_argument("--no-export", action="store_true")
    s.add_argument("--export-dir", default=None)
    s.set_defaults(func=cmd_ingest)

    s = sub.add_parser("export", help="write recon/ flat files + inventory")
    s.add_argument("--dir", default=None)
    s.set_defaults(func=cmd_export)

    s = sub.add_parser("scope", help="recompute in-scope flags")
    s.set_defaults(func=cmd_scope)

    s = sub.add_parser("scope-sync", help="import fresh bbwatch state scope")
    scopedir = os.path.join(os.path.dirname(DB_PATH), "state", "bbwatch")
    s.add_argument("--catalog", default=os.path.join(scopedir, "catalog.json"))
    s.add_argument("--targets", default=os.path.join(scopedir, "targets.tsv"))
    s.add_argument("--wildcards", default=os.path.join(scopedir, "wildcards.tsv"))
    s.add_argument("--scope-dir", default=scopedir,
                   help="dir with bbwatch scope-*.json (out-of-scope rows)")
    s.add_argument("--diff", action="store_true", help="print the delta")
    s.add_argument("--no-publish", action="store_true",
                   help="do not push the delta to the queue (default: --queue "
                        "URL if given, else state/queue.db)")
    s.add_argument("--no-enqueue", action="store_true",
                   help="update queue scope rows but enqueue nothing")
    s.add_argument("--no-removals", action="store_true",
                   help="never mark assets out of scope in this run")
    s.add_argument("--push-full", action="store_true",
                   help="bootstrap: publish every scope row (no enqueue)")
    _queue_args(s)
    s.set_defaults(func=cmd_scope_sync)

    s = sub.add_parser("scope-push", help="load DB scope rows into the queue (bootstrap)")
    _queue_args(s)
    s.add_argument("--programs", default="", help="comma-separated ids (default all)")
    s.add_argument("--all-sources", action="store_true",
                   help="use every scope source, not only bbwatch (local queues)")
    s.add_argument("--bounty-only", action="store_true",
                   help="only open programs that pay bounties")
    s.add_argument("--dry-run", action="store_true", help="count rows, push nothing")
    s.set_defaults(func=cmd_scope_push)

    s = sub.add_parser("serve", help="reference queue API (stdlib http.server)")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8787)
    s.add_argument("--token", default=None,
                   help="bearer token (default $MASRECON_QUEUE_TOKEN)")
    s.add_argument("--local-db", default=None, help="queue DB (default state/queue.db)")
    s.add_argument("--quiet", action="store_true")
    s.set_defaults(func=cmd_serve)

    s = sub.add_parser("worker", help="claim and execute queue units")
    _queue_args(s, "run against a local SQLite queue file (offline)")
    s.add_argument("--kinds", required=True, help="comma-separated unit kinds")
    s.add_argument("--max-units", type=int, default=60, help="0 = unlimited")
    s.add_argument("--deadline", type=int, default=0, help="seconds; stop claiming after")
    s.add_argument("--concurrency", type=int, default=4)
    s.add_argument("--rate", type=int, default=150,
                   help="global req/s (laptop 150, GHA 100)")
    s.add_argument("--worker-id", default=None, help="default: hostname")
    s.add_argument("--boot-id", default=None,
                   help="this boot's id (default: fresh UUID, not persisted)")
    s.add_argument("--idle-exit", type=int, default=0,
                   help="exit after N s without work (0 = poll to deadline)")
    s.add_argument("--scope-dir", default=None,
                   help="also require bbwatch scope-*.json in this dir to allow")
    s.add_argument("--db-scope", action="store_true",
                   help="also require the local DB scope to allow")
    s.add_argument("--artifact-dir", default=None)
    s.add_argument("--keep-artifacts", action="store_true")
    s.add_argument("--summary", default=None, help="write stats JSON here")
    s.set_defaults(func=cmd_worker)

    s = sub.add_parser("worker-ctl", help="register/offline/heartbeat a worker boot")
    s.add_argument("action", choices=["register", "offline", "heartbeat"])
    _queue_args(s)
    s.add_argument("--worker-id", required=True)
    s.add_argument("--boot-id", required=True)
    s.add_argument("--kinds", default="")
    s.set_defaults(func=cmd_worker_ctl)

    s = sub.add_parser("enqueue", help="feed due local backlog into the queue")
    _queue_args(s)
    s.add_argument("--kinds", default="dns,probe")
    s.add_argument("--max-units", type=int, default=10, help="per kind")
    s.add_argument("--size", type=int, default=None, help="targets per unit")
    s.add_argument("--redispatch-hours", type=int, default=24)
    s.add_argument("--export", action="store_true", help="also enqueue today's export")
    s.add_argument("--dry-run", action="store_true")
    s.add_argument("--all-sources", action="store_true",
                   help="use every scope source, not only bbwatch (local queues)")
    s.add_argument("--bounty-only", action="store_true",
                   help="only open programs that pay bounties")
    s.set_defaults(func=cmd_enqueue)

    s = sub.add_parser("merge", help="import worker artifacts exactly once")
    _queue_args(s)
    s.add_argument("--dir", default=None, help="directory of *.ndjson.gz")
    s.add_argument("--dry-run", action="store_true")
    s.add_argument("--limit", type=int, default=0)
    s.add_argument("--verbose", action="store_true")
    s.set_defaults(func=cmd_merge)

    s = sub.add_parser("coordinate", help="laptop loop: enqueue backlog + merge")
    _queue_args(s)
    s.add_argument("--kinds", default="enum,dns,probe,crawl,passive,check,lead,validate")
    s.add_argument("--local-kinds", default="lead",
                   help="kinds run in-process here instead of enqueued")
    s.add_argument("--max-units", type=int, default=0,
                   help="fixed units per kind per cycle (0 = size to demand)")
    s.add_argument("--bounty-only", action="store_true",
                   help="feed only bounty programs (match scope-push --bounty-only)")
    s.add_argument("--no-feed", action="store_true",
                   help="merge/publish only (the feed runs in its own process)")
    s.add_argument("--no-merge", action="store_true",
                   help="feed only: top the queue up every --interval, never "
                        "blocked behind a long merge")
    s.add_argument("--no-publish", action="store_true",
                   help="do not publish dashboard data (recon/ in the queue)")
    s.add_argument("--publish-every", type=int, default=3600,
                   help="seconds between full recon summaries (infra every cycle)")
    s.add_argument("--interval", type=int, default=900,
                   help="seconds; matches the Worker's 15-min stats snapshot")
    s.add_argument("--deadline", type=int, default=0)
    s.add_argument("--once", action="store_true")
    s.set_defaults(func=cmd_coordinate)

    s = sub.add_parser("publish", help="upload recon dashboard data to the queue")
    _queue_args(s)
    s.add_argument("--infra-only", action="store_true")
    s.set_defaults(func=cmd_publish)

    s = sub.add_parser("replica", help="keep atom's copy of the kratos queue "
                       "(state/queue-replica.db)")
    s.add_argument("--primary", default=None, help="kratos URL (default $MASRECON_PRIMARY)")
    s.add_argument("--interval", type=int, default=30)
    s.add_argument("--once", action="store_true")
    s.set_defaults(func=cmd_replica)

    s = sub.add_parser("flows", help="JS call-site flows from a saved JS corpus into "
                       "its own SQLite (read-only pass, no network)")
    s.add_argument("--corpus", default="jscorpus")
    s.add_argument("--index", default=None,
                   help="TSV name<TAB>url[<TAB>host] mapping corpus files to hosts")
    s.add_argument("--out", default="recon/flows.db")
    s.set_defaults(func=cmd_flows)

    s = sub.add_parser("workspaces", help="attribute ~/BB workspace recon to programs "
                       "(state/workspaces.json, merged into the dashboard)")
    s.add_argument("-v", "--verbose", action="store_true")
    s.add_argument("--import-hosts", metavar="FILE", default=None,
                   help="add the in-scope hosts of another machine's workspaces.json")
    s.set_defaults(func=cmd_workspaces)

    s = sub.add_parser("pipeline", help="program-scoped recon -> surface -> leads -> POCs")
    s.add_argument("--programs", default="", help="comma-separated ids/names")
    s.add_argument("--platforms", default="", help="comma-separated platforms")
    s.add_argument("--status", default="open")
    s.add_argument("--bounty-only", action="store_true")
    s.add_argument("--new-days", type=int, default=0)
    s.add_argument("--limit", type=int, default=20)
    s.add_argument("--next", action="store_true",
                   help="process due programs instead of named ones")
    s.add_argument("--hours", type=int, default=24,
                   help="re-run programs older than N hours (with --next)")
    s.add_argument("--max-roots", type=int, default=30)
    s.add_argument("--max-probe", type=int, default=1000)
    s.add_argument("--timeout", type=int, default=600)
    s.add_argument("--no-recon", action="store_true")
    s.add_argument("--validate", action="store_true")
    s.add_argument("--max-pocs", type=int, default=20)
    s.add_argument("--out", default=None)
    s.set_defaults(func=cmd_pipeline)

    s = sub.add_parser("params-build", help="backfill compact params table from URLs")
    s.set_defaults(func=cmd_params_build)

    s = sub.add_parser("compact", help="rebuild the DB in the compact v2 schema")
    s.add_argument("--out", default=None)
    s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_compact)

    s = sub.add_parser("targets", help="print scan-ready in-scope targets")
    s.add_argument("--live", action="store_true")
    s.add_argument("--limit", type=int, default=None)
    s.add_argument("--format", choices=["host", "tsv"], default="host")
    s.set_defaults(func=cmd_targets)

    s = sub.add_parser("enum", help="subfinder over due in-scope wildcards")
    s.add_argument("--limit", type=int, default=5)
    s.add_argument("--days", type=int, default=7)
    s.set_defaults(func=lambda a: cmd_stage(a, "enum"))

    s = sub.add_parser("dns", help="dnsx resolve due subdomains")
    s.add_argument("--limit", type=int, default=5000)
    s.add_argument("--days", type=int, default=3)
    s.set_defaults(func=lambda a: cmd_stage(a, "dns"))

    s = sub.add_parser("probe", help="httpx probe due hosts")
    s.add_argument("--limit", type=int, default=3000)
    s.add_argument("--days", type=int, default=7)
    s.add_argument("--threads", type=int, default=100)
    s.add_argument("--rate", type=int, default=150)
    s.set_defaults(func=lambda a: cmd_stage(a, "probe"))

    s = sub.add_parser("urls", help="katana crawl due live hosts")
    s.add_argument("--limit", type=int, default=50)
    s.add_argument("--days", type=int, default=7)
    s.add_argument("--depth", type=int, default=3)
    s.add_argument("--rate", type=int, default=50)
    s.add_argument("--concurrency", type=int, default=10)
    s.set_defaults(func=lambda a: cmd_stage(a, "urls"))

    s = sub.add_parser("passive", help="gau passive URLs for due roots")
    s.add_argument("--limit", type=int, default=5)
    s.add_argument("--days", type=int, default=7)
    s.set_defaults(func=lambda a: cmd_stage(a, "passive"))

    s = sub.add_parser("cycle", help="run one bounded recon cycle")
    _budget_args(s)
    s.add_argument("--no-artifacts", action="store_true")
    s.add_argument("--artifact-hours", type=int, default=12)
    s.add_argument("--btd-hours", type=int, default=6)
    s.add_argument("--bbpipe-hours", type=int, default=12)
    s.add_argument("--export-hours", type=int, default=24)
    s.set_defaults(func=cmd_cycle)

    s = sub.add_parser("loop", help="run bounded cycles forever")
    s.add_argument("--interval", type=int, default=900)
    _budget_args(s)
    s.add_argument("--no-artifacts", action="store_true")
    s.add_argument("--artifact-hours", type=int, default=12)
    s.add_argument("--btd-hours", type=int, default=6)
    s.add_argument("--bbpipe-hours", type=int, default=12)
    s.add_argument("--export-hours", type=int, default=24)
    s.add_argument("--once", action="store_true")
    s.add_argument("--deadline", type=int, default=0,
                   help="hard stop after N seconds (CI windows)")
    s.add_argument("--max-cycles", type=int, default=0,
                   help="stop after N cycles (0 = unlimited)")
    s.add_argument("--scale", type=float, default=1.0,
                   help="multiply all per-cycle budgets (worker drain mode)")
    s.add_argument("--ingest-only", action="store_true",
                   help="imports/scope refresh only; no enum/dns/probe/urls/passive "
                        "(distributed mode: the queue's workers scan)")
    s.set_defaults(func=cmd_loop)

    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.db:
        args.db = os.path.abspath(os.path.expanduser(args.db))
    return args.func(args)
