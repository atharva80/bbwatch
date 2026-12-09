#!/usr/bin/env python3
"""Offline tests for the watcher's diff logic — no network, a fake clock.

    python3 tests/test_watch.py

Each case is a false positive (or a regression) seen in production: status flapping, pagination
gaps, renames, fixture programs, target flaps, VDP noise, the IssueHunt shrink wedge.
"""
import json, os, sys, tempfile
os.environ["STATE_DIR"] = tempfile.mkdtemp(prefix="bbwatch-test-"); os.environ["DRY_RUN"] = "1"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import watch as w
CLOCK = [1_800_000_000.0]
w.time.time = lambda: CLOCK[0]
def tick(sec): CLOCK[0] += sec

class Fake(w.Source):
    name, label = "fake", "Fake"
    def __init__(self): super().__init__(); self.data = {}
    def listing(self, prev, book): return {k: dict(v, assets=dict(v["assets"])) for k, v in self.data.items()}

def P(name, idents, state="open", bounty=True):
    a = {}
    for i in idents: w.add_asset(a, i, "url", True, None)
    return w.program(name, f"https://x/{name}", state, bounty, "$1,000" if bounty else None, assets=a)

fails = []
def check(c, m): print(("PASS " if c else "FAIL ") + m); c or fails.append(m)
def fresh(n=12):
    src = Fake(); st = {"sources": {"fake": {"programs": {}, "book": {}}}}
    src.data = {f"p{i}": P(f"p{i}", [f"p{i}.example.com".replace("example", "ex4mple")]) for i in range(n)}
    run(src, st); return src, st
def run(src, st, sec=60):
    tick(sec); slot = st["sources"]["fake"]
    return w.process(src, src.poll(slot["programs"], slot["book"]), None, 0.1, st, {})
kinds = lambda evs: [(e["kind"], e["prio"]) for e in evs]

# 1 status flap that reverts within the hold: silent both ways
src, st = fresh()
src.data["p1"] = dict(src.data["p1"], state="paused"); e1 = run(src, st)
src.data["p1"] = dict(src.data["p1"], state="open"); e2 = run(src, st, 3600 * 4)
check(e1 == [] and e2 == [], f"pause reverted within 12h is silent ({kinds(e1)}, {kinds(e2)})")

# 2 a pause that holds is announced once, the reopen right away
src.data["p1"] = dict(src.data["p1"], state="paused"); e1 = run(src, st)
e2 = run(src, st, w.STATE_HOLD + 60)
e3 = run(src, st)
src.data["p1"] = dict(src.data["p1"], state="open"); e4 = run(src, st)
check(e1 == [] and kinds(e2) == [("STATE", 2)] and e3 == [] and kinds(e4) == [("OPEN", 4)],
      f"held pause announced once, reopen immediate ({kinds(e1)}, {kinds(e2)}, {kinds(e3)}, {kinds(e4)})")

# 3 pagination flap: missing for 3 quick polls is not gone, and coming back is not new
gone = src.data.pop("p2"); evs = [run(src, st) for _ in range(3)]
src.data["p2"] = gone; back = run(src, st)
check(all(e == [] for e in evs) and back == [], f"3-minute disappearance is silent ({[kinds(e) for e in evs]}, {kinds(back)})")

# 4 a real delisting is announced (dashboard only), and the return is not "new"
first = st["sources"]["fake"]["programs"]["p3"]["first_seen"] if "first_seen" in st["sources"]["fake"]["programs"]["p3"] else None
gone = src.data.pop("p3"); evs = [run(src, st, 20 * 60) for _ in range(4)]
check([kinds(e) for e in evs] == [[], [], [], [("GONE", 2)]],
      f"delisting needs 3 polls AND 45 min, then one GONE prio 2 ({[kinds(e) for e in evs]})")
src.data["p3"] = gone; back = run(src, st, 86400)
check(not any(k == "NEW" for k, _ in kinds(back)), f"relisted program is not NEW ({kinds(back)})")
check(st["sources"]["fake"]["programs"]["p3"].get("first_seen") == first, "relisted program keeps its first-seen date")

# 5 rename: old key vanishes, new key with the same targets appears
old = src.data.pop("p4")
src.data["p4-renamed"] = P("p4 (ex-p4)", list(k.partition("|")[2] for k in old["assets"]))
e = run(src, st)
check([k for k, _ in kinds(e)] == ["META"] and "renamed from p4" in e[0]["title"], f"rename -> one META 'renamed' ({[x['title'] for x in e]})")
check("p4" not in st["sources"]["fake"]["programs"], "old key dropped silently after a rename")

# 6 fixture programs never enter the state
src.data["lab"] = P("Org B Victim Lab", ["pb.lab", "https://r2-p1.invalid", "localhost"])
e = run(src, st)
check(e == [] and "lab" not in st["sources"]["fake"]["programs"], f"placeholder-scope program dropped ({kinds(e)})")
check(not w.placeholder_scope(P("real", ["api.example-corp.com", "app.lab.io"])["assets"]), "real hosts are not placeholders")

# 7 target dropped and re-added within 6h: no new-scope push
src.data["p5"] = P("p5", ["p5.ex4mple.com", "api.p5.io"]); e0 = run(src, st)
src.data["p5"] = P("p5", ["p5.ex4mple.com"]); e1 = run(src, st)
src.data["p5"] = P("p5", ["p5.ex4mple.com", "api.p5.io"]); e2 = run(src, st, 3600)
check(kinds(e0) == [("SCOPE", 4)] and kinds(e1) == [("SCOPE-", 2)] and e2 == [],
      f"target flap: real add pushes, re-add within 6h is silent ({kinds(e0)}, {kinds(e1)}, {kinds(e2)})")

# 8 VDPs stay off the phone
src.data["vdp"] = P("vdp", ["vdp.io"], bounty=False); e1 = run(src, st)
src.data["vdp"] = P("vdp", ["vdp.io", "new.vdp.io"], bounty=False); e2 = run(src, st)
check(kinds(e1) == [("NEW", 2)] and kinds(e2) == [("SCOPE", 2)] and w.MIN_PRIORITY == 3,
      f"VDP new/scope are priority 2, below the push threshold 3 ({kinds(e1)}, {kinds(e2)})")

# 9 a brand-new paying program still pushes instantly
src.data["hot"] = P("hot", ["hot.io"]); e = run(src, st)
check(kinds(e) == [("NEW", 5)], f"new paying program pushes at once ({kinds(e)})")

# 10 regressions from earlier rounds
src, st = fresh()
p0 = st["sources"]["fake"]["programs"]["p0"]
p0["max"] = None  # as H1 records were before reward ranges existed
src.data["p0"] = P("p0", [k.partition("|")[2] for k in p0["assets"]])
src.data["p0"].update(listed="2026-10-01T00:00:00Z", min="$50", meta={"rep": 0}, max="$2,000")
check(run(src, st) == [], "presentation-only fields and max None->value are silent")
check(st["sources"]["fake"]["programs"]["p0"].get("listed"), "listed stored")
src.data["p0"] = P("p0", [k.partition("|")[2] for k in p0["assets"]]); run(src, st)
check(st["sources"]["fake"]["programs"]["p0"].get("listed") == "2026-10-01T00:00:00Z", "listed carried across polls")
src.data["n1"] = P("n1", ["a.n1.io", "b.n1.io"]); run(src, st); w.record_targets()
n1 = lambda: [r for r in json.load(open(w.TARGETS_FILE))["entries"] if r["key"] == "n1"]
check(sorted((r["asset"], r["why"]) for r in n1()) == [("a.n1.io", "new"), ("b.n1.io", "new")], "new program's targets logged")
src.data["n1"] = P("n1", ["a.n1.io", "b.n1.io", "c.n1.io"]); run(src, st); w.record_targets()
check(n1()[0]["asset"] == "c.n1.io" and n1()[0]["why"] == "added", "scope addition logged newest-first")
run(src, st); w.record_targets()
check(len(n1()) == 3, "no duplicate target rows on replay")
keep = dict(list(src.data.items())[:4]); src.data = keep
try:
    run(src, st); check(False, "short listing should raise")
except RuntimeError as e:
    check("partial listing" in str(e), "short listing rejected at first")
st["sources"]["fake"]["book"]["short_since"] = CLOCK[0] - w.SHORT_ACCEPT - 1
e = run(src, st)
check(len(e) == 1 and "shrank" in e[0]["title"] and len(st["sources"]["fake"]["programs"]) == 4,
      f"sustained shrink accepted with one notice, vanished programs dropped ({[x['title'] for x in e]})")
check(run(src, st) == [], "quiet after the rebase")

# 11 H1 partial GraphQL responses: null nodes and null scopes must not crash, and the
# missing programs stay in the state instead of looking like removals.
h1 = w.HackerOne()
h1.session = lambda: None
teams = {
    "total_count": 3,
    "pageInfo": {"hasNextPage": False, "endCursor": None},
    "nodes": [
        {"handle": "valid", "name": "Valid", "offers_bounties": True, "submission_state": "open",
         "bounty_table": {"bounty_table_rows": {"nodes": [
             None, {"id": "row-1", "critical": 1000, "high": 500, "medium": 100, "low": 50}]}},
         "structured_scopes": {"total_count": 1, "pageInfo": {"hasNextPage": False}, "nodes": [
             {"asset_identifier": "valid.example.com", "asset_type": "url",
              "eligible_for_submission": True, "eligible_for_bounty": True,
              "max_severity": "high", "created_at": None, "updated_at": None}]}},
        None,
        {"handle": "timedout", "name": "Timedout", "offers_bounties": False, "submission_state": "open",
         "structured_scopes": {"total_count": 5, "pageInfo": {"hasNextPage": False}, "nodes": None}},
    ],
}
h1.pages = lambda offsets: {0: teams} if list(offsets) else {}
h1.fetch_tiers = lambda *a, **k: None
h1.all_scopes = lambda n: None
prev = {"missing": {"name": "Missing", "url": "", "state": "open", "assets": {}}}
out = h1.listing(prev, {"total": 3, "big_rot": 0, "tier_rot": 0})
check(len(out) == 3 and "missing" in out and out["timedout"]["assets"] is None,
      f"H1 partial data preserves missing programs and leaves timed-out scope unknown ({len(out)})")

# 12 one failed H1 page must not discard the other pages
h1 = w.HackerOne()
h1.session = lambda: None
h1.limiter.wait = lambda: None
page0 = {"total_count": 200, "pageInfo": {"hasNextPage": True, "endCursor": w._b64(100)}, "nodes": []}
def fragile_gql(query, variables):
    if variables.get("after"):
        raise RuntimeError("page timeout")
    return {"teams": page0}
h1.gql = fragile_gql
pages = h1.pages([0, 100])
check(pages[0] == page0 and pages[100] is None,
      f"H1 page failure is isolated to that page ({pages[0] is not None}, {pages[100]})")

# 13 a partially-populated team node must not raise on missing optional fields
h1 = w.HackerOne()
h1.session = lambda: None
h1.pages = lambda offsets: {0: {"total_count": 1, "pageInfo": {"hasNextPage": False},
                                "nodes": [{"handle": "bare", "structured_scopes": None}]}} if list(offsets) else {}
h1.take_force = lambda: set()
h1.fetch_tiers = lambda *a, **k: None
out = h1.listing({}, {"total": 1, "big_rot": 0, "tier_rot": 0})
check(len(out) == 1 and out["bare"]["assets"] is None and out["bare"]["bounty"] is False,
      f"H1 partial team fields degrade to defaults ({len(out)})")
# 15 scope-added headlines say when new scope pays nothing; losing bounty eligibility is reported
from datetime import datetime as _dt, timezone as _tz
def iso_ago(sec): return _dt.fromtimestamp(w.time.time() - sec, _tz.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
def A(*specs):  # (ident, in_scope, bounty)
    a = {}
    for i, ins, b in specs: w.add_asset(a, i, "wildcard", ins, b, "critical")
    return a
fk = Fake()
vdp_o = w.program("Regions", "https://x/r", "open", False, assets=A(("a.com", True, False)))
vdp_n = w.program("Regions", "https://x/r", "open", False, assets=A(("a.com", True, False), ("*.b.com", True, False),
                  ("*.c.com", True, False)), added={"wildcard|*.b.com": iso_ago(7 * 86400), "wildcard|*.c.com": iso_ago(8 * 86400)})
e = w.diff_program(fk, "r", vdp_o, vdp_n)
check(e["what"].startswith("2 new targets · no bounty (VDP)") and e["prio"] == 2, f"VDP scope add says no bounty ({e['what']}, {e['prio']})")
check("(added " in e["what"] and "added " in e["body"], f"targets the platform created days ago are marked as found late ({e['what']})")
bo = w.program("Pay", "https://x/p", "open", True, "$5,000", assets=A(("a.com", True, True)))
bn = w.program("Pay", "https://x/p", "open", True, "$5,000", assets=A(("a.com", True, True), ("*.p.com", True, True), ("*.q.com", True, False)))
e = w.diff_program(fk, "p", bo, bn)
check(e["what"] == "2 new targets · 1 bounty-eligible" and e["prio"] == 4, f"mixed scope add counts the paid ones ({e['what']}, {e['prio']})")
bn2 = w.program("Pay", "https://x/p", "open", True, "$5,000", assets=A(("a.com", True, True), ("*.q.com", True, False)))
e = w.diff_program(fk, "p", bo, bn2)
check(e["what"] == "1 new target · none bounty-eligible" and e["prio"] == 2, f"unpaid scope in a bounty program is quiet ({e['what']}, {e['prio']})")
bu = w.program("Pay", "https://x/p", "open", True, "$5,000", assets=A(("a.com", True, False)))
e = w.diff_program(fk, "p", bo, bu)
check(e and e["kind"] == "SCOPE-" and e["what"] == "1 target no longer bounty-eligible" and "💸" in e["body"],
      f"a target losing bounty eligibility is reported ({e and e['what']})")
check(w.diff_program(fk, "p", bo, dict(bu, bounty=False)) ["kind"] == "BOUNTY", "a whole program dropping bounties stays a BOUNTY change")
e = w.diff_program(fk, "p", bo, w.program("Pay", "https://x/p", "open", True, "$5,000",
                   assets=A(("a.com", True, True), ("*.n.com", True, True)), added={"wildcard|*.n.com": iso_ago(3600)}))
check(e["what"] == "1 new target" and "(added" not in e["what"], f"fresh paid scope reads as before ({e['what']})")

# 16 the first good poll after an outage marks its changes as catch-up
src, st = fresh(3)
book = st["sources"]["fake"]["book"]
book["fails"], book["ok_at"] = 50, int(w.time.time()) - 5 * 86400
src.data["p1"] = dict(src.data["p1"], assets=dict(src.data["p1"]["assets"]))
w.add_asset(src.data["p1"]["assets"], "new.p1.com", "url", True, None)
evs = run(src, st)
sc = [e for e in evs if e["kind"] == "SCOPE"]
check(sc and sc[0]["what"].endswith("· catch-up") and sc[0]["body"].startswith("⏪") and sc[0]["prio"] <= 3,
      f"changes after an outage are marked catch-up ({sc and sc[0]['what']})")
evs = run(src, st)
check(all("catch-up" not in (e.get("what") or "") for e in evs), "later polls are normal again")

# 17 only paying programs (>=1 bounty-eligible target) push; the change log keeps everything
vdp = w.program("JD", "https://x/jd", "open", False, assets=A(("*.jd.com", True, False)))
allno = w.program("Nope", "https://x/n", "open", True, "$1,000", assets=A(("*.n.com", True, False)))
payer = w.program("Pay", "https://x/p", "open", True, "$5,000", assets=A(("*.p.com", True, True), ("*.x.com", True, False)))
unknown = w.program("Unk", "https://x/u", "open", True, "$500")
check([w.pays(x) for x in (vdp, allno, payer, unknown)] == [False, False, True, True],
      "pays: VDP no, all-ineligible no, >=1 paid yes, unknown scope trusts the flag")
grow = lambda p, ident, b: dict(p, assets=dict(p["assets"], **A((ident, True, b))))
ev_vdp = w.diff_program(fk, "jd", vdp, grow(vdp, "*.jd2.com", False))
ev_pay = w.diff_program(fk, "p", payer, grow(payer, "*.p2.com", True))
ev_stop = w.diff_program(fk, "p", payer, dict(payer, bounty=False))
check(ev_vdp["pays"] is False and ev_pay["pays"] is True and ev_stop["pays"] is True,
      "events carry pays; a program that just stopped paying still pushes once")
check(w.new_event(fk, "jd", vdp)["pays"] is False and w.new_event(fk, "p", payer)["pays"] is True, "new programs too")
pushed = []
_pub, w.publish = w.publish, lambda m: pushed.append(m["title"])
for e in (ev_vdp, ev_pay):
    e["prio"] = max(e["prio"], w.MIN_PRIORITY)
n = w.deliver({}, [ev_vdp, ev_pay, w.health("⚠️ test health", "x", 3, "warning")])
w.publish = _pub
check(n == 2 and not any("JD" in t for t in pushed) and any("Pay" in t for t in pushed) and any("health" in t for t in pushed),
      f"VDP change is not pushed; paying change and health are ({pushed})")
logged = json.load(open(w.CHANGES_FILE))["entries"]
check(any(e["name"] == "JD" for e in logged) and "pays" not in logged[0], "change log keeps VDP entries, format unchanged")

# 14 backoff: x2 per failure up to x8; a source blocked for good drops to every 30 min
check([w.next_wait(60, f) for f in (0, 1, 2, 3, 59)] == [60, 120, 240, 480, 480], "backoff doubles to x8")
check(w.next_wait(60, 60) == w.SLOW_EVERY and w.next_wait(3600, 100) == 3600 * 8,
      "sustained failure polls at most every SLOW_EVERY (never faster than x8)")

print("\nALL PASS" if not fails else f"\n{len(fails)} FAILED")
sys.exit(1 if fails else 0)
