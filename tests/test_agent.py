#!/usr/bin/env python3
"""Offline tests for the agent tools: scope matching, rules text, the MCP server over stdio and the command line."""
import gzip, json, os, subprocess, sys, tempfile
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
tmp = tempfile.mkdtemp(prefix="bbwatch-a-")
os.environ.update(STATE_DIR=tmp, XDG_CACHE_HOME=tmp, BBWATCH_STATE_DIR=tmp, HOME=tmp)
os.environ.pop("MASRECON_QUEUE", None); os.environ.pop("MASRECON_VIEW_TOKEN", None)
sys.path.insert(0, ROOT)
import agent, brief

def prog(name, assets, state="open", bounty=True, **kw):
    return dict(name=name, url=f"https://hackerone.com/{name.lower()}", state=state, bounty=bounty, max="$5,000" if bounty else None, sig=None, assets=assets, **kw)
Y, N = [True, True, None], [False, False, None]
state = {"sources": {"h1": {"programs": {
    "acme": prog("Acme", {"wildcard|*.acme.com": Y, "url|https://pay.acme.io/app": Y, "url|status.acme.com": N, "wildcard|*.corp.acme.com": N,
                          "cidr|10.1.0.0/16": Y, "google_play_app_id|com.acme.app": Y, "source_code|https://github.com/acme/core": Y,
                          "smart_contract|https://etherscan.io/address/0x00F8B85b10239476A2170f7F0D6A5449B8ca4771": Y,
                          "other|Everything on acme.net except old.acme.net": Y, "other|Third-party services that Acme does not control": N}),
    "conf": prog("Conf", {"url|vip.conf.co.uk": Y, "wildcard|*.conf.co.uk": N}),
    "hub": prog("Hub", {"domain|github.com": Y}),
    "gone": prog("Gone", {"wildcard|*.gone.com": Y}, state="closed"),
    "big": prog("Big", {f"url|h{i}.big{i % 40}.com": Y for i in range(3000)})}}}}
for n, doc in (("changes", {"entries": []}), ("targets", {"entries": []}), ("status", {"updated": "2026-11-01T00:00:00Z"})):
    json.dump(doc, open(os.path.join(tmp, n + ".json"), "w"))
gzip.open(os.path.join(tmp, "state.json.gz"), "wt").write(json.dumps(state))
fails = []
def check(c, m): print(("PASS " if c else "FAIL ") + m); c or fails.append(m)

d = agent.load_data()
def verdict(t):
    r = agent.check_scope(d, [t])["results"][0]
    return r["verdict"], [p["program_id"] for p in r["programs"]]
for target, want in [("api.acme.com", "in_scope"), ("https://API.acme.com:8443/x?y=1", "in_scope"), ("acme.com", "not_listed"), ("notacme.com", "not_listed"),
                     ("acme.com.evil.net", "not_listed"), ("status.acme.com", "out_of_scope"), ("x.corp.acme.com", "out_of_scope"),
                     ("https://pay.acme.io/app/login", "in_scope"), ("https://pay.acme.io/apple", "not_listed"), ("pay.acme.io", "path_only"),
                     ("10.1.2.3", "in_scope"), ("10.2.0.1", "not_listed"), ("com.acme.app", "in_scope"),
                     ("https://play.google.com/store/apps/details?id=com.acme.app", "in_scope"), ("https://github.com/acme/core/issues", "in_scope"),
                     ("https://github.com/acme/core2", "not_listed"), ("0x00f8b85b10239476a2170f7f0d6a5449b8ca4771", "in_scope"),
                     ("old.acme.net", "not_listed"), ("vip.conf.co.uk", "conflicting"), ("other.conf.co.uk", "out_of_scope"), ("bbc.co.uk", "not_listed"),
                     ("a.gone.com", "program_closed"), ("github.com", "in_scope")]:
    got = verdict(target)
    check(got[0] == want, f"check {target} -> {want} (got {got[0]} {got[1]})")
check("Acme does not control" in agent.render("check_scope", agent.check_scope(d, ["api.acme.com"])), "written exclusions are shown next to an in-scope verdict")
check(agent.resolve(d, "ACME")[0] == agent.resolve(d, "https://hackerone.com/acme/")[0] == "h1:acme", "a program is found by name and by page URL")
check(agent.render("get_program", agent.call("get_program", {"id": "nope"})).startswith("No program"), "unknown program explains itself")
big = agent.render("get_program", agent.call("get_program", {"id": "big"}))
check(len(big) < 6000 and "3,000" in big and "get_scope h1:big" in big, f"a 3,000-target program stays small ({len(big)} chars)")

check(brief.md("<h2>Rules</h2><p>Use <code>X-Bug</code></p><ul><li>one</li><li><a href='https://a.b'>two</a></li></ul>") == "## Rules\n\nUse `X-Bug`\n\n- one\n- two (https://a.b)", "HTML policy becomes markdown")
doc = {"sections": [["Policy", "# Testing\nSend X-Acme-Hunter: yourname\nMissing X-Frame-Options is not a bug\nScanners are fine\nKeep it under 5 requests per second\nLLM-written reports are closed\nPlease don't hesitate to write\n# Scope\nText"]]}
hl = dict(brief.highlights(doc))
check(any("X-Acme-Hunter" in x for x in hl["Identify your traffic"]) and not any("X-Frame" in x for x in hl["Identify your traffic"]), "required header found, response headers ignored")
check("5 requests per second" in hl["Automation and rate limits"][0] and "AI use" in hl, "a stated rate limit comes first")
brief.FETCH["h1"] = lambda key, r: ({"safe_harbor": "full"}, [["Policy", "# Testing\n" + "a line\n" * 3000 + "# Rewards\nPaid monthly"]], {})
text = agent.render("get_program_rules", agent.call("get_program_rules", {"id": "acme"}))
check(len(text) < 11000 and "Not shown in full" in text and "Rewards" in text, "long rules are cut and say what is missing")
check("Paid monthly" in agent.render("get_program_rules", agent.call("get_program_rules", {"id": "acme", "section": "rewards"})), "one section can be read in full")
def boom(key, r): raise OSError("down")
brief.FETCH["h1"] = boom
check("cached copy" in agent.render("get_program_rules", agent.call("get_program_rules", {"id": "acme", "refresh": True})), "platform down: cached rules, and it says so")
check(agent.call("get_program_rules", {"id": "conf"})["error"] == "rules_unavailable", "platform down and nothing cached: an error, not empty rules")

rpc = lambda i, m, **p: json.dumps({"jsonrpc": "2.0", "id": i, "method": m, "params": p})
msgs = [rpc(1, "initialize", protocolVersion="2025-06-18"), json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}), rpc(2, "tools/list"),
        rpc(3, "tools/call", name="check_scope", arguments={"targets": ["api.acme.com"]}), rpc(4, "tools/call", name="get_program", arguments={"bad": 1}),
        rpc(5, "tools/call", name="nope", arguments={}), "not json"]
r = subprocess.run([sys.executable, os.path.join(ROOT, "mcp_server.py")], input="\n".join(msgs) + "\n", capture_output=True, text=True, timeout=40)
out = [json.loads(x) for x in r.stdout.splitlines()]
check([x["id"] for x in out] == [1, 2, 3, 4, 5, None], "stdio: one reply per request, none for a notification")
names = [t["name"] for t in out[1]["result"]["tools"]]
check("my_recon" not in names and len(names) == len(agent.ALL) - 1, "private recon tool is hidden when not configured")
check("IN SCOPE" in out[2]["result"]["content"][0]["text"] and out[3]["result"]["isError"] and out[4]["error"]["code"] == -32602, "stdio: answer, fixable argument error, unknown tool")

def cli(*a, stdin=None):
    return subprocess.run([sys.executable, os.path.join(ROOT, "bbwatch"), *a], input=stdin, capture_output=True, text=True, timeout=40)
r = cli("scope", "big"); check(r.returncode == 0 and len(r.stdout.splitlines()) == 3000, "cli scope prints every target, one per line")
r = cli("check", "-", stdin="api.acme.com\nstatus.acme.com\n"); check(r.returncode == 1 and "OUT OF SCOPE" in r.stdout, "cli check reads stdin; exit 1 unless all are in scope")
check(cli("check", "api.acme.com").returncode == 0 and cli("nope").returncode == 2 and cli("show").returncode == 2, "cli exit codes")
r = cli("search", "acme", "--bounty-only", "--json"); check(json.loads(r.stdout)["total"] == 1, "cli --json")
print("\nALL PASS" if not fails else f"\n{len(fails)} FAILED"); sys.exit(1 if fails else 0)
