#!/usr/bin/env python3
"""A program's own rules, straight from its platform's public API: what bbwatch's state does not carry.

The watcher keeps scope and rewards. Before testing, a hunter (or an agent) also needs the prose: policy,
exclusions, required headers, rate limits, test accounts, response times, safe harbor. get() fetches that on
demand from the same public endpoints the program pages use, normalises 15 platforms to one shape and keeps it
in the local cache (12 h), so nobody has to open or scrape a program page.

    get("h1:shopify", record) -> {"source", "fetched_at", "facts": {...}, "sections": [[title, markdown], ...],
                                  "asset_notes": {target: note}}
"""
import html
import json
import os
import re
import time
from html.parser import HTMLParser

import watch

CACHE = os.path.join(os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "bbwatch")
TTL = int(os.environ.get("BBWATCH_RULES_TTL", str(12 * 3600)))
q = watch.q


class Unavailable(Exception):
    """This program's rules cannot be fetched (unsupported platform or no answer)."""


# ---------- cache ----------

def cache_path(name):
    return os.path.join(CACHE, re.sub(r"[^A-Za-z0-9._-]+", "_", name))


def cache_read(name):
    try:
        with open(cache_path(name), encoding="utf-8") as f:
            return json.load(f), time.time() - os.path.getmtime(cache_path(name))
    except (OSError, ValueError):
        return None, None


def cache_write(name, doc):
    try:
        os.makedirs(CACHE, exist_ok=True)
        tmp = f"{cache_path(name)}.{os.getpid()}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(doc, f, ensure_ascii=False)
        os.replace(tmp, cache_path(name))
    except OSError:
        pass  # a read-only home only costs speed


def shared_json(url, name, ttl=3600):
    """A platform's whole listing, for the platforms that publish rules only there."""
    doc, age = cache_read(name)
    if doc is None or age > ttl:
        try:
            doc = watch.get_json(url, timeout=60, tries=2)
            cache_write(name, doc)
        except Exception:
            if doc is None:
                raise
    return doc


# ---------- text ----------

class _Md(HTMLParser):
    """Enough HTML -> markdown for policy text: headings, lists, links, code, paragraphs."""
    BLOCK = {"p", "div", "ul", "ol", "table", "tr", "blockquote", "section"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out, self.href = [], None

    def handle_starttag(self, tag, attrs):
        if tag in ("h1", "h2", "h3", "h4", "h5", "h6"):
            self.out.append("\n\n" + "#" * int(tag[1]) + " ")
        elif tag == "li":
            self.out.append("\n- ")
        elif tag == "br":
            self.out.append("\n")
        elif tag in ("td", "th"):
            self.out.append(" | ")
        elif tag == "code":
            self.out.append("`")
        elif tag == "a":
            self.href = dict(attrs).get("href")
        elif tag in self.BLOCK:
            self.out.append("\n\n" if tag != "tr" else "\n")

    def handle_endtag(self, tag):
        if tag == "code":
            self.out.append("`")
        elif tag == "a" and self.href:
            if self.href.startswith("http") and self.href not in "".join(self.out[-2:]):
                self.out.append(f" ({self.href})")
            self.href = None
        elif tag in ("h1", "h2", "h3", "h4", "h5", "h6"):
            self.out.append("\n")

    def handle_data(self, data):
        self.out.append(re.sub(r"\s+", " ", data))


def md(text):
    text = str(text or "")
    if re.search(r"</?(p|div|ul|li|h\d|br|strong|a)\b", text):
        p = _Md()
        p.feed(text)
        text = "".join(p.out)
    else:
        text = html.unescape(text)
    text = re.sub(r"[ \t]+\n", "\n", text.replace("\r\n", "\n"))
    return re.sub(r"\n{3,}", "\n\n", text).strip()


def bullets(items):
    return "\n".join("- " + re.sub(r"\s*\n\s*", " ", md(x)) for x in items or [] if str(x or "").strip())


def _days(seconds):
    return f"{seconds / 86400:.1f} days" if seconds else None


def _newest(rows):
    return max(rows or [], key=lambda c: c.get("createdAt") or 0, default=None) or {}


# ---------- one fetcher per platform: (key, record) -> facts, sections, asset notes ----------

_h1 = None


def h1_gql(query, variables):
    global _h1
    if _h1 is None:
        _h1 = watch.HackerOne()
    _h1.session()
    return _h1.gql(query, variables)


H1_BRIEF = """query($h: String!) { team(handle: $h) {
  policy scope_description website last_updated_at last_report_resolved_at resolved_report_count
  response_efficiency_percentage reports_received_last_90_days participants_count
  first_response_time triage_time bounty_time resolution_time
  formatted_total_bounties_paid_amount formatted_bounties_paid_last_90_days
  average_bounty_lower_amount average_bounty_upper_amount top_bounty_lower_amount top_bounty_upper_amount
  offers_swag allows_bounty_splitting only_id_verified_hackers only_cleared_hackers currency
  declarative_policy { introduction disclosure_declaration has_open_scope pays_within_one_month
    protected_by_gold_standard_safe_harbor protected_by_ai_safe_harbor
    scope_exclusions { category details } platform_standards_exclusions { platform_standard justification } }
  structured_scopes(first: 250, archived: false) { nodes { asset_identifier instruction } } } }"""


def _h1_brief(key, r):
    t = h1_gql(H1_BRIEF, {"h": key}).get("team") or {}
    if not t:
        raise Unavailable("HackerOne returned no such public program")
    dp = t.get("declarative_policy") or {}
    span = lambda a, b: f"${t[a]:,}–${t[b]:,}" if t.get(a) and t.get(b) else None
    hours = lambda k: f"{t[k] / 24:.1f} days" if t.get(k) else None
    money = lambda k: f"${t[k]:,}" if isinstance(t.get(k), (int, float)) else t.get(k)
    facts = {
        "first_response_avg": hours("first_response_time"), "triage_avg": hours("triage_time"),
        "bounty_avg": hours("bounty_time"), "resolution_avg": hours("resolution_time"),
        "response_efficiency_pct": t.get("response_efficiency_percentage"),
        "reports_resolved": t.get("resolved_report_count"), "reports_received_90d": t.get("reports_received_last_90_days"),
        "last_report_resolved_at": t.get("last_report_resolved_at"), "hackers_thanked": t.get("participants_count"),
        "bounties_paid_total": money("formatted_total_bounties_paid_amount"),
        "bounties_paid_90d": money("formatted_bounties_paid_last_90_days"),
        "average_bounty": span("average_bounty_lower_amount", "average_bounty_upper_amount"),
        "top_bounty": span("top_bounty_lower_amount", "top_bounty_upper_amount"),
        "safe_harbor": "gold standard" if dp.get("protected_by_gold_standard_safe_harbor") else None,
        "ai_safe_harbor": dp.get("protected_by_ai_safe_harbor") or None, "open_scope": dp.get("has_open_scope") or None,
        "pays_within_one_month": dp.get("pays_within_one_month") or None,
        "id_verification_required": t.get("only_id_verified_hackers") or None,
        "background_check_required": t.get("only_cleared_hackers") or None, "swag": t.get("offers_swag") or None,
        "policy_updated_at": t.get("last_updated_at")}
    excl = [" ".join(str(x.get(k)) for k in ("category", "details") if x.get(k)) for x in dp.get("scope_exclusions") or [] if x]
    std = [f"{x.get('platform_standard')}: {x.get('justification') or ''}" for x in dp.get("platform_standards_exclusions") or [] if x]
    notes = {s["asset_identifier"]: md(s["instruction"]) for s in ((t.get("structured_scopes") or {}).get("nodes") or [])
             if s and s.get("instruction")}
    return facts, [["Introduction", md(dp.get("introduction"))], ["Policy", md(t.get("policy"))],
                   ["Scope description", md(t.get("scope_description"))], ["Scope exclusions", bullets(excl)],
                   ["Deviations from platform standards", bullets(std)],
                   ["Disclosure", md(str(dp.get("disclosure_declaration") or "").replace("_", " "))]], notes


def _bugcrowd(key, r):
    base = "https://bugcrowd.com" + (r.get("ref") or f"/engagements/{key}")
    logs = watch.get_json(base + "/changelog.json", tries=2).get("changelogs") or []
    latest = next((c for c in logs if c.get("changelogState") == "Latest"), logs[0] if logs else None)
    if not latest:
        raise Unavailable("Bugcrowd publishes no brief for this program")
    top = watch.get_json(f"{base}/changelog/{latest['id']}.json", tries=2)
    d, b = top.get("data") or {}, (top.get("data") or {}).get("brief") or {}
    sh = b.get("safeHarborStatus") or {}
    facts = {"safe_harbor": sh.get("status"), "collaboration": b.get("collaborationEnabled"),
             "industry": top.get("industryName"), "participation": top.get("participation"),
             "known_issues_listed": top.get("knownIssuesEnabled") or None, "policy_updated_at": latest.get("publishedAt")}
    groups = [[f"Target group: {g.get('name')}" + ("" if g.get("inScope") else " (out of scope)"), md(g.get("descriptionHtml"))]
              for g in d.get("scope") or []]
    return facts, [["About", md(b.get("description"))], ["Targets and rules", md(b.get("targetsOverview"))],
                   ["Additional information", md(b.get("additionalInformation"))], *groups], {}


def _intigriti(key, r):
    ch, hd = r["ref"]
    d = watch.get_json(f"https://app.intigriti.com/api/core/public/programs/{q(ch)}/{q(hd)}", tries=2)
    text = lambda k: md(((_newest(d.get(k)).get("content") or {}).get("content")) or "")
    roe = (_newest(d.get("rulesOfEngagements")).get("content") or {}).get("content") or {}
    tr = roe.get("testingRequirements") or {}
    facts = {"safe_harbor": roe.get("safeHarbour"), "required_user_agent": tr.get("userAgent"),
             "required_request_header": tr.get("requestHeader"), "max_automated_requests": tr.get("automatedTooling"),
             "intigriti_me_email_required": tr.get("intigritiMe")}
    notes = {}
    for g in ((_newest(d.get("assetsCollection")).get("content") or {}).get("assetsAndGroups") or []):
        for a in (g["assets"] if "assets" in g else [g]):
            if a.get("description") and a.get("name"):
                notes[a["name"]] = md(a["description"])
    return facts, [["About", md(d.get("description"))], ["Rules of engagement", md(roe.get("description"))],
                   ["In scope", text("inScopes")], ["Out of scope", text("outOfScopes")],
                   ["Severity assessment", text("severityAssessments")], ["FAQ", text("faqs")]], notes


def _ywh(key, r):
    d = watch.get_json(f"https://api.yeswehack.com/programs/{q(key)}", tries=2)
    st = d.get("stats") or {}
    grid = lambda g: ", ".join(f"{k.replace('bounty_', '')} {v}" for k, v in (g or {}).items() if v)
    facts = {"first_response_avg": f"{st['average_first_time_response']} days" if st.get("average_first_time_response") else None,
             "reports_received": st.get("total_reports"), "reports_this_month": st.get("total_reports_current_month"),
             "required_user_agent": d.get("user_agent"), "vpn_required": d.get("vpn_active") or None,
             "submission_cost_points": d.get("report_submission_cost"), "collaboration": d.get("report_collaboration_active"),
             "policy_updated_at": d.get("last_update_at")}
    oos = [x.get("scope") if isinstance(x, dict) else x for x in d.get("out_of_scope") or []]
    rewards = [f"{k.replace('reward_grid_', '')} asset value: {grid(v)}" for k, v in d.items() if k.startswith("reward_grid_") and grid(v)]
    return facts, [["Rules", md(d.get("rules") or d.get("rules_html"))], ["Test accounts", md(d.get("account_access"))],
                   ["Qualifying vulnerabilities", bullets(d.get("qualifying_vulnerability"))],
                   ["Non-qualifying vulnerabilities", bullets(d.get("non_qualifying_vulnerability"))],
                   ["Out of scope", bullets(oos)], [f"Rewards ({(d.get('business_unit') or {}).get('currency') or 'EUR'})", bullets(rewards)]], {}


def _immunefi(key, r):
    b = next((x for x in shared_json(watch.Immunefi.URL, "immunefi.json") if (x.get("slug") or str(x.get("id"))) == key), None)
    if not b:
        raise Unavailable("not in Immunefi's public feed")
    facts = {"kyc_required": b.get("kyc"), "poc_required_for": b.get("pocPerTypeAndSeverity"), "ecosystem": b.get("ecosystem"),
             "languages": b.get("language"), "payout_token": b.get("rewardsToken"), "features": b.get("features"),
             "policy_updated_at": b.get("updatedDate")}
    impacts = {}
    for i in b.get("impacts") or []:
        impacts.setdefault(f"{i.get('type')} / {i.get('severity')}".replace("_", " "), []).append(i.get("title"))
    known = [f"{k.get('description') or ''} {k.get('link') or ''}".strip() for k in b.get("knownIssues") or []]
    audits = [str(a.get("link") or a.get("url") or a.get("name") or a) if isinstance(a, dict) else a for a in b.get("audits") or []]
    prohibited = md(b.get("defaultProhibitedActivities")) + "\n" + bullets(b.get("customProhibitedActivities"))
    notes = {a["url"]: md(a["description"]) for a in b.get("assets") or [] if a.get("url") and a.get("description")}
    return facts, [["Overview", md(b.get("programOverview") or b.get("description"))], ["Rewards", md(b.get("rewardsBody"))],
                   ["Impacts in scope", "\n\n".join(f"### {k}\n{bullets(v)}" for k, v in impacts.items()) + "\n\n" + md(b.get("impactsBody"))],
                   ["Out of scope", md(b.get("customOutOfScopeInformation"))], ["Known issues", bullets(known)],
                   ["Prohibited activities", prohibited.strip()],
                   ["Default out of scope", "\n".join(md(b.get(k)) for k in ("defaultOutOfScopeGeneral", "defaultOutOfScopeSmartContract", "defaultOutOfScopeBlockchain", "defaultOutOfScopeWebAndApplications") if b.get(k))],
                   ["Audits", bullets(audits)]], notes


def _cantina(key, r):
    b = next((x for kind in ("bounties", "competitions")
              for x in shared_json(f"https://cantina.xyz/api/v0/{kind}", f"cantina-{kind}.json") if x.get("id") == key), None)
    if not b:
        raise Unavailable("not in Cantina's public listing")
    facts = {"submission_fee": b.get("submissionFee"), "kyc_required": b.get("kycRequired"), "findings_so_far": b.get("totalFindings"),
             "severities_accepted": b.get("allowedSeverities"), "access": b.get("joined"), "triaged_by_cantina": b.get("cantinaTriaged")}
    groups, notes = [], {}

    def walk(gs):
        for g in gs or []:
            if g.get("description"):
                groups.append(f"**{g.get('name')}**{' (out of scope)' if g.get('outOfScope') else ''}: {md(g['description'])}")
            for a in g.get("assets") or []:
                if a.get("name") and a.get("description") and not a.get("hidden"):
                    notes[a["name"]] = md(a["description"])
            walk(g.get("subGroups"))
    walk(b.get("assetGroups"))
    return facts, [["Instructions", md(b.get("instructions"))], ["Asset groups", "\n\n".join(groups)]], notes


def _hackenproof(key, r):
    d = watch.get_json(f"https://hackenproof.com/programs-api/programs/{q(key)}", tries=2)
    sla, days = d.get("sla") or {}, lambda v: f"{v} days" if v else None
    facts = {"min_reputation": d.get("min_reputation_points"), "submission_fee_usd": d.get("submission_cost"),
             "poc_required": d.get("poc_required"), "kyc_required": d.get("kyc_required") or d.get("kyc_required_for_payment"),
             "first_response_target": days(sla.get("first_response")), "triage_target": days(sla.get("time_to_triage")),
             "reward_target": days(sla.get("time_to_reward")), "resolution_target": days(sla.get("resolution_time")),
             "reports_submitted": d.get("submitted_reports"), "reports_valid": d.get("valid_reports_count"),
             "rewards_paid_usd": d.get("total_rewards"), "policy_updated_at": d.get("updated_at")}
    notes = {s["target"]: md(s["target_description"]) for s in d.get("scopes") or [] if s.get("target") and s.get("target_description")}
    return facts, [["About", md(d.get("desc"))], ["Focus area", md(d.get("focus_area"))], ["Program rules", md(d.get("program_rules"))],
                   *[[b.get("title") or "Notes", md(b.get("description"))] for b in d.get("custom_blocks") or []],
                   ["Eligibility", md(d.get("eligibility_and_coordinate_disclosure"))],
                   ["Disclosure guidelines", md(d.get("disclosure_guidelines"))]], notes


def _sherlock(key, r):
    kind = "bug_bounties" if key.startswith("b") else "contests"
    d = watch.get_json(f"{watch.Sherlock.API}/{kind}/{q(key[1:])}", timeout=60, tries=2)
    sev = {s.get("severity_name"): f"{s.get('deposit_amount')} deposit" for s in d.get("severities") or [] if s.get("deposit_amount")}
    moved = d.get("migration") or {}
    facts = {"submission_deposits": sev or None, "moved_to": moved.get("new_platform_url") if moved.get("state") == "moved" else None}
    return facts, [["Description", md(d.get("description") or d.get("short_description"))]], {}


def _standoff(key, r):
    d = watch.get_json(f"https://api.standoff365.com/api/bug-bounty/ui/program/{q(key)}", timeout=60, tries=2)
    st = d.get("statistics") or {}
    rub = (st.get("rewards") or {}).get("rub") or {}
    facts = {"first_response_avg": _days(st.get("avgFirstResponseSeconds")), "decision_avg": _days(st.get("avgDecisionSeconds")),
             "reward_avg": _days(st.get("avgRewardAssignmentSeconds")), "reports_received": st.get("reportsTotal"),
             "reports_accepted": st.get("reportsAccepted"), "bounties_paid_total_rub": rub.get("totalBounties"),
             "average_bounty_rub": round(rub["averageBounty"]) if rub.get("averageBounty") else None,
             "allowed_countries": d.get("allowedCountries") or None, "policy_updated_at": d.get("updatedAt")}
    return facts, [["About", md(d.get("shortDescription"))], ["Policy", md(d.get("description"))]], {}


def _issuehunt(key, r):
    page = 1
    while page <= 10:
        rows = shared_json(f"https://api.issuehunt.io/programs?page={page}", f"issuehunt-{page}.json").get("data") or []
        d = next((x for x in rows if x.get("id") == key), None)
        if d:
            cs = d.get("contents") or []
            c = next((x for x in cs if x.get("language") == "en"), cs[0] if cs else {})
            return ({"reply_target": _days(d.get("replySpeed")), "cvss_version": d.get("cvssVersion"), "text_language": c.get("language")},
                    [["Guidelines", md(c.get("guidelines"))]], {})
        if not rows:
            break
        page += 1
    raise Unavailable("not in IssueHunt's public listing")


def _bugrap(key, r):
    for page in range(1, 12):
        d = shared_json(f"https://api.bugrap.io/api/v1/companies?page={page}&pageSize=10&sort=id,desc", f"bugrap-{page}.json", 6 * 3600).get("data") or {}
        for x in d.get("list") or []:
            if str(x.get("id")) == key:
                return {}, [["Description", md(x.get("description"))]], {}
        if page >= int(d.get("last_page") or 1):
            break
    raise Unavailable("not in Bugrap's public listing")


def _bugbase(key, r):
    d = shared_json("https://bugbase.ai/api/hacktivity?current_page=1&limit=500&search_term=&filter=", "bugbase.json")
    x = next((x for x in d.get("companies") or [] if x.get("programUsername") == key), None)
    if not x:
        raise Unavailable("not in BugBase's public listing")
    return {"average_bounty_usd": x.get("avgBounty"), "labels": x.get("labels")}, [["Policy", md(x.get("programPolicy"))]], {}


def _repo(key, r):
    """Audit contests: the rules are the README of the contest repository."""
    for k in r.get("assets") or {}:
        m = re.search(r"github\.com/([\w.-]+)/([\w.-]+)", k)
        if m:
            text = watch.fetch(f"https://raw.githubusercontent.com/{m[1]}/{m[2].removesuffix('.git')}/HEAD/README.md",
                               headers={"Accept": "*/*"}, tries=2)[1]
            return {"repository": f"https://github.com/{m[1]}/{m[2]}"}, [["README", md(text)]], {}
    raise Unavailable("this contest has no public repository to read rules from")


FETCH = {"h1": _h1_brief, "bugcrowd": _bugcrowd, "intigriti": _intigriti, "ywh": _ywh, "immunefi": _immunefi,
         "cantina": _cantina, "hackenproof": _hackenproof, "sherlock": _sherlock, "standoff": _standoff,
         "issuehunt": _issuehunt, "bugrap": _bugrap, "bugbase": _bugbase, "code4rena": _repo, "codehawks": _repo}


def get(pid, record, refresh=False):
    """The rules of one program; the cached copy when it is fresh, or when the platform does not answer."""
    plat, _, key = pid.partition(":")
    if plat not in FETCH:
        raise Unavailable(f"{plat} publishes its rules only on the program page")
    name = f"rules-{pid}.json"
    doc, age = cache_read(name)
    if doc and age < TTL and not refresh:
        return doc
    try:
        facts, sections, notes = FETCH[plat](key, record)
    except Unavailable:
        raise
    except Exception as e:
        if doc:
            return dict(doc, stale=f"{type(e).__name__}: {str(e)[:120]}")
        raise Unavailable(f"{plat} did not answer: {type(e).__name__}: {str(e)[:160]}")
    doc = {"id": pid, "source": record.get("url"), "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "facts": {k: v for k, v in facts.items() if v not in (None, "", [], {})},
           "sections": [[t, s] for t, s in sections if s], "asset_notes": {k: v for k, v in notes.items() if v}}
    cache_write(name, doc)
    return doc


# ---------- the lines that decide how you may test ----------

TOPICS = (
    ("Identify your traffic", r"user-?agent|\bX-(?!XSS|Frame|Content|Rewrite|Powered|Forwarded|Permitted)[A-Za-z][\w-]+|custom header|http header|request header|@wearehackerone|@bugcrowdninja|@intigriti\.me|@yeswehack"),
    ("Automation and rate limits", r"automated (tool|scan|test|request|attack)|automatic scan|scanners?\b|scanning|brute.?forc|rate.?limit|requests? (per|a) (second|minute)|req(uest)?s?/(s|m)|\brps\b"),
    ("AI use", r"\b(AI|LLMs?|ChatGPT|GPT|Claude|Copilot)\b(?! safe harbor)|artificial intelligence|language model|machine.generated"),
    ("Accounts and credentials", r"test(ing)? account|create (an|your own) account|own account|credentials (are|can|will)|sign.?up"),
    ("Never do", r"\b(do not (?!accept|represent|run)|must not|must only|only test|prohibited|forbidden|not (allowed|permitted|authori[sz]ed))"),
    ("Denial of service", r"denial.of.service|\bD?DoS\b"),
    ("Proof and reporting", r"proof.of.concept|\bPoC\b|duplicate"),
)


def highlights(doc, per_topic=4, width=260):
    """Verbatim lines per topic, so the reader sees the program's words and not a guess about them."""
    lines = []
    for title, text in doc.get("sections") or []:
        for ln in text.split("\n"):
            ln = re.sub(r"\s+", " ", ln.replace("**", "")).strip(" -*>#\t")
            if len(ln) > 12:
                lines.append(ln)
    number = re.compile(r"\d+\s*(automated )?(requests?|reqs?|rps)\b|requests? per", re.I)
    out, used = [], set()
    for topic, rx in TOPICS:
        found = []
        for ln in (sorted(lines, key=lambda x: not number.search(x)) if "rate" in topic else lines):   # a stated limit first
            m = re.search(rx, ln, re.I if topic != "AI use" else 0)
            if not m or ln in used:
                continue
            used.add(ln)
            if len(ln) > width:  # keep the part that matched
                a = max(0, min(m.start() - width // 3, len(ln) - width))
                ln = ("…" if a else "") + ln[a:a + width].strip() + ("…" if a + width < len(ln) else "")
            found.append(ln)
            if len(found) >= per_topic:
                break
        if found:
            out.append([topic, found])
    return out


# ---------- disclosed reports (HackerOne) ----------

H1_REPORTS = """query($q: String!, $from: Int!, $size: Int!) {
  search(index: CompleteHacktivityReportIndex, query_string: $q, from: $from, size: $size,
         sort: {field: "latest_disclosable_activity_at", direction: DESC}) {
    total_count
    nodes { ... on HacktivityDocument { severity_rating cwe cve_ids total_awarded_amount disclosed_at votes
      report { title url substate } team { handle } } } } }"""


def disclosed(handle=None, words=None, severity=None, offset=0, limit=25):
    clean = lambda s: re.sub(r"[^\w .-]+", " ", str(s)).strip()
    parts = ["disclosed:true"]
    if handle:
        parts.append(f"team_handle:{clean(handle)}")
    if severity:
        parts.append(f"severity_rating:{clean(severity).lower()}")
    parts += clean(words or "").split()
    d = h1_gql(H1_REPORTS, {"q": " AND ".join(parts), "from": int(offset), "size": max(1, min(100, int(limit)))}).get("search") or {}
    rows = [{"title": n["report"].get("title"), "url": n["report"].get("url"), "program": (n.get("team") or {}).get("handle"),
             "severity": n.get("severity_rating"), "weakness": n.get("cwe"), "cves": n.get("cve_ids") or [],
             "bounty_usd": n.get("total_awarded_amount"), "outcome": n["report"].get("substate"),
             "disclosed_at": n.get("disclosed_at"), "votes": n.get("votes")}
            for n in d.get("nodes") or [] if n and n.get("report")]
    return {"total": d.get("total_count") or 0, "offset": int(offset), "limit": int(limit), "results": rows}
