#!/usr/bin/env python3
"""Whose is this host, and may I test it? Matches hosts, URLs, IPs, app ids, contracts and repositories
against every listed target of every program.

Listed targets are the only input: prose rules can still exclude something, so a verdict is where to start
reading, not permission. An out-of-scope entry beats an in-scope one unless the in-scope entry names the host
exactly and the exclusion is only a wildcard; that case is reported as conflicting.
"""
import ipaddress
import re

HOST = re.compile(r"(?<![\w@.-])((?:\*[.-]?)?(?:[a-z0-9_*-]+\.)+(?:[a-z][a-z0-9-]{1,23}|\*))(?::\d+)?(/[^\s,;)\]\"'<>]*)?")
APP = re.compile(r"[?&]id=([\w.]+)|/id(\d{6,})")
ADDR = re.compile(r"0x[0-9a-f]{40}\b")
# hosts many programs live on: listing the whole host says nothing about someone else's page there
SHARED = {"github.com", "gitlab.com", "bitbucket.org", "play.google.com", "apps.apple.com", "itunes.apple.com", "npmjs.com",
          "www.npmjs.com", "hub.docker.com", "pypi.org", "chrome.google.com", "chromewebstore.google.com", "etherscan.io"}
# "everything except x.example.com" names a host without listing it: leave such entries to the reader
EXCEPT = re.compile(r"\b(except|excluding|excludes?|other than|apart from|not|unless|without)\b", re.I)
SECOND = {"co", "com", "org", "net", "gov", "gob", "gouv", "edu", "ac", "or", "ne", "go", "mil"}


def root_of(host):
    p = host.strip("*.-").split(".")
    n = 3 if len(p) >= 3 and p[-2] in SECOND and len(p[-1]) == 2 else 2
    return ".".join(p[-n:])


def parse(ident):
    """[(host pattern, path)] named by a listed target. Long prose is left to the reader."""
    if EXCEPT.search(str(ident)) and " " in str(ident).strip():
        return []
    s = re.sub(r"<[^>]{1,60}>|\{[^}]{1,60}\}|\[[\w -]{1,40}\]", "*", str(ident)).lower()
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s.strip())
    s = re.sub(r"(?<=[\s,;(])[a-z]+://", "", s)
    found = [(m[1], re.sub(r"/\*+$", "/", m[2] or "")) for m in HOST.finditer(s)]
    if len(s) > 140 and len(found) != 1 or len(s) > 300:
        return []
    return found[:40]


def under(path, prefix):
    """/app covers /app and /app/x but not /apple; /app* covers all three."""
    if prefix.endswith("*"):
        return path.startswith(prefix.rstrip("*"))
    p = prefix.rstrip("/")
    return path.startswith(p) and path[len(p):len(p) + 1] in ("", "/", "?", "#")


def glob(host):
    if host.startswith("*."):
        return re.compile(r"(?:.+\.)" + ".*".join(map(re.escape, host[2:].split("*"))) + r"\Z")
    return re.compile(".*".join(map(re.escape, host.split("*"))) + r"\Z")


class Matcher:
    def __init__(self, data):
        self.data, self.hosts, self.wild, self.apps, self.addrs, self.nets = data, {}, [], {}, {}, []
        self.prose = {}
        for pid, (plat, key, r) in data.raw.items():
            for k, a in (r.get("assets") or {}).items():
                typ, _, ident = k.partition("|")
                low = ident.lower()
                paid = a[1] is True or (a[1] is None and bool(r.get("bounty")))
                rule = {"pid": pid, "in": bool(a[0]), "paid": bool(paid and a[0]), "target": ident}
                for m in APP.finditer(ident):
                    self.apps.setdefault((m[1] or m[2]).lower(), []).append(rule)
                if typ in ("android", "ios", "google_play_app_id", "apple_store_app_id", "other_apk", "mobile") and re.fullmatch(r"[\w.]+", ident):
                    self.apps.setdefault(low, []).append(rule)
                    continue
                for m in set(ADDR.findall(low)):
                    self.addrs.setdefault(m, []).append(rule)
                try:
                    self.nets.append((ipaddress.ip_network(ident.strip(), strict=False), rule))
                    continue
                except ValueError:
                    pass
                pairs = parse(ident)
                if not pairs:
                    self.prose.setdefault(pid, []).append((bool(a[0]), ident))
                for host, path in pairs:
                    entry = dict(rule, host=host, path=path if path != "/" else "", exact="*" not in host, rx=None if "*" not in host else glob(host))
                    if "*" in ".".join(host.split(".")[-2:]):
                        self.wild.append(entry)
                    else:
                        self.hosts.setdefault(root_of(host), []).append(entry)

    def _host_rules(self, host, path):
        for e in self.hosts.get(root_of(host), []) + self.wild:
            if not (host == e["host"] if e["exact"] else e["rx"].match(host)):
                continue
            if not e["path"] or under(path, e["path"]):
                yield e, ""
            elif not path.strip("/"):
                yield e, "path"  # the program lists only a path on this host

    def check(self, item):
        raw = str(item).strip()
        s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", raw.lower())
        hits, how = [], "host"
        app, addr = APP.search(raw), ADDR.search(s)
        bare = s.split("/")[0].split(":")[0]
        if app or bare in self.apps:
            how, hits = "app", [(e, "") for e in self.apps.get((app[1] or app[2]).lower() if app else bare, [])]
        elif addr:
            how, hits = "contract", [(e, "") for e in self.addrs.get(addr[0], [])]
        else:
            try:
                ip = ipaddress.ip_address(bare)
                how, hits = "ip", [(e, "") for net, e in self.nets if ip.version == net.version and ip in net]
            except ValueError:
                m = HOST.search(s)
                if m:
                    bare, path = m[1], m[2] or ""
                    hits = list(self._host_rules(bare, path))
                    if bare in SHARED and path.strip("/"):
                        hits = [h for h in hits if h[0]["path"]]
        per = {}
        for e, note in hits:
            per.setdefault(e["pid"], []).append((e, note))
        out = []
        for pid, rules in per.items():
            c = self.data.catalog[pid]
            allow = [(e, n) for e, n in rules if e["in"]]
            deny = [(e, n) for e, n in rules if not e["in"] and not n]
            if deny and allow and any(e.get("exact", True) for e, _ in allow) and not any(e.get("exact", True) for e, _ in deny):
                verdict, use = "conflicting", allow[0][0]
            elif deny:
                verdict, use = "out_of_scope", deny[0][0]
            elif allow:
                full = [e for e, n in allow if not n]
                verdict = "in_scope" if full else "path_only"
                use = sorted(full or [e for e, _ in allow], key=lambda e: (not e["paid"], not e.get("exact", True)))[0]
            else:
                continue
            out.append({"program_id": pid, "program": c["n"], "platform": c["p"], "verdict": verdict, "matched": use["target"],
                        "bounty_eligible": use["paid"] and verdict != "out_of_scope", "accepting_reports": c["s"] in ("open", "active", "live"),
                        "program_status": c["s"], "reward_max": c["mx"] or None, "url": c["u"],
                        "written_exclusions": [t for ok, t in self.prose.get(pid, ()) if not ok] if verdict != "out_of_scope" else [],
                        **({"also_out_of_scope": [e["target"] for e, _ in deny][:3]} if verdict == "conflicting" else {})})
        order = {"in_scope": 0, "conflicting": 1, "path_only": 2, "out_of_scope": 3}
        out.sort(key=lambda x: (not x["accepting_reports"], order[x["verdict"]], not x["bounty_eligible"]))
        best = next((x["verdict"] for x in out if x["accepting_reports"]), "not_listed" if not out else "program_closed")
        res = {"target": raw, "kind": how, "verdict": best, "programs": out}
        if best == "not_listed" and how == "host" and "." in bare:
            near = {}
            for e in self.hosts.get(root_of(bare), []):
                if e["in"] and e["host"] not in SHARED:
                    near.setdefault(e["pid"], e["target"])
            res["same_domain_programs"] = [{"program_id": p, "lists": t} for p, t in list(near.items())[:5]]
        return res
