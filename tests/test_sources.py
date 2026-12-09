#!/usr/bin/env python3
"""deploy/box/sources.py: the watcher's journal -> per-source metrics.
    python3 tests/test_sources.py"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(HERE, "..", "deploy", "box"))
import sources as S  # noqa: E402

NOW = 1_800_000_000
SRC = {"h1": ("H1", 45), "codehawks": ("CodeHawks", 60), "mirror": ("Mirror", 300), "huntr": ("huntr", 600)}


def rows(*lines):
    return [(NOW - 7200 + i * 60, "42", msg) for i, msg in enumerate(lines)]


def check(cond, msg):
    if not cond:
        raise AssertionError(msg)


def test_polls_errors_warnings():
    d = S.build(rows(
        "bbwatch: H1/45s, CodeHawks/60s forever",
        "H1: FAILED (6.5s, 3x in a row): TypeError: 'NoneType' object is not subscriptable",
        "H1: 337 GraphQL errors (first: Timeout on StructuredScopesConnection.nodes)",
        "H1: partial listing 598/752; preserved 158 previous programs",
        "H1: 756 programs, 38 events (18.6s)",
        "H1: 756 programs, 2 events (10.0s)",
        "CodeHawks: FAILED (9.1s, 12398x in a row): HTTPError: HTTP Error 429: Too Many Requests",
        "CodeHawks: FAILED (9.0s, 12399x in a row): HTTPError: HTTP Error 429: Too Many Requests",
        "Mirror: no new mirror commit (1.3s)",
        "Mirror: H1: 447 programs cross-checked, 21 behind the mirror -> refetching a, b",
        "Mirror: Bugcrowd: 290 programs cross-checked, 0 behind the mirror",
        "state sync failed (1): fatal: unable to access",
        "huntr: baseline 12 programs (0.3s)",
    ), SRC, {"sources": {"codehawks": {"fails": 12399, "programs": 104}}}, now=NOW)
    h1, ch, mi = d["sources"]["h1"], d["sources"]["codehawks"], d["sources"]["mirror"]
    check(h1["health"] == "ok" and h1["polls_24h"] == 3 and h1["ok_24h"] == 2, h1)
    check(h1["events_24h"] == 40 and h1["programs"] == 756, h1)
    check(h1["dt"]["max"] == 18.6 and h1["dt"]["p50"] in (10.0, 18.6), h1["dt"])
    check(h1["errors"]["TypeError"]["count"] == 1, h1["errors"])
    check(h1["warnings"]["graphql_errors"]["sum"] == 337 and h1["warnings"]["partial_listing"]["count"] == 1,
          h1["warnings"])
    check(h1["mirror"]["behind"] == 21, h1["mirror"])
    check(h1["recent"][0]["ev"] == 2, "recent is newest first")
    check(ch["health"] == "failing" and ch["fails_in_a_row"] == 12399 and ch["success_24h"] == 0.0, ch)
    check(list(ch["errors"]) == ["HTTP 429"] and ch["failing_before_window"], ch)
    check(ch["failing_since"] == NOW - 7200 + 6 * 60, ch["failing_since"])
    check(ch["programs"] == 104, "programs from status.json")
    check(mi["polls_24h"] == 2 and mi["health"] == "ok", mi)      # no-commit poll + one cross-check poll
    check(d["sources"]["huntr"]["polls_24h"] == 1 and d["sources"]["huntr"]["recent"][0]["baseline"], "baseline")
    check(d["watcher"]["restarts_24h"] == 1 and d["watcher"]["state_sync_failed"]["count"] == 1, d["watcher"])
    check(sum(x["ok"] + x["fail"] for x in h1["hourly"]) == 3 and len(h1["hourly"]) == 24, "hourly")


def test_error_classes():
    check(S.error_class("HTTPError: HTTP Error 403: Forbidden") == "HTTP 403", "403")
    check(S.error_class("URLError: <urlopen error [Errno -3] Temporary failure in name resolution>") == "DNS", "dns")
    check(S.error_class("TimeoutError: The read operation timed out") == "timeout", "timeout")
    check(S.error_class("RuntimeError: partial listing: 640/752") == "partial listing", "partial")


def test_unknown_label_and_empty():
    d = S.build(rows("Newplat: 3 programs, 0 events (0.5s)"), SRC, None, now=NOW)
    check(d["sources"]["newplat"]["polls_24h"] == 1, "unknown source still shows up")
    check(d["sources"]["h1"]["health"] == "idle", "no polls = idle")


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
