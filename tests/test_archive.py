"""The historical attack surface: public web archives beside the capture, never mistaken for it.

No test touches the network: `archive._get` is replaced by a router over recorded CDX / Common Crawl
responses in tests/data.
"""

import json
import os
import urllib.error

import pytest

from proxy2model import context_package
from proxy2model.cli import main
from proxy2model.core import archived
from proxy2model.core.context import query
from proxy2model.core.model import from_dict
from proxy2model.recon import archive as arc

from test_gaps import export, item

DATA = os.path.join(os.path.dirname(__file__), "data")
HOST = "shop.p2m-fixture.org"
SECRETS = ("alice.archive", "Zx9kQ2pLm7RtQ81", "s3cr3tSessionValue99", "hunter2pass", "archiver:")


def _read(name):
    with open(os.path.join(DATA, name), encoding="utf-8") as f:
        return f.read()


class Router:
    """Recorded archive answers, by URL. Counts every call, so a test can prove none was made."""

    def __init__(self):
        self.calls = []

    def __call__(self, url, timeout):
        self.calls.append(url)
        assert HOST + "/" not in url.split("?")[0], "an archive lookup must never request the host itself"
        if "collinfo" in url:
            return _read("archive-cc-collinfo.json")
        if url.startswith(arc.WAYBACK_CDX):
            return _read("archive-wayback-page2.json" if "resumeKey=" in url else "archive-wayback-page1.json")
        if "CC-MAIN-2026-47-index" in url:
            return _read("archive-cc-index.ndjson")
        if "CC-MAIN-2026-43-index" in url:
            raise urllib.error.HTTPError(url, 404, "No Captures found", {}, None)
        raise AssertionError(f"unexpected request {url}")


@pytest.fixture
def online(monkeypatch):
    monkeypatch.delenv("PROXY2MODEL_OFFLINE", raising=False)
    r = Router()
    monkeypatch.setattr(arc, "_get", r)
    return r


def capture(tmp_path):
    return export(tmp_path, [
        item(host=HOST, path="/", resp_ct="text/html", resp_body="<html><script src='/app.js'></script></html>"),
        item(host=HOST, path="/app.js", mime="script", resp_ct="application/javascript",
             resp_body='fetch("/api/Feedbacks");'),
        item(host=HOST, path="/api/Products/3", mime="JSON", resp_ct="application/json", resp_body="{}"),
    ])


def built(tmp_path, *extra):
    out = str(tmp_path / "o")
    assert main([capture(tmp_path), "-w", "app", "--out", out, *extra]) == 0
    return os.path.join(out, "app")


def by_path(layer):
    return {t["path"]: t for t in layer["templates"]}


# ------------------------------------------------------------ collection -----

def test_collect_pages_wayback_and_asks_two_newest_cc_indexes(online):
    data = arc.collect(HOST)
    wb, cc = data["sources"]["wayback"], data["sources"]["commoncrawl"]
    assert wb["pages"] == 2 and wb["records"] == 12 and "error" not in wb
    assert cc["indexes"] == ["CC-MAIN-2026-47", "CC-MAIN-2026-43"]          # newest two; a 404 is "none held"
    assert not any("2026-39" in u for u in online.calls)
    first = next(u for u in online.calls if u.startswith(arc.WAYBACK_CDX))
    for want in ("collapse=urlkey", "fl=original%2Ctimestamp%2Cstatuscode%2Cmimetype", "filter=%21mimetype",
                 "showResumeKey=true"):
        assert want in first


def test_archived_query_values_are_redacted_before_anything_is_kept(online):
    data = arc.collect(HOST)
    blob = json.dumps(data)
    for s in SECRETS:
        assert s not in blob
    urls = {r["url"] for r in data["records"]}
    assert f"https://{HOST}/rest/user/reset-password?email=[REDACTED]&token=[REDACTED]" in urls
    assert f"https://{HOST}/reset/{{token}}" in urls
    assert f"https://{HOST}/login?redirect=%2Faccount" in urls               # user:password@ dropped
    assert data["masked"]["email"] == 1 and data["masked"]["session"] == 1


def test_load_re_redacts_a_hand_written_cache(tmp_path):
    p = tmp_path / "archive.json"
    p.write_text(json.dumps({"kind": "archive", "host": HOST, "records": [
        {"source": "wayback", "url": f"https://{HOST}/api/x?api_key=sk-livevalue1234567890abcdef", "ts": "20200101000000"}]}))
    data = arc.load(str(p))
    assert "livevalue" not in json.dumps(data)


def test_caps_bound_every_source(online):
    data = arc.collect(HOST, cap=3)
    assert data["sources"]["wayback"]["records"] == 3 and data["sources"]["wayback"]["capped"] == 3
    assert data["sources"]["commoncrawl"]["records"] == 3 and data["sources"]["commoncrawl"]["capped"] == 3
    assert sum(1 for u in online.calls if u.startswith(arc.WAYBACK_CDX)) == 1   # the cap stops paging
    assert "limit=3" in online.calls[0]


def test_a_failing_source_is_recorded_not_raised(monkeypatch):
    monkeypatch.delenv("PROXY2MODEL_OFFLINE", raising=False)
    monkeypatch.setattr(arc, "_sleep", lambda s: None)

    def down(url, timeout):
        raise urllib.error.HTTPError(url, 503, "busy", {}, None)
    monkeypatch.setattr(arc, "_get", down)
    data = arc.collect(HOST)
    assert data["records"] == []
    assert data["sources"]["wayback"]["error"] == "HTTP 503"
    assert "HTTP 503" in data["sources"]["commoncrawl"]["error"]


def test_offline_means_no_network_at_all(monkeypatch):
    monkeypatch.setenv("PROXY2MODEL_OFFLINE", "1")
    with pytest.raises(arc.Offline):
        arc.collect(HOST)
    with pytest.raises(arc.Offline):
        arc._get("https://web.archive.org/cdx/search/cdx", 1)


# --------------------------------------------------------- normalization -----

def test_templates_match_the_models_own_templating(online):
    t = by_path({"templates": archived.templates_of(arc.collect(HOST))})
    users = t["/api/Users/{id}"]
    assert users["urls"] == 3 and users["sources"] == ["commoncrawl", "wayback"]
    assert users["first_seen"] == "2017-01-02" and users["last_seen"] == "2026-11-01"
    assert users["kind"] == "endpoint"
    assert t["/"]["records"] == 2                                  # http:80 and https fold into one host
    assert "/assets/logo.png" not in t                             # static asset
    assert not any("passwd" in p for p in t)                       # scanner-shaped path
    assert t["/rest/user/reset-password"]["sample"].startswith("/rest/user/reset-password?email=[REDACTED]")


# ------------------------------------------------------------------ model -----

def test_build_with_archive_classifies_each_template(tmp_path, online):
    out = built(tmp_path, "--archive")
    m = json.load(open(os.path.join(out, "model.json")))
    t = by_path(m["archive"])
    assert t["/api/Products/{id}"]["state"] == "ARCHIVED_AND_CAPTURED"
    assert t["/api/Products/{id}"]["evidence"]                     # the capture's own request, cited
    assert t["/"]["state"] == "ARCHIVED_AND_CAPTURED"
    assert t["/api/Users/{id}"]["state"] == "ARCHIVED_ONLY"
    assert t["/old-checkout"]["state"] == "ARCHIVED_NOT_FOUND"
    assert t["/web.config"]["state"] == "ARCHIVED_NOT_FOUND"
    assert t["/api/Feedbacks/"]["state"] == "ARCHIVED_ONLY" and t["/api/Feedbacks/"]["named_in_code"]
    # archived paths never become graph nodes, and nothing archived is called observed
    labels = {n["label"] for n in m["nodes"]}
    assert not any("Users" in lbl or "old-checkout" in lbl for lbl in labels)
    assert all(n["attrs"].get("api_state") != "ARCHIVED_ONLY" for n in m["nodes"])
    assert m["archive"]["counts"]["ARCHIVED_ONLY"] == 6
    raw = "".join(open(os.path.join(out, f), encoding="utf-8").read()
                  for f in ("archive.json", "model.json", "context.json", "report.html", "model.v1.json"))
    for s in SECRETS:
        assert s not in raw


def test_rebuild_reuses_the_cache_and_refresh_asks_again(tmp_path, online):
    built(tmp_path, "--archive")
    n = len(online.calls)
    built(tmp_path, "--archive")
    assert len(online.calls) == n                                  # cached: no refetch
    out = built(tmp_path)                                          # no flag: the saved layer is kept
    assert json.load(open(os.path.join(out, "model.json")))["archive"]
    built(tmp_path, "--archive", "--archive-refresh")
    assert len(online.calls) > n


def test_offline_build_with_archive_flag_sends_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv("PROXY2MODEL_OFFLINE", "1")

    def boom(*a, **k):
        raise AssertionError("network in offline mode")
    monkeypatch.setattr(arc, "_get", boom)
    out = built(tmp_path, "--archive")
    assert "archive" not in json.load(open(os.path.join(out, "model.json")))


def test_plain_build_never_asks_the_archives(tmp_path, monkeypatch):
    monkeypatch.delenv("PROXY2MODEL_OFFLINE", raising=False)

    def boom(*a, **k):
        raise AssertionError("archive lookup without --archive")
    monkeypatch.setattr(arc, "_get", boom)
    from proxy2model.recon import osint
    monkeypatch.setattr(osint, "run", boom)
    out = built(tmp_path)
    assert not os.path.exists(os.path.join(out, "archive.json"))


# ------------------------------------------------------- context + query -----

def test_context_has_a_capped_archived_section(tmp_path, online):
    out = built(tmp_path, "--archive", "--cap", "3")
    ctx = json.load(open(os.path.join(out, "context.json")))
    assert len(ctx["archived"]) == 3
    sec = ctx["coverage"]["sections"]["archived"]
    assert sec == {"total": 10, "included": 3, "omitted": 7, "complete": False, "selection": sec["selection"]}
    assert ctx["archived"][0]["state"] == "ARCHIVED_ONLY" and ctx["archived"][0]["id"] == "arc_1"
    assert any("archived" in r and "never observed" in r for r in ctx["rules"])
    assert ctx["archive"]["provenance"].startswith("public web archives")
    full = json.load(open(os.path.join(built(tmp_path, "--archive"), "context.json")))
    cap = next(a for a in full["archived"] if a["state"] == "ARCHIVED_AND_CAPTURED" and a["evidence"])
    assert all(e in full["evidence"] for e in cap["evidence"])     # every ev_N cited resolves


def test_query_answers_archived_but_not_seen_now(tmp_path, online, capsys):
    out = built(tmp_path, "--archive")
    m = from_dict(json.load(open(os.path.join(out, "model.json"))))
    for q in ("what was archived but not seen now", "archived", "wayback history"):
        ans = query(m, q)
        assert "ARCHIVED_ONLY" in ans and "/api/Users/{id}" in ans, q
        assert "not an observation from this capture" in ans
    card = query(m, "provenance /api/Products/3")
    assert "archived    arc_" in card and "public archive, not this capture" in card
    miss = query(m, "provenance /api/Users/5")
    assert miss.startswith("nothing matched") and "archived, not observed" in miss


def test_query_without_archive_says_how_to_get_one(tmp_path):
    m = from_dict(json.load(open(os.path.join(built(tmp_path), "model.json"))))
    ans = query(m, "what was archived but not seen now")
    assert "no archive lookup is stored" in ans and "--archive" in ans


# ----------------------------------------------------------------- report -----

def test_report_has_a_history_view_and_overview_card(tmp_path, online):
    from proxy2model.report.html import build_payload
    out = built(tmp_path, "--archive")
    html = open(os.path.join(out, "report.html"), encoding="utf-8").read()
    for want in ("function vHistory", "Historical surface", "archived, never observed", '"ARCHIVED_ONLY"'):
        assert want in html
    m = from_dict(json.load(open(os.path.join(out, "model.json"))))
    p = build_payload(m)
    assert p["archive"]["counts"]["templates"] == 10
    assert p["ask"]["negatable"] == ["reconcile", "archived"]
    assert "archived" in context_package(m)


# -------------------------------------------------------------------- CLI -----

def test_osint_refuses_offline(monkeypatch, capsys):
    monkeypatch.setenv("PROXY2MODEL_OFFLINE", "1")
    assert main(["osint", HOST, "--archive-only", "--yes"]) == 2
    assert "PROXY2MODEL_OFFLINE" in capsys.readouterr().err


def test_osint_archive_only_sends_nothing_to_the_host(tmp_path, online, monkeypatch, capsys):
    from proxy2model.recon import osint

    def boom(*a, **k):
        raise AssertionError("live recon ran with --archive-only")
    monkeypatch.setattr(osint, "run", boom)
    out = str(tmp_path / "o")
    assert main(["osint", HOST, "--archive-only", "--yes", "-w", "app", "--out", out]) == 0
    text = capsys.readouterr().out
    assert "archived, not observed" in text and "/api/Users/{id}" in text
    saved = arc.load(os.path.join(out, "app", "archive.json"))
    assert saved["host"] == HOST and saved["records"]
    assert not os.path.exists(os.path.join(out, "app", "osint.json"))


def test_history_view_and_ask_box_render_in_a_real_browser(tmp_path, online):
    from proxy2model.ingest.browser import find_chrome
    if find_chrome() is None:
        pytest.skip("no Chrome/Chromium installed")
    from test_report_ui import Page
    page = Page(os.path.join(built(tmp_path, "--archive"), "report.html"))
    try:
        page.js("location.hash='#history'", wait=0.6)
        text = page.js("document.querySelector('#main').textContent")
        assert "History" in text and "archived, never observed" in text and "/api/Users/{id}" in text
        assert page.js("document.querySelectorAll('.view-history tbody tr').length") == 10
        page.js("document.querySelector('[data-hst=ARCHIVED_NOT_FOUND]').click()", wait=0.3)
        assert page.js("document.querySelectorAll('.view-history tbody tr').length") == 2
        page.js("location.hash='#overview'", wait=0.5)
        assert "Historical surface" in page.js("document.querySelector('#main').textContent")
        page.js("location.hash='#ask'", wait=0.5)
        page.js("(()=>{const i=document.querySelector('#qin');i.value='what was archived but not seen now';"
                "document.querySelector('#qgo').click();})()")
        assert "Archived, not in this capture" in page.js("document.querySelector('#qout').textContent")
        assert page.errors == []
    finally:
        page.close()


# ------------------------------------------------------------------ busy archives, asking again --------

def test_a_busy_archive_is_asked_again_and_a_real_answer_is_final(monkeypatch):
    # Common Crawl answered 504 and then "No Captures found" for the same query: retry the first, not the second
    monkeypatch.delenv("PROXY2MODEL_OFFLINE", raising=False)
    monkeypatch.setattr(arc, "_sleep", lambda s: None)
    answers = iter([urllib.error.HTTPError("u", 504, "Gateway Time-out", {}, None),
                    ConnectionResetError("closed"), "[]"])
    calls = []

    def flaky(url, timeout):
        calls.append(url)
        a = next(answers)
        if isinstance(a, Exception):
            raise a
        return a
    monkeypatch.setattr(arc, "_get", flaky)
    rows, info = arc.fetch_wayback(HOST, cap=10, timeout=1)
    assert rows == [] and "error" not in info and info["retries"] == 2 and len(calls) == 3

    def gone(url, timeout):
        calls.append(url)
        raise urllib.error.HTTPError(url, 404, "No Captures found", {}, None)
    calls.clear()
    monkeypatch.setattr(arc, "_get", gone)
    with pytest.raises(urllib.error.HTTPError):
        arc._fetch("https://index.commoncrawl.org/x", 1)
    assert len(calls) == 1                                    # an answer is not retried


def test_asking_the_archives_again_updates_the_built_model_without_a_new_capture(tmp_path, online, capsys):
    out = str(tmp_path / "o")
    assert main([capture(tmp_path), "-w", "app", "--out", out]) == 0
    assert main(["query", "app", "archived", "--out", out]) == 0
    assert "no archive lookup is stored" in capsys.readouterr().out
    assert main(["osint", HOST, "--archive-only", "--yes", "-w", "app", "--out", out]) == 0
    capsys.readouterr()
    assert main(["query", "app", "archived", "--out", out]) == 0
    assert "/api/Users/{id}" in capsys.readouterr().out       # folded into the model from its saved inputs


def test_nothing_archived_is_said_plainly(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("PROXY2MODEL_OFFLINE", raising=False)
    monkeypatch.setattr(arc, "_sleep", lambda s: None)

    def none(url, timeout):
        if "collinfo" in url:
            return _read("archive-cc-collinfo.json")
        if url.startswith(arc.WAYBACK_CDX):
            return "[]"
        raise urllib.error.HTTPError(url, 404, "No Captures found", {}, None)
    monkeypatch.setattr(arc, "_get", none)
    out = str(tmp_path / "o")
    assert main([capture(tmp_path), "-w", "app", "--out", out, "--archive"]) == 0
    capsys.readouterr()
    assert main(["query", "app", "archived", "--out", out]) == 0
    text = capsys.readouterr().out
    assert f"no public archive holds a URL for {HOST}" in text and "ARCHIVED_ONLY" not in text
