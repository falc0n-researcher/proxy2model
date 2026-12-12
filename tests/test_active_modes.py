"""The commands that touch a browser, the network or a client, tested without them: DevTools events are scripted,
lookups fail on purpose, and the MCP server is called on a throwaway folder."""

import hashlib
import io
import os
import urllib.error

import pytest

from proxy2model import build
from proxy2model.cli import main
from proxy2model.cli import browse as cli_browse, common as cli_common
from proxy2model.cli.mcp import TOOLS, handle
from proxy2model.core.model import capture_account
from proxy2model.ingest import browse as rec_mod
from proxy2model.ingest.parse import parse_elements
from proxy2model.recon import osint

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(os.path.dirname(HERE), "samples")


# ---- the browse recorder, fed scripted DevTools events -------------------------------------------

class FakeCDP:
    """Replays events, answers calls from a table; a missing reply is a DevTools error."""

    def __init__(self, events, bodies):
        self.events, self.bodies, self.calls = list(events), bodies, []

    def call(self, method, params=None, session=None, timeout=10.0):
        self.calls.append(method)
        if method == "Network.getResponseBody":
            reply = self.bodies.get(params["requestId"])
            if reply is None:
                raise RuntimeError("No resource with given identifier found")
            return reply
        return {}

    def next_event(self, timeout):
        if not self.events:
            raise ConnectionError("browser closed")
        return self.events.pop(0)


def _exchange(rid, url, status, mime="application/json", method="GET"):
    s = {"sessionId": "S1"}
    return [
        {"method": "Network.requestWillBeSent", **s,
         "params": {"requestId": rid, "type": "Fetch", "request": {"url": url, "method": method, "headers": {}}}},
        {"method": "Network.responseReceived", **s,
         "params": {"requestId": rid, "response": {"status": status, "statusText": "", "mimeType": mime,
                                                   "headers": {"Content-Type": mime}}}},
        {"method": "Network.loadingFinished", **s, "params": {"requestId": rid}},
    ]


def _record(monkeypatch, events, bodies, max_body=64):
    fake = FakeCDP([{"method": "Target.attachedToTarget",
                     "params": {"sessionId": "S1", "targetInfo": {"type": "page"}}}, *events], bodies)
    monkeypatch.setattr(rec_mod, "CDP", lambda ws: fake)
    monkeypatch.setattr(rec_mod, "WebSocket", lambda url: None)
    got = []
    r = rec_mod.Recorder("ws://fake", lambda u: "app.test" in u, got.extend, max_body=max_body)
    r.run()                                   # in this thread; ends when the fake browser "closes"
    assert r.error is None
    return got, fake


def test_a_body_devtools_could_not_give_is_missing_not_empty(monkeypatch):
    events = (_exchange("1", "https://app.test/api/ok", 200) + _exchange("2", "https://app.test/api/lost", 200)
              + _exchange("3", "https://app.test/api/big", 200) + _exchange("4", "https://app.test/api/same", 304)
              + _exchange("5", "https://app.test/api/bad", 200))
    bodies = {"1": {"body": '{"a":1}'}, "3": {"body": '{"x":"' + "y" * 500 + '"}'}, "5": {"body": "abc", "base64Encoded": True}}
    items, fake = _record(monkeypatch, events, bodies)
    assert len(items) == 5 and "Network.enable" in fake.calls
    gaps = {i.findtext("path"): i.findtext("response_gap") for i in items}
    assert gaps == {"/api/ok": None, "/api/lost": "missing", "/api/big": "partial", "/api/same": None,
                    "/api/bad": "unreadable"}
    stats: dict = {}
    m = build(list(parse_elements(items, source="browse", stats=stats)), "b", stats=stats)
    assert capture_account(m)["bodies_not_read"]["response"] == {"missing": 1, "partial": 1, "unreadable": 1}
    assert any(u.type == "BODIES_NOT_READ" for u in m.unknowns)


def test_out_of_scope_and_redirects_are_recorded_as_before(monkeypatch):
    events = _exchange("1", "https://elsewhere.test/x", 200) + [
        {"method": "Network.requestWillBeSent", "sessionId": "S1",
         "params": {"requestId": "2", "type": "Document", "request": {"url": "https://app.test/old", "method": "GET", "headers": {}}}},
        {"method": "Network.requestWillBeSent", "sessionId": "S1",
         "params": {"requestId": "2", "type": "Document", "redirectResponse": {"status": 302, "headers": {"Location": "/new"}},
                    "request": {"url": "https://app.test/new", "method": "GET", "headers": {}}}},
        {"method": "Network.responseReceived", "sessionId": "S1",
         "params": {"requestId": "2", "response": {"status": 200, "mimeType": "text/html", "headers": {}}}},
        {"method": "Network.loadingFinished", "sessionId": "S1", "params": {"requestId": "2"}}]
    items, _ = _record(monkeypatch, events, {"2": {"body": "<html></html>"}})
    assert [(i.findtext("path"), i.findtext("status"), i.findtext("response_gap")) for i in items] == \
        [("/old", "302", None), ("/new", "200", None)]



def test_stopping_handles_what_the_browser_already_sent(monkeypatch):
    # Ctrl-C right after a click: the events are already on the socket. They are recorded, not dropped,
    # and a request still loading is counted so the session can say so.
    events = _exchange("1", "https://app.test/api/last", 200) + [
        {"method": "Network.requestWillBeSent", "sessionId": "S1",
         "params": {"requestId": "2", "type": "Fetch", "request": {"url": "https://app.test/api/slow", "method": "GET", "headers": {}}}}]
    fake = FakeCDP([{"method": "Target.attachedToTarget",
                     "params": {"sessionId": "S1", "targetInfo": {"type": "page"}}}, *events], {"1": {"body": "{}"}})
    monkeypatch.setattr(rec_mod, "CDP", lambda ws: fake)
    monkeypatch.setattr(rec_mod, "WebSocket", lambda url: None)
    got = []
    r = rec_mod.Recorder("ws://fake", lambda u: "app.test" in u, got.extend)
    r.stop.set()                              # asked to stop before reading a single event
    r.run()
    assert [i.findtext("path") for i in got] == ["/api/last"]
    assert r.unfinished == 1 and r.error is None


# ---- browse holds the folder like a build ------------------------------------------------------

def test_a_browse_session_claims_its_folder(tmp_path, monkeypatch, capsys):
    out = str(tmp_path / "out")
    seen = {}

    def no_chrome(path):
        seen["claimed"] = os.path.exists(os.path.join(out, "b", cli_common.BUILDING))
        return None
    monkeypatch.setattr(cli_browse, "find_chrome", no_chrome)
    assert main(["browse", "https://app.test/", "-w", "b", "--yes", "--out", out]) == 2
    assert seen == {"claimed": True} and not os.path.exists(os.path.join(out, "b", cli_common.BUILDING))


# ---- osint offline ------------------------------------------------------------------------------

def test_a_failed_lookup_is_unknown_never_absent(monkeypatch):
    def down(url, timeout):
        raise urllib.error.URLError("offline")
    monkeypatch.setattr(osint, "_get_json", down)
    dns = osint.collect_dns("example.invalid", "www.example.invalid", 1)
    assert "TXT" in dns["failed"]
    em = osint.collect_email_security("example.invalid", dns.get("TXT", []), 1, txt_failed="TXT" in dns["failed"])
    assert em["spf_note"].startswith("unknown") and "no SPF" not in str(em)
    r = osint.OsintResult(host="www.example.invalid", domain="example.invalid", generated_at="2026-01-01T00:00:00Z")
    r.dns, r.email_security = dns, em
    text = osint.render_text(r)
    assert "no SPF record found" not in text and "no DMARC record found" not in text and "unknown" in text


def test_an_answered_lookup_still_says_none_found(monkeypatch):
    monkeypatch.setattr(osint, "_get_json", lambda url, timeout: {"Answer": []})
    em = osint.collect_email_security("example.invalid", [], 1)
    assert em["spf_note"] == "no SPF record found" and em["dmarc_note"] == "no DMARC record found"


# ---- mcp: every tool, and nothing written --------------------------------------------------------

def _tree(root):
    out = {}
    for d, _, files in os.walk(root):
        for f in files:
            with open(os.path.join(d, f), "rb") as fh:
                out[os.path.relpath(os.path.join(d, f), root)] = hashlib.sha256(fh.read()).hexdigest()
    return out


def test_every_mcp_tool_answers_and_writes_nothing(tmp_path):
    out = str(tmp_path / "out")
    for xml, role in (("juiceshop-anon.xml", "anon"), ("juiceshop-user.xml", "user")):
        assert main([os.path.join(SAMPLES, xml), "-w", "js", "--role", role, "--out", out]) == 0
    before = _tree(out)
    args = {"list_models": {}, "query": {"question": "list-apis"}, "bql": {"expression": "stats"},
            "cross_role": {"low": "anon", "high": "user"}, "endpoint_detail": {"id": "nope"}, "evidence": {"ref": "nope"}}
    assert len(TOOLS) == 13
    for t in TOOLS:
        a = {"app": "js", **args.get(t["name"], {})} if t["name"] != "list_models" else {}
        r = handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": t["name"], "arguments": a}}, out)
        assert "result" in r, t["name"]
        text = r["result"]["content"][0]["text"]
        assert "Traceback" not in text, t["name"]
        if t["name"] in ("endpoint_detail", "evidence"):
            assert r["result"]["isError"], t["name"]               # an id that does not exist is an error, not a crash
    assert _tree(out) == before


# ---- watch waits for a folder another build holds ------------------------------------------------

def test_watch_waits_instead_of_skipping_while_the_folder_is_busy(tmp_path, capsys):
    import json as _json
    drop, out = tmp_path / "drop", str(tmp_path / "out")
    drop.mkdir()
    (drop / "a.har").write_bytes(open(os.path.join(HERE, "data", "lab.har"), "rb").read())
    os.makedirs(os.path.join(out, "w"))
    marker = os.path.join(out, "w", cli_common.BUILDING)
    with open(marker, "w") as f:
        _json.dump({"pid": os.getppid(), "stage": "preparing"}, f)        # alive, and not us
    assert main(["watch", str(drop), "-w", "w", "--once", "--out", out]) == 0
    assert "waits" in capsys.readouterr().err and not os.path.exists(os.path.join(out, "w", "model.json"))
    os.remove(marker)
    assert main(["watch", str(drop), "-w", "w", "--once", "--out", out]) == 0
    assert os.path.exists(os.path.join(out, "w", "model.json"))


# ---- a killed session's browser profile does not stay behind --------------------------------------

def test_orphaned_profiles_are_swept_and_live_or_foreign_ones_kept(tmp_path):
    from proxy2model.ingest import browser
    def make(name, pid=None):
        d = tmp_path / name
        d.mkdir()
        (d / "Cookies").write_text("session=real")
        if pid is not None:
            (d / browser._OWNER).write_text(str(pid))
        return d
    dead = make("proxy2model-browser-dead", 2 ** 22 + 11)
    live = make("b2m-chrome-live", os.getppid())
    unmarked = make("proxy2model-browser-old")                  # made by an older version: not ours to judge
    other = make("someone-else", 2 ** 22 + 11)
    assert browser.sweep_profiles(str(tmp_path)) == 1
    assert not dead.exists() and live.exists() and unmarked.exists() and other.exists()


def test_a_new_profile_is_private_and_marked(tmp_path, monkeypatch):
    import stat
    import tempfile as _tf
    from proxy2model.ingest import browser
    monkeypatch.setattr(_tf, "tempdir", str(tmp_path))
    p = browser.throwaway_profile()
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o700
    assert open(os.path.join(p, browser._OWNER)).read() == str(os.getpid())
