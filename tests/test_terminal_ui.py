"""The terminal output: stage lines, the live progress line, verbosity and the notes a crawl ends with."""

import io
import sys
import time
from types import SimpleNamespace

import pytest

from proxy2model.cli import crawl_view, ui


@pytest.fixture(autouse=True)
def normal_level():
    ui.set_level()
    yield
    ui.set_level()


def test_clip_counts_only_visible_characters():
    assert ui.clip("abcdefghij", 5) == "abcd…"
    assert ui.clip("short", 10) == "short"
    coloured = "\x1b[1mabcdefghij\x1b[0m"
    assert ui._SGR.sub("", ui.clip(coloured, 5)) == "abcd…"


def test_durations_read_like_a_clock():
    assert [ui.duration(x) for x in (0.42, 21, 309, 3725)] == ["0.4s", "21s", "5:09", "1:02:05"]


def test_stage_lines_align_their_continuations():
    out = ui.stage("ok", "crawl", 12, ["28 requests", "ended  nothing left"]).split("\n")
    assert out[0].startswith("  ✓ crawl") and out[0].endswith("28 requests")
    assert out[1].index("ended") == out[0].index("28 requests")


class Tty(io.StringIO):
    def isatty(self):
        return True


def test_live_line_redraws_in_place_on_a_terminal_and_keeps_other_output_above(monkeypatch):
    tty = Tty()
    monkeypatch.setattr(sys, "stderr", tty)
    monkeypatch.delenv("TERM", raising=False)
    with ui.Live(lambda t: "crawling \x1b]0;evil\x07 /x"):
        time.sleep(0.35)
        print("a message", file=sys.stderr)
        time.sleep(0.25)
    raw = tty.getvalue()
    assert raw.count("\r\033[2K") >= 3                      # redrawn, not appended
    assert "a message\n" in raw and "\x1b]0;" not in raw     # a page's control codes are shown, not obeyed
    assert raw.endswith("\r\033[2K") and sys.stderr is tty   # wiped at the end, stderr given back


def test_live_line_is_plain_text_now_and_then_when_piped(monkeypatch):
    pipe = io.StringIO()
    monkeypatch.setattr(sys, "stderr", pipe)
    with ui.Live(lambda t: "crawling 3 req", every=0.1):
        time.sleep(0.35)
    lines = pipe.getvalue().splitlines()
    assert 2 <= len(lines) <= 4 and all(l == "  … crawling 3 req" for l in lines)


def test_quiet_prints_no_live_line_and_no_notes(monkeypatch):
    pipe = io.StringIO()
    monkeypatch.setattr(sys, "stderr", pipe)
    ui.set_level(quiet=True)
    with ui.Live(lambda t: "crawling", every=0.05):
        time.sleep(0.2)
    ui.say("warn", "a warning")
    ui.say("fail", "a failure")
    assert pipe.getvalue() == "  ✗ a failure\n"


def _crawl(stats, **kw):
    base = {"requests": 0, "pages": 0, "assets": 0, "js_probes": 0, "errors": 0, "skipped_out_of_scope": 0,
            "skipped_unsafe": 0, "skipped_duplicate": 0, "skipped_cap": 0, "forms_found": 0,
            "forms_submitted": 0, "js_refs_not_requested": 0, "journey_steps": 0, "journey_failed": 0,
            "states": 0, "clicks": 0}
    crawler = SimpleNamespace(left=kw.pop("left", 0), ended=kw.pop("ended", "done"), failures=kw.pop("failures", []))
    cfg = SimpleNamespace(**{"auth_login": None, "cookies": {}, "headers": {}, "local_storage": {}, "journeys": [],
                             "journey_only": False, "no_forms": False, "read_only": False, "no_interact": False,
                             "max_seconds": 600, "max_requests": 3000, **kw})
    return crawl_view.result(crawler, SimpleNamespace(stats={**base, **stats}), cfg, True, None)


def test_one_page_state_signed_out_reads_as_a_login_wall():
    mark, lines, notes = _crawl({"requests": 28, "states": 1, "clicks": 2})
    assert mark == "warn" and any("login wall" in n for n in notes)
    mark, lines, notes = _crawl({"requests": 28, "states": 1}, cookies={"s": "1"})
    assert not any("login wall" in n for n in notes) and any("sign-in worked" in n for n in notes)


def test_a_limit_hit_before_any_click_says_why_nothing_was_submitted():
    _, lines, notes = _crawl({"requests": 180, "states": 40, "forms_found": 10}, left=46, ended="time")
    assert any("nothing was clicked" in n and "--max-seconds" in n for n in notes)
    assert not any("none sent" in n for n in notes)          # the forms were never reached, not refused
    assert any("time limit" in l and "46 pages still queued" in l for l in lines)


def test_failures_are_named_and_zero_counts_left_out():
    mark, lines, notes = _crawl({"requests": 30, "states": 5, "errors": 3},
                                failures=[("timeout", "https://a/viewer/"), ("timeout", "https://a/viewer/2"),
                                          ("ERR_CERT_AUTHORITY_INVALID", "https://a/dicom/")])
    text = "\n".join(lines)
    assert "2× timeout /viewer/" in text and "1× ERR_CERT_AUTHORITY_INVALID /dicom/" in text
    assert "click" not in lines[0] and "blocked" not in text


def test_osint_and_archive_stages_print_after_a_live_lookup(tmp_path, monkeypatch, capsys):
    # the lookups themselves are stubbed: this is about what the build prints once they answer
    import json
    from proxy2model.cli import build as b
    from proxy2model.recon import archive as arc, osint

    sample = json.load(open("samples/osint-sample.json"))
    monkeypatch.setattr(osint, "run", lambda host, **kw: SimpleNamespace(to_dict=lambda: sample))
    monkeypatch.setattr(arc, "offline", lambda: False)
    monkeypatch.setattr(arc, "collect", lambda host, **kw: {
        "host": host, "records": [], "sources": {"wayback": {"records": 12, "capped": 12}}})
    monkeypatch.delenv("PROXY2MODEL_OFFLINE", raising=False)
    monkeypatch.setattr(b, "_primary_host", lambda m: "shop.example.org")
    monkeypatch.setattr(b, "_probe_host", lambda h: h)
    args = SimpleNamespace(osint=True, osint_timeout=1, archive=True, archive_refresh=False, archive_cap=10,
                           archive_timeout=1)
    assert b._collect_osint(args, None, str(tmp_path / "osint.json")) == sample
    b._collect_archive(args, None, str(tmp_path))
    err = capsys.readouterr().err
    assert "osint" in err and "TLSv1.3" in err and "7 subdomains" in err and "nginx" in err
    assert "Wayback 12 URLs (capped)" in err and "Common Crawl" not in err


# ---------------------------------------------------------------- tables and painting ---------------------

def test_tables_align_under_an_uppercase_header_without_trailing_spaces():
    from proxy2model.core.table import table
    lines = table(("method", "path", "status"), [("GET", "/a", 200), ("DELETE", "/longer/path", None)], right=(2,))
    assert lines[0] == "  METHOD  PATH          STATUS"
    assert lines[1] == "  GET     /a               200"
    assert lines[2] == "  DELETE  /longer/path       —"
    assert all(ln == ln.rstrip() for ln in lines)


def test_paint_only_adds_colour(monkeypatch):
    import re
    from proxy2model.cli import ui
    plain = ("5 endpoints only ever returned errors\n"
             "  METHOD  PATH              STATE         STATUS   EVIDENCE\n"
             "  GET     /api/a            RUNTIME_ONLY  403      ev_4\n"
             "  POST    /api/b            BOTH          200 500  ev_7\n"
             "\n"
             "searched: 3 requests from a.har · scope x\n"
             "limit: something it cannot see\n"
             "Source: Knowledge Graph · Model call: none")
    monkeypatch.setenv("NO_COLOR", "1")
    assert ui.paint(plain) == plain                        # off: untouched
    monkeypatch.delenv("NO_COLOR")
    monkeypatch.setenv("FORCE_COLOR", "1")
    out = ui.paint(plain)
    assert re.sub(r"\x1b\[[0-9;]*m", "", out) == plain       # on: the same text, only coloured
    assert "\x1b[36mRUNTIME_ONLY" in out and "\x1b[32mBOTH" in out      # states by column
    assert "\x1b[33m403" in out and "\x1b[31m500" in out and "\x1b[32m200" in out   # status classes
    assert "\x1b[2mSource:" in out                          # the footer is dimmed


def test_a_piped_answer_has_no_escape_codes(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    from proxy2model.cli import main
    out = str(tmp_path / "o")
    assert main(["samples/juiceshop-admin.xml", "-w", "js", "--out", out]) == 0
    capsys.readouterr()
    for q in ("list-apis", "errors", "auth-surface", "secrets", "reconcile"):
        assert main(["query", "js", q, "--out", out]) == 0
        text = capsys.readouterr().out
        assert "\x1b[" not in text and "  METHOD  " in text or "  KIND  " in text or "  STATE  " in text
    assert main(["gaps", "js", "--out", out]) == 0
    assert "\x1b[" not in capsys.readouterr().out


def test_a_refused_start_page_is_named_not_mistaken_for_a_login_wall(tmp_path, capsys):
    # an edge (here dressed as Akamai) answers 403 "Access Denied" before the app sees the request
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from proxy2model.cli import main

    class Edge(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"<HTML><HEAD><TITLE>Access Denied</TITLE></HEAD><BODY>You don't have permission</BODY></HTML>"
            self.send_response(403)
            self.send_header("Server", "AkamaiGHost")
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Edge)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{srv.server_address[1]}/"
        assert main(["crawl", url, "-w", "edge", "--yes", "--delay", "0", "--browser", "off",
                     "--out", str(tmp_path)]) == 0
    finally:
        srv.shutdown()
    got = capsys.readouterr()
    flat = " ".join((got.err + got.out).split())
    assert "403 Access Denied from Akamai" in flat
    assert "the start page answered 403 (Access Denied) from Akamai's edge" in flat
    assert "login wall" not in flat


def test_browser_client_hints_are_not_masked_as_personal_data():
    from proxy2model.ingest.redact import _is_sensitive_header
    assert not _is_sensitive_header("Sec-CH-UA-Mobile") and not _is_sensitive_header("sec-ch-ua-platform")
    assert _is_sensitive_header("X-Mobile-Number") and _is_sensitive_header("Authorization")


def test_a_crawl_defaults_to_anon_and_to_recon_only_for_public_hosts():
    from proxy2model.cli.build import _is_public_host
    assert _is_public_host("shop.example.com") and _is_public_host("8.8.8.8")
    for local in ("localhost", "127.0.0.1", "10.0.0.4", "[::1]", "juice", "shop.test", "app.local", "x.example"):
        assert not _is_public_host(local), local
    import argparse
    import proxy2model.cli.app as app
    seen = {}
    real = argparse.ArgumentParser.parse_known_args
    def grab(self, *a, **k):
        ns, extra = real(self, *a, **k)
        seen.update(vars(ns))
        raise SystemExit(0)
    argparse.ArgumentParser.parse_known_args = grab
    try:
        try:
            app._main(["crawl", "https://shop.example.com/", "--yes"])
        except SystemExit:
            pass
    finally:
        argparse.ArgumentParser.parse_known_args = real
    assert seen["osint"] is None and seen["archive"] is None and seen["role"] is None   # resolved in cmd_crawl
