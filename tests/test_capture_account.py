"""Every record of a capture is accounted for, and a body it does not hold is never read as an empty one."""

import base64
import csv
import gzip
import json
import os
from xml.sax.saxutils import escape

import pytest

from proxy2model import parse_items
from proxy2model.cli import main
from proxy2model.core.model import build
from proxy2model.core.v1 import check

HOST = "acct.p2m.test"
SCHEMA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "schema", "model-v1.schema.json")
JS = b'fetch("/api/hidden")'


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def raw_request(method="GET", path="/", headers=(), body=b""):
    head = "".join(f"{k}: {v}\r\n" for k, v in (("Host", HOST), *headers))
    return f"{method} {path} HTTP/1.1\r\n{head}\r\n".encode() + body


def raw_response(status=200, ct="application/json", body=b"{}", headers=()):
    head = "".join(f"{k}: {v}\r\n" for k, v in (("Content-Type", ct), *headers))
    return f"HTTP/1.1 {status} X\r\n{head}\r\n".encode() + body


def burp_item(path, response, status=200, request=None, response_b64=None):
    return (f"<item><host>{HOST}</host><port>443</port><protocol>https</protocol><method>GET</method>"
            f"<path>{escape(path)}</path><status>{status or ''}</status><mimetype></mimetype>"
            f'<request base64="true">{b64(request or raw_request(path=path))}</request>'
            f'<response base64="true">{response_b64 if response_b64 is not None else b64(response)}</response></item>')


def burp(tmp_path, *items):
    p = tmp_path / "h.xml"
    p.write_text("<?xml version='1.0'?><items>" + "".join(items) + "</items>")
    return str(p)


def har_entry(path, status=200, ct="application/json", url=None, method="GET", request=None, **content):
    return {"startedDateTime": "2026-12-11T09:00:00Z",
            "request": {"method": method, "url": url or f"https://{HOST}{path}", "headers": [], **(request or {})},
            "response": {"status": status, "headers": [{"name": "Content-Type", "value": ct}],
                         "content": {"mimeType": ct, **content}}}


def har(tmp_path, *entries, name="h.har"):
    p = tmp_path / name
    p.write_text(json.dumps({"log": {"version": "1.2", "entries": list(entries)}}))
    return str(p)


def gap(path):
    """The response gap of the only exchange in a capture ("" when its body is there, or genuinely empty)."""
    (ex,) = parse_items(path)
    return ex.body_gap.get("response", "")


# ---- bodies -------------------------------------------------------------------------------------

@pytest.mark.parametrize("content,expected", [
    ({"size": 20, "text": "x" * 20}, ""),
    ({"size": 0, "text": ""}, ""),
    ({"size": 0}, ""),
    ({"size": 20}, "missing"),                                   # saved without content
    ({"size": 20, "text": ""}, "missing"),
    ({"size": -1}, "missing"),                                   # the tool did not know, and gives no text
    ({}, "missing"),
    ({"size": 20, "text": "!!!not*base64", "encoding": "base64"}, "unreadable"),
    ({"size": 20, "text": b64(b"x" * 20), "encoding": "base64"}, ""),
    ({"size": 5000, "text": "x" * 1000}, "partial"),             # a tool's size limit
    ({"size": 1003, "text": "x" * 1000}, ""),                    # a dropped BOM is not a cut
])
def test_har_response_bodies(tmp_path, content, expected):
    assert gap(har(tmp_path, har_entry("/api/a", **content))) == expected


@pytest.mark.parametrize("status,method", [(204, "GET"), (304, "GET"), (302, "GET"), (200, "HEAD")])
def test_answers_that_carry_no_body_are_not_gaps(tmp_path, status, method):
    assert gap(har(tmp_path, har_entry("/api/a", status=status, method=method))) == ""


@pytest.mark.parametrize("response,expected", [
    (raw_response(body=b'{"a":1}', headers=[("Content-Length", "7")]), ""),
    (raw_response(body=b"", headers=[("Content-Length", "0")]), ""),
    (raw_response(body=b"", headers=[("Content-Length", "7")]), "missing"),
    (raw_response(body=b'{"a"', headers=[("Content-Length", "7")]), "partial"),
    (raw_response(body=gzip.compress(b'{"a":1}' * 99), headers=[("Content-Encoding", "gzip")]), ""),
    (raw_response(body=gzip.compress(bytes(range(256)) * 99)[:-60], headers=[("Content-Encoding", "gzip")]), "partial"),
    (raw_response(body=b"\xff\xfe\x00junk", headers=[("Content-Encoding", "deflate")]), "unreadable"),
    (raw_response(body=b'{"a":1}', headers=[("Content-Encoding", "br")]), ""),      # exported already decoded
    (b"", "missing"),                                            # the request alone was exported
])
def test_raw_response_bodies(tmp_path, response, expected):
    assert gap(burp(tmp_path, burp_item("/api/a", response))) == expected


def test_damaged_base64_is_unreadable_in_every_raw_format(tmp_path):
    damaged = "*!" + b64(raw_response())
    rq = b64(raw_request(path="/api/a"))
    assert gap(burp(tmp_path, burp_item("/api/a", b"", response_b64=damaged))) == "unreadable"
    caido = tmp_path / "caido.json"
    caido.write_text(json.dumps([{"id": 1, "host": HOST, "method": "GET", "path": "/api/a", "is_tls": True, "raw": rq,
                                  "response": {"status_code": 200, "raw": damaged}}]))
    assert gap(str(caido)) == "unreadable"
    logger = tmp_path / "logger.csv"
    with open(logger, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Request number", "Method", "Protocol", "Host", "Port", "Path", "Status code", "Request", "Response"])
        w.writerow(["1", "GET", "https", HOST, "443", "/api/a", "200", rq, damaged])
    assert gap(str(logger)) == "unreadable"


def test_a_request_body_the_har_left_out(tmp_path):
    p = har(tmp_path, har_entry("/api/up", method="POST", size=2, text="{}", request={"bodySize": 900}))
    m = build(list(parse_items(p)), "app")
    know = next(u.we_know for u in m.unknowns if u.type == "BODIES_NOT_READ")
    assert know == ["the capture does not hold the body: 1 request body (ev_1)"]


# ---- what the model says about them -------------------------------------------------------------

def unknowns(path):
    return {(u.type, u.entity): u for u in build(list(parse_items(path)), "app").unknowns}


def test_a_script_read_once_is_not_unread(tmp_path):
    js = "application/javascript"
    whole = har_entry("/a.js", ct=js, size=len(JS), text=JS.decode())
    missing, cached = har_entry("/a.js", ct=js, size=20), har_entry("/a.js", status=304, ct=js, size=0)
    key = ("SCRIPT_NOT_READ", f"script:{HOST}/a.js")
    assert key in unknowns(har(tmp_path, missing, name="1.har"))
    assert "304" in unknowns(har(tmp_path, cached, name="2.har"))[key].we_know[0]
    assert key not in unknowns(har(tmp_path, missing, cached, whole, name="3.har"))


def test_images_and_third_parties_do_not_raise_unread_bodies(tmp_path):
    p = har(tmp_path, har_entry("/api/a", size=2, text="{}"), har_entry("/api/b", size=2, text="{}"),
            har_entry("/logo.png", ct="image/png", size=900),
            har_entry("", url="https://cdn.other.test/v.js", ct="application/javascript", size=900))
    assert not {t for t, _ in unknowns(p)} & {"SCRIPT_NOT_READ", "BODIES_NOT_READ"}


# ---- records ------------------------------------------------------------------------------------

def v1(tmp_path, *argv):
    assert main([*argv, "-w", "app", "--out", str(tmp_path)]) == 0
    doc = json.loads((tmp_path / "app" / "model.v1.json").read_text())
    assert check(doc) == []
    jsonschema = pytest.importorskip("jsonschema")
    with open(SCHEMA, encoding="utf-8") as f:
        assert not list(jsonschema.Draft202012Validator(json.load(f)).iter_errors(doc))
    return doc


def balanced(c):
    return c["records"] == c["modeled"] + c["noise"] + c["excluded"] + c["rejected"] and "unaccounted" not in c


def test_every_record_has_one_disposition_and_a_reason(tmp_path, capsys):
    p = har(tmp_path, har_entry("/api/a", size=2, text="{}"), har_entry("/api/slow", status=0),
            har_entry("", url="data:image/png;base64,AAAA"), "not an entry",
            har_entry("/..%2f..%2fetc/passwd", size=2, text="{}"), har_entry("/api/b", size=2, text="{}"))
    doc = v1(tmp_path, p)
    c = doc["capture"]
    assert balanced(c) and c["complete"] is False
    assert (c["records"], c["modeled"], c["noise"], c["rejected"]) == (6, 2, 1, 3)
    assert c["rejected_reasons"] == {"no_response": 1, "not_http": 1, "unreadable": 1}
    assert [(r["record"], r["reason"]) for r in c["rejected_at"]] == [(2, "no_response"), (3, "not_http"), (4, "unreadable")]
    # the number survives skipped records: the last request is record 6, though it is only the third exchange
    assert {r["url"].rsplit("/", 1)[1]: r["record"] for r in doc["receipts"].values()}["b"] == 6
    out = capsys.readouterr().out
    assert "3 of 6 records" in out and "never got a response (h.har record 2)" in out and "/api/slow" not in out
    context = json.loads((tmp_path / "app" / "context.json").read_text())
    assert context["coverage"]["records"]["rejected"] == 3
    assert "CAPTURE_ITEMS_SKIPPED" in {u["type"] for u in context["unknowns"]}


def test_a_data_url_alone_is_not_lost_traffic(tmp_path):
    doc = v1(tmp_path, har(tmp_path, har_entry("/api/a", size=2, text="{}"), har_entry("", url="data:text/plain,x")))
    assert doc["capture"]["complete"] is True and doc["capture"]["rejected"] == 1
    assert "CAPTURE_ITEMS_SKIPPED" not in {n["kind"] for n in doc["notes"]}


def test_filtered_rows_are_excluded_not_lost(tmp_path):
    recs = [{"id": i, "host": HOST, "method": "GET", "path": f"/api/{s}", "is_tls": True, "source": s,
             "raw": b64(raw_request(path=f"/api/{s}")), "response": {"status_code": 200, "raw": b64(raw_response())}}
            for i, s in enumerate(("intercept", "automate", "intercept"))]
    recs.append({**recs[0], "response": None})
    p = tmp_path / "caido.json"
    p.write_text(json.dumps(recs))
    c = v1(tmp_path, str(p), "--skip-tools", "automate")["capture"]
    assert balanced(c) and (c["records"], c["modeled"], c["excluded"], c["rejected"]) == (4, 2, 1, 1)
    assert c["rejected_at"] == [{"source": "caido.json", "record": 4, "reason": "no_response"}]


def test_counts_add_up_across_merged_roles(tmp_path):
    a = har(tmp_path, har_entry("/api/a", size=2, text="{}"), har_entry("/api/x", status=0), name="a.har")
    b = har(tmp_path, har_entry("/api/a", size=2, text="{}"), har_entry("/api/y", status=0), name="b.har")
    v1(tmp_path, a, "--role", "anon")
    c = v1(tmp_path, b, "--role", "user")["capture"]
    assert balanced(c) and (c["records"], c["modeled"], c["rejected"]) == (4, 2, 2)
    assert [r["source"] for r in c["rejected_at"]] == ["a.har", "b.har"]
