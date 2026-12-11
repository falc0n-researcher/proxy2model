"""Every endpoint, code reference, operation and parameter belongs to the thing it was seen on, and to nothing else."""

import glob
import json
import os

import pytest

from proxy2model import parse_items
from proxy2model.cli import main
from proxy2model.core.model import build
from proxy2model.core.v1 import check, to_v1

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WWW, ADMIN, STATIC = "www.p2m.test", "admin.p2m.test", "static.p2m.test"
REPORTS = "/api/reports"


def entry(method, url, body=None, ct="application/json", rct="application/json", text="{}", referer=None, status=200):
    url = url if "://" in url else f"https://{WWW}{url}"
    rq = {"method": method, "url": url, "headers": [{"name": "Referer", "value": referer}] if referer else []}
    if body is not None:
        rq["postData"] = {"mimeType": ct, "text": body if isinstance(body, str) else json.dumps(body)}
        rq["headers"].append({"name": "Content-Type", "value": ct})
    return {"request": rq, "response": {"status": status, "headers": [{"name": "Content-Type", "value": rct}],
                                        "content": {"mimeType": rct, "size": len(text), "text": text}}}


def page(host):
    return entry("GET", f"https://{host}/", rct="text/html", text="<html></html>")


def script(code, url="/app.js", referer=f"https://{WWW}/"):
    return entry("GET", url, rct="application/javascript", text=code, referer=referer)


def model(tmp_path, *entries):
    p = tmp_path / "c.har"
    p.write_text(json.dumps({"log": {"entries": list(entries)}}))
    doc = to_v1(build(list(parse_items(str(p))), "app", scope=["p2m.test"]))
    assert check(doc) == []
    jsonschema = pytest.importorskip("jsonschema")
    with open(os.path.join(ROOT, "schema", "model-v1.schema.json"), encoding="utf-8") as f:
        assert not list(jsonschema.Draft202012Validator(json.load(f)).iter_errors(doc))
    return doc


def named(doc):
    """Endpoints the code is cited for: {"GET host/path"}."""
    cited = {f"{e['method']} {e['host']}{e['path_template']}" for e in doc["endpoints"] if e["named_in_js"]}
    with_receipt = {f"{e['method']} {e['host']}{e['path_template']}" for e in doc["endpoints"]
                    if any(r["kind"] == "js_reference" for r in e["evidence"])}
    assert cited == with_receipt
    return cited


def unclear(doc):
    return [n for n in doc["notes"] if n["kind"] == "REFERENCE_AMBIGUOUS"]


def endpoint(doc, method, path, host=WWW):
    return next(e for e in doc["endpoints"] if (e["method"], e["host"], e["path_template"]) == (method, host, path))


# ---- published ids ------------------------------------------------------------------------------

def test_published_endpoint_ids_do_not_change():
    """The file was written before the identity rules were tightened. An id that has to change is a decision for the
    CHANGELOG, not a side effect: downstream tools keep notes against these."""
    with open(os.path.join(ROOT, "tests", "data", "endpoint-ids.json"), encoding="utf-8") as f:
        golden = json.load(f)
    files = {os.path.basename(p): p for d in ("samples", "schema/fixtures", "tests/data")
             for p in glob.glob(os.path.join(ROOT, d, "*.*"))}
    present = [n for n in golden if n in files]
    assert "lab.har" in present
    for name in present:
        doc = to_v1(build(list(parse_items(files[name])), "a"))
        got = {e["id"]: f"{e['method']} {e['host']}{e['path_template']}" for e in doc["endpoints"]}
        assert got == golden[name], name


@pytest.mark.parametrize("paths,expected", [
    (["/api/o/7", "/api/o/007", "/api/o/recent"], ["/api/o/recent", "/api/o/{id}"]),
    (["/api/v1/a", "/api/v2/a"], ["/api/v1/a", "/api/v2/a"]),
    (["/api/f/a%2Fb", "/api/f/a/b"], ["/api/f/a%2Fb", "/api/f/a/b"]),
    (["/api/T", "/api/t"], ["/api/T", "/api/t"]),
    (["/api/s", "/api/s/"], ["/api/s", "/api/s/"]),
])
def test_paths_that_differ_stay_apart(tmp_path, paths, expected):
    assert [e["path_template"] for e in model(tmp_path, *[entry("GET", p) for p in paths])["endpoints"]] == expected


# ---- which host a reference means ---------------------------------------------------------------

BOTH_HOSTS = [page(WWW), page(ADMIN), entry("GET", REPORTS), entry("GET", f"https://{ADMIN}{REPORTS}")]


@pytest.mark.parametrize("ref,expected", [
    (script(f'fetch("{REPORTS}")'), WWW),
    (script(f'fetch("{REPORTS}")', f"https://{STATIC}/app.js", f"https://{ADMIN}/"), ADMIN),     # the page, not the CDN
    (script(f'http.get("{REPORTS}")'), WWW),
    (script(f'fetch("https://{ADMIN}{REPORTS}")'), ADMIN),
    (script(f'fetch("{REPORTS}")', f"https://{ADMIN}/app.js", None), ADMIN),                     # no Referer: its own host
    (entry("GET", f"https://{ADMIN}/form", rct="text/html", text=f'<form action="{REPORTS}">'), ADMIN),
])
def test_a_relative_url_is_cited_for_its_page_host_only(tmp_path, ref, expected):
    doc = model(tmp_path, *BOTH_HOSTS, ref)
    assert named(doc) == {f"GET {expected}{REPORTS}"} and not unclear(doc)


@pytest.mark.parametrize("ref", [
    script("fetch(`${base}/api/reports`)"),
    script(f'fetch("{REPORTS}")', f"https://{STATIC}/app.js", None),
    script(f'fetch("{REPORTS}")', f"https://{STATIC}/chunk.js", f"https://{STATIC}/app.js"),     # imported by a script
])
def test_an_unknown_host_is_cited_for_no_one(tmp_path, ref):
    doc = model(tmp_path, *BOTH_HOSTS, ref)
    assert named(doc) == set()
    (note,) = unclear(doc)
    assert note["subject"] == f"reference:* {REPORTS}" or note["subject"] == f"reference:GET {REPORTS}"
    assert all(e.get("path_named_in_js") for e in doc["endpoints"] if e["path_template"] == REPORTS)


def test_a_fetch_is_not_moved_to_another_host_that_has_the_path(tmp_path):
    doc = model(tmp_path, page(WWW), entry("GET", f"https://{ADMIN}{REPORTS}"), script(f'fetch("{REPORTS}")'))
    assert named(doc) == {f"* {WWW}{REPORTS}"}
    assert endpoint(doc, "*", REPORTS)["state"] == "named_but_unreached"


@pytest.mark.parametrize("code", ["fetch(`${base}/api/reports`)", f'http.get("{REPORTS}")'])
def test_an_unpinned_path_is_matched_when_one_host_has_it(tmp_path, code):
    doc = model(tmp_path, page(WWW), entry("GET", f"https://{ADMIN}{REPORTS}"), script(code))
    assert named(doc) == {f"GET {ADMIN}{REPORTS}"}


# ---- which method -------------------------------------------------------------------------------

@pytest.mark.parametrize("code,expected", [
    ('fetch("/api/o")', {"GET"}), ('fetch("/api/o",{method:"POST"})', {"POST"}), ('x.put("/api/o")', {"PUT"}),
    ('fetch("/api/o",opts)', set()), ('var u="/api/o"', set()),
])
def test_an_unknown_method_is_not_cited_for_every_method(tmp_path, code, expected):
    doc = model(tmp_path, page(WWW), entry("GET", "/api/o"), entry("POST", "/api/o", {}), script(code))
    assert named(doc) == {f"{m} {WWW}/api/o" for m in expected}
    assert len(unclear(doc)) == (not expected)
    if not expected:
        assert f"GET {WWW}/api/o, POST {WWW}/api/o" not in json.dumps(doc["endpoints"])


def test_a_plain_fetch_is_not_cited_for_a_post(tmp_path):
    doc = model(tmp_path, page(WWW), entry("POST", "/api/o", {}), script('fetch("/api/o")'))
    assert named(doc) == {f"GET {WWW}/api/o"} and endpoint(doc, "GET", "/api/o")["state"] == "named_but_unreached"


def test_an_unclear_reference_is_explained(tmp_path, capsys):
    p = tmp_path / "c.har"
    p.write_text(json.dumps({"log": {"entries": [page(WWW), entry("GET", "/api/o"), entry("POST", "/api/o", {}),
                                                 script('var u="/api/o"')]}}))
    assert main([str(p), "-w", "a", "--out", str(tmp_path)]) == 0
    assert main(["query", "a", "unknowns", "--out", str(tmp_path)]) == 0
    assert main(["query", "a", "code vs runtime", "--out", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "1 path(s) in code fit more than one API" in out and "REFERENCE_AMBIGUOUS" in out
    assert "2 of these on a path code names" in out


# ---- ports --------------------------------------------------------------------------------------

def test_another_port_is_another_application(tmp_path):
    doc = model(tmp_path, entry("GET", "/api/p"), entry("GET", f"https://{WWW}:8443/api/p", status=403),
                entry("GET", f"https://{WWW}:8443/", rct="text/html", text='<script>fetch("/api/p")</script>'))
    assert {(e["host"], *e["status_families"]) for e in doc["endpoints"]} == {(WWW, "2xx"), (f"{WWW}:8443", "4xx")}
    assert named(doc) == {f"GET {WWW}:8443/api/p"}
    assert {r["url"] for r in doc["receipts"].values()} >= {f"https://{WWW}/api/p", f"https://{WWW}:8443/api/p"}


def test_a_host_on_one_port_keeps_its_plain_name(tmp_path):
    doc = model(tmp_path, entry("GET", f"http://{WWW}:3000/api/p"),
                script(f'fetch("http://{WWW}:3000/api/p")', f"http://{WWW}:3000/a.js", f"http://{WWW}:3000/"))
    assert named(doc) == {f"GET {WWW}/api/p"}


# ---- operations and parameters ------------------------------------------------------------------

def test_graphql_operations_without_a_name_are_kept(tmp_path):
    q = lambda body: entry("POST", "/graphql", body)
    doc = model(tmp_path, q({"query": "{ me { id } }"}), q({"query": "mutation { logout }"}),
                q({"query": "# a comment\nfragment F on U { id } query Named { me { ...F } }"}),
                q([{"query": "query InBatch { a }"}, {"query": "subscription { b }"}]),
                q({"extensions": {"persistedQuery": {"sha256Hash": "ab"}}}),
                entry("GET", "/graphql?query=query%20FromUrl%7Bg%7D"))
    post = endpoint(doc, "POST", "/graphql")
    assert post["operations"] == ["InBatch", "Named"]
    assert post["unnamed_operations"] == ["mutation", "persisted query", "query", "subscription"]
    assert endpoint(doc, "GET", "/graphql")["operations"] == ["FromUrl"]


def params(ep):
    return {(p["location"], p["name"]): p["example"] for p in ep["params"]}


def test_a_json_field_is_listed_once(tmp_path):
    doc = model(tmp_path, entry("POST", "/api/s?id=7", {"password": "x", "id": None, "u": {"n": 1}}))
    assert params(endpoint(doc, "POST", "/api/s")) == {
        ("query", "id"): "7", ("body", "id"): "null", ("body", "password"): "[REDACTED]",
        ("body", "u"): '{"n": 1}', ("body", "$.u.n"): None}


def test_one_name_in_the_query_and_the_form_is_two_parameters(tmp_path):
    doc = model(tmp_path, entry("POST", "/api/s?id=7", "id=8", ct="application/x-www-form-urlencoded"))
    assert params(endpoint(doc, "POST", "/api/s")) == {("query", "id"): "7", ("body", "id"): "8"}


def test_a_colon_in_a_path_does_not_lend_its_parameters(tmp_path):
    doc = model(tmp_path, entry("POST", "/v1/accounts", {}), entry("POST", "/v1/accounts:signIn?k=2", {"mail": 1}))
    assert params(endpoint(doc, "POST", "/v1/accounts")) == {}
    assert params(endpoint(doc, "POST", "/v1/accounts:signIn")) == {("query", "k"): "2", ("body", "mail"): "1"}
