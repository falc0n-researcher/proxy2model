"""The v1 model: the schema contract, the evidence rule, the golden fixture it is held to, the site model
(`surface`), and the five MCP tools over it."""

import copy
import json
import os

import pytest

from proxy2model.cli import main
from proxy2model.cli.mcp import TOOLS, handle
from proxy2model.core.v1 import check, endpoint_id, request_digest, to_v1, families, cross_role
from proxy2model.ingest.extract import extract_js_refs
from proxy2model.ingest.parse import _ts, parse_items

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCHEMA = os.path.join(ROOT, "schema", "model-v1.schema.json")
FIX = os.path.join(ROOT, "schema", "fixtures")
PLANTED = ("s3cr3tSESSIONv4lue123456", "hunter2", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIi", "user@shop.p2m.test")


@pytest.fixture(scope="module")
def out(tmp_path_factory):
    o = tmp_path_factory.mktemp("v1")
    for har, role in (("shop-anon.har", "anon"), ("shop-user.har", "user")):
        assert main([os.path.join(FIX, har), "-w", "shop", "--role", role, "--out", str(o)]) == 0
    return str(o)


@pytest.fixture(scope="module")
def doc(out):
    with open(os.path.join(out, "shop", "model.v1.json"), encoding="utf-8") as f:
        return json.load(f)


def _validator():
    jsonschema = pytest.importorskip("jsonschema")
    with open(SCHEMA, encoding="utf-8") as f:
        schema = json.load(f)
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


# ---- the contract -------------------------------------------------------------------------------

def test_build_writes_a_valid_v1_model(doc):
    errors = sorted(_validator().iter_errors(doc), key=lambda e: list(e.path))
    assert not errors, [f"{list(e.path)}: {e.message}" for e in errors[:5]]
    assert check(doc) == []


def test_matches_the_golden_fixture(doc):
    with open(os.path.join(FIX, "expected-endpoints.json"), encoding="utf-8") as f:
        golden = json.load(f)
    assert doc["target"] == golden["target"] and doc["roles"] == golden["roles"]
    got = [{**{k: e[k] for k in ("id", "method", "host", "path_template", "state", "named_in_js", "roles_seen",
                                 "status_by_role", "cross_role_reason")},
            "params": [[p["location"], p["name"]] for p in e["params"]]} for e in doc["endpoints"]]
    assert got == golden["endpoints"]


def test_the_three_differentiators_are_present(doc):
    by = {(e["method"], e["path_template"]): e for e in doc["endpoints"]}
    # named but unreached: the bundle names it, nobody requested it, the script is the receipt
    hidden = by[("POST", "/api/internal/export")]
    assert hidden["state"] == "named_but_unreached" and hidden["status_families"] == []
    assert {r["kind"] for r in hidden["evidence"]} == {"js_reference"}
    assert doc["receipts"][hidden["evidence"][0]["request_digest"]]["url"].endswith("/static/app.js")
    # cross-role: anon 401 vs user 200 on /api/me; only the user ever tried the cart
    assert by[("GET", "/api/me")]["cross_role_reason"] == "status_divergence"
    assert by[("POST", "/api/cart/items")]["cross_role_reason"] == "partial_reach"
    assert by[("GET", "/api/admin/users")]["cross_role_flag"] is False      # both denied: no divergence
    # receipts: every reference resolves to a masked request
    for e in doc["endpoints"]:
        for r in e["evidence"] + [p["evidence_ref"] for p in e["params"]]:
            assert r["request_digest"] in doc["receipts"]


def test_no_planted_secret_survives(out):
    for name in ("model.v1.json",):
        text = open(os.path.join(out, "shop", name), encoding="utf-8").read()
        for s in PLANTED:
            assert s not in text, f"{s} leaked into {name}"


def test_output_is_deterministic(out, doc, capsys):
    assert main(["export-v1", "shop", "--out", out]) == 0
    again = json.loads(capsys.readouterr().out)
    assert again == doc


def test_endpoint_id_is_the_canonical_rule():
    assert endpoint_id("GET", "shop.p2m.test", "/api/me") == "ep_e0c3a83feed6"
    assert request_digest("shop.har", 3, "GET", "https://a.test/x", "").startswith("sha256:")


def test_cross_role_rule():
    assert cross_role(["anon", "user"], ["user"], {"user": ["2xx"]}, True) == "partial_reach"
    assert cross_role(["anon", "user"], ["anon", "user"], {"anon": ["4xx"], "user": ["2xx"]}, True) == "status_divergence"
    assert cross_role(["anon", "user"], ["anon", "user"], {"anon": ["2xx"], "user": ["2xx"]}, True) is None
    assert cross_role(["user"], ["user"], {"user": ["2xx"]}, True) is None          # one role: nothing to compare
    assert cross_role(["anon", "user"], [], {}, False) is None
    assert families([200, 204, 403, None, 999]) == ["2xx", "4xx"]


# ---- the checker catches what JSON Schema cannot ------------------------------------------------

def test_check_rejects_claims_without_resolvable_evidence(doc):
    bad = copy.deepcopy(doc)
    bad["endpoints"][0]["evidence"] = []
    assert any("no evidence" in p for p in check(bad))

    bad = copy.deepcopy(doc)
    first = bad["endpoints"][0]["evidence"][0]["request_digest"]
    del bad["receipts"][first]
    assert any("has no receipt" in p for p in check(bad))

    bad = copy.deepcopy(doc)
    ep = next(e for e in bad["endpoints"] if e["state"] == "observed")
    ep["evidence"] = [r for r in ep["evidence"] if r["kind"] == "js_reference"] or [
        {**ep["evidence"][0], "kind": "js_reference"}]
    assert any("no traffic evidence" in p for p in check(bad))

    bad = copy.deepcopy(doc)
    bad["endpoints"][0]["id"] = "ep_000000000000"
    assert any("canonical id" in p for p in check(bad))

    bad = copy.deepcopy(doc)
    ep = next(e for e in bad["endpoints"] if e["cross_role_flag"])
    ep["cross_role_flag"], ep["cross_role_reason"] = False, None
    assert any("cross-role" in p for p in check(bad))

    bad = copy.deepcopy(doc)
    bad["endpoints"].reverse()
    assert any("not sorted" in p for p in check(bad))


def test_old_models_convert(out, capsys):
    """A model.json built before v1 existed still exports (the MCP and export-v1 read it)."""
    os.remove(os.path.join(out, "shop", "model.v1.json"))
    try:
        assert main(["export-v1", "shop", "--out", out]) == 0
        assert check(json.loads(capsys.readouterr().out)) == []
    finally:
        assert main(["build", os.path.join(FIX, "shop-user.har"), "-w", "shop", "--role", "user",
                     "--out", out]) == 0


# ---- the JS extractor on the fixture's bundle ---------------------------------------------------

def test_js_extractor_on_the_fixture_bundle():
    with open(os.path.join(FIX, "shop-anon.har"), encoding="utf-8") as f:
        har = json.load(f)
    js = next(e["response"]["content"]["text"] for e in har["log"]["entries"]
              if e["request"]["url"].endswith("/static/app.js"))
    refs = {(m, h, p) for m, h, p, _ in extract_js_refs(js)}
    assert (None, None, "/api/products") in refs                  # fetch with a query string
    assert (None, None, "/api/products/{param}") in refs          # template literal
    assert ("POST", None, "/api/cart/items") in refs              # axios.post
    assert ("DELETE", None, "/api/orders/{param}") in refs        # concatenation + method option
    assert (None, None, "/api/admin/users") in refs               # a bare API-looking string
    assert ("PUT", None, "/api/profile") in refs                  # XHR.open
    assert ("POST", None, "/api/internal/export") in refs
    assert (None, "cdn.analytics.example", "/collect") in refs    # absolute URL keeps its host


# ---- timestamps --------------------------------------------------------------------------------

def test_capture_times_become_iso():
    assert _ts("2026-12-01T10:00:00.000Z") == "2026-12-01T10:00:00.000Z"
    assert _ts("Thu Oct 01 02:32:04 IST 2026") == "2026-10-01T02:32:04"
    assert _ts("yesterday") is None and _ts("") is None
    ex = next(parse_items(os.path.join(FIX, "shop-anon.har"), role="anon"))
    assert ex.ts == "2026-12-01T10:00:00.000Z"


def test_captured_at_is_the_latest_request(doc):
    assert doc["captured_at"] == "2026-12-01T11:00:05.000Z"


# ---- MCP over the v1 model ----------------------------------------------------------------------

def call(out, name, **arguments):
    r = handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": name, "arguments": arguments}}, out)["result"]
    return r["isError"], r["content"][0]["text"]


def test_mcp_lists_the_v1_tools():
    names = {t["name"] for t in TOOLS}
    assert {"list_endpoints", "endpoint_detail", "unreached_surface", "auth_matrix", "evidence"} <= names


def test_mcp_list_endpoints_filters(out):
    err, text = call(out, "list_endpoints", app="shop", filter={"state": "named_but_unreached"})
    assert not err
    rows = json.loads(text)
    assert rows["total"] == 3 and {r["state"] for r in rows["endpoints"]} == {"named_but_unreached"}
    err, text = call(out, "list_endpoints", app="shop", filter={"cross_role_only": True, "role": "anon"})
    assert [r["path_template"] for r in json.loads(text)["endpoints"]] == ["/api/me", "/api/products/{id}"]
    err, text = call(out, "list_endpoints", app="shop", limit=2)
    assert json.loads(text)["truncated"] is True


def test_mcp_detail_unreached_matrix_and_evidence(out, doc):
    me = next(e for e in doc["endpoints"] if e["path_template"] == "/api/me")
    err, text = call(out, "endpoint_detail", app="shop", id=me["id"])
    assert not err and json.loads(text) == me

    err, text = call(out, "unreached_surface", app="shop")
    un = json.loads(text)["unreached"]
    assert all(u["named_by"] for u in un)

    err, text = call(out, "auth_matrix", app="shop", flagged_only=True)
    m = json.loads(text)
    assert m["roles"] == ["anon", "user"]
    row = next(r for r in m["rows"] if r["endpoint"].endswith("/api/me"))
    assert row["by_role"] == {"anon": ["4xx"], "user": ["2xx"]}
    cart = next(r for r in m["rows"] if r["endpoint"].endswith("/api/cart/items"))
    assert cart["by_role"]["anon"] is None

    err, text = call(out, "evidence", app="shop", ref=me["evidence"][0]["request_digest"])
    rec = json.loads(text)
    assert not err and rec["request_digest"] == me["evidence"][0]["request_digest"]
    assert all(s not in text for s in PLANTED)


@pytest.mark.parametrize("name,args,needle", [
    ("endpoint_detail", {"app": "shop", "id": "../../etc"}, "ep_"),
    ("endpoint_detail", {"app": "shop", "id": "ep_000000000000"}, "no endpoint"),
    ("evidence", {"app": "shop", "ref": "sha256:zz"}, "request_digest"),
    ("list_endpoints", {"app": "../shop"}, "letters"),
    ("list_endpoints", {"app": "shop", "filter": {"sql": "1"}}, "unknown filter"),
    ("list_endpoints", {"app": "shop", "limit": 10_000}, "limit"),
    ("list_endpoints", {"app": "nope"}, "no model"),
])
def test_mcp_v1_tools_refuse_bad_input(out, name, args, needle):
    err, text = call(out, name, **args)
    assert err and needle in text


# ---- endpoint extras (schema 1.1) --------------------------------------------------------------

def test_json_responses_have_shapes(doc):
    assert any(e.get("response_fields") for e in doc["endpoints"])


def test_analytics_cookies_are_not_credentials():
    from proxy2model.ingest.parse import _credentials
    names = ["_ga", "_hjSessionUser_362631", "_hjSession_362631", "_uetsid", "hubspotutk", "sessionid",
             "UserMatchHistory", "MUID", "CLID", "bcookie", "lidc", "AnalyticsSyncHistory", "utm_source"]
    assert _credentials([], names, []) == ["cookie:sessionid"]


# ---- the surface (schema 1.1) -------------------------------------------------------------------

SITE_HAR = os.path.join(HERE, "data", "site.har")


@pytest.fixture(scope="module")
def site_doc(tmp_path_factory):
    o = str(tmp_path_factory.mktemp("site"))
    assert main([SITE_HAR, "-w", "site", "--out", o]) == 0
    with open(os.path.join(o, "site", "model.v1.json"), encoding="utf-8") as f:
        return json.load(f)


def test_engine_writes_a_valid_surface(site_doc, doc):
    for d in (site_doc, doc):
        assert d["schema_version"] == "1.1.0"
        assert not list(_validator().iter_errors(d))
        assert check(d) == []
    s = site_doc["surface"]
    assert [p["title"] for p in s["pages"]][0] == "Brochure & Co | Web security"
    names = {t["name"] for t in s["tech"]}
    assert {"WordPress", "nginx", "PHP", "jQuery", "Cloudflare"} <= names, names
    assert {c["name"]: c["purpose"] for c in s["cookies"]}["_hjSessionUser_362631"] == "tracking"
    blob = json.dumps(site_doc)
    for p in ("q1w2e3r4t5y6u7i8o9p0", "ada@example.test", "GA1.1.1234567890"):
        assert p not in blob, p


def _entry(method, url, status=200, mime="application/json", text="{}", cookie=None, body=None):
    req = {"method": method, "url": url, "headers": [{"name": "Cookie", "value": cookie}] if cookie else []}
    if body is not None:
        req["headers"].append({"name": "Content-Type", "value": "application/json"})
        req["postData"] = {"mimeType": "application/json", "text": json.dumps(body)}
    return {"startedDateTime": "2026-12-10T09:00:00Z", "request": req,
            "response": {"status": status, "headers": [{"name": "Content-Type", "value": mime}],
                         "content": {"mimeType": mime, "text": text}}}


def _build_har(entries, name, tmp_path):
    path = tmp_path / f"{name}.har"
    path.write_text(json.dumps({"log": {"version": "1.2", "entries": entries}}), encoding="utf-8")
    assert main([str(path), "-w", name, "--out", str(tmp_path)]) == 0
    with open(tmp_path / name / "model.v1.json", encoding="utf-8") as f:
        d = json.load(f)
    assert not list(_validator().iter_errors(d))
    assert check(d) == []
    return d


def test_noise_is_set_aside_and_never_mapped(tmp_path):
    """Scanner probes, bot-detection sensors and 404 floods are counted, never pages or endpoints."""
    site, app, sid = "https://www.big.p2m.test", "https://app.big.p2m.test", "sid=bigSESSIONsecret0987654321"
    entries = [_entry("GET", f"{site}/", mime="text/html", text="<title>Home</title>")]
    for k in range(10):
        entries += [
            _entry("GET", f"{site}/..%2f..%2fetc/passwd?k={k}", 400, "text/html", "<html>bad</html>"),
            _entry("TRACE", f"{site}/", 405, "text/html", ""),
            _entry("POST", f"{site}/cdn-cgi/challenge-platform/h/b/jsd/r/{k}", body={"wp": "xyz", "s": "abc"}),
            _entry("POST", f"{app}/_sec/cp_challenge/verify", body={"sensor_data": "2;0;3;0"}),
            _entry("GET", f"{site}/missing-{k}.php", 404, "text/html", "<title>Not found</title>"),
            _entry("GET", f"{app}/api/v2/users/me", text='{"id":7,"email":"bigUSER@big.p2m.test"}', cookie=sid),
            _entry("POST", f"{app}/graphql", cookie=sid, body=(
                {"operationName": "GetCart", "query": "query GetCart { cart { id } }"} if k % 2 else
                {"query": "mutation AddToWishlist($sku: String!) { add(sku: $sku) { ok } }"})),
        ]
    d = _build_har(entries, "big", tmp_path)
    counts = d["surface"]["counts"]
    assert (counts["probes"], counts["bot_detection"]) == (20, 20), counts
    assert [(p["host"], p["path"]) for p in d["surface"]["pages"]] == [("www.big.p2m.test", "/")]
    eps = {e["path_template"]: e for e in d["endpoints"]}
    assert set(eps) == {"/api/v2/users/me", "/graphql"}
    assert eps["/graphql"]["operations"] == ["AddToWishlist", "GetCart"]
    assert eps["/api/v2/users/me"]["response_fields"]["200"] == {"$.email": ["email"], "$.id": ["integer"]}
    assert "bigUSER" not in json.dumps(d) and "bigSESSION" not in json.dumps(d)


def test_a_long_page_is_read_whole(tmp_path):
    """The kept response pane stops at 20,000 characters; links and forms past it still count (indusface.com)."""
    body = ("<!doctype html><title>Long home</title>" + "<p>filler text for a long page</p>" * 2000
            + '<a href="/late-page/">late</a> <a href="https://www.long.p2m.test/products/x/">x</a>'
            + '<form action="/late-form" method="post"><input name="email"><input name="company"></form>')
    assert len(body) > 60000
    s = _build_har([_entry("GET", "https://www.long.p2m.test/", mime="text/html", text=body)], "long", tmp_path)["surface"]
    assert [p["path"] for p in s["linked_pages"]] == ["/late-page/", "/products/x/"], s["linked_pages"]
    assert [(f["action"], f["inputs"]) for f in s["forms"]] == [("/late-form", ["email", "company"])]
    assert s["pages"][0]["title"] == "Long home"
