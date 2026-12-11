"""Release gates on a pair of small synthetic captures, held to their independent answer key.

tests/data/lab.har: (1, 2) GET /api/orders/101 and /102 answer 200 and 403, (3) a script whose text names
/api/reports, (4) POST /api/session. tests/data/missing-script.har is the same capture with the script's text
left out: its size (22 bytes) and type are still there. Nothing requests /api/reports. No roles are given.
"""

import json
import os
import shutil

import pytest

from proxy2model.cli import main

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
CAPTURES = ("lab", "missing-script")
PLANTED = [f"P2MTEST{k}918273" for k in ("AUTH", "COOKIE", "PASS", "TOKEN")]


@pytest.fixture(scope="module")
def root(tmp_path_factory):
    o = tmp_path_factory.mktemp("lab")
    for name in CAPTURES:
        shutil.copy(os.path.join(DATA, name + ".har"), o)
        assert main([str(o / f"{name}.har"), "-w", name, "--out", str(o)]) == 0
    return o


def _read(root, name, file="model.v1.json"):
    return json.loads((root / name / file).read_text(encoding="utf-8"))


def _endpoint(doc, path):
    return next((e for e in doc["endpoints"] if e["path_template"] == path), None)


def _cited(doc, endpoint, kind):
    urls = [doc["receipts"][r["request_digest"]]["url"] for r in endpoint["evidence"] if r["kind"] == kind]
    return [u.removeprefix("https://shop.example.invalid") for u in urls]


@pytest.mark.parametrize("name", CAPTURES)
def test_what_both_captures_show(root, name):
    """The script's text changes nothing about the requests: these answers hold with and without it."""
    doc = _read(root, name)
    assert doc["surface"]["counts"]["requests"] == 4 and doc["roles"] == []
    orders = _endpoint(doc, "/api/orders/{id}")
    assert (orders["method"], orders["state"], orders["status_families"]) == ("GET", "observed", ["2xx", "4xx"])
    assert _cited(doc, orders, "traffic") == ["/api/orders/101", "/api/orders/102"]
    assert orders["response_fields"]["200"] == {"$.id": ["integer"], "$.state": ["string"]}
    assert orders["cross_role_flag"] is False                           # no roles given: nothing to conclude
    session = _endpoint(doc, "/api/session")
    assert session["method"] == "POST" and session["response_fields"]["200"] == {"$.token": ["string"]}
    assert "password" in {p["name"] for p in session["params"]}
    assert _endpoint(doc, "/app.js") is None                            # a script is not a business API


def test_a_route_named_in_code_cites_its_script(root):
    doc = _read(root, "lab")
    reports = _endpoint(doc, "/api/reports")
    assert reports["state"] == "named_but_unreached" and reports["status_families"] == []
    assert _cited(doc, reports, "js_reference") == ["/app.js"] and _cited(doc, reports, "traffic") == []
    assert _endpoint(_read(root, "missing-script"), "/api/reports") is None     # no text, so no claim


@pytest.mark.parametrize("name", CAPTURES)
def test_no_planted_secret_is_written(root, name):
    for dirpath, _, files in os.walk(root / name):
        for f in files:
            with open(os.path.join(dirpath, f), "rb") as h:
                data = h.read()
            assert not [p for p in PLANTED if p.encode() in data], f


def test_a_missing_script_body_is_reported(root):
    """The script went unread, so both outputs must say so; the capture that has its text must not."""
    def about_script(name):
        return ([u for u in _read(root, name, "context.json")["unknowns"] if "app.js" in json.dumps(u)],
                [n for n in _read(root, name)["notes"] if "app.js" in json.dumps(n)])
    assert about_script("lab") == ([], [])
    in_context, in_v1 = about_script("missing-script")
    assert in_context and in_v1
    script = next(r for r in _read(root, "missing-script")["receipts"].values() if r["url"].endswith("/app.js"))
    assert script["response"]["gap"] == "missing" and script["record"] == 3
    assert _read(root, "missing-script")["capture"]["bodies_not_read"] == {"response": {"missing": 1}}
