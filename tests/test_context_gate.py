"""context.json keeps what a reviewer needs: every pointer resolves in the same file, the capture's limits survive
any cap, and code-only candidates are not counted as observed."""

import copy
import json
import os
import re

import pytest

from proxy2model import parse_items
from proxy2model.cli import main
from proxy2model.core.context import context_package
from proxy2model.core.model import build
from proxy2model.core.v1 import to_v1
from proxy2model.export.openapi import to_openapi

HERE = os.path.dirname(os.path.abspath(__file__))
DATA, SAMPLES = os.path.join(HERE, "data"), os.path.join(HERE, "..", "samples")


def _model(path, name="a", role=None):
    stats: dict = {}
    items = list(parse_items(path, role=role, stats=stats))
    return build(items, name, stats=stats)


CAPTURES = [os.path.join(DATA, "lab.har"), os.path.join(DATA, "missing-script.har"),
            os.path.join(SAMPLES, "burp-history-sample.xml"), os.path.join(SAMPLES, "juiceshop-user.xml")]


@pytest.mark.parametrize("path", CAPTURES)
@pytest.mark.parametrize("cap", [1, 40])
def test_every_pointer_resolves_in_the_same_file(path, cap):
    c = json.loads(json.dumps(context_package(_model(path), cap=cap)))
    text = json.dumps({k: v for k, v in c.items() if k != "evidence"})
    cited = set(re.findall(r"\bev_(\d+)\b", text))
    nums = set()

    def walk(o, key=None):
        if isinstance(o, dict):
            for k, v in o.items():
                walk(v, k)
        elif isinstance(o, list):
            if key == "evidence" and all(isinstance(i, int) for i in o):
                nums.update(map(str, o))
            else:
                for v in o:
                    walk(v, key)
    walk({k: v for k, v in c.items() if k != "evidence"})
    have = {k[3:] for k in c["evidence"]}
    assert cited | nums <= have
    assert os.path.dirname(HERE) not in json.dumps(c) and os.path.expanduser("~") not in json.dumps(c)


def test_the_capture_limits_survive_the_smallest_cap():
    c = context_package(_model(os.path.join(DATA, "missing-script.har")), cap=1)
    assert "SCRIPT_NOT_READ" in {u["type"] for u in c["unknowns"]}
    assert any("not read" in x for x in c["limitations"])
    assert c["coverage"]["endpoints"] == "1/2 (capped)" and c["cap"] == 1
    assert c["limitations"][-1].startswith("something missing from this package may have been cut")
    assert c["coverage"]["sections"]["endpoints"] == {"total": 2, "included": 1, "omitted": 1,
                                                      "complete": False, "selection": "attention"}


def test_one_absence_rule_everywhere_and_it_never_equates_package_with_capture():
    from proxy2model.core.context import ABSENCE_RULE, CONTEXT_RULES
    from proxy2model.report import html
    from proxy2model.cli import mcp
    assert ABSENCE_RULE in CONTEXT_RULES
    src = open(html.__file__).read()
    assert "Absence from this context does not establish absence from the capture" in src
    init = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, ".")
    assert "does not establish absence from the capture" in init["result"]["instructions"]
    for text in (" ".join(CONTEXT_RULES), src, init["result"]["instructions"]):
        assert "absence in the capture, never in the target" not in text
        assert "is an absence in the capture" not in text


def test_code_only_paths_are_not_counted_as_observed():
    c = context_package(_model(os.path.join(DATA, "lab.har")))
    s = c["shape"]
    assert (s["endpoints"], s["endpoints_observed"], s["endpoints_code_only"]) == (3, 2, 1)
    assert any("only named in code" in x for x in c["limitations"])


def test_operations_are_kept_with_their_endpoint():
    c = context_package(_model(os.path.join(SAMPLES, "burp-history-sample.xml")))
    (op,) = c["operations"]
    assert op["label"] == "GetProfile" and op["endpoint"] == "POST /graphql" and op["evidence"]
    assert c["coverage"]["operations"] == "1/1"


def test_evidence_carries_the_record_number_other_outputs_use():
    m = _model(os.path.join(DATA, "lab.har"))
    c = context_package(m)
    assert c["evidence"]["ev_2"]["record"] == 2 and c["evidence"]["ev_2"]["status"] == 403
    v = to_v1(m)
    assert sorted(r["record"] for r in v["receipts"].values()) == sorted(e["record"] for e in c["evidence"].values())


def test_unusable_records_are_located_never_shown(tmp_path):
    with open(os.path.join(DATA, "lab.har"), encoding="utf-8") as f:
        h = json.load(f)
    e = copy.deepcopy(h["log"]["entries"][0])
    e["response"]["status"] = 0
    e["request"]["url"] += "?token=canary-ctx-7f3a"
    h["log"]["entries"].append(e)
    p = tmp_path / "x.har"
    p.write_text(json.dumps(h))
    c = context_package(_model(str(p)))
    rec = c["coverage"]["records"]
    assert rec["rejected"] == 1 and rec["rejected_at"] and rec["complete"] is False
    assert any("could not be used" in x for x in c["limitations"])
    assert "canary-ctx-7f3a" not in json.dumps(c)


def test_a_port_the_host_was_seen_on_is_in_receipts_and_target():
    v = to_v1(_model(os.path.join(SAMPLES, "juiceshop-user.xml"), role="user"))
    assert v["target"] == "http://localhost:3000"
    assert all(r["url"].startswith("http://localhost:3000/") for r in v["receipts"].values())
    assert all(":3000" not in e["host"] for e in v["endpoints"])          # endpoint ids do not change


def test_openapi_body_schemas_say_they_come_from_samples():
    o = to_openapi(_model(os.path.join(SAMPLES, "juiceshop-user.xml"), role="user"))
    schemas = [c["schema"] for ms in o["paths"].values() for op in ms.values() if isinstance(op, dict)
               for part in [op.get("requestBody") or {}, *op.get("responses", {}).values()]
               for c in (part.get("content") or {}).values()]
    assert schemas and all(s["x-proxy2model-schema"] == "sample-derived" for s in schemas)
    assert "sample-derived" in o["info"]["description"]


def test_the_built_file_matches_the_package(tmp_path, capsys):
    out = str(tmp_path / "out")
    assert main([os.path.join(DATA, "missing-script.har"), "-w", "m", "--out", out, "--cap", "1"]) == 0
    with open(os.path.join(out, "m", "context.json"), encoding="utf-8") as f:
        c = json.load(f)
    assert any("not read" in x for x in c["limitations"]) and c["cap"] == 1
