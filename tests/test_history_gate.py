"""Diff and history: a capture built twice is the same build, one change reads as one change, and `diff` and
`changes` say the same thing about it."""

import copy
import json
import os

import pytest

from proxy2model.cli import main

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
OUTPUTS = ("model.json", "model.v1.json", "context.json", "openapi.json", "exports/graph.json",
           "exports/graph.graphml", "exports/build.svg", "inputs/_default.jsonl")


def _lab():
    with open(os.path.join(DATA, "lab.har"), encoding="utf-8") as f:
        return json.load(f)


def _variant(tmp_path, name, change):
    h = _lab()
    change(h["log"]["entries"])
    p = tmp_path / f"{name}.har"
    p.write_text(json.dumps(h))
    return str(p)


def _clone(es, i, **kw):
    e = copy.deepcopy(es[i])
    e["request"].update(kw)
    es.append(e)


def _two_builds(tmp_path, name, change):
    out = str(tmp_path / "out")
    assert main([os.path.join(DATA, "lab.har"), "-w", name, "--out", out]) == 0
    assert main([_variant(tmp_path, name, change), "-w", name, "--out", out]) == 0
    return out


def _run(capsys, *argv):
    capsys.readouterr()
    code = main(list(argv))
    r = capsys.readouterr()
    return code, r.out, r.err


def test_the_same_capture_twice_gives_the_same_files_and_no_drift(tmp_path, capsys):
    a, b = str(tmp_path / "a"), str(tmp_path / "b")
    for out in (a, b, a):
        assert main([os.path.join(DATA, "lab.har"), "-w", "lab", "--out", out]) == 0
    for f in OUTPUTS:
        with open(os.path.join(a, "lab", f), "rb") as x, open(os.path.join(b, "lab", f), "rb") as y:
            assert x.read() == y.read(), f
    code, out, _ = _run(capsys, "diff", "lab", "--out", a, "--json")
    assert code == 0 and json.loads(out)["same"] is True
    code, out, _ = _run(capsys, "changes", "lab", "--against-build", "previous", "--out", a)
    assert code == 0 and "No drift" in out


def test_one_change_reads_as_one_change_with_code_and_traffic_cited_apart(tmp_path, capsys):
    url = lambda es: es[1]["request"]["url"].rsplit("/", 2)[0] + "/reports"        # noqa: E731
    out = _two_builds(tmp_path, "rep", lambda es: _clone(es, 1, url=url(es)))
    d = json.loads(_run(capsys, "diff", "rep", "--out", out, "--json")[1])
    assert d["summary"]["total"] == 1 and d["summary"]["changed"] == 1
    (c,) = d["changed"]
    assert c["label"] == "GET /api/reports" and c["changes"][0]["to"] == "BOTH"
    assert c["code_evidence"] and c["traffic_evidence"] and not set(c["code_evidence"]) & set(c["traffic_evidence"])
    text = _run(capsys, "changes", "rep", "--against-build", "previous", "--out", out)[1]
    assert "+1 appeared, ~0 changed, -0 gone" in text and "gap closed" in text


@pytest.mark.parametrize("name,change,expect", [
    ("status", lambda es: es[1]["response"].update(status=500), "statuses 403 → 500"),
    ("post", lambda es: _clone(es, 1, method="POST"), "POST /api/orders/{id}"),
    ("origin", lambda es: _clone(es, 1, url=es[1]["request"]["url"].replace("shop.", "other.")),
     "other.example.invalid"),
])
def test_diff_and_changes_report_the_same_change(tmp_path, capsys, name, change, expect):
    out = _two_builds(tmp_path, name, change)
    assert expect in _run(capsys, "diff", name, "--out", out)[1]
    text = _run(capsys, "changes", name, "--against-build", "previous", "--out", out)[1]
    assert expect in text and "No drift" not in text


def test_a_new_id_on_a_known_template_is_not_drift(tmp_path, capsys):
    out = _two_builds(tmp_path, "ids", lambda es: _clone(es, 1, url=es[1]["request"]["url"].rsplit("/", 1)[0] + "/555"))
    assert json.loads(_run(capsys, "diff", "ids", "--out", out, "--json")[1])["same"] is True


def test_gone_says_absence_is_not_removal_and_cites_the_older_build(tmp_path, capsys):
    out = _two_builds(tmp_path, "drop", lambda es: es.pop(2))          # the script is not in the new capture
    text = _run(capsys, "diff", "drop", "--out", out)[1]
    assert "does not show the app removed it" in text and "* /api/reports" in text and "ev_3" in text
    text = _run(capsys, "changes", "drop", "--against-build", "previous", "--out", out)[1]
    assert "older build ev_3" in text


def test_first_and_missing_builds_are_explained(tmp_path, capsys):
    out = str(tmp_path / "out")
    code, _, err = _run(capsys, "builds", "lab", "--out", out)
    assert code == 2 and "run `proxy2model build` first" in err
    assert main([os.path.join(DATA, "lab.har"), "-w", "lab", "--out", out]) == 0
    for argv in (("diff", "lab"), ("changes", "lab", "--against-build", "previous")):
        code, _, err = _run(capsys, *argv, "--out", out)
        assert code == 2 and "only one build" in err
    assert main([os.path.join(DATA, "lab.har"), "-w", "lab", "--out", out]) == 0
    for argv, said in ((("diff", "lab", "1", "9"), "no build #9"), (("diff", "lab", "1", "x"), "no build matches 'x'"),
                       (("diff", "lab", "2", "2"), "compared with itself"),
                       (("changes", "lab", "--against-build", "9"), "no build #9")):
        code, _, err = _run(capsys, *argv, "--out", out)
        assert code == 2 and said in err, argv



def test_a_diff_across_tool_versions_says_so(tmp_path, monkeypatch, capsys):
    """After an upgrade the same capture can read differently: the diff says which version made each build."""
    import proxy2model
    out = str(tmp_path / "out")
    lab = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "lab.har")
    monkeypatch.setattr(proxy2model, "__version__", "0.9.0")         # an older release made the first build
    assert main([lab, "-w", "v", "--out", out]) == 0
    monkeypatch.undo()
    assert main([lab, "-w", "v", "--out", out]) == 0
    capsys.readouterr()
    assert main(["diff", "v", "--out", out]) == 0
    assert "made by proxy2model 0.9.0" in capsys.readouterr().out
    assert main(["diff", "v", "--json", "--out", out]) == 0
    d = json.loads(capsys.readouterr().out)
    assert d["from"]["version"] == "0.9.0" and d["to"]["version"] == proxy2model.__version__
    assert main([lab, "-w", "v", "--out", out]) == 0                  # same version both sides: no note
    capsys.readouterr()
    assert main(["diff", "v", "--out", out]) == 0
    assert "made by proxy2model" not in capsys.readouterr().out
