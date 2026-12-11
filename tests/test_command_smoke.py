"""One run of every documented command example, and one invalid call per parser family. A documented example must
work as written on the bundled samples; an invalid call must end in a message and a non-zero exit, never a traceback."""

import io
import json
import os
import shlex
import sys

import pytest

from proxy2model.cli import main

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(os.path.dirname(HERE), "samples")
LAB = os.path.join(HERE, "data", "lab.har")


@pytest.fixture(scope="module")
def ws(tmp_path_factory):
    root = tmp_path_factory.mktemp("smoke")
    out = str(root / "out")
    assert main([os.path.join(SAMPLES, "burp-history-sample.xml"), "-w", "shop", "--out", out]) == 0
    assert main([os.path.join(SAMPLES, "burp-history-sample.xml"), "-w", "shop", "--out", out, "--label", "again"]) == 0
    for r in ("anon", "user", "admin"):
        assert main([os.path.join(SAMPLES, f"juiceshop-{r}.xml"), "-w", "juiceshop", "--role", r,
                     "--label", f"demo-{r}", "--out", out]) == 0
    assert main([LAB, "-w", "lab", "--out", out]) == 0
    (root / "drop").mkdir()
    (root / "drop" / "a.har").write_bytes(open(LAB, "rb").read())
    return str(root), out


def _run(capsys, argv):
    capsys.readouterr()
    try:
        code = main(argv)
    except SystemExit as e:                     # argparse
        code = e.code
    r = capsys.readouterr()
    assert "Traceback" not in r.out + r.err, argv
    return code, r.out, r.err


DOCUMENTED = [
    "query shop help", 'query shop "code vs runtime"', "diff juiceshop demo-anon demo-user", "diff shop",
    "builds shop", "cross-role juiceshop --low anon --high user", "cross-role juiceshop --low user --high admin",
    "q shop 'changed-since 1'", "q shop 'node.type:endpoint AND node.state:STATIC_ONLY'",
    "q shop 'provenance \"POST /api/checkout\"'", "q shop 'reach \"POST /api/checkout\"'",
    "q shop 'reaches-privileged user'", "q shop 'req.method:POST AND resp.code.gte:400'",
    "q shop 'sql SELECT type, count(*) FROM nodes GROUP BY type'", "q shop static-only",
    "graph shop --reach /api/checkout", "gaps shop", "changes shop --against-build previous",
    "falsify shop", "methodology shop", "methodology shop --prompt", "openapi shop", "export-v1 shop",
    "graph shop --format reason", "graph shop --format cypher", "gaps shop --json", "diff shop --json",
]


@pytest.mark.parametrize("cmd", DOCUMENTED)
def test_documented_examples_run_as_written(ws, capsys, cmd):
    _, out = ws
    code, stdout, err = _run(capsys, [*shlex.split(cmd), "--out", out])
    assert code == 0, (cmd, err)
    assert stdout.strip()


def test_a_printed_next_step_runs_as_printed(ws, capsys):
    root, out = ws
    _, stdout, _ = _run(capsys, [LAB, "-w", "hint", "--out", out])
    (hint,) = [l.split("next", 1)[1].strip() for l in stdout.splitlines() if l.strip().startswith("next")]
    assert f"--out {out}" in hint
    assert _run(capsys, shlex.split(hint)[1:])[0] == 0
    _, stdout, _ = _run(capsys, ["builds", "shop", "--out", out])
    (cmp,) = [l.split(":", 1)[1].strip() for l in stdout.splitlines() if l.startswith("compare two")]
    assert _run(capsys, shlex.split(cmp)[1:])[0] == 0


def test_files_written_where_asked(ws, capsys):
    root, out = ws
    for argv, path in ((["openapi", "shop", "-o"], "oa.json"), (["export-v1", "shop", "-o"], "v1.json"),
                       (["falsify", "shop", "--out-file"], "f.txt"), (["graph", "shop", "--format", "graphml", "--out-file"], "g.graphml"),
                       (["animate", "-w", "shop", "--no-type", "--svg"], "a.svg")):
        p = os.path.join(root, path)
        assert _run(capsys, [*argv, p, "--out", out])[0] == 0 and os.path.getsize(p) > 0, argv
    assert _run(capsys, ["watch", os.path.join(root, "drop"), "-w", "watched", "--once", "--out", out])[0] == 0


INVALID = [
    ("unknown command", ["frobnicate"], "not a command"),
    ("missing file", ["nope.xml", "-w", "x"], "not a command or an existing file"),
    ("bad name", [LAB, "-w", "../x"], "--webapp must be"),
    ("bad lens", [LAB, "--lens", "z"], "invalid choice"),
    ("bad cap", [LAB, "--cap", "0"], "at least 1"),
    ("no model", ["query", "nosuch", "help"], "run `proxy2model build` first"),
    ("missing question", ["query", "shop"], "required"),
    ("diff unknown build", ["diff", "shop", "1", "99"], "no build #99"),
    ("cross-role missing flag", ["cross-role", "shop", "--low", "anon"], "required: --high"),
    ("cross-role same role", ["cross-role", "juiceshop", "--low", "user", "--high", "user"], "two different roles"),
    ("cross-role unknown role", ["cross-role", "juiceshop", "--low", "ghost", "--high", "user"], "not in this model"),
    ("q unknown field", ["q", "shop", "req.metod:GET"], "unknown field"),
    ("q bad limit", ["q", "shop", "stats", "--limit", "abc"], "invalid int"),
    ("graph unknown node", ["graph", "shop", "--reach", "/nope"], "no node matches"),
    ("changes needs one source", ["changes", "shop"], "exactly one"),
    ("changes not a model", ["changes", "shop", "--against", LAB], "not a proxy2model model"),
    ("watch not a folder", ["watch", "/nonexistent-folder", "-w", "x", "--once"], "not a folder"),
    ("osint not a host", ["osint", "not a host", "--yes"], "not a hostname"),
    ("crawl not http", ["crawl", "ftp://x", "--yes"], "not an http(s) URL"),
    ("crawl without consent", ["crawl", "https://app.invalid/"], "--yes"),
]


@pytest.mark.parametrize("label,argv,said", INVALID, ids=[x[0] for x in INVALID])
def test_invalid_calls_end_in_a_message(ws, capsys, monkeypatch, label, argv, said):
    _, out = ws
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    code, stdout, err = _run(capsys, [*argv, "--out", out] if argv[0] != "frobnicate" else argv)
    assert code not in (0, None), label
    assert said in stdout + err, (label, err)


def test_mcp_answers_a_bad_line_and_keeps_serving(ws, capsys, monkeypatch):
    _, out = ws
    monkeypatch.setattr(sys, "stdin", io.StringIO('{not json\n{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n'))
    code, stdout, _ = _run(capsys, ["mcp", "--out", out])
    lines = [json.loads(l) for l in stdout.splitlines() if l.strip()]
    assert code == 0 and lines[0]["error"]["code"] == -32700 and len(lines[1]["result"]["tools"]) == 13


def test_a_role_build_says_what_it_replaces(ws, capsys):
    _, out = ws
    assert main([LAB, "-w", "mix", "--out", out]) == 0
    code, _, err = _run(capsys, [LAB, "-w", "mix", "--role", "user", "--out", out])
    assert code == 0 and "replaces the earlier input(s) _default" in err and "--role" in err


def test_a_closed_pipe_ends_quietly(ws, tmp_path):
    import subprocess
    _, out = ws
    exe = os.path.join(os.path.dirname(sys.executable), "proxy2model")
    r = subprocess.run(f"'{exe}' gaps juiceshop --out '{out}' | head -1", shell=True, capture_output=True, text=True)
    assert r.stdout.strip() and "Traceback" not in r.stderr and "Broken pipe" not in r.stderr
