"""The report's Ask box and `proxy2model query` must read a question the same way. The report carries its own copy
of the rules (it has no Python); this runs that copy in Node, when Node is installed, and compares it word for word."""

import json
import re
import shutil
import subprocess

import pytest

from proxy2model.core import ask
from proxy2model.report.html import _TEMPLATE

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="no Node.js installed")

QUESTIONS = [
 "what endpoints are there",
 "list the apis",
 "which APIs exist?",
 "what's referenced in code but never called",
 "code vs runtime",
 "which endpoints only return errors",
 "what failed",
 "privileged endpoints",
 "admin paths",
 "who are the third parties",
 "third-party hosts",
 "how does auth work",
 "cookies",
 "what secrets were masked",
 "which parameters",
 "what pages are there",
 "routes",
 "what is unknown",
 "open questions",
 "what don't we know",
 "shape of the app",
 "overview",
 "GET /api/orders/1",
 "/rest/user/whoami",
 "https://juice.example/api/Products",
 "POST /api/Users",
 "DELETE",
 "GET",
 "what calls /api/reports",
 "is /api/reports reachable",
 "endpoints and cookies",
 "show me the admin's endpoints",
 "what is not in code",
 "which endpoints weren't called",
 "delete user",
 "SELECT * FROM nodes",
 "hello",
 "/",
 "GET /api/Feedbacks/ and cookies",
 "Was ist das",
 "エンドポイント",
 "what’s privileged",
 "errors please",
 "list-apis",
 "unknowns",
 "reconcile"
]


def _js_reads(questions):
    m = re.search(r"^function askRead\(text\)\{.*?^\}$", _TEMPLATE, re.S | re.M)
    assert m, "askRead is no longer in the report template"
    script = (f"const D={{ask:{json.dumps(ask.tables())}}};\n{m.group(0)}\n"
              f"console.log(JSON.stringify({json.dumps(questions)}.map(q=>{{const r=askRead(q);"
              "return {topic:r.topic,paths:r.paths,unread:[...r.unread].sort()};})));")
    out = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def test_the_report_reads_every_question_as_the_cli_does():
    js = _js_reads(QUESTIONS)
    diffs = []
    for q, j in zip(QUESTIONS, js):
        p = ask.read(q)
        py = {"topic": p["topic"], "paths": p["paths"], "unread": sorted(p["unread"])}
        if j != py:
            diffs.append((q, j, py))
    assert not diffs
