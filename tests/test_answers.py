"""An answer says what it found, where it looked and what it could not see. A question it does not support is refused,
and never answered with something else."""

import json
import os
import re

import pytest

from proxy2model import parse_items, query, rank_gaps
from proxy2model.cli import main
from proxy2model.core import ask
from proxy2model.core.model import build

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
ABSENCE = "absence = a gap in observation, never a statement about the target"


@pytest.fixture(scope="module")
def lab():
    return build(list(parse_items(os.path.join(DATA, "lab.har"))), "lab")


@pytest.fixture(scope="module")
def miss():
    return build(list(parse_items(os.path.join(DATA, "missing-script.har"))), "miss")


# ---- which question is it -----------------------------------------------------------------------

@pytest.mark.parametrize("question,topic", [
    ("which endpoints returned errors", "errors"), ("list the endpoints", "list-apis"), ("show me all routes", "list-routes"),
    ("what is referenced in code but never called", "reconcile"), ("auth and cookies", "auth-surface"),
    ("what are the open questions", "unknowns"), ("Which endpoints take parameters?", "parameters"), ("What's unknown?", "unknowns"),
    ("get the endpoints", "list-apis"),
])
def test_a_supported_question_is_understood(lab, question, topic):
    assert ask.read(question)["topic"] == topic
    out = query(lab, question)
    assert out.startswith(f"read as: {topic}\n") and "searched: 4 requests from lab.har" in out


@pytest.mark.parametrize("question,blamed", [
    ("who is the author", "author"), ("missing rate limit on login", "rate"), ("does the user role have sql injection", "sql"),
    ("is the admin panel vulnerable", "vulnerable"), ("who owns order 101", "owns"), ("static files", "files"),
    ("which endpoints do not return errors", "not"), ("which endpoints need no auth", "no"),
    ("is /api/orders/{id} vulnerable to IDOR", "vulnerable"), ("POST endpoints", "post"), ("GET endpoints", "get"),
])
def test_an_unsupported_question_is_refused_with_the_reason(lab, question, blamed):
    out = query(lab, question)
    assert out.startswith("cannot answer") and f"'{blamed}'" in out
    assert "ev_" not in out and ABSENCE not in out           # a refusal is neither an answer nor an absence


def test_two_questions_at_once_are_not_half_answered(lab):
    out = query(lab, "which admin endpoints returned errors")
    assert out.startswith("cannot answer") and "privileged and errors at once" in out


def test_a_refusal_points_at_the_facts_it_has(lab):
    out = query(lab, "is /api/orders/{id} vulnerable to IDOR")
    suggestion = re.search(r'query lab "(provenance [^"]+)"', out).group(1)
    assert re.search(r"ev_1 +200", query(lab, suggestion))


# ---- an answer about one endpoint ---------------------------------------------------------------

def test_an_endpoint_is_answered_with_records_statuses_and_a_limit(lab):
    out = query(lab, "provenance /api/orders/{id}")
    assert "requested   2 times" in out
    assert re.search(r"ev_1 +200 +— +lab\.har #1", out) and re.search(r"ev_2 +403 +— +lab\.har #2", out)
    assert "the capture cannot say why its responses differ" in out
    assert "own" not in out.replace("known", "")


@pytest.mark.parametrize("question", ["/api/orders/101", "who calls /api/orders/101?", "provenance GET /api/orders/101/",
                                      "https://shop.example.invalid/api/orders/7?x=1"])
def test_a_real_path_finds_its_template(lab, question):
    out = query(lab, question)
    assert "endpoint GET /api/orders/{id}" in out and "values in a path are grouped" in out


def test_a_literal_path_is_not_read_as_an_id(tmp_path):
    entry = lambda p: {"request": {"method": "GET", "url": f"https://a.test{p}", "headers": []},
                       "response": {"status": 200, "headers": [], "content": {"mimeType": "application/json", "size": 2, "text": "{}"}}}
    p = tmp_path / "a.har"
    p.write_text(json.dumps({"log": {"entries": [entry("/api/orders/7"), entry("/api/orders/recent")]}}))
    m = build(list(parse_items(str(p))), "a")
    assert "{id}" not in query(m, "/api/orders/recent") and "recent" not in query(m, "/api/orders/9")


def test_a_path_only_code_names_is_not_called_live(lab):
    out = query(lab, "where is /api/reports named")
    assert "requested   never in this capture" in out and "does not show it is live" in out


# ---- nothing matched ----------------------------------------------------------------------------

@pytest.mark.parametrize("question", ["provenance /api/nothere", "was /api/nothere ever requested", "provenance DELETE /api/orders/1",
                                      "provenance /api", "route-apis /nope", "entity-evidence zzz", "third-parties", "list-routes",
                                      "privileged", "errors"])
def test_no_match_is_an_answer_with_its_scope(lab, question):
    out = query(lab, question)
    assert "cannot answer" not in out
    assert "nothing matched" in out or re.search(r"^0 ", out, re.M)
    assert "searched: 4 requests from lab.har" in out and ABSENCE in out


def test_a_near_miss_says_what_is_there(lab):
    assert "GET /api/orders/{id}" in query(lab, "provenance /api")
    assert "seen with another method: GET /api/orders/{id}" in query(lab, "provenance DELETE /api/orders/1")


@pytest.mark.parametrize("question", ["route-apis", "entity-evidence", "provenance", "provenance orders"])
def test_a_question_without_its_subject_says_so(lab, question):
    assert " needs a" in query(lab, question)


def test_a_count_of_none_in_code_says_the_script_was_not_read(lab, miss):
    assert "1 script(s) not read" in query(miss, "reconcile") and "1 script(s) not read" in query(miss, "list-apis")
    assert "1 script(s) not read" in query(miss, "provenance /api/reports")       # it is only named in that script
    assert "not read" not in query(lab, "reconcile")


# ---- gaps ---------------------------------------------------------------------------------------

def test_a_gap_explains_its_place(miss):
    for g in rank_gaps(miss)["gaps"]:
        numbers = [int(re.match(r"(\d+) ", w).group(1)) for w in g["why"]]
        assert sum(numbers) == g["leverage"] and g["we_know"] and "a gap in the capture" not in g["why"][0]


def test_every_kind_of_unknown_has_a_reason():
    from proxy2model.core import methodology, model
    with open(model.__file__, encoding="utf-8") as f:
        kinds = set(re.findall(r'Unknown\(\s*"([A-Z_]+)"', f.read()))
    assert len(kinds) >= 10 and kinds <= set(methodology._GAP_WEIGHT)


def test_gaps_come_in_one_order(tmp_path):
    m = build(list(parse_items(os.path.join(DATA, "site.har"))), "s")
    first = rank_gaps(m)["gaps"]
    m.unknowns.reverse()
    assert rank_gaps(m)["gaps"] == first


# ---- commands and the report --------------------------------------------------------------------

def test_the_commands_tell_the_outcomes_apart(tmp_path, capsys):
    out = str(tmp_path)
    assert main([os.path.join(DATA, "lab.har"), "-w", "lab", "--out", out]) == 0
    capsys.readouterr()
    run = lambda *a: (main([*a, "--out", out]), capsys.readouterr())
    code, r = run("q", "lab", "req.method:DELETE")
    assert code == 0 and "0 matches" in r.out and "the query is valid" in r.out
    code, r = run("q", "lab", "node.type:banana")
    assert code == 0 and "no node of type 'banana'" in r.out and "endpoint" in r.out
    code, r = run("q", "lab", "req.metod:GET")
    assert code == 2 and "unknown field" in r.err
    code, r = run("q", "lab", "req.method:DELETE", "--format", "json")
    assert json.loads(r.out)["rows"] == []                    # json stays json
    code, r = run("q", "lab", "req.method:GET")
    assert "the query is valid" not in r.out
    code, r = run("gaps", "lab")
    assert "not a risk score" in r.out and "why:     4 for its kind" in r.out and "ev_3" in r.out


def test_the_report_asks_by_the_same_rules():
    from proxy2model.report import query as page
    block = page.QUERY_JS if hasattr(page, "QUERY_JS") else open(page.__file__, encoding="utf-8").read()
    presets = re.findall(r'\["([^"]+)","([^"]+)"\]', block[block.index("ASK_PRESETS=["):block.index("let aTab")])
    assert len(presets) >= 8
    for shown, sent in presets:
        assert ask.read(sent)["topic"], sent
