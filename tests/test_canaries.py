"""A unique made-up secret in every place a capture can hold one; none may reach a file, a table or the terminal.

A word-shaped secret can only be caught by the name beside it, a token-shaped one by its form: each place uses the
kind it would really hold. To add a place, add a line to `capture`.
"""

import base64
import json
import os
import re
import sqlite3
import urllib.parse

import pytest

from proxy2model.cli import main
from proxy2model.ingest.redact import mask_name, redact_named, redact_value_patterns

H = "app.p2m.test"


def capture():
    places, entries = {}, []

    def word(place):
        v = f"zqcanary{len(places) + 1:02d}word"
        places[v] = place
        return v

    def token(place):
        v = f"Zq9Canary{len(places) + 1:02d}Xb7Kd3Pf"
        places[v] = place
        return v

    def add(path, method="GET", req=(), body=None, ct="application/json", status=200, resp=(),
            rct="application/json", text="{}", url=None):
        pairs = lambda d: [{"name": k, "value": v} for k, v in d]
        e = {"startedDateTime": "2026-12-11T09:00:00Z",
             "request": {"method": method, "url": url or f"https://{H}{path}",
                         "headers": pairs([("Host", H), *req] + ([("Content-Type", ct)] if body is not None else []))},
             "response": {"status": status, "headers": pairs([("Content-Type", rct), *resp]),
                          "content": {"mimeType": rct, "size": len(text.encode()), "text": text}}}
        if body is not None:
            e["request"]["postData"] = {"mimeType": ct, "text": body}
        entries.append(e)

    j, form, post = json.dumps, "application/x-www-form-urlencoded", "POST"
    for h in ("Authorization", "Cookie", "X-Api-Key", "X-Signature", "X-Access-Key", "Ocp-Apim-Subscription-Key",
              "X-Password", "X-Client-Secret", "X-User-Email"):
        pre = {"Authorization": "Bearer ", "Cookie": "theme=dark; sid="}.get(h, "")
        add(f"/api/h{len(places)}", req=[(h, pre + word(f"request header {h}"))])
    add("/api/sc", resp=[("Set-Cookie", f"pref={word('Set-Cookie')}; Path=/"), ("X-Auth-Echo", word("response header"))])
    add("/api/ref", req=[("Referer", f"https://{H}/reset/{token('Referer path')}")])
    add("/api/ref2", req=[("Referer", f"https://{H}/cb?code={word('Referer query')}")])
    add("/api/ref3", req=[("Referer", f"https://bob:{word('Referer userinfo')}@{H}/")])
    add("/go", status=302, text="", resp=[("Location", f"https://{H}/magic/{token('Location path')}")])
    add("/go2", status=302, text="", resp=[("Location", f"/cb#access_token={word('Location fragment')}&x=1")])
    add("", url=f"https://bob:{word('URL userinfo')}@{H}/api/userinfo")
    for k in ("token", "password", "sig", "X-Amz-Signature", "session", "user[password]"):
        add(f"/api/q{len(places)}?{urllib.parse.quote(k)}={word('query ' + k)}&page=2")
    for k in ("state", "key", "ref"):
        add(f"/api/q{len(places)}?{k}={token('query ' + k)}")
    add("/api/bare?" + token("bare query"))
    add("/reset/" + token("path"))
    add("/files/" + token("file name in a path") + ".pdf")
    add("/api/mx;jsessionid=" + word("matrix parameter"))
    for w in ("reset", "verify-email", "invite"):
        u = f"7f3c2a10-{len(places):04d}-4b6e-9a1d-0c5e8f7a6b21"
        places[u] = f"uuid after /{w}/"
        add(f"/{w}/{u}")
        add(f"/api/l-{w}", text=j({"url": f"https://{H}/{w}/{u}"}))

    add("/api/b1", post, body=j({"user": {"profile": {"password": word("nested JSON")}}}))
    add("/api/b2", post, body=j({"token": {"value": word("object under a secret name")}}))
    add("/api/b3", post, body=j({"credentials": [{"user": "bob", "value": word("list under a secret name")}]}))
    add("/api/b4", post, body=f"user%5Bpassword%5D={word('percent-encoded form name')}&a=1", ct=form)
    add("/api/b5", post, body="password=" + word("form"), ct=form)
    add("/graphql", post, body=j({"query": 'mutation { login(u:"b", password:"%s") { ok } }' % word("GraphQL argument")}))
    add("/graphql", post, body=j({"query": "mutation L{l}", "variables": {"i": {"password": word("GraphQL variable")}}}))
    add("/api/b6", post, body=j({"pad": "x" * 5960, "password": word("cut at the pane limit") * 8}))
    add("/api/b7", post, body='{"pad":"%s","password":"%s"}' % ("x" * 19900, word("cut at the keep limit") * 20))
    add("/soap", post, ct="text/xml", body=f"<a><w:Password T=\"t\">{word('SOAP element')}</w:Password></a>")
    add("/api/b9", post, ct="multipart/form-data; boundary=b",
        body=f'--b\r\nContent-Disposition: form-data; name="password"\r\n\r\n{word("multipart field")}\r\n--b--')
    add("/api/b10", post, body=j({"e": j({"session": {"token": word("JSON in JSON")}})}))
    add("/api/b11", post, body=j({"a": j({"b": j({"password": word("JSON in JSON in JSON")})})}))

    add("/api/r1", text=j({"access_token": word("response field"), "data": [{"apiKey": word("response list")}]}))
    add("/api/r2", text=j({"reset_url": f"https://{H}/reset/{token('URL in a response')}"}))
    add("/api/r3", text=j({"next": f"/invite/{token('relative URL in a response')}/accept"}))
    add("/api/r4", text="password: " + word("plain text"), rct="text/plain")
    add("/api/r5", text=j({token("JSON key"): {"n": 1}, "ref": token("token under a plain name")}))
    add("/api/r6", text='{"pad":"%s","token":"%s"}' % ("x" * 5950, word("response cut at the pane limit") * 10))
    add("/api/r7", text="cb(" + j({"authToken": word("JSONP")}) + ")", rct="application/javascript")
    add("/page", rct="text/html", text=f"""<title>Reset token={word('page title')}</title>
<a href="/verify/{token('link path')}">a</a><a href="/cb?token={word('link query')}">b</a>
<form action="/do/{token('form action')}"><input name="csrf" value="{word('hidden field')}"><input name="{token('input name')}"></form>
<script>cfg={{apiKey:"{word('inline script')}",u:"/api/t/{token('path in a script')}"}};
localStorage.setItem("token","{word('setItem')}")</script>
<!-- password={word('comment')} --><textarea name="private_key">{word('textarea')}</textarea>""")
    add("/app.js", rct="application/javascript", text=f"""fetch("/api/v1/hook/{token('fetch path')}");
const password='{word('script constant')}';h.set("X-Api-Key","{word('headers.set')}");
axios.get("/api/z?api_key={word('script query')}")""")
    add(f"/..%2f..%2fetc/passwd?token={word('probe query')}", status=400, text="")
    add("", url=f"https://cdn.other.test/t?uid=1&token={word('third-party query')}")
    return places, {"log": {"version": "1.2", "entries": entries}}


def stored(root):
    """(sink, text) for every file and every database cell; base64-packed content is unpacked."""
    for d, _, names in os.walk(root):
        for n in names:
            p = os.path.join(d, n)
            with open(p, "rb") as f:
                raw = f.read()
            yield n, raw
            for m in re.finditer(rb"[A-Za-z0-9+/]{60,}={0,2}", raw):
                yield n + " (base64)", base64.b64decode(m.group(0)[:len(m.group(0)) // 4 * 4] or b"")
            if n.endswith(".db"):
                db = sqlite3.connect(p)
                for (t,) in db.execute("select name from sqlite_master where type='table'").fetchall():
                    for row in db.execute(f'select * from "{t}"'):
                        yield n, " ".join(map(str, row)).encode("utf-8", "replace")
                db.close()


def test_no_planted_secret_reaches_any_output(tmp_path, capsys):
    places, har = capture()
    src, out = tmp_path / "in.har", tmp_path / "out"
    src.write_text(json.dumps(har))
    assert main([str(src), "-w", "app", "--out", str(out)]) == 0
    for argv in (["openapi", "app"], ["methodology", "app", "--prompt"], ["falsify", "app"], ["gaps", "app"],
                 ["export-v1", "app"], ["graph", "app", "--format", "cypher"], ["query", "app", "parameters"],
                 ["q", "app", "req.path.cont:a", "--format", "json"]):
        main([*argv, "--out", str(out)])
    printed = capsys.readouterr()
    leaks = {}
    for sink, data in [("terminal", (printed.out + printed.err).encode()), *stored(out)]:
        for v, place in places.items():
            if v[:14].encode() in data if not v.startswith("7f3c") else v.encode() in data:
                leaks.setdefault(place, set()).add(sink)
    assert not leaks
    assert len(places) > 65


@pytest.mark.parametrize("text", ["{", "not json at all ", '{"log":{"entries":[{"request":'])
def test_an_unreadable_file_is_not_quoted(tmp_path, capsys, text):
    for name in ("a.har", "a.xml", "a.csv", "a.json"):
        p = tmp_path / name
        p.write_text(text + ' "token": "zqcanary01word"')
        assert main([str(p), "--out", str(tmp_path / "o")]) == 2
    r = capsys.readouterr()
    assert "zqcanary" not in r.out + r.err


@pytest.mark.parametrize("text", [
    '{"_id":"BnPS4fK2dtPmF4nfb","productId":"hCqr8snrvFDDFPcy7"}',           # record ids tell objects apart
    '{"session":{"role":"admin","expires":3600}}',                            # facts about a session, not the session
    'fetch("/api/v1/notification_preferences_email_daily_digest/settings")',
    "https://shop.test/summer-sale-2024-for-returning-customers?utm=a",
    '<textarea name="comment">nice shirt</textarea>',
    "/api/reset/password",
])
def test_ids_and_long_names_are_left_alone(text):
    assert redact_named(redact_value_patterns(text)[0]) == text


def test_ordinary_parameter_names_are_kept():
    for n in ("notification_preferences_email_daily_digest", "getUserProfileV2", "user[addresses][0][line1]"):
        assert mask_name(n) == n
    assert mask_name("Zx9kQ2pLm7Rt") == "{token}"


@pytest.mark.parametrize("unit", ['\\"a\\":\\"', '\\\\\\"a\\\\\\":\\\\\\"b', 'a="', "\\", '"a":{', '("a","', "<a>",
                                  "<textarea>", "a", "ab://", "%22a%22%3A%22", "/reset"])
def test_masking_is_quick_on_hostile_text(unit):
    import time
    start = time.perf_counter()
    redact_named(unit * (24000 // len(unit)))
    assert time.perf_counter() - start < 3


# ---- what a site writes must not act on the reader ----------------------------------------------

def hostile(tmp_path):
    """Markup, script ends and terminal codes in the path, names, headers, cookies, title, keys and file name."""
    run = "window.__pwned=1"
    x, s, esc = f'"><img src=x onerror="{run}">', f"</script><script>{run}</script><!--", "\x1b]0;OWNED\x07\x1b[2J‮"
    pairs = lambda *kv: [{"name": k, "value": v} for k, v in kv]

    def entry(path, ct="application/json", text="{}", body=None):
        e = {"request": {"method": "POST" if body else "GET", "url": f"https://{H}{path}",
                         "headers": pairs(("X-" + x, s), ("Cookie", f"{x}=1; {esc}=2"), ("Referer", s))},
             "response": {"status": 200, "statusText": s, "headers": pairs(("Content-Type", ct), ("Server", x + esc),
                                                                         ("Set-Cookie", x + "=1")),
                          "content": {"mimeType": ct, "size": len(text.encode()), "text": text}}}
        if body:
            e["request"]["postData"] = {"mimeType": "application/json", "text": body}
        return e

    p = tmp_path / "h'<img src=x onerror=1>.har"
    p.write_text(json.dumps({"log": {"entries": [
        entry("/", "text/html", f"<title>{x}{esc}</title><form action='/go{x}'><input name='{x}'></form>"),
        entry("/app.js", "application/javascript", f'fetch("/api/{esc}a");fetch("/api/{s}")'),
        entry(f"/api/{esc}x?{x}={s}&{esc}=1"), entry("/api/" + s), entry("/api/" + x),
        entry("/api/k", text=json.dumps({x: s}), body=json.dumps({x: s, esc: 1, " ": " "}))]}}))
    out = str(tmp_path / "out")
    assert main([str(p), "-w", "app", "--out", out]) == 0
    return out


def test_nothing_captured_can_leave_its_place_in_the_report(tmp_path):
    with open(os.path.join(hostile(tmp_path), "app", "report.html"), encoding="utf-8") as f:
        page = f.read()
    assert "__pwned" in page                                  # the payloads are there, as text
    start = page.index("const D = ")
    data, end = json.JSONDecoder().raw_decode(page, start + len("const D = "))
    assert data["app"] == "app"
    assert not set("<>&  ") & set(page[start:end]) and "__pwned" not in page[:start] + page[end:]
    assert page.count("</script") == 1
    policy = re.search(r'Content-Security-Policy" content="([^"]+)"', page).group(1)
    assert "default-src 'none'" in policy and "http" not in policy


def test_a_captured_name_cannot_drive_the_terminal(tmp_path, capsys, monkeypatch):
    out = hostile(tmp_path)
    for argv in (["query", "app", "endpoints"], ["query", "app", "parameters"], ["query", "app", "unknowns"],
                 ["gaps", "app"], ["methodology", "app"], ["q", "app", "req.path.cont:api"],
                 ["graph", "app", "--format", "cypher"]):
        assert main([*argv, "--out", out]) == 0
    r = capsys.readouterr()
    assert "\\u001b]0;OWNED" in r.out.replace("owned", "OWNED")
    assert not re.search("[\x00-\x08\x0b-\x1f\x7f-\x9f‪-‮]", r.out + r.err)
    monkeypatch.setenv("FORCE_COLOR", "1")                    # this tool's own colours still work
    main(["query", "app", "help", "--out", out])
    main([str(tmp_path / "h'<img src=x onerror=1>.har"), "-w", "app", "--out", out])
    assert "\x1b[1" in capsys.readouterr().out
