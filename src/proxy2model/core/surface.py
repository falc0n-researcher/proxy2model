"""The v1.1 `surface` section: what the capture shows about the app besides its API endpoints.

Built from the engine's model: pages and their titles, links and forms, hosts, parameters, sign-in requests
and security headers are read from the masked evidence log, and the engine's own detectors supply the stack (core/stack.py), third-party vendors and cookie flags. Every item cites up to five
requests as `traffic` evidence references. Nothing here is a finding.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from collections import defaultdict

from .domains import registrable_domain
from .model import API_HINT, MANIFEST_RE, STATIC_EXT_RE, Model, in_scope
from .stack import vendors_for
from ..ingest.parse import _TRACKING_COOKIE
from ..ingest.htmlfacts import html_facts

MAX_CITES = 5
TYPES = ("page", "api", "script", "asset", "preflight")
_STATIC_MIMES = {"css", "image", "gif", "jpeg", "png", "svg", "font", "woff", "woff2", "ico"}
_SEC_HEADERS = ("content-security-policy", "strict-transport-security", "x-frame-options", "x-content-type-options",
                "referrer-policy", "permissions-policy", "cross-origin-opener-policy")
_AUTH_PATH = re.compile(r"(?:^|[/_-])(?:log-?in|sign-?in|sign-?up|register|logout|log-?out|sign-?out|auth|oauth2?|sso|saml|"
                        r"token|session|password|forgot|reset|verify|otp|mfa|2fa|callback|account|me)(?:/|$|\.)", re.I)
_SESSIONISH = re.compile(r"sess|sid|auth|token|jwt|login", re.I)
_ANTI_FORGERY = re.compile(r"csrf|xsrf|anti-?forgery|request-?verification", re.I)
_LIB_PATHS = [(re.compile(rx, re.I), name) for rx, name in (
    (r"jquery[.-]?(\d+\.\d+(?:\.\d+)?)?(?:\.min)?\.js$", "jQuery"), (r"jquery-ui[.-]?(\d+\.\d+(?:\.\d+)?)?", "jQuery UI"),
    (r"bootstrap[.-]?(\d+\.\d+(?:\.\d+)?)?(?:\.bundle)?(?:\.min)?\.js$", "Bootstrap"),
    (r"react(?:-dom)?[.-]?(\d+\.\d+\.\d+)?(?:\.production)?(?:\.min)?\.js$", "React"),
    (r"vue[.-]?(\d+\.\d+\.\d+)?(?:\.global)?(?:\.prod)?(?:\.min)?\.js$", "Vue"),
    (r"angular[.-]?(\d+\.\d+\.\d+)?(?:\.min)?\.js$", "AngularJS"), (r"lodash[.-]?(\d+\.\d+\.\d+)?(?:\.min)?\.js$", "Lodash"),
    (r"moment[.-]?(\d+\.\d+\.\d+)?(?:\.min)?\.js$", "Moment.js"), (r"gsap[.-]?(\d+\.\d+\.\d+)?(?:\.min)?\.js$", "GSAP"),
    (r"alpine[.-]?(\d+\.\d+\.\d+)?(?:\.min)?\.js$", "Alpine.js"), (r"htmx[.-]?(\d+\.\d+\.\d+)?(?:\.min)?\.js$", "htmx"),
    (r"axios[.-]?(\d+\.\d+\.\d+)?(?:\.min)?\.js$", "axios"))]


def _clip(s: str, n: int = 160) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"


def _header(headers, name: str):
    for k, v in headers or []:
        if str(k).lower() == name:
            return str(v)
    return None


def _target(e: dict) -> str:
    line = ((e.get("request") or {}).get("line") or "").split(" ")
    return line[1] if len(line) >= 2 else e.get("path") or "/"


def _type(e: dict) -> str:
    """page | api | script | asset | preflight: the engine's classify, read from an evidence entry."""
    method, path, mime = e.get("method") or "GET", e.get("path") or "/", (e.get("mime") or "").lower()
    status = e.get("status")
    req_h = (e.get("request") or {}).get("headers") or []
    if method == "OPTIONS" and _header(req_h, "access-control-request-method") is not None:
        return "preflight"
    if status == 101:
        return "api"
    if "script" in mime or "ecmascript" in mime or path.endswith((".js", ".mjs")):
        return "script"
    asset = bool(STATIC_EXT_RE.search(path)) or bool(MANIFEST_RE.search(path)) or mime in _STATIC_MIMES
    if asset and method in ("GET", "HEAD"):
        return "asset"
    if method not in ("GET", "HEAD"):
        return "api"
    if "html" in mime:
        return "page"
    redirect = status is not None and 300 <= status < 400
    query = "?" in _target(e)
    if API_HINT.search(path) or mime in ("json", "xml") or "json" in mime or (query and not redirect):
        return "api"
    return "page"


def _body_params(body: str) -> list[tuple[str, str]]:
    t = (body or "").strip()
    if not t:
        return []
    if t.startswith("{"):
        try:
            d = json.loads(t)
        except ValueError:
            return []
        if isinstance(d, dict):
            return [(str(k), v if isinstance(v, str) else json.dumps(v, separators=(",", ":"))) for k, v in d.items()]
        return []
    if "=" in t and "\n" not in t:
        return [(k, v) for k, v in urllib.parse.parse_qsl(t, keep_blank_values=True) if k]
    return []


def _read_html(e: dict, url: str, scope: list[str]):
    """(title, in-scope links, forms) of an HTML page: what the parser read from the whole page (`page`), or, for a
    model saved before it did, the kept part of the masked body."""
    facts = e.get("page") or html_facts((e.get("response") or {}).get("body") or "", url, e.get("host") or "", e.get("path") or "/")
    links = [(h, p) for h, p in facts["links"] if in_scope(h, scope)]
    return facts["title"], links, facts["forms"]


def _cite(lst: list, i: int) -> None:
    if len(lst) < MAX_CITES and i not in lst:
        lst.append(i)


def build_surface(m: Model, receipts, primary: str, url_of) -> dict:
    """The `surface` section for `m`. `receipts` turns an evidence id into a v1 reference (v1._Receipts)."""
    scope = list(m.scope) or [registrable_domain(primary)]
    entries = sorted(m.evidence_log, key=lambda e: e["id"])
    counts = {"requests": 0, "first_party": 0, "third_party": 0, "by_type": {}, "probes": 0, "bot_detection": 0}
    pages: dict[str, dict] = {}
    linked: dict[str, dict] = {}
    scripts: dict[str, dict] = {}
    hosts: dict[str, dict] = {}
    third: dict[str, dict] = {}
    flows: dict[str, dict] = {}
    params: dict[tuple, dict] = {}
    forms: dict[str, dict] = {}
    sec = {n: {"name": n, "present": 0, "missing": 0, "values": [], "evidence": []} for n in _SEC_HEADERS}

    # who set which cookie, from the graph (the panes hold only [REDACTED])
    set_by_entry: dict[int, list[str]] = defaultdict(list)
    for n in m.nodes.values():
        if n.type == "cookie":
            for i in n.evidence:
                set_by_entry[i].append(n.label)

    for e in entries:
        i, host, status = e["id"], e.get("host") or "", e.get("status")
        live = status is not None
        first = in_scope(host, scope)
        typ = _type(e)
        noise = e.get("noise") or ""
        resp_h = (e.get("response") or {}).get("headers") or []
        if live:
            counts["requests"] += 1
            counts["first_party" if first else "third_party"] += 1
            counts["by_type"][typ] = counts["by_type"].get(typ, 0) + 1
            if noise == "probe":
                counts["probes"] += 1
            elif noise:
                counts["bot_detection"] += 1

        h = hosts.setdefault(host, {"host": host, "first_party": first, "requests": 0, "schemes": set(), "by_type": {},
                                    "status_families": set(), "server": None, "evidence": []})
        if live:
            h["requests"] += 1
            h["by_type"][typ] = h["by_type"].get(typ, 0) + 1
            h["schemes"].add(url_of(e).split("://", 1)[0])
            if 100 <= status <= 599:
                h["status_families"].add(f"{status // 100}xx")
            if h["server"] is None:
                h["server"] = _header(resp_h, "server")
        _cite(h["evidence"], i)

        if not first and live:
            dom = registrable_domain(host)
            t = third.get(dom)
            if t is None:
                v = vendors_for([host]) or vendors_for([dom])
                t = third[dom] = {"domain": dom, "vendor": v[0][0] if v else None, "category": v[0][1].lower() if v else "other",
                                  "hosts": set(), "requests": 0, "by_type": {}, "evidence": []}
            t["hosts"].add(host)
            t["requests"] += 1
            t["by_type"][typ] = t["by_type"].get(typ, 0) + 1
            _cite(t["evidence"], i)

        if typ == "script" and noise != "probe":
            key = host + (e.get("path") or "/")
            s = scripts.get(key)
            if s is None:
                library = None
                for rx, lib in _LIB_PATHS:
                    mm = rx.search(e.get("path") or "")
                    if mm:
                        ver = mm.group(1) or (re.search(r"[?&]ver?=(\d+\.\d+(?:\.\d+)?)", _target(e)) or [None, None])[1]
                        library = f"{lib} {ver}" if ver else lib
                        break
                s = scripts[key] = {"host": host, "path": e.get("path") or "/", "first_party": first, "count": 0,
                                    "names_endpoints": 0, "library": library, "evidence": []}
            s["count"] += 1
            _cite(s["evidence"], i)

        if not first or not live or noise:     # the app's own pages, forms and parameters: no probes or sensors
            continue

        if typ == "page":
            key = host + (e.get("path") or "/")
            p = pages.setdefault(key, {"host": host, "path": e.get("path") or "/", "title": None, "statuses": set(),
                                       "roles": set(), "count": 0, "evidence": []})
            p["count"] += 1
            p["statuses"].add(status)
            if e.get("role"):
                p["roles"].add(e["role"])
            _cite(p["evidence"], i)
            if "html" in (e.get("mime") or "").lower():
                title, links, page_forms = _read_html(e, url_of(e), scope)
                p["title"] = p["title"] or title
                for lh, lp in links:
                    lk = lh + lp
                    if lk not in linked and len(linked) >= 2000:
                        continue
                    _cite(linked.setdefault(lk, {"host": lh, "path": lp, "evidence": []})["evidence"], i)
                for f in page_forms:
                    fk = f"{f['method']} {f['action']} {','.join(f['inputs'])}"
                    if fk in forms:
                        _cite(forms[fk]["evidence"], i)
                    else:
                        forms[fk] = {**f, "evidence": [i]}
                for s in sec.values():
                    v = _header(resp_h, s["name"])
                    _cite(s["evidence"], i)
                    if v is None:
                        s["missing"] += 1
                    else:
                        s["present"] += 1
                        if len(s["values"]) < 3 and _clip(v, 200) not in s["values"]:
                            s["values"].append(_clip(v, 200))

        path = e.get("path") or "/"
        body = (e.get("request") or {}).get("body") or ""
        hit = _AUTH_PATH.search(path)
        why = (f'path names "{hit.group(0).replace("/", "").replace(".", "").lstrip("_-")}"' if hit else None) \
            or ("sets a session cookie" if any(not _TRACKING_COOKIE.match(c) and _SESSIONISH.search(c) for c in set_by_entry.get(i, [])) else None) \
            or ("asks for credentials (WWW-Authenticate)" if _header(resp_h, "www-authenticate") is not None else None) \
            or ("sends a password" if (typ == "api" or e.get("method") != "GET")
                and any(re.search(r"pass(word|wd)?$|^otp$|^mfa", k, re.I) for k, _ in _body_params(body)) else None)
        if why and typ in ("page", "api"):
            fk = f"{e.get('method')} {host}{path}"
            f = flows.setdefault(fk, {"method": e.get("method") or "GET", "host": host, "path": path, "why": why,
                                      "statuses": set(), "evidence": []})
            f["statuses"].add(status)
            _cite(f["evidence"], i)

        if typ not in ("asset", "preflight"):
            where = f"{e.get('method')} {path}"
            query = urllib.parse.parse_qsl(_target(e).partition("?")[2], keep_blank_values=True)
            for loc, pairs in (("query", query), ("body", _body_params(body))):
                for name, value in pairs:
                    if not name or len(name) > 100:
                        continue
                    p = params.setdefault((loc, name), {"name": name, "location": loc, "count": 0, "where": [],
                                                        "example": _clip(value, 120) if value else None, "evidence": []})
                    p["count"] += 1
                    if where not in p["where"] and len(p["where"]) < 8:
                        p["where"].append(where)
                    _cite(p["evidence"], i)

    # how many endpoints each script's code names (the graph's REFERENCES edges)
    for e_ in m.edges:
        if e_.type == "REFERENCES" and e_.src.startswith("script:") and e_.dst.startswith("endpoint:"):
            sc = scripts.get(e_.src[len("script:"):])
            if sc is not None:
                sc["names_endpoints"] += 1

    # cookies: the graph's (set, with flags) and the session cookies requests sent
    cookies: dict[str, dict] = {}

    def cookie(name: str) -> dict:
        if name not in cookies:
            purpose = ("tracking" if _TRACKING_COOKIE.match(name) else "anti-forgery" if _ANTI_FORGERY.search(name)
                       else "session" if re.search(r"sess|sid|auth|token|jwt|remember|login|user", name, re.I) else "other")
            cookies[name] = {"name": name, "purpose": purpose, "set_by": set(), "sent_to": set(), "http_only": None,
                             "secure": None, "same_site": None, "persistent": None, "evidence": []}
        return cookies[name]

    for e_ in m.edges:
        if e_.type == "SETS_COOKIE" and e_.dst.startswith("cookie:"):
            n = m.nodes.get(e_.dst)
            if n:
                k = cookie(n.label)
                k["set_by"].add(e_.src.removeprefix("host:"))
                k["http_only"], k["secure"] = bool(n.attrs.get("httponly")), bool(n.attrs.get("secure"))
                k["same_site"] = n.attrs.get("samesite") or None
                for i in e_.evidence:
                    _cite(k["evidence"], i)
    by_id = {e["id"]: e for e in entries}
    schemes: dict[str, dict] = {}
    for n in m.nodes.values():
        if n.type != "auth":
            continue
        cred = n.id.removeprefix("auth:")
        sc = schemes.setdefault(n.label, {"name": n.label, "requests": 0, "roles": set(), "evidence": []})
        for i in n.evidence:
            sc["requests"] += 1
            role = (by_id.get(i) or {}).get("role")
            if role:
                sc["roles"].add(role)
            _cite(sc["evidence"], i)
        if cred.startswith("cookie:"):
            k = cookie(cred[7:])
            for i in n.evidence:
                k["sent_to"].add((by_id.get(i) or {}).get("host") or "")
                if not k["set_by"]:
                    _cite(k["evidence"], i)
    for e in entries:                       # every cookie a request sent, by name (models built since 1.1)
        for name in e.get("cookies") or []:
            k = cookie(name)
            k["sent_to"].add(e.get("host") or "")
            if not k["set_by"]:
                _cite(k["evidence"], e["id"])
    for k in cookies.values():
        k["sent_to"].discard("")

    # the stack: the engine's own detector, with versions
    tech = [{"name": s["name"], "category": (s.get("category") or "other").lower(), "version": s.get("version") or None,
             "how": _clip(str(s.get("how") or ""), 120) or "seen in the capture", "evidence": list(s.get("evidence") or [])[:MAX_CITES]}
            for s in m.stack]

    visited = set(pages)
    nums = lambda s: sorted(x for x in s if x is not None)  # noqa: E731
    strs = lambda s: sorted(s)  # noqa: E731
    by_path = lambda x: (x["host"], x["path"])  # noqa: E731
    sections = {
        "pages": sorted(({**p, "statuses": nums(p["statuses"]), "roles": strs(r for r in p["roles"] if re.match(r"^[A-Za-z0-9._-]{1,64}$", r))}
                         for p in pages.values() if not p["statuses"] <= {404, 410}), key=by_path),   # a 404 is not a page
        "linked_pages": sorted((l for k, l in linked.items() if k not in visited), key=by_path),
        "scripts": sorted(scripts.values(), key=lambda x: (not x["first_party"], x["host"], x["path"])),
        "hosts": sorted(({**x, "schemes": strs(x["schemes"]), "status_families": strs(x["status_families"])}
                         for x in hosts.values() if x["requests"] or x["first_party"]),
                        key=lambda x: (not x["first_party"], -x["requests"], x["host"])),
        "third_parties": sorted(({**t, "hosts": strs(t["hosts"])} for t in third.values()), key=lambda t: (-t["requests"], t["domain"])),
        "cookies": sorted(({**k, "set_by": strs(k["set_by"]), "sent_to": strs(k["sent_to"])} for k in cookies.values()),
                          key=lambda k: (k["purpose"], k["name"])),
        "tech": sorted(tech, key=lambda t: (t["category"], t["name"])),
        "security_headers": [s for s in sec.values() if s["present"] + s["missing"]],
        "parameters": sorted(params.values(), key=lambda p: (-p["count"], p["location"], p["name"])),
        "forms": sorted(forms.values(), key=lambda f: (f["page"], f["action"])),
    }
    auth = {
        "schemes": sorted(({**s, "roles": strs(s["roles"])} for s in schemes.values()), key=lambda s: (-s["requests"], s["name"])),
        "flows": sorted(({**f, "statuses": nums(f["statuses"])} for f in flows.values()), key=lambda f: (f["host"], f["path"], f["method"])),
    }

    def cited(rows):
        out = []
        for r in rows:
            refs = [x for x in (receipts.ref(i, "traffic") for i in r["evidence"]) if x]
            if refs:
                out.append({**r, "evidence": refs})
        return out

    return {
        "counts": counts,
        "pages": cited(sections["pages"]),
        "linked_pages": cited(sections["linked_pages"]),
        "scripts": cited(sections["scripts"]),
        "hosts": cited(sections["hosts"]),
        "third_parties": cited(sections["third_parties"]),
        "cookies": cited(sections["cookies"]),
        "auth": {"schemes": cited(auth["schemes"]), "flows": cited(auth["flows"])},
        "tech": cited(sections["tech"]),
        "security_headers": cited(sections["security_headers"]),
        "parameters": cited(sections["parameters"]),
        "forms": cited(sections["forms"]),
    }
