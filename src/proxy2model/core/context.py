"""
Deterministic queries over the model, plus the AI context package.

The queries answer facts with no language model involved — every line cites an
evidence index. The context package is what you hand an LLM *instead of* a raw
dump: the structure, not the bytes, with strict rules that keep the model
honest. Every evidence id the package cites is resolved in its `evidence`
table (method, host, templated path, status, role, source item), so a claim
can be checked against the capture without the capture being in the prompt.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from collections import Counter

from . import ask
from .model import PRIV_RE, TELEMETRY_RE, Model, capture_account, describe_rejected
from .table import table
from .table import plural as _plural


SOURCE = "Source: Knowledge Graph · Model call: none"

LENSES = ("attention", "auth", "all")


def _ev(n) -> str:
    return f"ev_{n.evidence[0]}" if n.evidence else "ev_?"


def _endpoints(m: Model):
    return [n for n in m.nodes.values() if n.type == "endpoint"]


def _params(m: Model, node_id: str) -> list[str]:
    return sorted(m.nodes[e.dst].label for e in m.edges
                  if e.src == node_id and e.type == "USES_PARAMETER" and e.dst in m.nodes)


def _at_path(nodes, asked: str, method: str | None = None) -> list:
    """The nodes on a path, written as a template or as a real one: `/api/orders/101` is `/api/orders/{id}`.
    A literal path wins over a placeholder, so `/orders/recent` is not read as an id."""
    host = ""
    if "://" in asked:
        u = urllib.parse.urlsplit(asked)
        host, asked = u.netloc.lower(), (u.path or "/") + ("?" + u.query if u.query else "")
    nodes = [n for n in nodes if (not host or n.attrs.get("host") == host)
             and (not method or n.attrs.get("method") in (None, method))]
    bare = lambda p: p.partition("?")[0].rstrip("/") or "/"
    for same in (lambda p: p == asked, lambda p: bare(p) == bare(asked)):
        hits = [n for n in nodes if same(n.attrs.get("path") or "")]
        if hits:
            return sorted(hits, key=lambda n: n.label)
    segs = bare(asked).split("/")

    def fits(path):
        have = bare(path).split("/")
        return len(have) == len(segs) and all(h == a or ("{" in h and a and re.fullmatch(
            ".+".join(map(re.escape, re.split(r"\{[^{}]*\}", h))), a)) for h, a in zip(have, segs))
    return sorted((n for n in nodes if fits(n.attrs.get("path") or "")), key=lambda n: n.label)


def _searched(m: Model) -> str:
    """What an answer was read from. "None" means something only next to this."""
    names = list(dict.fromkeys(e.get("source") or "saved input" for e in m.evidence_log.meta()))
    more = f" and {len(names) - 3} more" if len(names) > 3 else ""
    n = len(m.evidence_log)
    return (f"searched: {n} request{'' if n == 1 else 's'} from {', '.join(names[:3]) or 'no file'}{more}"
            f" · scope {', '.join(m.scope) or 'none'}")


def _blind(m: Model, code: bool = False, bodies: bool = False) -> list[str]:
    """What this capture could not show that bears on the answer."""
    out = []
    count = lambda kind: sum(u.type == kind for u in m.unknowns)
    if code:
        for kind, what in (("SCRIPT_NOT_READ", "not read"), ("SCRIPT_PARTIALLY_SCANNED", "only read in part")):
            if count(kind):
                out.append(f"{_plural(count(kind), 'script')} {what}: a path only they name is missing here")
        if count("REFERENCE_AMBIGUOUS"):
            out.append(f"{_plural(count('REFERENCE_AMBIGUOUS'), 'path')} in code {'fits' if count('REFERENCE_AMBIGUOUS') == 1 else 'fit'} more than one endpoint, so none is cited")
    if bodies:
        out += [f"{k}, so what they hold is missing here" for u in m.unknowns if u.type == "BODIES_NOT_READ"
                for k in u.we_know]
    account = capture_account(m)
    if not account["complete"]:
        out.append(f"{account['rejected']} of {account['records']} records could not be used: "
                   + "; ".join(describe_rejected(account)))
    return out


def _done(m: Model, lines: list[str], limits=(), none: bool = False) -> str:
    """Close an answer with its scope and its limits. `none`: it found nothing, which proves nothing."""
    while lines and not lines[-1].strip():
        lines = lines[:-1]
    lines = [*lines, "", _searched(m), *(f"limit: {x}" for x in limits)]
    if none:
        lines.append("absence = a gap in observation, never a statement about the target")
    return "\n".join([*lines, SOURCE])


HELP = """intents query() answers (no AI, every line cited):
  list-apis                  every endpoint with state, statuses, evidence
  reconcile                  code vs runtime (also: "code vs runtime")
  list-routes                every route (pages, SPA states, forms)
  route-apis /x              APIs a route calls, directly or through its scripts
  provenance /api/orders     where an endpoint was seen: evidence, statuses, roles, callers
  third-parties              off-scope hosts
  auth-surface               credentials, roles, cookie flags
  unknowns                   what the capture could not answer
  entity-evidence <name>     evidence ids behind any node, by label
  archived                   paths public web archives hold, and which are not in this capture
                             (only after a build with --archive; archived, never observed)
also: parameters, secrets (masked), privileged, errors, shape
a question may also be a short sentence ("which endpoints returned errors", "who calls /api/orders/101")
anything else is refused: this answers from the model or says it cannot"""

# intent name -> canonical intent
_INTENTS = {
    "list-apis": "list-apis", "list apis": "list-apis", "apis": "list-apis",
    "endpoints": "list-apis", "list endpoints": "list-apis",
    "reconcile": "reconcile", "code vs runtime": "reconcile",
    "list-routes": "list-routes", "list routes": "list-routes", "routes": "list-routes",
    "third-parties": "third-parties", "third parties": "third-parties",
    "auth-surface": "auth-surface", "auth surface": "auth-surface",
    "unknowns": "unknowns", "shape": "shape", "summary": "shape", "overview": "shape",
    "archived": "archived", "archive": "archived", "history": "archived", "historical": "archived",
}
_WITH_ARG = ("route-apis", "provenance", "entity-evidence")


def _refuse(m: Model, question: str, asked: dict | None = None) -> str:
    """The question is not one this supports. Said apart from "nothing matched", which is an answer."""
    asked = asked or {"unread": [], "topics": [], "paths": []}
    lines = [f"cannot answer {question!r} from the {m.name} model."]
    if asked["unread"]:
        lines.append(f"  not supported: it does not understand {', '.join(repr(w) for w in asked['unread'][:6])}, "
                     "and nothing was guessed.")
    elif len(asked["topics"]) > 1:
        lines.append(f"  it asks for {' and '.join(asked['topics'])} at once. Ask for one at a time.")
    else:
        lines.append("  nothing here matches a known intent.")
    near = [f"provenance {asked['paths'][0]}"] if asked["paths"] else asked["topics"][:2]
    if near:
        lines.append("  it can list the facts: " + " · ".join(f'proxy2model query {m.name} "{t}"' for t in near))
    return "\n".join([*lines, f"  try: proxy2model query {m.name} help", SOURCE])


def _not_found(m: Model, path: str, method: str | None) -> str:
    under = sorted((n for n in _endpoints(m) if path != "/" and
                    (n.attrs.get("path") or "").startswith(path.rstrip("/") + "/")), key=lambda n: n.label)
    lines = [f"nothing matched: no endpoint or route {method + ' ' if method else ''}{path} in the {m.name} model"]
    if under:
        lines.append(f"  {_plural(len(under), 'endpoint')} under it: {', '.join(n.label for n in under[:5])}"
                     + (" …" if len(under) > 5 else ""))
    elif method and _at_path(_endpoints(m), path):
        lines.append(f"  seen with another method: {', '.join(n.label for n in _at_path(_endpoints(m), path))}")
    limits = _blind(m, code=True)
    if m.archive:
        arc = [t for t in m.archive.get("templates") or [] if _fits_template(t["path"], path)]
        primary = _primary(m)
        for t in arc[:5]:
            lines.append("  archived, not observed:" + _archive_line(t, primary)[3:])
        if arc:
            limits.append("an archive record shows a URL existed when it was archived, not that the app serves it now")
    return _done(m, lines, limits, none=True)


def _fits_template(template: str, asked: str) -> bool:
    """`/api/Users/7` is `/api/Users/{id}`; the query is not compared."""
    if "://" in asked:
        asked = urllib.parse.urlsplit(asked).path or "/"
    bare = lambda p: p.partition("?")[0].rstrip("/") or "/"
    have, segs = bare(template).split("/"), bare(asked).split("/")
    return len(have) == len(segs) and all(h == a or ("{" in h and a and re.fullmatch(
        ".+".join(map(re.escape, re.split(r"\{[^{}]*\}", h))), a)) for h, a in zip(have, segs))


def _archived_for(m: Model, node_id: str) -> list[dict]:
    if not m.archive:
        return []
    return [t for t in m.archive.get("templates") or [] if node_id in (t.get("nodes") or [])
            or node_id in (t.get("named_in_code") or [])]


def _where(e: dict) -> str:
    """`lab.har #2`: the file and record an evidence id was read from."""
    src = e.get("source") or ""
    return f"{src} #{e['item'] + 1}" if "." in src and e.get("item", -1) >= 0 else (src or "—")


def _endpoint_card(m: Model, n, entries: dict) -> tuple[list[str], list[str]]:
    a, lines, limits = n.attrs, [], []
    lines.append(f"endpoint {n.label}  [{a.get('api_state')}]")
    seen = [entries[i] for i in n.evidence if i in entries and entries[i]["method"] == a.get("method")
            and entries[i]["host"] == a.get("host") and entries[i]["path"] == a.get("path")]
    if not seen:
        lines.append(f"  evidence    {', '.join(f'ev_{i}' for i in n.evidence[:8]) or 'none'}")
        lines.append("  requested   never in this capture")
        limits.append(f"{n.label}: code that names a path may never run, so this does not show it is live")
    st = a.get("statuses") or []
    if st:
        lines.append(f"  statuses    {', '.join(map(str, st))}")
    if any(x < 400 for x in st) and any(x >= 400 for x in st):
        limits.append(f"{n.label}: the capture cannot say why its responses differ")
    if n.roles:
        sbr = a.get("status_by_role", {})
        lines.append("  reached by  " + ", ".join(f"{r} {sbr.get(r, [])}" for r in n.roles))
        if any(200 <= x < 300 for x in st):
            limits.append(f"{n.label}: a 2xx shows a response came back, not that the access was allowed on purpose")
    if a.get("credentials"):
        lines.append(f"  credentials {', '.join(a['credentials'])}")
    if a.get("anonymous_requests"):
        lines.append(f"  anonymous   {_plural(a['anonymous_requests'], 'request')} without credentials")
        limits.append(f"{n.label}: no credential in the capture does not prove anonymous access, an export can drop it")
    params = _params(m, n.id)
    if params:
        lines.append(f"  params      {', '.join(params[:15])}")
    for t in _archived_for(m, n.id):
        lines.append(f"  archived    {t['id']} {t['first_seen'] or '?'} … {t['last_seen'] or '?'} "
                     f"({'+'.join(t['sources'])}; public archive, not this capture)")
    for e in m.edges:
        if e.dst == n.id and e.type in ("REFERENCES", "CALLS"):
            src = m.nodes.get(e.src)
            lines.append(f"  {e.type.lower():<11} from {src.label if src else e.src}"
                         f"  [{e.state}]  ev_{e.evidence[0] if e.evidence else '?'}")
    if seen:
        lines.append(f"  requested   {len(seen)} time{'' if len(seen) == 1 else 's'}"
                     + (f", the first {min(len(seen), 8)} below" if len(seen) > 8 else ""))
        lines += table(("evidence", "status", "role", "from"),
                       ((f"ev_{e['id']}", e.get("status") or "?", e.get("role") or "—", _where(e)) for e in seen[:8]),
                       indent=4)
    return lines, limits


def _about_path(m: Model, path: str, method: str | None, want_route: bool) -> str:
    routes = [n for n in m.nodes.values() if n.type == "route"]
    first, second = (routes, _endpoints(m)) if want_route else (_endpoints(m), routes)
    hits = _at_path(first, path, method) or _at_path(second, path, method)
    if not hits:
        return _not_found(m, path, method)
    entries = {e["id"]: e for e in m.evidence_log.meta()}
    lines, limits = [], []
    for n in hits:
        if n.type == "endpoint":
            card, lim = _endpoint_card(m, n, entries)
            lines += card
            limits += lim
            continue
        lines.append(f"route {n.label}")
        lines += [f"  navigated from {m.nodes[e.src].label}  ev_{e.evidence[0]}" for e in m.edges
                  if e.dst == n.id and e.type == "NAVIGATES_TO" and e.evidence]
        seen = [entries[i] for i in n.evidence[:8] if i in entries]
        if seen:
            lines.append(f"  requested   {len(n.evidence)} time{'' if len(n.evidence) == 1 else 's'}")
            lines += table(("evidence", "status", "role", "from"),
                           ((f"ev_{e['id']}", e.get("status") or "?", e.get("role") or "—", _where(e)) for e in seen),
                           indent=4)
    if any(n.attrs.get("path_named") for n in hits):
        limits.append("code names this path too, without saying which call it makes")
    real = urllib.parse.urlsplit(path).path.rstrip("/") or "/"
    grouped = sorted({p for p in ((n.attrs.get("path") or "").partition("?")[0].rstrip("/") or "/" for n in hits)
                      if p != real and "{" in p})
    if grouped and "{" not in real:
        lines.insert(0, f"read as: {', '.join(grouped)} (values in a path are grouped, so this is not about {real} alone)")
    return _done(m, lines, limits)


def _mp(n) -> tuple[str, str]:
    """An endpoint's method and path, as two cells."""
    method = n.attrs.get("method")
    if method and n.label.startswith(method + " "):
        return method, n.label[len(method) + 1:]
    head, _, rest = n.label.partition(" ")
    if rest and (head == "*" or head.isupper()):            # `* /api/x`: named in code, method unknown
        return head, rest
    return method or "", n.label


def _by_state(eps) -> str:
    c = Counter(n.attrs.get("api_state") or "RUNTIME_ONLY" for n in eps)
    words = {"RUNTIME_ONLY": "runtime only", "BOTH": "in code and traffic", "STATIC_ONLY": "only named in code"}
    return " · ".join(f"{c[k]} {words[k]}" for k in ("BOTH", "RUNTIME_ONLY", "STATIC_ONLY") if c[k])


def _list_apis(m: Model) -> str:
    eps = sorted(_endpoints(m), key=lambda n: (n.attrs.get("path") or n.label, n.attrs.get("method") or ""))
    lines = [f"{len(eps)} endpoints" + (f"  ({_by_state(eps)})" if eps else "")]
    if eps:
        lines += table(("method", "path", "state", "status", "evidence"),
                       ((*_mp(n), n.attrs.get("api_state"), " ".join(map(str, n.attrs.get("statuses") or [])),
                         _ev(n)) for n in eps), cap={1: 90})
    return _done(m, lines, _blind(m, code=True), none=not eps)


def _list_routes(m: Model) -> str:
    rs = sorted((n for n in m.nodes.values() if n.type == "route"), key=lambda n: n.label)
    lines = [f"{len(rs)} routes"]
    if rs:
        lines += table(("route", "evidence"), ((n.label, _ev(n)) for n in rs), cap={0: 100})
    return _done(m, lines, _blind(m), none=not rs)


def _route_apis(m: Model, arg: str) -> str:
    if not arg:
        return "\n".join(["route-apis needs a route, e.g. route-apis /account (see: list-routes)", SOURCE])
    routes = [n for n in m.nodes.values() if n.type == "route" and n.label == arg]
    if not routes:
        routes = sorted((n for n in m.nodes.values()
                         if n.type == "route" and arg and arg in n.label),
                        key=lambda n: (len(n.label), n.label))[:1]
    if not routes:
        return _done(m, [f"nothing matched: no route matching {arg!r} in the {m.name} model "
                         "(see: list-routes)"], _blind(m), none=True)
    r = routes[0]
    scripts = {e.dst for e in m.edges if e.src == r.id and e.type == "INCLUDES"}
    lines = [f"route {r.label}"]
    seen, rows = set(), []
    for e in m.edges:
        if e.type not in ("CALLS", "REFERENCES") or e.dst in seen:
            continue
        dst = m.nodes.get(e.dst)
        if dst is None or dst.type != "endpoint":
            continue
        if e.src == r.id:
            via = "directly"
        elif e.src in scripts:
            via = f"via {m.nodes[e.src].label}"
        else:
            continue
        seen.add(e.dst)
        rows.append((*_mp(dst), e.state, via, f"ev_{e.evidence[0] if e.evidence else '?'}"))
    if rows:
        lines += table(("method", "path", "edge", "via", "evidence"), sorted(rows, key=lambda r: (r[1], r[0])))
    if not seen:
        lines.append("  no API linked to this route in the capture")
    return _done(m, lines, _blind(m, code=True), none=not seen)


def _entity_evidence(m: Model, arg: str) -> str:
    if not arg:
        return "\n".join(["entity-evidence needs a name, e.g. entity-evidence /api/orders", SOURCE])
    hits = sorted((n for n in m.nodes.values() if (n.label == arg or arg in n.label)),
                  key=lambda n: (n.label != arg, len(n.label), n.label))[:10]
    if not hits:
        return _done(m, [f"nothing matched: no entity matching {arg!r} in the {m.name} model"], _blind(m), none=True)
    by_id = {e["id"]: e for e in m.evidence_log.meta()}
    lines = []
    for k, n in enumerate(hits):
        if k:
            lines.append("")
        lines.append(f"{n.type} {n.label}")
        rows = [(f"ev_{i}", e["method"], e["host"] + e["path"], e.get("status") or "?", _where(e))
                for i in n.evidence[:5] for e in [by_id.get(i)] if e]
        if rows:
            lines += table(("evidence", "method", "url", "status", "from"), rows, cap={2: 80})
        else:
            lines.append("  no evidence ids recorded")
    return _done(m, lines)


def query(m: Model, question: str) -> str:
    """Answer a factual question deterministically. No LLM."""
    q = question.lower().strip()

    if q in ("help", "?", ""):
        return HELP

    q = q.replace("_", "-")
    for word in _WITH_ARG:
        if q == word or q.startswith(word + " "):
            arg = question.strip()[len(word):].strip()
            if word == "route-apis":
                return _route_apis(m, arg)
            if word == "entity-evidence":
                return _entity_evidence(m, arg)
            verb, _, path = arg.rpartition(" ")
            if not path.startswith(("/", "http://", "https://")):
                return "\n".join(["provenance needs an endpoint, e.g. provenance /api/orders", SOURCE])
            return _about_path(m, path, verb.upper() or None, False)
    intent = _INTENTS.get(q)
    if intent:
        return _ANSWERS[intent](m)
    asked = ask.read(question)
    if asked["paths"]:
        # what is asked about one path is on its card, whichever of its facts the question names
        if not asked["unread"] and len(asked["paths"]) == 1 and not {"secrets", "unknowns"} & set(asked["topics"]):
            return _about_path(m, asked["paths"][0], asked["method"], "list-routes" in asked["topics"])
        return _refuse(m, question, asked)
    if asked["topic"] is None:
        return _refuse(m, question, asked)
    answer = _ANSWERS[asked["topic"]](m)
    return answer if len(q.split()) == 1 else f"read as: {asked['topic']}\n{answer}"


def _reconcile(m: Model) -> str:
    eps = _endpoints(m)
    states: dict[str, list] = {"BOTH": [], "STATIC_ONLY": [], "RUNTIME_ONLY": []}
    for e in eps:
        states.setdefault(e.attrs.get("api_state", "RUNTIME_ONLY"), []).append(e)
    lines = [f"code vs runtime: {len(eps)} endpoints"]
    unclear = sum(1 for e in states["RUNTIME_ONLY"] if e.attrs.get("path_named"))
    lines += table(("state", "endpoints", "meaning"), (
        ("BOTH", len(states["BOTH"]), "named in code and called in traffic"),
        ("STATIC_ONLY", len(states["STATIC_ONLY"]), "named in code, never called in this capture"),
        ("RUNTIME_ONLY", len(states["RUNTIME_ONLY"]), "called in traffic, not found in the code read"
         + (f" ({unclear} on a path code names without saying which call)" if unclear else ""))), right=(1,))
    static = sorted(states["STATIC_ONLY"], key=lambda n: n.label)
    if static:
        lines += ["", "only named in code (never called in this capture)"]
        lines += table(("method", "path", "evidence"), ((*_mp(e), _ev(e)) for e in static[:20]))
    if len(static) > 20:
        lines.append(f"  … {len(static) - 20} more (see context.json)")
    return _done(m, lines, _blind(m, code=True), none=not eps)


def _unknowns(m: Model) -> str:
    from .methodology import rank_gaps
    gaps = rank_gaps(m)["gaps"]
    lines = [f"{len(gaps)} open question{'' if len(gaps) == 1 else 's'} (what the capture could not answer)"]
    kinds: dict[str, int] = {}
    for g in gaps:
        kinds[g["type"]] = kinds.get(g["type"], 0) + 1
    if len(gaps) > 20:
        lines.append("  " + " · ".join(f"{n} {k}" for k, n in sorted(kinds.items(), key=lambda x: (-x[1], x[0]))))
    if gaps:
        lines += table(("kind", "about"), ((g["type"], g["entity"]) for g in gaps[:20]), cap={1: 90})
    if len(gaps) > 20:
        lines.append(f"  … {len(gaps) - 20} more (proxy2model gaps {m.name})")
    return _done(m, lines, none=True)            # every unknown is a gap in observation


def _parameters(m: Model) -> str:
    rows = []
    for n in sorted(_endpoints(m), key=lambda n: (n.attrs.get("path") or n.label, n.attrs.get("method") or "")):
        params = _params(m, n.id)
        if params:
            rows.append((*_mp(n), ", ".join(params[:15]) + (f" … {len(params) - 15} more" if len(params) > 15 else ""),
                         _ev(n)))
    lines = [f"parameters on {len(rows)} endpoint{'' if len(rows) == 1 else 's'} (names only, values are never stored)"]
    none = not rows
    if rows:
        lines += table(("method", "path", "parameters", "evidence"), rows, cap={1: 70, 2: 80})
    return _done(m, lines + (["  none"] if none else []), _blind(m, bodies=True), none=none)


def _secrets(m: Model) -> str:
    lines = [f"{len(m.secrets)} distinct masked values"]
    if m.secrets:
        by_kind = Counter(s["kind"] for s in m.secrets)
        lines[0] += "  (" + " · ".join(f"{n} {k}" for k, n in by_kind.most_common()) + ")"
        lines += table(("kind", "length", "bits/char", "seen", "evidence"),
                       ((s["kind"], s["length"], f"{s['entropy']:.2f}", f"×{s['count']}",
                         ", ".join(f"ev_{i}" for i in s["evidence"][:3]))
                        for s in sorted(m.secrets, key=lambda s: (-s["count"], s["kind"]))[:20]), right=(1, 2, 3))
    if len(m.secrets) > 20:
        lines.append(f"  … {len(m.secrets) - 20} more (see context.json)")
    lines.append("values are never stored; fingerprints are keyed hashes")
    return _done(m, lines, _blind(m, bodies=True), none=not m.secrets)


def _auth_surface(m: Model) -> str:
    lines = [f"auth surface · roles: {', '.join(sorted(m.roles)) or 'none tagged'}"]
    auth = sorted((n for n in m.nodes.values() if n.type == "auth"), key=lambda n: n.label)
    cookies = sorted((n for n in m.nodes.values() if n.type == "cookie"), key=lambda n: n.label)
    rows = []
    for n in auth:
        used = sum(1 for e in m.edges if e.dst == n.id)
        rows.append(("credential", n.label, f"sent to {used} endpoint{'' if used == 1 else 's'}", _ev(n)))
    for n in cookies:
        a = n.attrs
        flags = [f for f, on in (("HttpOnly", a.get("httponly")), ("Secure", a.get("secure"))) if on]
        missing = [f for f, on in (("HttpOnly", a.get("httponly")), ("Secure", a.get("secure"))) if not on]
        rows.append(("cookie", n.label, f"set {'+'.join(flags) or 'no flags'}"
                     f"{' · missing ' + '+'.join(missing) if missing else ''}"
                     f" · SameSite={a.get('samesite') or 'unset'}", _ev(n)))
    anon = [n for n in _endpoints(m) if n.attrs.get("anonymous_requests") and n.attrs.get("credentials")]
    for n in sorted(anon, key=lambda n: n.label)[:10]:
        rows.append(("mixed", n.label, "seen with and without credentials", _ev(n)))
    if rows:
        lines += table(("kind", "name", "detail", "evidence"), rows, cap={1: 60})
    limits = _blind(m)
    if anon or not auth:
        limits.insert(0, "no credential in the capture does not prove anonymous access, an export can drop it")
    if not auth and not cookies:
        lines.append("  no credential or cookie seen")
    return _done(m, lines, limits, none=not auth and not cookies)


def _privileged(m: Model) -> str:
    eps = sorted((n for n in _endpoints(m) if PRIV_RE.search(n.attrs.get("path", ""))), key=lambda n: n.label)
    lines = [f"{len(eps)} privileged-looking endpoints (path heuristic)"]
    if eps:
        lines += table(("method", "path", "state", "roles", "evidence"),
                       ((*_mp(n), n.attrs.get("api_state"), ", ".join(n.roles) or "—", _ev(n)) for n in eps))
    return _done(m, lines, ["judged by the words in a path, not by what the endpoint does", *_blind(m, code=True)],
                 none=not eps)


def _errors(m: Model) -> str:
    eps = [n for n in _endpoints(m) if n.attrs.get("statuses") and all(s >= 400 for s in n.attrs["statuses"])]
    lines = [f"{len(eps)} endpoints only ever returned errors"]
    if eps:
        lines += table(("method", "path", "status", "evidence"),
                       ((*_mp(n), " ".join(map(str, n.attrs["statuses"])), _ev(n))
                        for n in sorted(eps, key=lambda n: (n.attrs.get("path") or "", n.label))))
    some = sum(1 for n in _endpoints(m) if n not in eps and any(s >= 400 for s in n.attrs.get("statuses") or []))
    if some:
        lines.append(f"  {some} more returned errors only some of the time (q: resp.code.gte:400)")
    return _done(m, lines, _blind(m), none=not eps)


def _third_parties(m: Model) -> str:
    tps = sorted((n for n in m.nodes.values() if n.type == "third_party"), key=lambda n: n.label)
    lines = [f"{len(tps)} third parties"]
    if tps:
        lines += table(("host", "requests", "evidence"),
                       ((t.label, t.attrs.get("requests", 0), _ev(t)) for t in tps[:30]), right=(1,))
    if len(tps) > 30:
        lines.append(f"  … {len(tps) - 30} more (see context.json)")
    return _done(m, lines, _blind(m, code=True), none=not tps)


def _shape(m: Model) -> str:
    lines: list[str] = []
    c = m.counts()
    lines.append(f"{m.name} · model shape · scope {', '.join(m.scope) or '?'}")
    grid = (("APIs", c["endpoints"], "auth", c["auth"]), ("routes", c["routes"], "cookies", c["cookies"]),
            ("hosts", c["hosts"], "roles", c["roles"]), ("scripts", c["scripts"], "open questions", c["unknowns"]),
            ("third parties", c["third_parties"], "", ""))
    lines += [f"  {a:<14}{b:>5}      {x:<15}{'' if y == '' else f'{y:>5}'}".rstrip() for a, b, x, y in grid]
    lines.append(f"  try: proxy2model query {m.name} help")
    return _done(m, lines, _blind(m))


def _archive_line(t: dict, primary: str | None) -> str:
    when = f"{t['first_seen'] or '?'} … {t['last_seen'] or '?'}"
    st = "/".join(map(str, t.get("statuses") or [])) or "?"
    tail = ""
    if t.get("evidence"):
        tail = "  in capture " + ", ".join(f"ev_{i}" for i in t["evidence"][:3])
    elif t.get("named_in_code"):
        tail = "  named in code " + ", ".join(f"ev_{i}" for i in t.get("code_evidence", [])[:3])
    path = t["path"] if t["host"] == primary else t["host"] + t["path"]
    return f"    {t['id']:<7} {path}  [{t['kind']}]  {when}  archive status {st}  {'+'.join(t['sources'])}{tail}"


def _archived(m: Model) -> str:
    arc = m.archive
    if not arc:
        return "\n".join([
            f"no archive lookup is stored for the {m.name} model, so this cannot be answered.",
            "  rebuild with --archive: it asks the Wayback Machine which URLs it holds",
            "  for the primary host (nothing is sent to the host itself), or run",
            f"  proxy2model osint HOST --archive-only -w {m.name} --yes, then build again.", SOURCE])
    c, primary = arc.get("counts") or {}, _primary(m)
    items = arc.get("templates") or []
    sources = arc.get("sources") or {}
    failed = {k: s["error"] for k, s in sources.items() if s.get("error")}
    if not items:                                     # say what the archives answered, not a table of zeros
        names = {"wayback": "the Wayback Machine"}
        said = []
        for k, s in sources.items():
            if s.get("error"):
                said.append(f"{names.get(k, k)} could not be asked ({s['error']})")
            else:
                ix = s.get("indexes") or []
                said.append(f"{names.get(k, k)} holds none" + (f" (indexes {', '.join(ix)})" if ix else ""))
        lines = [(f"no public archive holds a URL for {arc.get('host')}" if not failed else
                  f"no archived URL for {arc.get('host')} so far") + f" (asked {arc.get('collected_at') or '?'})",
                 "  " + "; ".join(said),
                 "  archived = a public archive holds it; it is not an observation from this capture"]
        if failed:
            lines.append(f"  ask again (no new crawl): proxy2model osint {arc.get('host')} --archive-only "
                         f"-w {m.name} --yes")
        limits = archive_limits(m) + ["the archives were asked about one host; other hosts of the app are not "
                                      "included"]
        return _done(m, lines, limits)
    names = {"wayback": "Wayback"}
    src = "; ".join(f"{s.get('records', 0)} {names.get(k, k)} records"
                    + (f" (capped at {s['capped']})" if s.get("capped") else "")
                    + (f" ({names.get(k, k)} failed: {s['error']})" if s.get("error") else "")
                    for k, s in sources.items())
    when = (arc.get("collected_at") or "?").replace("T", " ").replace("Z", " UTC")
    groups = (("ARCHIVED_ONLY", "archived, not in this capture"),
              ("ARCHIVED_NOT_FOUND", "every archive record answered 404/410, not in this capture"),
              ("ARCHIVED_AND_CAPTURED", "archived and also in this capture"))
    by_state = {st: [t for t in items if t["state"] == st] for st, _ in groups}
    lines = [f"archived surface of {arc.get('host')} · {c.get('templates', 0)} path templates from {src} · "
             f"asked {when}",
             "  archived = a public archive holds it; it is not an observation from this capture", ""]
    lines += table(("state", "templates", "meaning"),
                   ((st, len(by_state[st]), title) for st, title in groups), right=(1,))
    shown = 25
    for st, title in groups:
        rows = by_state[st]
        if not rows:
            continue
        lines += ["", f"{st} — {title} · {len(rows)}"]
        lines += table(("id", "path", "kind", "seen", "status", "in_capture"),
                       ((t["id"],
                         t["path"] if t["host"] == primary else t["host"] + t["path"],
                         t["kind"],
                         (t["first_seen"] or "?") if t["first_seen"] == t["last_seen"]
                         else f"{t['first_seen'] or '?'} … {t['last_seen'] or '?'}",
                         " ".join(map(str, t.get("statuses") or [])) or "?",
                         ", ".join(f"ev_{i}" for i in t["evidence"][:3]) if t.get("evidence") else
                         ("named in code " + ", ".join(f"ev_{i}" for i in t.get("code_evidence", [])[:2])
                          if t.get("named_in_code") else "—"))
                        for t in rows[:shown]), cap={1: 64})
        if len(rows) > shown:
            lines.append(f"  … {len(rows) - shown} more (context.json `archived`, or the report's History view)")
    limits = archive_limits(m) + ["the archives were asked about one host; other hosts of the app are not included"]
    return _done(m, lines, limits)


_ANSWERS = {
    "list-apis": _list_apis, "list-routes": _list_routes, "reconcile": _reconcile, "third-parties": _third_parties,
    "auth-surface": _auth_surface, "unknowns": _unknowns, "parameters": _parameters, "secrets": _secrets,
    "privileged": _privileged, "errors": _errors, "shape": _shape, "archived": lambda m: _archived(m),
}


# One sentence about absence, used word for word in context.json, the report's AI prompt and MCP.
ABSENCE_RULE = ("Absence from this context does not establish absence from the capture: check "
                "`coverage.sections` (complete, omitted) before drawing conclusions. Absence from a "
                "complete capture still does not establish absence from the application.")

CONTEXT_RULES = [
    "Cite an evidence id (ev_N) for every claim; each id is resolved in `evidence`.",
    "Never name an endpoint, route or parameter that is not in this package.",
    "State unknowns explicitly; do not guess authorization behaviour.",
    "Output hypotheses and the evidence needed to test them, never findings or payloads.",
    ABSENCE_RULE,
    "REFERENCES edges are INFERRED from code; only OBSERVED facts happened in traffic.",
]

ARCHIVE_RULE = ("Entries in `archived` (arc_N) come from public web archives, not from the capture: call them "
                "archived, never observed or seen in traffic. Only an ev_N id shows something happened in this "
                "capture; an archived path without one may or may not still be served.")


def _primary(m: Model) -> str | None:
    hosts = [n for n in m.nodes.values() if n.type == "host"]
    return max(sorted(hosts, key=lambda n: n.label), key=lambda n: len(n.evidence)).label if hosts else None


def archive_limits(m: Model) -> list[str]:
    """What the archived layer can and cannot say, as sentences."""
    if not m.archive:
        return []
    c, out = m.archive.get("counts") or {}, []
    if c.get("ARCHIVED_ONLY"):
        out.append(f"{c['ARCHIVED_ONLY']} archived path template(s) are not in this capture: an archive record "
                   "shows a URL existed when it was archived, not that the app serves it now")
    for name, s in (m.archive.get("sources") or {}).items():
        if s.get("error"):
            out.append(f"archive source {name} failed ({s['error']}), so paths only it holds are missing here")
        if s.get("capped"):
            out.append(f"archive source {name} was capped at {s['capped']} records")
    return out

# Unknowns about the whole capture: they bound every other fact, so the context keeps them whatever the cap.
LIMITING = ("CAPTURE_ITEMS_SKIPPED", "BODIES_NOT_READ", "SCRIPT_NOT_READ", "SCRIPT_PARTIALLY_SCANNED",
            "AUTHENTICATED_STATE_NOT_OBSERVED", "ROLE_NOT_TAGGED", "REFERENCE_AMBIGUOUS")


def limitations(m: Model) -> list[str]:
    """What the whole capture could not show, as sentences. Kept in context.json at any size."""
    out = _blind(m, code=True, bodies=True)
    kinds = {u.type for u in m.unknowns}
    if "AUTHENTICATED_STATE_NOT_OBSERVED" in kinds:
        out.append("no request carried a credential, so the signed-in side of the app is not in this capture")
    if "ROLE_NOT_TAGGED" in kinds:
        out.append("traffic is not tagged with roles, so no access can be compared between users")
    static = sum(1 for n in m.nodes.values() if n.type == "endpoint" and n.attrs.get("api_state") == "STATIC_ONLY")
    if static:
        out.append(f"{_plural(static, 'endpoint')} {'is' if static == 1 else 'are'} only named in code and never requested, so {'it is' if static == 1 else 'they are'} not observed")
    out.append("something missing from this package may have been cut by the cap (see coverage.sections); "
               "something missing from the capture is still not proof it is missing from the application")
    return out


def _priority(n) -> tuple:
    a = n.attrs
    path = a.get("path", "")
    if TELEMETRY_RE.search(path) and not PRIV_RE.search(path):
        rank = 6                                    # analytics beacons go last, whatever else is true of them
    elif a.get("api_state") == "STATIC_ONLY":
        rank = 0
    elif PRIV_RE.search(path):
        rank = 1
    elif n.roles:
        rank = 2
    elif a.get("credentials") and a.get("anonymous_requests"):
        rank = 3
    elif a.get("method") not in (None, "GET", "HEAD"):
        rank = 4
    else:
        rank = 5
    return (rank, n.label)


def osint_summary(osint: dict) -> dict:
    """A trimmed, LLM-facing view of an osint.json report. Facts, not findings."""
    if not osint:
        return {}
    tls = osint.get("tls", {})
    http = osint.get("http", {})
    email = osint.get("email_security", {})
    subs = osint.get("subdomains", {})
    reg = osint.get("registration", {})
    out = {
        "host": osint.get("host"),
        "collected_at": osint.get("generated_at"),
        "dns": {k: osint.get("dns", {}).get(k) for k in ("A", "AAAA", "MX", "NS", "CNAME")
                if osint.get("dns", {}).get(k)},
        "tls": {k: tls.get(k) for k in ("tls_version", "issuer", "not_after",
                                        "days_until_expiry") if tls.get(k) is not None},
        "security_headers_missing": http.get("security_headers_missing", []),
        "technology": [t["name"] for t in osint.get("technology", [])],
        "email_security": {k: email.get(k) for k in ("spf_note", "dmarc_policy", "dmarc_note",
                                                     "dkim_selector_found") if email.get(k)},
        "subdomains_count": subs.get("count"),
        "subdomains_sample": subs.get("names", [])[:25],
        "registrar": reg.get("registrar"),
        "hosting": {k: osint.get("ip_geo", {}).get(k) for k in ("network", "country")
                    if osint.get("ip_geo", {}).get(k)},
        "robots_disallow": (osint.get("files", {}).get("robots") or {}).get("disallow", [])[:20],
        "wayback_last_snapshot": (osint.get("archive") or {}).get("last_snapshot"),
        "open_ports": [p["port"] for p in osint.get("ports", {}).get("open", [])],
        "notes": osint.get("notes", []),
        "provenance": "external recon, collected live against the target; not from the capture",
    }
    return {k: v for k, v in out.items() if v not in (None, [], {}, "")}


def context_package(m: Model, lens: str = "attention", cap: int = 40,
                    osint: dict | None = None, graph: bool = True) -> dict:
    """Build the evidence package for an LLM. Capped and honest about it.

    lens:
      attention  every endpoint, most interesting first (STATIC_ONLY,
                 privileged-looking, role-reached, mixed auth, state-changing)
      auth       only endpoints with credentials or roles, plus the trust layer
      all        every endpoint in model order

    graph: also hand the model the graph itself (adjacency + reasoning views)
           so it can traverse and reason about structure, not just read a list.
    """
    if lens not in LENSES:
        raise ValueError(f"unknown lens {lens!r}; choose one of {', '.join(LENSES)}")

    nodes = list(m.nodes.values())
    eps_all = [n for n in nodes if n.type == "endpoint"]
    if lens == "auth":
        eps_all = [n for n in eps_all if n.roles or n.attrs.get("credentials")]
    if lens != "all":
        eps_all.sort(key=_priority)
    routes_all = [n for n in nodes if n.type == "route"]
    scripts_all = [n for n in nodes if n.type == "script"]
    tps_all = sorted((n for n in nodes if n.type == "third_party"),
                     key=lambda n: -n.attrs.get("requests", 0))

    rels: dict[str, dict[str, list[str]]] = {}
    refs_out: dict[str, int] = {}
    params_of: dict[str, list[str]] = {}
    for e in m.edges:
        if e.type == "REFERENCES":
            refs_out[e.src] = refs_out.get(e.src, 0) + 1
        elif e.type == "USES_PARAMETER" and e.dst in m.nodes:
            params_of.setdefault(e.src, []).append(m.nodes[e.dst].label)
        if e.type in ("REFERENCES", "CALLS"):
            src = m.nodes.get(e.src)
            if src is not None:
                key = "referenced_by" if e.type == "REFERENCES" else "called_from"
                rels.setdefault(e.dst, {}).setdefault(key, []).append(src.label)

    cited: set[int] = set()

    def evs(n, k=3):
        ids = n.evidence[:k]
        cited.update(ids)
        return [f"ev_{i}" for i in ids]

    def endpoint_view(n):
        a = n.attrs
        v = {"id": n.id, "type": n.type, "label": n.label, "api_state": a.get("api_state"),
             "evidence": evs(n)}
        if a.get("statuses"):
            v["statuses"] = a["statuses"]
        params = sorted(params_of.get(n.id, []))
        if params:
            v["params"] = params[:12]
            if len(params) > 12:
                v["params_total"] = len(params)
        if a.get("path_named"):
            v["path_named_in_code"] = True     # code names this path without saying which call; not cited
        if n.roles:
            v["reached_by"] = n.roles
            v["status_by_role"] = a.get("status_by_role", {})
        if a.get("credentials"):
            v["credentials"] = a["credentials"]
        if a.get("anonymous_requests") and a.get("credentials"):
            v["also_seen_without_credentials"] = True
        for k, vals in rels.get(n.id, {}).items():
            v[k] = sorted(set(vals))[:5]
        if a.get("method_known") is False:
            v["method"] = "unknown (static reference)"
        return v

    def simple_view(n):
        return {"id": n.id, "type": n.type, "label": n.label, "evidence": evs(n)}

    endpoints = eps_all[:cap]
    routes = routes_all[:cap]
    scripts = scripts_all[:cap]
    tps = tps_all[:cap]
    ops_all = sorted((n for n in nodes if n.type == "operation"), key=lambda n: n.id)
    ops = ops_all[:cap]
    # unknowns about the whole capture are always kept; the rest in gap order (AUTHORIZATION_UNKNOWN, one per
    # role-reached endpoint, goes after the rarer kinds), up to the cap
    from .methodology import _GAP_WEIGHT
    order = lambda u: (-_GAP_WEIGHT.get(u.type, (1,))[0], u.type == "AUTHORIZATION_UNKNOWN", u.type, u.entity)  # noqa: E731
    whole = sorted((u for u in m.unknowns if u.type in LIMITING), key=order)
    unknowns = whole + sorted((u for u in m.unknowns if u.type not in LIMITING), key=order)[:cap]

    trust = {
        "auth": [dict(simple_view(n)) for n in nodes if n.type == "auth"],
        "cookies": [{**simple_view(n), "httponly": n.attrs.get("httponly"),
                     "secure": n.attrs.get("secure"), "samesite": n.attrs.get("samesite")}
                    for n in nodes if n.type == "cookie"],
    }
    stack = []
    for t in m.stack[:cap]:
        ids = t.get("evidence", [])[:2]
        cited.update(ids)
        stack.append({k: t[k] for k in ("name", "category") if t.get(k)}
                     | ({"kind": t["kind"]} if t.get("kind") else {})
                     | ({"version": t["version"]} if t.get("version") else {})
                     | {"evidence": [f"ev_{i}" for i in ids]})
    top_secrets = sorted(m.secrets, key=lambda s: (-s["count"], s["kind"]))[:20]
    secrets = [{"kind": s["kind"], "length": s["length"], "entropy": s["entropy"],
                "count": s["count"], "evidence": [f"ev_{i}" for i in s["evidence"][:3]]}
               for s in top_secrets]
    for s in top_secrets:
        cited.update(s["evidence"][:3])

    def cov(shown, total):
        return f"{shown}/{total}" + (" (capped)" if total > shown else "")

    def section(shown, total, selection):
        return {"total": total, "included": shown, "omitted": max(0, total - shown),
                "complete": shown >= total, "selection": selection}

    from .. import __version__
    package = {
        "tool": "proxy2model",
        "version": __version__,
        "app": m.name,
        "lens": lens,
        "rules": CONTEXT_RULES,
        "scope": m.scope,
        "roles": sorted(m.roles),
        "cap": cap,
        "shape": {**m.counts(),
                  # code-only paths are candidates, not observed: counted apart
                  "endpoints_observed": sum(1 for n in nodes if n.type == "endpoint"
                                            and n.attrs.get("api_state") != "STATIC_ONLY"),
                  "endpoints_code_only": sum(1 for n in nodes if n.type == "endpoint"
                                             and n.attrs.get("api_state") == "STATIC_ONLY")},
        "limitations": limitations(m),
        "routes": [simple_view(n) for n in routes],
        "endpoints": [endpoint_view(n) for n in endpoints],
        "scripts": [{**simple_view(n), "references": refs_out.get(n.id, 0)} for n in scripts],
        "third_parties": [simple_view(n) for n in tps],
        "operations": [{**simple_view(n), "endpoint": m.nodes[n.id[3:n.id.rindex(":")]].label
                        if n.id.startswith("op:") and n.id[3:n.id.rindex(":")] in m.nodes else None}
                       for n in ops],
        "stack": stack,
        "trust": trust,
        "secrets": secrets,
        "unknowns": [{"type": u.type,
                      "entity": m.nodes[u.entity].label if u.entity in m.nodes
                      else u.entity.split(":")[-1],
                      "we_know": u.we_know, "we_dont_know": u.we_dont_know,
                      "next": u.next_step} for u in unknowns],
        "coverage": {
            "routes": cov(len(routes), len(routes_all)),
            "endpoints": cov(len(endpoints), len(eps_all)),
            "scripts": cov(len(scripts), len(scripts_all)),
            "third_parties": cov(len(tps), len(tps_all)),
            "operations": cov(len(ops), len(ops_all)),
            "unknowns": cov(len(unknowns), len(m.unknowns)),
            "secrets": cov(len(secrets), len(m.secrets)),
            "stack": cov(len(stack), len(m.stack)),
            "capture": {k: m.stats[k] for k in sorted(m.stats) if k not in ("rejected", "rejected_at", "bodies_not_read")},
            # where the unusable records are: file and record number, never content
            "records": {k: (v[:50] if k == "rejected_at" else v) for k, v in capture_account(m).items()},
            "note": "endpoints are ordered by the lens, so capping drops the least "
                    "interesting ones first" if lens != "all" else "model order",
            # the same, machine-readable: one entry per capped list in this package
            "sections": {
                "routes": section(len(routes), len(routes_all), "model order"),
                "endpoints": section(len(endpoints), len(eps_all), lens if lens != "all" else "model order"),
                "scripts": section(len(scripts), len(scripts_all), "model order"),
                "third_parties": section(len(tps), len(tps_all), "model order"),
                "operations": section(len(ops), len(ops_all), "model order"),
                "unknowns": section(len(unknowns), len(m.unknowns), "whole-capture limits first, then ranked"),
                "secrets": section(len(secrets), len(m.secrets), "most frequent first"),
                "stack": section(len(stack), len(m.stack), "model order"),
            },
        },
    }
    if graph:
        from .graph import reason_graph
        g = reason_graph(m, cap=max(cap, 60))
        package["graph"] = g

        def _collect_ev(obj):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if k == "evidence" and isinstance(v, list):
                        cited.update(i for i in v if isinstance(i, int))
                    else:
                        _collect_ev(v)
            elif isinstance(obj, list):
                for v in obj:
                    _collect_ev(v)
        _collect_ev(g)
    if m.archive:
        arc = m.archive
        primary = _primary(m)
        arc_all = arc.get("templates") or []
        shown = arc_all[:cap]

        def arc_view(t):
            v = {"id": t["id"], "path": t["path"] if t["host"] == primary else t["host"] + t["path"],
                 "kind": t["kind"], "state": t["state"], "sources": t["sources"],
                 "first_seen": t["first_seen"], "last_seen": t["last_seen"]}
            if t.get("statuses"):
                v["archive_statuses"] = t["statuses"]
            if t.get("evidence"):                        # the capture's own requests for the same template
                cited.update(t["evidence"][:3])
                v["evidence"] = [f"ev_{i}" for i in t["evidence"][:3]]
            if t.get("named_in_code"):
                cited.update(t.get("code_evidence", [])[:3])
                v["named_in_code"] = [f"ev_{i}" for i in t.get("code_evidence", [])[:3]]
            return v
        package["archived"] = [arc_view(t) for t in shown]
        package["archive"] = {"host": arc.get("host"), "collected_at": arc.get("collected_at"),
                              "provenance": arc.get("provenance"), "states": arc.get("states"),
                              "counts": arc.get("counts"),
                              "sources": {k: {x: v[x] for x in ("records", "capped", "error", "indexes") if x in v}
                                          for k, v in (arc.get("sources") or {}).items()}}
        package["coverage"]["archived"] = cov(len(shown), len(arc_all))
        package["coverage"]["sections"]["archived"] = section(
            len(shown), len(arc_all), "archived only first, then archive saw 404/410, then also in this capture")
        package["rules"] = package["rules"] + [ARCHIVE_RULE]
        package["limitations"] = package["limitations"] + archive_limits(m)
    osint_view = osint_summary(osint)
    if osint_view:
        package["osint"] = osint_view
        package["rules"] = package["rules"] + [
            "OSINT is external recon, not from the capture; label it as such and don't "
            "conflate a subdomain or open port with an observed endpoint."]
    by_id = {e["id"]: e for e in m.evidence_log.meta()}
    package["evidence"] = {
        f"ev_{i}": {**{k: by_id[i][k] for k in ("method", "host", "path", "status", "role", "source", "item")},
                    # `item` counts from 0; `record` is the entry's number in its file, as other outputs say it
                    **({"record": by_id[i]["item"] + 1} if "." in (by_id[i].get("source") or "")
                       and (by_id[i].get("item") if by_id[i].get("item") is not None else -1) >= 0 else {})}
        for i in sorted(cited) if i in by_id
    }
    package["token_estimate"] = len(json.dumps(package, separators=(",", ":"))) // 4
    package["token_estimate_method"] = ("characters of this compact JSON / 4: an estimate, not a tokenizer "
                                        "count; dense JSON often counts higher, and a prompt around it adds more")
    return package
