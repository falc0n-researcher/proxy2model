"""The v1 model: the versioned contract for tools that read a model.

`to_v1(model)` flattens the six-layer graph into `schema/model-v1.schema.json`: one entry per API endpoint,
each with its parameters, status families, roles, cross-role flag and the requests that prove it. `check(doc)`
enforces the rule JSON Schema cannot: every reference resolves, and nothing is claimed without one.

The canonical rules (ids, digests, cross-role) are written down in schema/README.md, so the same
endpoint gets the same id from every capture.
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.parse

from ..ingest.parse import UNNAMED_OP
from .model import Model, capture_account

SCHEMA_VERSION = "1.1.0"   # 1.1: the optional `surface` section
MAX_TRAFFIC_REFS = 20
MAX_JS_REFS = 10
_PLACEHOLDER = re.compile(r"^\{([^/{}]+)\}$")
_ROLE_OK = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


# ------------------------------------------------------------------ canonical -----

def endpoint_id(method: str, host: str, path_template: str) -> str:
    return "ep_" + hashlib.sha256(f"{method} {host} {path_template}".encode()).hexdigest()[:12]


def request_digest(source_name: str, seq: int, method: str, url: str, body: str) -> str:
    text = f"{source_name}\n{seq}\n{method} {url}\n{body}"
    return "sha256:" + hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def status_family(status) -> str | None:
    if isinstance(status, int) and 100 <= status <= 599:
        return f"{status // 100}xx"
    return None


def families(statuses) -> list[str]:
    return sorted({f for f in (status_family(s) for s in statuses or []) if f})


def source_kind(name: str) -> str:
    """The EvidenceRef.source enum for an evidence entry's source (an export file name, `crawl`, ...)."""
    n = (name or "").lower()
    if n in ("crawl", "browse"):
        return n
    if n.startswith("browse"):
        return "browse"
    if n.endswith(".har"):
        return "zap" if "zap" in n else "mitmproxy" if "mitm" in n else "har"
    if n.endswith(".xml"):
        return "burp"
    if "caido" in n:
        return "caido"
    if n.endswith(".csv"):
        return "logger"
    if n.endswith(".json"):
        return "caido"
    return "other"


def cross_role(model_roles: list[str], roles_seen: list[str], by_role: dict[str, list[str]],
               observed: bool) -> str | None:
    """The cross-role reason, or None: see schema/README.md."""
    if not observed or len(model_roles) < 2 or not roles_seen:
        return None
    if set(roles_seen) != set(model_roles):
        return "partial_reach"
    if len({tuple(by_role.get(r, [])) for r in model_roles}) > 1:
        return "status_divergence"
    return None


# ------------------------------------------------------------------ build -----

def _request_parts(entry: dict) -> tuple[str, str]:
    """(masked path+query, masked body) of an evidence entry."""
    req = entry.get("request") or {}
    line = (req.get("line") or "").split(" ")
    target = line[1] if len(line) >= 2 else entry.get("path") or "/"
    return target, req.get("body") or ""


def _body_keys(body: str) -> list[tuple[str, str]]:
    """Top-level (name, masked example) pairs of a JSON object or form body."""
    body = (body or "").strip()
    if not body:
        return []
    if body.startswith("{"):
        try:
            data = json.loads(body)
        except ValueError:
            return []
        if not isinstance(data, dict):
            return []
        return [(str(k), v if isinstance(v, str) else json.dumps(v, sort_keys=True))
                for k, v in data.items() if str(k)]
    if "=" in body and "\n" not in body:
        return [(k, v) for k, v in urllib.parse.parse_qsl(body, keep_blank_values=True) if k]
    return []


def _example(value) -> str | None:
    if value is None:
        return None
    s = str(value)
    return s if len(s) <= 120 else s[:117] + "..."


class _Receipts:
    """The masked request behind each cited evidence id, made once per id."""

    def __init__(self, m: Model, scheme_of: dict[str, str]):
        self.entries = {e["id"]: e for e in m.evidence_log}
        self.scheme_of = scheme_of
        self.authority = _authorities(m)
        self.by_digest: dict[str, dict] = {}
        self._ref: dict[tuple[int, str], dict] = {}

    def url(self, entry: dict) -> str:
        target, _ = _request_parts(entry)
        host = entry.get("host") or ""
        return f"{self.scheme_of.get(host, 'https')}://{self.authority.get(host, host)}{target}"

    def ref(self, ev_id: int, kind: str) -> dict | None:
        key = (ev_id, kind)
        if key in self._ref:
            return self._ref[key]
        entry = self.entries.get(ev_id)
        if entry is None:
            return None
        _, body = _request_parts(entry)
        method = entry.get("method") or "GET"
        url = self.url(entry)
        digest = request_digest(entry.get("source") or "", int(entry.get("item", -1)), method, url, body)
        src = source_kind(entry.get("source") or "")
        if digest not in self.by_digest:
            req, resp = entry.get("request") or {}, entry.get("response") or {}
            role = entry.get("role")
            self.by_digest[digest] = {
                "request_digest": digest, "source": entry.get("source") or "", "method": method, "url": url,
                "status": entry.get("status"), "role": role if role and _ROLE_OK.match(role) else None,
                "ts": entry.get("ts"),
                **({"record": entry["item"] + 1} if "." in (entry.get("source") or "") and entry.get("item", -1) >= 0 else {}),
                "request": {"headers": [[str(k), str(v)] for k, v in req.get("headers") or []],
                            "body": body, "truncated": bool(req.get("truncated")),
                            **({"gap": req["gap"]} if req.get("gap") else {})},
                "response": {"headers": [[str(k), str(v)] for k, v in resp.get("headers") or []],
                             "body": resp.get("body") or "", "truncated": bool(resp.get("truncated")),
                             **({"gap": resp["gap"]} if resp.get("gap") else {})},
            }
        ref = {"source": src, "request_digest": digest, "ts": entry.get("ts"), "kind": kind}
        self._ref[key] = ref
        return ref


def _authorities(m: Model) -> dict[str, str]:
    """host -> host:port for a host seen on one port that is not its scheme's default (`localhost:3000`). A host on
    several ports already carries the port in its name, so it is left as it is."""
    out = {}
    for n in m.nodes.values():
        ports = n.attrs.get("ports") or [] if n.type == "host" else []
        if len(ports) == 1 and ":" not in n.label and ports[0] not in (80, 443):
            out[n.label] = f"{n.label}:{ports[0]}"
    return out


def _primary(m: Model) -> tuple[str, str]:
    hosts = [n for n in m.nodes.values() if n.type == "host"]
    if not hosts:
        return "https", (m.scope[0] if m.scope else "localhost")
    best = max(sorted(hosts, key=lambda n: n.id), key=lambda n: len(n.evidence))
    schemes = best.attrs.get("schemes") or ["https"]
    return ("https" if "https" in schemes else schemes[0]), best.label


def to_v1(m: Model) -> dict:
    """The model as a v1 document (schema/model-v1.schema.json)."""
    from .. import __version__
    scheme_of = {n.label: ("https" if "https" in (n.attrs.get("schemes") or ["https"]) else n.attrs["schemes"][0])
                 for n in m.nodes.values() if n.type == "host"}
    receipts = _Receipts(m, scheme_of)
    model_roles = sorted(r for r in m.roles if _ROLE_OK.match(r))
    creds: dict[str, list[tuple[str, list[int]]]] = {}
    owned: dict[tuple[str, str], list[str]] = {}        # by edge, since one node id can be the start of another
    for e in m.edges:
        if e.type in ("USES_PARAMETER", "USES_OPERATION"):
            owned.setdefault((e.src, e.type), []).append(e.dst)
        if e.type == "SENT_CREDENTIAL":
            creds.setdefault(e.src, []).append((e.dst[len("auth:"):], e.evidence))

    endpoints, ep_ids = [], {}
    for node in m.nodes.values():
        if node.type != "endpoint":
            continue
        a = node.attrs
        method = a.get("method") or "*"
        host, path = a.get("host") or "", a.get("path") or "/"
        observed = a.get("api_state") in ("RUNTIME_ONLY", "BOTH")
        eid = endpoint_id(method, host, path)
        ep_ids[node.id] = eid

        traffic_ids, js_ids = [], []
        for i in node.evidence:
            entry = receipts.entries.get(i)
            if entry is None:
                continue
            hit = (observed and entry.get("method") == method and entry.get("host") == host
                   and entry.get("path") == path)
            (traffic_ids if hit else js_ids).append(i)
        refs = [receipts.ref(i, "traffic") for i in traffic_ids[:MAX_TRAFFIC_REFS]]
        refs += [receipts.ref(i, "js_reference") for i in js_ids[:MAX_JS_REFS]]
        refs = [r for r in refs if r]
        if not refs:
            continue                                  # the rule: nothing without evidence
        first_traffic = refs[0] if traffic_ids else None

        params: dict[tuple[str, str], dict] = {}

        def add(loc, name, example, ref):
            if name and ref and (loc, name) not in params:
                params[(loc, name)] = {"name": name, "location": loc, "example": _example(example),
                                       "evidence_ref": ref}

        # path placeholders, with the value the first request used there
        segs = path.split("/")
        seen_names: dict[str, int] = {}
        target_segs = []
        if traffic_ids:
            target, _ = _request_parts(receipts.entries[traffic_ids[0]])
            target_segs = target.split("?", 1)[0].split("/")
        for k, seg in enumerate(segs):
            pm = _PLACEHOLDER.match(seg)
            if not pm:
                continue
            base = pm.group(1)
            seen_names[base] = seen_names.get(base, 0) + 1
            name = base if seen_names[base] == 1 else f"{base}{seen_names[base]}"
            ex = target_segs[k] if k < len(target_segs) and len(target_segs) == len(segs) else None
            add("path", name, urllib.parse.unquote(ex) if ex else None, first_traffic or refs[0])
        # query and body parameters the graph recorded, with an example from their first request
        for pid in owned.get((node.id, "USES_PARAMETER"), ()):
            pn = m.nodes[pid]
            pname, loc = pn.label, pn.attrs.get("location", "query")
            # a top-level JSON field goes by its own name, as in the body read below, and not by `$.name` as well
            if loc == "body" and pname.startswith("$.") and not re.search(r"[.\[]", pname[2:]):
                pname = pname[2:]
            ev = next((i for i in pn.evidence if i in receipts.entries), None)
            if ev is None:
                continue
            target, body = _request_parts(receipts.entries[ev])
            pairs = (urllib.parse.parse_qsl(target.partition("?")[2], keep_blank_values=True)
                     if loc == "query" else _body_keys(body))
            add(loc if loc in ("query", "body") else "query", pname,
                next((v for k, v in pairs if k == pname), None), receipts.ref(ev, "traffic"))
        # JSON body keys (the graph keeps only form fields)
        for i in traffic_ids:
            _, body = _request_parts(receipts.entries[i])
            for k, v in _body_keys(body):
                add("body", k, v, receipts.ref(i, "traffic"))
        # credentials sent: names only, the value is always masked
        for cred, evs in sorted(creds.get(node.id, [])):
            ev = next((i for i in evs if i in receipts.entries), None)
            if ev is None:
                continue
            kind, _, name = cred.partition(":")
            loc, pname = {"cookie": ("cookie", name), "header": ("header", name),
                          "query": ("query", name)}.get(kind, ("header", "Authorization"))
            add(loc, pname or "Authorization", "[REDACTED]", receipts.ref(ev, "traffic"))

        roles_seen = sorted(r for r in node.roles if r in model_roles) if observed else []
        by_role = {r: families(st) for r, st in sorted((a.get("status_by_role") or {}).items())
                   if r in model_roles} if observed else {}
        reason = cross_role(model_roles, roles_seen, by_role, observed)
        ep = {
            "id": eid, "method": method, "host": host, "path_template": path,
            "params": [params[k] for k in sorted(params)],
            "status_families": families(a.get("statuses")) if observed else [],
            "state": "observed" if observed else "named_but_unreached",
            "named_in_js": a.get("api_state") in ("BOTH", "STATIC_ONLY"),
            "roles_seen": roles_seen, "status_by_role": by_role,
            "cross_role_flag": reason is not None, "cross_role_reason": reason,
            "evidence": refs,
        }
        ops = sorted({m.nodes[o].label for o in owned.get((node.id, "USES_OPERATION"), ())})
        unnamed = sorted({u.group(1) for u in map(UNNAMED_OP.match, ops) if u})
        ops = [o for o in ops if not UNNAMED_OP.match(o)]
        if a.get("path_named"):
            ep["path_named_in_js"] = True
        if ops:
            ep["operations"] = ops
        if unnamed:
            ep["unnamed_operations"] = unnamed
        rf = a.get("response_fields") or {}
        if rf and observed:
            ep["response_fields"] = {st: {f: sorted(ts) for f, ts in sorted(fields.items())}
                                     for st, fields in sorted(rf.items()) if fields}
        total = len(traffic_ids) + len(js_ids)
        if total > len(refs):
            ep["evidence_count"] = total
        endpoints.append(ep)

    endpoints.sort(key=lambda e: (e["host"], e["path_template"], e["method"]))

    notes = []
    for u in m.unknowns:
        subject = ep_ids.get(u.entity, u.entity)
        if u.entity.startswith(("endpoint:", "op:")) and u.entity not in ep_ids:
            continue
        notes.append({"kind": u.type, "subject": subject, "text": u.we_dont_know, "next_step": u.next_step})
    notes.sort(key=lambda n: (n["kind"], n["subject"]))

    scheme, host = _primary(m)
    stamps = [e.get("ts") for e in m.evidence_log.meta() if e.get("ts")]
    from .surface import build_surface
    surface = build_surface(m, receipts, host, receipts.url)
    return {
        "schema_version": SCHEMA_VERSION,
        "generator": {"name": "proxy2model", "version": __version__},
        "target": f"{scheme}://{_authorities(m).get(host, host)}",
        "captured_at": max(stamps) if stamps else None,
        "roles": model_roles,
        "capture": capture_account(m),
        "endpoints": endpoints,
        "receipts": dict(sorted(receipts.by_digest.items())),
        "notes": notes,
        "surface": surface,
    }


def dumps(doc: dict) -> str:
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


# ------------------------------------------------------------------ check -----

def check(doc: dict) -> list[str]:
    """Problems with a v1 document beyond its JSON Schema: unresolved digests, claims without evidence,
    observed endpoints with no traffic, ids that do not follow the canonical rule, ordering. Empty is good."""
    errs: list[str] = []
    if not str(doc.get("schema_version", "")).startswith("1."):
        errs.append(f"schema_version {doc.get('schema_version')!r} is not 1.x")
    cap = doc.get("capture")
    if cap and cap["records"] != cap["modeled"] + cap["noise"] + cap["excluded"] + cap["rejected"]:
        errs.append("capture: the dispositions do not add up to the records read")
    receipts = doc.get("receipts") or {}
    for d, r in receipts.items():
        if r.get("request_digest") != d:
            errs.append(f"receipt {d} names a different digest")

    def refs_ok(where, refs):
        for r in refs:
            if r.get("request_digest") not in receipts:
                errs.append(f"{where}: evidence {r.get('request_digest')} has no receipt")

    roles = doc.get("roles") or []
    keys = []
    for ep in doc.get("endpoints") or []:
        where = f"{ep.get('method')} {ep.get('host')}{ep.get('path_template')}"
        keys.append((ep.get("host"), ep.get("path_template"), ep.get("method")))
        if ep.get("id") != endpoint_id(ep.get("method", ""), ep.get("host", ""), ep.get("path_template", "")):
            errs.append(f"{where}: id {ep.get('id')} is not the canonical id")
        ev = ep.get("evidence") or []
        if not ev:
            errs.append(f"{where}: no evidence")
        refs_ok(where, ev)
        kinds = {r.get("kind") for r in ev}
        if ep.get("state") == "observed" and "traffic" not in kinds:
            errs.append(f"{where}: observed but no traffic evidence")
        if ep.get("state") == "named_but_unreached" and kinds != {"js_reference"}:
            errs.append(f"{where}: named_but_unreached must cite only js_reference evidence")
        for p in ep.get("params") or []:
            if not p.get("evidence_ref"):
                errs.append(f"{where}: param {p.get('name')} has no evidence")
            else:
                refs_ok(f"{where} param {p.get('name')}", [p["evidence_ref"]])
        expect = cross_role(roles, ep.get("roles_seen") or [], ep.get("status_by_role") or {},
                            ep.get("state") == "observed")
        if ep.get("cross_role_reason") != expect or ep.get("cross_role_flag") != (expect is not None):
            errs.append(f"{where}: cross-role is {ep.get('cross_role_reason')}, the rule gives {expect}")
    if keys != sorted(keys):
        errs.append("endpoints are not sorted by host, path_template, method")
    for n in doc.get("notes") or []:
        refs_ok(f"note {n.get('kind')}", n.get("evidence") or [])
    for where, item in _surface_items(doc.get("surface")):
        if not item.get("evidence"):
            errs.append(f"surface {where}: no evidence")
        refs_ok(f"surface {where}", item.get("evidence") or [])
    return errs


def _surface_items(surface):
    """(where, item) for every cited item of the optional surface section."""
    if not isinstance(surface, dict):
        return
    for key, items in surface.items():
        if key == "auth" and isinstance(items, dict):
            for sub, rows in items.items():
                for i, row in enumerate(rows or []):
                    yield f"auth.{sub}[{i}]", row
        elif isinstance(items, list):
            for i, row in enumerate(items):
                yield f"{key}[{i}]", row
