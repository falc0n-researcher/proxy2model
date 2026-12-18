"""`mcp`: serve built models to an AI agent over the Model Context Protocol (stdio).

Each tool runs the same command a researcher would type, so an agent gets exactly the answers
the CLI gives: cited, deterministic, no model call inside. It reads models under one output
folder and never builds, crawls or contacts anything.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import sys

from .. import __version__
from ..core.context import ABSENCE_RULE
from .common import _NAME_RE

PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")

_APP = {"type": "string", "description": "model name used at build time (the -w value)"}
TOOLS = [
    {"name": "list_models", "description": "The models built in this output folder, with their size and roles.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "query", "description": "Ask a model a factual question; every line cites evidence ids. "
                                     "Ask `help` first for what it answers (list-apis, reconcile, auth-surface, "
                                     "unknowns, provenance /path, ...). Questions it cannot answer are refused.",
     "inputSchema": {"type": "object", "required": ["app", "question"],
                     "properties": {"app": _APP, "question": {"type": "string"}}}},
    {"name": "bql", "description": "Filter and walk graph.db with BQL, e.g. `req.method:POST AND resp.code.gte:400`, "
                                   "`static-only`, `reach \"POST /api/checkout\"`. `help` prints the language.",
     "inputSchema": {"type": "object", "required": ["app", "expression"],
                     "properties": {"app": _APP, "expression": {"type": "string"},
                                    "limit": {"type": "integer", "minimum": 1, "maximum": 1000}}}},
    {"name": "cross_role", "description": "Authorization hypotheses between two roles: what the lower one reached "
     "that looks privileged, objects it read by id, state it changed, what it never tried, and where it was denied, "
     "for API endpoints and, listed after them, for pages; "
     "each with the request that shows it and a safe next check. The `never tried` and `both roles got 2xx` sections "
     "stop at `limit` entries and say how many are left: raise it to see them.",
     "inputSchema": {"type": "object", "required": ["app", "low", "high"],
                     "properties": {"app": _APP, "low": {"type": "string"}, "high": {"type": "string"},
                                    "limit": {"type": "integer", "minimum": 1, "maximum": 1000,
                                              "description": "entries in each long section (default 50)"}}}},
    {"name": "builds", "description": "The builds of a model kept in graph.db, to pick two for diff.",
     "inputSchema": {"type": "object", "required": ["app"], "properties": {"app": _APP}}},
    {"name": "diff", "description": "What changed between two builds: new workflows, changed fingerprints, gone things.",
     "inputSchema": {"type": "object", "required": ["app"],
                     "properties": {"app": _APP,
                                    "from": {"type": "string", "description": "build id or label (default: previous)"},
                                    "to": {"type": "string", "description": "build id or label (default: latest)"}}}},
    {"name": "gaps", "description": "The model's open questions, ranked by how much resolving each would tell you.",
     "inputSchema": {"type": "object", "required": ["app"], "properties": {"app": _APP}}},
    {"name": "openapi", "description": "The observed API as an OpenAPI 3.0 document (JSON).",
     "inputSchema": {"type": "object", "required": ["app"], "properties": {"app": _APP}}},
    # ---- over the v1 model (schema/model-v1.schema.json): typed JSON, bounded, read-only ----
    {"name": "list_endpoints", "description": "Endpoints of the v1 model, filtered. Each row: id, method, host, "
     "path_template, state (observed | named_but_unreached), roles_seen, status_families, cross_role_reason. "
     "Use endpoint_detail for params and evidence.",
     "inputSchema": {"type": "object", "required": ["app"], "additionalProperties": False, "properties": {
         "app": _APP,
         "filter": {"type": "object", "additionalProperties": False, "properties": {
             "state": {"enum": ["observed", "named_but_unreached"]},
             "method": {"type": "string", "pattern": "^(?:[A-Z]{1,20}|\\*)$"},
             "host": {"type": "string", "maxLength": 255},
             "path_contains": {"type": "string", "maxLength": 200},
             "role": {"type": "string", "pattern": "^[A-Za-z0-9._-]{1,64}$"},
             "cross_role_only": {"type": "boolean"}}},
         "limit": {"type": "integer", "minimum": 1, "maximum": 500}}}},
    {"name": "endpoint_detail", "description": "One endpoint of the v1 model in full: params with masked examples, "
     "status by role, the cross-role flag and every evidence reference (resolve one with `evidence`).",
     "inputSchema": {"type": "object", "required": ["app", "id"], "additionalProperties": False,
                     "properties": {"app": _APP, "id": {"type": "string", "pattern": "^ep_[0-9a-f]{12}$"}}}},
    {"name": "unreached_surface", "description": "Endpoints the app's own JavaScript names that the capture never "
     "reached, each with the script that names it: the surface browsing missed. Leads to request in an "
     "authorized session, never findings.",
     "inputSchema": {"type": "object", "required": ["app"], "additionalProperties": False,
                     "properties": {"app": _APP, "limit": {"type": "integer", "minimum": 1, "maximum": 500}}}},
    {"name": "auth_matrix", "description": "Endpoint x role: the status families each role got (null = never "
     "tried), with the cross-role reason. Only observed API endpoints: pages are not in it, cross_role compares those "
     "too. Hypotheses to test, never findings.",
     "inputSchema": {"type": "object", "required": ["app"], "additionalProperties": False,
                     "properties": {"app": _APP, "flagged_only": {"type": "boolean"},
                                    "limit": {"type": "integer", "minimum": 1, "maximum": 500}}}},
    {"name": "evidence", "description": "The masked request and response behind one evidence reference "
     "(request_digest). Bodies are capped; no secret value is ever present.",
     "inputSchema": {"type": "object", "required": ["app", "ref"], "additionalProperties": False,
                     "properties": {"app": _APP, "ref": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"}}}},
]
V1_TOOLS = {"list_endpoints", "endpoint_detail", "unreached_surface", "auth_matrix", "evidence"}
_V1_CACHE: dict[str, tuple[float, dict]] = {}
_EP_ID = re.compile(r"^ep_[0-9a-f]{12}$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_ROLE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_METHOD = re.compile(r"^(?:[A-Z]{1,20}|\*)$")
BODY_CAP = 4000


class ToolError(Exception):
    pass


def _name(value, what: str) -> str:
    if not isinstance(value, str) or not _NAME_RE.match(value):
        raise ToolError(f"{what} must be letters, digits, '.', '_' or '-'")
    return value


def _text(value, what: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ToolError(f"{what} is required")
    return value


def _run(argv: list[str]) -> tuple[int, str]:
    """Run one CLI command and capture what it prints."""
    from .app import main
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = main(argv)
        except SystemExit as e:                     # argparse refusing an argument
            rc = e.code if isinstance(e.code, int) else 2
    text = out.getvalue()
    if err.getvalue().strip():
        text = (text + "\n" + err.getvalue()).strip()
    return rc or 0, text.strip()


def list_models(root: str) -> str:
    rows = []
    for name in sorted(os.listdir(root)) if os.path.isdir(root) else []:
        path = os.path.join(root, name, "model.json")
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8") as f:
                m = json.load(f)
        except (OSError, ValueError):
            continue
        c = m.get("counts", {})
        rows.append(f"{name}: {c.get('endpoints', 0)} APIs, {c.get('routes', 0)} routes, "
                    f"{c.get('hosts', 0)} hosts, {len(m.get('evidence', []))} requests"
                    + (f", roles {', '.join(m.get('roles', []))}" if m.get("roles") else ""))
    return "\n".join(rows) or f"no models in {root} (build one with `proxy2model FILE -w NAME`)"


def load_v1(root: str, app: str) -> dict:
    """The app's v1 model: model.v1.json when it is current, else converted from model.json (a build made
    before v1 existed). Cached by file time."""
    from ..core.model import from_dict
    from ..core.v1 import to_v1
    base = os.path.join(root, app)
    v1p, mp = os.path.join(base, "model.v1.json"), os.path.join(base, "model.json")
    if not os.path.isfile(mp) and not os.path.isfile(v1p):
        raise ToolError(f"no model named {app!r} in {root}; list_models shows what is there")
    use_v1 = os.path.isfile(v1p) and (not os.path.isfile(mp) or os.path.getmtime(v1p) >= os.path.getmtime(mp))
    path = v1p if use_v1 else mp
    mtime = os.path.getmtime(path)
    hit = _V1_CACHE.get(path)
    if hit and hit[0] == mtime:
        return hit[1]
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        raise ToolError(f"could not read {os.path.basename(path)}: {e}")
    doc = data if use_v1 else to_v1(from_dict(data))
    _V1_CACHE[path] = (mtime, doc)
    return doc


def _limit(a: dict, default: int = 100) -> int:
    limit = a.get("limit", default)
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 500:
        raise ToolError("limit must be 1 to 500")
    return limit


def _row(e: dict) -> dict:
    return {k: e[k] for k in ("id", "method", "host", "path_template", "state", "roles_seen",
                              "status_families", "cross_role_reason")}


def _page(rows: list, limit: int, key: str) -> str:
    out = {key: rows[:limit], "total": len(rows)}
    if len(rows) > limit:
        out["truncated"] = True
    # machine-readable coverage, as context.json gives it per section
    out["coverage"] = {"total": len(rows), "included": min(limit, len(rows)),
                       "omitted": max(0, len(rows) - limit), "complete": len(rows) <= limit}
    return json.dumps(out, indent=1)


def call_v1(tool: str, a: dict, root: str) -> str:
    """The five typed tools over the v1 model. Every answer is JSON and cites request digests."""
    doc = load_v1(root, _name(a.get("app"), "app"))
    eps = doc["endpoints"]
    if tool == "list_endpoints":
        f = a.get("filter") or {}
        if not isinstance(f, dict):
            raise ToolError("filter must be an object")
        unknown = set(f) - {"state", "method", "host", "path_contains", "role", "cross_role_only"}
        if unknown:
            raise ToolError(f"unknown filter field(s): {', '.join(sorted(unknown))}")
        if "state" in f and f["state"] not in ("observed", "named_but_unreached"):
            raise ToolError("filter.state must be observed or named_but_unreached")
        if "method" in f and not (isinstance(f["method"], str) and _METHOD.match(f["method"])):
            raise ToolError("filter.method must be an upper-case HTTP method or *")
        if "role" in f and not (isinstance(f["role"], str) and _ROLE.match(f["role"])):
            raise ToolError("filter.role must be a role name")
        for k in ("host", "path_contains"):
            if k in f and not (isinstance(f[k], str) and len(f[k]) <= 255):
                raise ToolError(f"filter.{k} must be a short string")
        rows = [e for e in eps
                if ("state" not in f or e["state"] == f["state"])
                and ("method" not in f or e["method"] == f["method"])
                and ("host" not in f or e["host"] == f["host"].lower())
                and ("path_contains" not in f or f["path_contains"] in e["path_template"])
                and ("role" not in f or f["role"] in e["roles_seen"])
                and (not f.get("cross_role_only") or e["cross_role_flag"])]
        return _page([_row(e) for e in rows], _limit(a), "endpoints")
    if tool == "endpoint_detail":
        eid = a.get("id")
        if not isinstance(eid, str) or not _EP_ID.match(eid):
            raise ToolError("id must look like ep_ followed by 12 hex digits")
        ep = next((e for e in eps if e["id"] == eid), None)
        if ep is None:
            raise ToolError(f"no endpoint {eid} in this model; list_endpoints shows the ids")
        return json.dumps(ep, indent=1)
    if tool == "unreached_surface":
        rows = []
        for e in eps:
            if e["state"] != "named_but_unreached":
                continue
            named_by = sorted({doc["receipts"][r["request_digest"]]["url"] for r in e["evidence"]
                               if r["request_digest"] in doc["receipts"]})
            rows.append({**_row(e), "named_by": named_by, "evidence": e["evidence"],
                         "next": "request it in an authorized session; absence from the capture is not absence "
                                 "from the app"})
        return _page(rows, _limit(a), "unreached")
    if tool == "auth_matrix":
        roles = doc["roles"]
        rows = [{"id": e["id"], "endpoint": f"{e['method']} {e['host']}{e['path_template']}",
                 "by_role": {r: e["status_by_role"].get(r) for r in roles},
                 "cross_role_reason": e["cross_role_reason"],
                 "evidence": [r["request_digest"] for r in e["evidence"] if r["kind"] == "traffic"][:5]}
                for e in eps if e["state"] == "observed" and (not a.get("flagged_only") or e["cross_role_flag"])]
        out = json.loads(_page(rows, _limit(a, 200), "rows"))
        out["roles"] = roles
        if len(roles) < 2:
            out["note"] = "fewer than two roles in the capture: record each account with --role to compare"
        return json.dumps(out, indent=1)
    if tool == "evidence":
        ref = a.get("ref")
        if not isinstance(ref, str) or not _DIGEST.match(ref):
            raise ToolError("ref must be a request_digest: sha256: followed by 64 hex digits")
        rec = doc["receipts"].get(ref)
        if rec is None:
            raise ToolError("no receipt with that digest in this model")
        rec = json.loads(json.dumps(rec))
        for pane in ("request", "response"):
            body = rec[pane]["body"]
            if len(body) > BODY_CAP:
                rec[pane]["body"] = body[:BODY_CAP]
                rec[pane]["truncated"] = True
        return json.dumps(rec, indent=1)
    raise ToolError(f"unknown tool {tool!r}")


def call(tool: str, a: dict, root: str) -> tuple[bool, str]:
    """(ok, text) for one tool call. Options go before `--`, values after, so no value is read as a flag."""
    out = ["--out", root]
    if tool == "list_models":
        return True, list_models(root)
    if tool in V1_TOOLS:
        return True, call_v1(tool, a, root)
    app = _name(a.get("app"), "app")
    if tool == "query":
        argv = ["query", *out, "--", app, _text(a.get("question"), "question")]
    elif tool == "bql":
        limit = a.get("limit", 100)
        if not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ToolError("limit must be 1 to 1000")
        argv = ["q", *out, "--limit", str(limit), "--", app, _text(a.get("expression"), "expression")]
    elif tool == "cross_role":
        limit = a.get("limit", 50)
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 1000:
            raise ToolError("limit must be 1 to 1000")
        argv = ["cross-role", *out, "--low", _name(a.get("low"), "low"), "--high", _name(a.get("high"), "high"),
                "--limit", str(limit), "--", app]
    elif tool == "builds":
        argv = ["builds", *out, "--", app]
    elif tool == "diff":
        refs = [_text(a[k], k) for k in ("from", "to") if a.get(k) is not None]
        if a.get("to") is not None and a.get("from") is None:
            refs = ["previous"] + refs
        argv = ["diff", *out, "--", app, *refs]
    elif tool == "gaps":
        argv = ["gaps", *out, "--", app]
    elif tool == "openapi":
        argv = ["openapi", *out, "--", app]
    else:
        raise ToolError(f"unknown tool {tool!r}")
    rc, text = _run(argv)
    if tool == "cross_role":                        # name the way to the rest that this caller has
        text = text.replace("more (--limit N or --all, or --json for everything)", "more (raise `limit`, up to 1000)")
    return rc == 0, text or "(no output)"


def handle(msg: dict, root: str) -> dict | None:
    """One JSON-RPC message in, the response out (None for a notification)."""
    mid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
    if mid is None:
        return None                                  # notifications/initialized and friends
    if method == "initialize":
        wanted = params.get("protocolVersion")
        result = {"protocolVersion": wanted if wanted in PROTOCOLS else PROTOCOLS[0],
                  "capabilities": {"tools": {}},
                  "serverInfo": {"name": "proxy2model", "version": __version__},
                  "instructions": "Models of web apps built from captured traffic. Start with list_models, then "
                                  "query <app> help. Every answer cites evidence ids (ev_N). "
                                  + ABSENCE_RULE.replace("this context", "an answer")
                                  .replace("`coverage.sections` (complete, omitted)", "`coverage` and `truncated`") +
                                  " The v1 tools (list_endpoints, "
                                  "endpoint_detail, unreached_surface, auth_matrix, evidence) answer in JSON "
                                  "over the shared schema. Never call anything a "
                                  "vulnerability: these are leads to verify in an authorized session."}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        try:
            ok, text = call(params.get("name"), params.get("arguments") or {}, root)
        except ToolError as e:
            ok, text = False, str(e)
        result = {"content": [{"type": "text", "text": text}], "isError": not ok}
    else:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"unknown method {method}"}}
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def serve_stdio(root: str, stdin=None, stdout=None) -> int:
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    for line in stdin:
        if not line.strip():
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        else:
            reply = handle(msg, root) if isinstance(msg, dict) else \
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}}
        if reply is not None:
            stdout.write(json.dumps(reply) + "\n")
            stdout.flush()
    return 0


def cmd_mcp(args) -> int:
    root = os.path.abspath(args.out)
    print(f"proxy2model mcp: serving models in {root} over stdio", file=sys.stderr)
    return serve_stdio(root)
