"""
The historical surface: URLs public web archives hold, set beside the model built from the capture.

Archived URLs are a third source of evidence, apart from traffic (OBSERVED) and code (INFERRED): an
archive record shows a URL existed when the archive fetched it, not that the app serves it now and not
that anyone sent it in this capture. So archived paths never become endpoint or route nodes. They are a
separate layer (`Model.archive`), each entry a template with its own id (`arc_N`) and one state:

  ARCHIVED_AND_CAPTURED  archived, and the same template is in this capture (cites the capture's ev_N)
  ARCHIVED_ONLY          archived, not in this capture's traffic; whether the app still serves it is unknown
  ARCHIVED_NOT_FOUND     archived, not in this capture, and every archive record held for it answered 404/410

URLs are templated the way captured requests are (`/api/Users/7` -> `/api/Users/{id}`, page-selecting
query parameters kept, sibling slugs folded), so a template compares directly with the model's paths.
"""

from __future__ import annotations

import re
import urllib.parse

from ..ingest.redact import route_template, template_path
from .model import API_HINT, MANIFEST_RE, STATIC_EXT_RE, _PROBE_PATH, Model, collapse_siblings, match_key

STATES = ("ARCHIVED_ONLY", "ARCHIVED_NOT_FOUND", "ARCHIVED_AND_CAPTURED")
STATE_TEXT = {
    "ARCHIVED_ONLY": "archived; not in this capture, which does not show whether the app still serves it",
    "ARCHIVED_NOT_FOUND": "archived; every archive record held for it answered 404/410; not in this capture",
    "ARCHIVED_AND_CAPTURED": "archived, and the same template is in this capture",
}
SOURCE_NAME = {"wayback": "Wayback Machine", "commoncrawl": "Common Crawl"}
PROVENANCE = ("public web archives (Wayback Machine CDX, Common Crawl index); archived, not observed: "
              "no request in this capture and none sent to the host")
_SCRIPT_EXT = re.compile(r"\.(?:js|mjs)$", re.I)
_GONE = (404, 410)


class _Row:
    """Just enough of an Exchange for `collapse_siblings` to fold archived paths the same way."""
    __slots__ = ("method", "host", "path", "path_template", "referer_host", "referer_path")

    def __init__(self, host: str, path: str, template: str):
        self.method, self.host, self.path, self.path_template = "GET", host, path, template
        self.referer_host = self.referer_path = None


def _date(ts: str) -> str:
    return f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}" if ts and len(ts) >= 8 else ""


def _kind(template: str, mimes: set, has_query: bool) -> str:
    """route | endpoint, by the same signals `model.classify` reads from a GET."""
    html = any("html" in m for m in mimes)
    if API_HINT.search(template.partition("?")[0]):
        return "endpoint"
    if any(("json" in m or m.endswith("/xml")) for m in mimes) and not html:
        return "endpoint"
    if has_query and not html:
        return "endpoint"
    return "route"


def templates_of(data: dict | None) -> list[dict]:
    """Group archive records into templates: one entry per (host, template), oldest knowledge first kept.
    Static assets, scripts and scanner-shaped paths are counted and left out."""
    if not data:
        return []
    rows: list[tuple[_Row, dict]] = []
    for r in data.get("records") or []:
        u = urllib.parse.urlsplit(r["url"])
        host = u.netloc.lower()
        path = (u.path or "/") + ("?" + u.query if u.query else "")
        base = u.path or "/"
        mime = (r.get("mime") or "").lower()
        if (STATIC_EXT_RE.search(base) or MANIFEST_RE.search(base) or _SCRIPT_EXT.search(base)
                or mime.startswith(("image/", "font/", "audio/", "video/")) or mime == "text/css"
                or "javascript" in mime):
            continue
        if _PROBE_PATH.search(path):
            continue
        rows.append((_Row(host, path, route_template(path, template_path(path))), r))
    collapse_siblings([x for x, _ in rows])
    groups: dict[tuple, dict] = {}
    for row, r in rows:
        key = (row.host, row.path_template)
        g = groups.get(key)
        if g is None:
            g = groups[key] = {"host": row.host, "path": row.path_template, "sources": set(), "ts": [],
                               "statuses": set(), "mimes": set(), "urls": set(), "records": 0, "query": False,
                               "latest": ("", None)}
        g["sources"].add(r.get("source") or "archive")
        if r.get("ts"):
            g["ts"].append(r["ts"])
        if r.get("status") is not None:
            g["statuses"].add(r["status"])
        if r.get("mime"):
            g["mimes"].add(r["mime"].lower())
        g["urls"].add(row.path)
        g["records"] += 1
        g["query"] = g["query"] or "?" in row.path
        if r.get("ts", "") >= g["latest"][0]:
            g["latest"] = (r.get("ts", ""), r.get("status"))
    out = []
    for g in groups.values():
        ts = sorted(g["ts"])
        out.append({
            "host": g["host"], "path": g["path"], "kind": _kind(g["path"], g["mimes"], g["query"]),
            "sources": sorted(g["sources"]),
            "first_seen": _date(ts[0]) if ts else "", "last_seen": _date(ts[-1]) if ts else "",
            "records": g["records"], "urls": len(g["urls"]),
            "statuses": sorted(g["statuses"]), "latest_status": g["latest"][1],
            "mimes": sorted(g["mimes"])[:4],
            "sample": min(g["urls"], key=lambda p: (len(p), p)),
        })
    out.sort(key=lambda t: (t["host"], t["path"]))
    return out


def fold(m: Model, data: dict | None) -> dict | None:
    """Set the archived layer beside the model (`m.archive`) and return it. Nothing in the graph changes:
    an archived path is matched to the model's routes and endpoints by host and template, never added."""
    if not data:
        m.archive = None
        return None
    tpl = templates_of(data)
    index: dict[tuple, list] = {}
    for n in m.nodes.values():
        if n.type in ("route", "endpoint") and n.attrs.get("host") and n.attrs.get("path") is not None:
            index.setdefault((n.attrs["host"], match_key(n.attrs["path"])), []).append(n)
    # a template with no host in the capture still compares by path when the archive was asked about one host
    hosts = {n.attrs.get("host") for n in m.nodes.values() if n.type == "host"}
    counts = {s: 0 for s in STATES}
    items = []
    for t in tpl:
        hits = index.get((t["host"], match_key(t["path"])), [])
        if not hits and t["path"].partition("?")[0] != t["path"]:
            hits = index.get((t["host"], match_key(t["path"].partition("?")[0])), [])
        captured = [n for n in hits if n.type == "route" or n.attrs.get("api_state") in ("RUNTIME_ONLY", "BOTH")]
        in_code = [n for n in hits if n.type == "endpoint" and n.attrs.get("api_state") == "STATIC_ONLY"]
        if captured:
            state = "ARCHIVED_AND_CAPTURED"
        elif t["statuses"] and all(s in _GONE for s in t["statuses"]):
            state = "ARCHIVED_NOT_FOUND"
        else:
            state = "ARCHIVED_ONLY"
        counts[state] += 1
        item = {**t, "state": state}
        if captured:
            item["nodes"] = sorted(n.id for n in captured)[:5]
            item["evidence"] = sorted({i for n in captured for i in n.evidence[:3]})[:6]
        if in_code:
            item["named_in_code"] = sorted(n.id for n in in_code)[:5]
            item["code_evidence"] = sorted({i for n in in_code for i in n.evidence[:3]})[:6]
        if t["host"] not in hosts:
            item["host_in_capture"] = False
        items.append(item)
    order = {s: i for i, s in enumerate(STATES)}
    items.sort(key=lambda x: (order[x["state"]], x["kind"] != "endpoint", x["host"], x["path"]))
    for i, x in enumerate(items, 1):
        x["id"] = f"arc_{i}"
    src = {}
    for name, s in (data.get("sources") or {}).items():
        src[name] = {k: s[k] for k in ("fetched_at", "records", "capped", "error", "indexes", "stopped")
                     if s.get(k) not in (None, [], "")}
    layer = {
        "host": data.get("host"),
        "collected_at": data.get("collected_at"),
        "provenance": PROVENANCE,
        "sources": src,
        "counts": {"records": len(data.get("records") or []), "templates": len(items), **counts,
                   "endpoints": sum(1 for x in items if x["kind"] == "endpoint"),
                   "masked_values": sum((data.get("masked") or {}).values())},
        "masked": data.get("masked") or {},
        "states": STATE_TEXT,
        "templates": items,
    }
    m.archive = layer
    return layer


def label(item: dict, primary: str | None = None) -> str:
    """`/api/Users/{id}`, or `api.example.com/x` when the host is not the primary one."""
    return item["path"] if not primary or item["host"] == primary else item["host"] + item["path"]
