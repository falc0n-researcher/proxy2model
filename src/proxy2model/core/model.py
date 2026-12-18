"""
Build a web-app model from redacted exchanges.

The model is a six-layer graph. Every node cites the exchange indices it came
from (its evidence). Every edge is OBSERVED (seen in traffic) or INFERRED
(deduced from static references). Nothing here is called a vulnerability.

Layers:
  1 edge      first-party hosts: schemes, ports, tech markers
  2 routes    pages / navigations
  3 code      scripts (JS)
  4 apis      endpoints, parameters, GraphQL operations, with api_state
  5 trust     third parties, roles, auth schemes, cookies (names + flags only)
  6 unknowns  named blind spots

Scope: the app is not one host. By default every host under the registrable
domain of the busiest host (per the Public Suffix List, see domains.py) is
first-party: www., api., cdn. of the same site. Pass `scope` to set it.
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field

from .domains import registrable_domain  # noqa: F401  (re-exported)
from ..ingest.extract import VAR_BASE
from ..ingest.parse import REJECTED, Exchange, ev_pack, ev_unpack

API_HINT = re.compile(r"/(api|v\d+|graphql|rest|gql)(/|$)", re.I)
PRIV_RE = re.compile(
    r"/(admin|administrator|internal|manage|management|config|privileged|superuser|"
    r"staff|root|debug|actuator|console|backoffice|ops)(/|$)", re.I)
# Beacons and analytics calls: real traffic, but not where anyone looks for a weakness, so they never outrank the app's own endpoints.
TELEMETRY_RE = re.compile(
    r"/(collect|track|tracking|trackevents?|beacon|pixel|analytics|telemetry|gtag|gtm|ping|rum|csp-report)(/|$)", re.I)
STATIC_EXT_RE = re.compile(
    r"\.(?:png|jpe?g|gif|svg|ico|webp|avif|bmp|css|woff2?|ttf|otf|eot|map|mp4|webm|"
    r"mp3|wav|pdf|zip)$", re.I)
# a web app manifest is JSON, but a static file the browser reads, not an API
MANIFEST_RE = re.compile(r"(?:^|/)(?:manifest\.json|[^/]*\.webmanifest)$", re.I)
_PLACEHOLDER_RE = re.compile(r"\{[^/{}]*\}")


@dataclass
class Node:
    id: str
    type: str
    layer: int
    label: str
    attrs: dict = field(default_factory=dict)
    evidence: list[int] = field(default_factory=list)
    roles: list[str] = field(default_factory=list)


@dataclass
class Edge:
    src: str
    dst: str
    type: str
    state: str            # OBSERVED | INFERRED
    evidence: list[int] = field(default_factory=list)


@dataclass
class Unknown:
    type: str
    entity: str
    we_know: list[str]
    we_dont_know: str
    next_step: str


class EvidenceLog:
    """The request log behind every citation. Each entry keeps its small fields as a dict and its request and
    response panes compressed; reading an entry gives the same full dict as before."""

    def __init__(self) -> None:
        self._rows: list[tuple[dict, bytes]] = []

    @classmethod
    def from_entries(cls, entries) -> "EvidenceLog":
        log = cls()
        for e in entries:
            meta = {k: v for k, v in e.items() if k not in ("request", "response")}
            has = "request" in e or "response" in e
            log._rows.append((meta, ev_pack({"request": e.get("request"), "response": e.get("response")}) if has else b""))
        return log

    def append(self, entry: dict) -> None:
        self.extend([entry])

    def extend(self, entries) -> None:
        self._rows.extend(EvidenceLog.from_entries(entries)._rows)

    def append_packed(self, meta: dict, z: bytes) -> None:
        self._rows.append((meta, z))

    def _full(self, row: tuple[dict, bytes]) -> dict:
        meta, z = row
        if not z:
            return dict(meta)
        d = ev_unpack(z)
        return {**meta, "request": d.get("request"), "response": d.get("response")}

    def __len__(self) -> int:
        return len(self._rows)

    def __iter__(self):
        for row in self._rows:
            yield self._full(row)

    def __getitem__(self, i):
        if isinstance(i, slice):
            return [self._full(r) for r in self._rows[i]]
        return self._full(self._rows[i])

    def __bool__(self) -> bool:
        return bool(self._rows)

    def meta(self):
        """Each entry's small fields (id, method, host, path, status, role ...) without unpacking the panes."""
        return (row[0] for row in self._rows)


class Model:
    def __init__(self, name: str):
        self.name = name
        self.nodes: dict[str, Node] = {}
        self.edges: list[Edge] = []
        self.unknowns: list[Unknown] = []
        self.roles: set[str] = set()
        self.secrets: list[dict] = []
        self.scope: list[str] = []
        self.stats: dict = {}
        self.stack: list[dict] = []
        self.evidence_log = EvidenceLog()
        self.archive: dict | None = None      # the archived layer (core/archived.py); never nodes
        self._edge_index: dict[tuple, Edge] = {}
        self._secret_index: dict[tuple, dict] = {}

    # ---- graph helpers ----
    def add_node(self, id, type, layer, label, **attrs) -> Node:
        n = self.nodes.get(id)
        if n is None:
            n = Node(id=id, type=type, layer=layer, label=label, attrs=dict(attrs))
            self.nodes[id] = n
        return n

    def evidence(self, node_id: str, idx: int) -> None:
        n = self.nodes.get(node_id)
        if n and idx not in n.evidence:
            n.evidence.append(idx)

    def add_edge(self, src, dst, type, state, idx=None) -> None:
        key = (src, dst, type)
        e = self._edge_index.get(key)
        if e is not None:
            if idx is not None and idx not in e.evidence:
                e.evidence.append(idx)
            return
        e = Edge(src, dst, type, state, [idx] if idx is not None else [])
        self._edge_index[key] = e
        self.edges.append(e)

    def edges_of(self, node_id: str):
        return [e for e in self.edges if e.src == node_id or e.dst == node_id]

    # ---- counts ----
    def counts(self) -> dict:
        by_type: dict[str, int] = defaultdict(int)
        for n in self.nodes.values():
            by_type[n.type] += 1
        states: dict[str, int] = defaultdict(int)
        for n in self.nodes.values():
            if n.type == "endpoint":
                states[n.attrs.get("api_state", "UNKNOWN")] += 1
        return {
            "nodes": len(self.nodes),
            "edges": len(self.edges),
            "hosts": by_type.get("host", 0),
            "routes": by_type.get("route", 0),
            "scripts": by_type.get("script", 0),
            "endpoints": by_type.get("endpoint", 0),
            "parameters": by_type.get("parameter", 0),
            "operations": by_type.get("operation", 0),
            "third_parties": by_type.get("third_party", 0),
            "auth": by_type.get("auth", 0),
            "cookies": by_type.get("cookie", 0),
            "tech": by_type.get("tech", 0),
            "roles": len(self.roles),
            "unknowns": len(self.unknowns),
            "api_state": dict(states),
            "secrets": len(self.secrets),
        }


# ------------------------------------------------------------------ scope -----

def _bare_host(host: str) -> str:
    """Lower-case host with any port stripped; IPv6 literals keep their form."""
    h = host.lower().strip()
    if h.startswith("["):                       # [::1] or [::1]:8080
        return h[1:h.index("]")] if "]" in h else h[1:]
    if h.count(":") > 1:                        # bare IPv6, no brackets
        return h
    return h.split(":")[0]


def in_scope(host: str, scope: list[str]) -> bool:
    h = _bare_host(host)
    for s in scope:
        s = _bare_host(s).lstrip("*").lstrip(".")
        if h == s or h.endswith("." + s):
            return True
    return False


_PORT = re.compile(r":\d+$")


def _split_ports(exchanges: list[Exchange]) -> None:
    """Tell `h:8443` from `h` when the capture has both: another port is another application.

    A host seen on one port keeps its plain name, so its ids stay as they were. When 80 or 443 is among the
    ports, that one keeps the plain name and only the others carry theirs."""
    name = lambda ex: _PORT.sub("", ex.host) if ex.host.count(":") == 1 else ex.host
    ports: dict[str, set] = defaultdict(set)
    for ex in exchanges:
        ports[name(ex)].add(0 if ex.port in (None, 80, 443) else ex.port)
    split = {h for h, ps in ports.items() if len(ps) > 1}

    def known_as(host):
        if not host or host.count(":") != 1:
            return host                                   # no port, or an IPv6 literal
        bare = _PORT.sub("", host)
        return host if bare in split else bare

    for ex in exchanges:
        bare = name(ex)
        ex.host = f"{bare}:{ex.port}" if bare in split and ex.port not in (None, 80, 443) else bare
        ex.referer_host = known_as(ex.referer_host)
        ex.js_refs = [(m, known_as(h), *rest) for m, h, *rest in ex.js_refs]


def match_key(path: str) -> str:
    """Placeholder-insensitive key: `/users/{id}` and `/users/{param}` match."""
    key = _PLACEHOLDER_RE.sub("{}", path)
    return key.rstrip("/") or "/"


# --------------------------------------------------------------- classify -----

def _is_js(ex: Exchange) -> bool:
    m = ex.mime.lower()
    return "script" in m or "ecmascript" in m or ex.path_template.endswith((".js", ".mjs"))


def _is_html(ex: Exchange) -> bool:
    return "html" in ex.mime.lower()


def _is_static_asset(ex: Exchange) -> bool:
    m = ex.mime.lower()
    return (bool(STATIC_EXT_RE.search(ex.path_template)) or bool(MANIFEST_RE.search(ex.path_template))
            or m in ("css", "image", "gif", "jpeg", "png", "svg", "font", "woff", "woff2", "ico"))


def _is_api(ex: Exchange) -> bool:
    if API_HINT.search(ex.path_template):
        return True
    m = ex.mime.lower()
    return m in ("json", "xml") or "json" in m


def classify(ex: Exchange) -> str:
    """script | asset | preflight | route | endpoint for a first-party exchange."""
    if ex.preflight:
        return "preflight"
    if ex.status == 101:
        return "endpoint"          # a WebSocket (or other protocol switch) handshake
    if _is_js(ex):
        return "script"
    if _is_static_asset(ex) and ex.method in ("GET", "HEAD"):
        return "asset"
    if ex.method not in ("GET", "HEAD"):
        return "endpoint"          # form posts, redirects after POST, actions
    if _is_html(ex):
        return "route"
    if _is_api(ex) or ex.query_params and not _is_html(ex) and not _is_redirect(ex):
        return "endpoint"
    return "route"                 # HTML pages, GET redirects, other GET resources


def _is_redirect(ex: Exchange) -> bool:
    return ex.status is not None and 300 <= ex.status < 400


# ------------------------------------------------------------------ build -----

# Traversal, null-byte and overlong-UTF-8 paths are a scanner's payloads, not the app's routes.
_PROBE_PATH = re.compile(
    r"(?i)(?:\.\.[/\\]|\.\.%2f|\.\.%5c|%2e%2e|%252e|%00|%c0%ae|%c0%af|%0d%0a|%0a[a-z0-9]|\\x00"
    r"|%2a%7e1|\*~1|~1[/\\]"                                   # IIS short-name probing
    r"|%25%7b|%24%7b|\$\{|%23_?member|ognl|jndi:"                 # expression / log4shell injection
    r"|%3cscript|<script|union(?:%20|\+|\s)select"                 # XSS / SQLi in the path
    r"|\.(?:js|css|png|jpe?g|svg|ico|woff2?|map)/)")              # a file used as a directory
_PROBE_METHODS = ("TRACE", "DEBUG", "TRACK")


def is_probe(ex: Exchange) -> bool:
    return ex.method in _PROBE_METHODS or bool(_PROBE_PATH.search(ex.path or ""))


_FILE_SEG = re.compile(r"\.[A-Za-z0-9]{1,6}$")
SIBLING_STEM = 8          # this many siblings sharing a stem (`best-laundry-in-`): the stem is a pattern
SIBLING_SHAPE = 12       # this many siblings with the same children: the segment is a variable


def collapse_siblings(exchanges: list[Exchange]) -> int:
    """Fold human-readable slugs into placeholders: `/live-channel/aaj-tak`, `/live-channel/dangal` ...

    Id-shaped segments are already `{id}`; a slug (`best-laundry-in-leh`) is not shaped like one,
    so a site with a page per city, channel or product would otherwise get a route per page. Two
    signals say a segment is a variable and not a name:

      * stem   - 8+ siblings share a stem (`best-laundry-in-`): they become `best-laundry-in-{slug}`;
      * shape  - 12+ siblings each have the same children (`/channels/*/{id}`): they become `{slug}`.

    Ten different endpoint names under `/api/` have neither, and are left alone. Files
    (`logo.png`) and anything already templated are untouched. Rewrites `path_template` and the
    referer path the same way, and returns how many templates changed.
    """
    seen: dict[tuple, set] = {}
    for ex in exchanges:
        if ex.method == "OPTIONS" or is_probe(ex) or _FILE_SEG.search(ex.path_template.rsplit("/", 1)[-1] or ""):
            continue
        seen.setdefault((ex.host, ex.path_template.partition("?")[0]), set())
    templates = {k: [x for x in k[1].strip("/").split("/") if x] for k in seen}
    depth = max((len(v) for v in templates.values()), default=0)
    cur = {k: list(v) for k, v in templates.items()}
    for d in range(depth):
        groups: dict[tuple, set] = {}
        # the paths in each group: a group's prefix (segments before d) is fixed while depth d is
        # folded, so looking a value's paths up here is the same as scanning every path, without the n^2
        paths_in: dict[tuple, list] = {}
        for k, segs in cur.items():
            if len(segs) > d:
                gk = (k[0], tuple(segs[:d]))
                groups.setdefault(gk, set()).add(segs[d])
                paths_in.setdefault(gk, []).append(segs)
        for gk, values in groups.items():
            in_group = paths_in[gk]
            plain = {v for v in values if "{" not in v and not _FILE_SEG.search(v)}
            if len(plain) < SIBLING_STEM:
                continue
            fold: dict[str, str] = {}
            stems: dict[str, list] = {}
            for v in plain:
                if "-" in v:
                    stems.setdefault(v.rsplit("-", 1)[0] + "-", []).append(v)
            for st, members in stems.items():
                if len(members) >= SIBLING_STEM and len(st) >= 6:
                    for v in members:
                        fold[v] = st + "{slug}"
            rest = plain - set(fold)
            if len(rest) >= SIBLING_SHAPE:
                kids_of: dict[str, set] = {}
                for segs in in_group:
                    if len(segs) > d + 1 and segs[d] in rest:
                        kids_of.setdefault(segs[d], set()).add(segs[d + 1])
                shaped = {v: frozenset(kids_of[v]) for v in rest if v in kids_of}
                if shaped:
                    # the most common set of children (a tie cannot pass the 80% test below either way)
                    modal = Counter(shaped.values()).most_common(1)[0][0]
                    same = [v for v, ks in shaped.items() if ks == modal]
                    if len(same) >= SIBLING_SHAPE and len(same) >= 0.8 * len(shaped):
                        for v in same:
                            fold[v] = "{slug}"
            if not fold:
                continue
            for segs in in_group:
                if segs[d] in fold:
                    segs[d] = fold[segs[d]]
    mapping = {}
    for k, segs in cur.items():
        new = "/" + "/".join(segs) if segs else "/"
        if templates[k] and new != "/" + "/".join(templates[k]):
            mapping[k] = new
    if not mapping:
        return 0

    def rewrite(host, template):
        base, q, query = template.partition("?")
        new = mapping.get((host, base))
        if new is None:
            return template
        trail = "/" if base.endswith("/") and len(base) > 1 else ""
        return new + trail + (q + query if q else "")

    for ex in exchanges:
        ex.path_template = rewrite(ex.host, ex.path_template)
        if ex.referer_host and ex.referer_path:
            ex.referer_path = rewrite(ex.referer_host, ex.referer_path)
    return len(mapping)


def _param_of(pid: str, dead: set) -> bool:
    """Whether `param:<node id>:<name>` belongs to a dropped node. Node ids hold ':' too, so each one is
    tried as the end of the id: a lookup per ':' instead of a scan of every dropped id."""
    c = pid.find(":", 6)
    while c > 0:
        if pid[6:c] in dead:
            return True
        c = pid.find(":", c + 1)
    return False


def build(exchanges: list[Exchange], name: str, seed_host: str | None = None,
          scope: list[str] | None = None, stats: dict | None = None) -> Model:
    m = Model(name)
    m.stats = dict(stats or {})
    m.stats.setdefault("exchanges", len(exchanges))
    for k in ("static_assets", "preflight", "third_party_requests"):
        m.stats[k] = 0
    # guard for library callers who chain parse_items() outputs: evidence ids
    # must be unique, or every citation is ambiguous
    if len({ex.index for ex in exchanges}) != len(exchanges):
        for n, ex in enumerate(exchanges):
            ex.index = n + 1
    _split_ports(exchanges)
    m.stats["slug_templates_folded"] = collapse_siblings(exchanges)
    if seed_host is not None and not any(ex.host == seed_host and not _is_redirect(ex) for ex in exchanges):
        seed_host = None        # the given host only redirected elsewhere (example.com -> www.example.com)
    if seed_host is None and exchanges:
        hosts: dict[str, int] = defaultdict(int)
        for ex in exchanges:
            hosts[ex.host] += 1
        # the busiest host — within the given scope if there is one, so a noisy
        # CDN or analytics host can never become the app's primary host
        pool = ([h for h in hosts if in_scope(h, scope)] if scope else []) or list(hosts)
        seed_host = max(sorted(pool), key=lambda h: hosts[h])
    m.scope = list(scope) if scope else ([registrable_domain(seed_host)] if seed_host else [])
    primary = seed_host

    runtime_seen: set[str] = set()
    referenced: set[str] = set()
    route_of_page: dict[tuple[str, str], str] = {}   # (host, path) -> route id

    # ---- pass 1: observed traffic ----
    for ex in exchanges:
        i = ex.index
        role = ex.role
        ev_entry = {
            "id": i, "source": ex.source, "item": ex.item, "method": ex.method,
            "host": ex.host, "path": ex.path_template, "status": ex.status,
            "mime": ex.mime, "role": role,
        }
        for side, gap in ex.body_gap.items():
            by = m.stats.setdefault("bodies_not_read", {}).setdefault(side, {})
            by[gap] = by.get(gap, 0) + 1
        if ex.ts:
            ev_entry["ts"] = ex.ts
        if ex.cookie_names:
            ev_entry["cookies"] = list(ex.cookie_names)
        if ex.page:
            ev_entry["page"] = ex.page                      # title, links and forms from the whole page
        noise = "probe" if is_probe(ex) else f"bot:{ex.beacon}" if ex.beacon else ""
        if noise:
            ev_entry["noise"] = noise                       # set aside: a scanner's payload or a sensor post     # names only: the values never leave the parser
        m.evidence_log.append_packed(ev_entry, ex.ev_z)
        for s in ex.secrets:
            _add_secret(m, s.as_dict(), i)
        if is_probe(ex):                 # a scanner's payload: evidence yes, a node in the app's map no
            m.stats["probe_requests"] = m.stats.get("probe_requests", 0) + 1
            continue
        if ex.beacon:                    # a bot-detection vendor's sensor post: evidence yes, an API no
            m.stats["bot_detection_requests"] = m.stats.get("bot_detection_requests", 0) + 1
            continue
        if role:
            m.roles.add(role)
            m.add_node(f"role:{role}", "role", 5, f"role: {role}")
            m.evidence(f"role:{role}", i)

        first_party = in_scope(ex.host, m.scope)
        if not first_party:
            tp_id = f"host:{ex.host}"
            tp = m.add_node(tp_id, "third_party", 5, ex.host, scope="external", requests=0)
            tp.attrs["requests"] = tp.attrs.get("requests", 0) + 1
            m.evidence(tp_id, i)
            m.stats["third_party_requests"] += 1
            if _is_js(ex):
                sid = f"script:{ex.host}{ex.path_template}"
                m.add_node(sid, "script", 3, ex.path_template.split("/")[-1] or "script.js",
                           host=ex.host, scope="external")
                m.evidence(sid, i)
                m.add_edge(tp_id, sid, "LOADS", "OBSERVED", i)
            continue

        host_id = f"host:{ex.host}"
        h = m.add_node(host_id, "host", 1, ex.host, scope="first-party",
                       schemes=[], ports=[], tech={})
        m.evidence(host_id, i)
        if ex.scheme and ex.scheme not in h.attrs["schemes"]:
            h.attrs["schemes"].append(ex.scheme)
        if ex.port and ex.port not in h.attrs["ports"]:
            h.attrs["ports"].append(ex.port)
        for k, v in ex.tech:
            h.attrs["tech"].setdefault(k, v)
            # a server/framework marker is part of the app's shape: one node
            # per distinct value, hung off every host that advertised it
            tid = f"tech:{v}"
            m.add_node(tid, "tech", 1, v, header=k)
            m.evidence(tid, i)
            m.add_edge(host_id, tid, "RUNS", "OBSERVED", i)
        for c in ex.set_cookies:
            cid = f"cookie:{c['name']}"
            cn = m.add_node(cid, "cookie", 5, c["name"], httponly=c["httponly"],
                            secure=c["secure"], samesite=c["samesite"])
            m.evidence(cid, i)
            m.add_edge(host_id, cid, "SETS_COOKIE", "OBSERVED", i)
            # a cookie set with different flags in different places: keep the weakest
            cn.attrs["httponly"] = cn.attrs["httponly"] and c["httponly"]
            cn.attrs["secure"] = cn.attrs["secure"] and c["secure"]
            rank = {None: 0, "none": 0, "lax": 1, "strict": 2}
            old = (cn.attrs.get("samesite") or "").lower() or None
            new = (c["samesite"] or "").lower() or None
            if rank.get(new, 0) < rank.get(old, 0):
                cn.attrs["samesite"] = c["samesite"]

        kind = classify(ex)
        if kind == "asset":
            m.stats["static_assets"] += 1
            continue
        if kind == "preflight":
            m.stats["preflight"] += 1
            continue

        label_prefix = "" if ex.host == primary else ex.host
        if kind == "script":
            sid = f"script:{ex.host}{ex.path_template}"
            m.add_node(sid, "script", 3, ex.path_template.split("/")[-1] or "script.js",
                       host=ex.host, scope="first-party")
            m.evidence(sid, i)
            m.add_edge(host_id, sid, "LOADS", "OBSERVED", i)
            node = m.nodes[sid]
        elif kind == "route":
            rid = f"route:{ex.host}{ex.path_template}"
            node = m.add_node(rid, "route", 2, label_prefix + ex.path_template,
                              host=ex.host, path=ex.path_template, statuses=[])
            m.evidence(rid, i)
            m.add_edge(host_id, rid, "SERVES", "OBSERVED", i)
            route_of_page[(ex.host, ex.path_template)] = rid
            _add_status(node, ex.status)
        else:
            eid = f"endpoint:{ex.method}:{ex.host}:{ex.path_template}"
            runtime_seen.add(eid)
            node = m.add_node(eid, "endpoint", 4,
                              f"{ex.method} {label_prefix}{ex.path_template}",
                              method=ex.method, host=ex.host, path=ex.path_template,
                              status=ex.status, statuses=[], status_by_role={},
                              credentials=[], anonymous_requests=0, requests=0)
            m.evidence(eid, i)
            m.add_edge(host_id, eid, "EXPOSES", "OBSERVED", i)
            _add_status(node, ex.status)
            node.attrs["requests"] += 1
            if role:
                sbr = node.attrs["status_by_role"].setdefault(role, [])
                if ex.status is not None and ex.status not in sbr:
                    sbr.append(ex.status)
                    sbr.sort()
            if ex.credentials:
                for cred in ex.credentials:
                    if cred not in node.attrs["credentials"]:
                        node.attrs["credentials"].append(cred)
                    aid = f"auth:{cred}"
                    m.add_node(aid, "auth", 5, _auth_label(cred))
                    m.evidence(aid, i)
                    m.add_edge(eid, aid, "SENT_CREDENTIAL", "OBSERVED", i)
            else:
                node.attrs["anonymous_requests"] += 1
            for op in ex.gql_ops:
                oid = f"op:{eid}:{op}"
                m.add_node(oid, "operation", 4, op)
                m.evidence(oid, i)
                m.add_edge(eid, oid, "USES_OPERATION", "OBSERVED", i)
                if role and role not in m.nodes[oid].roles:
                    m.nodes[oid].roles.append(role)

        if role and role not in node.roles:
            node.roles.append(role)
        if role:
            m.add_edge(f"role:{role}", node.id, "REACHED", "OBSERVED", i)

        if kind in ("route", "endpoint"):
            seen_types = {(loc, n): t for loc, n, t in ex.param_types}
            for loc, params in (("query", ex.query_params), ("body", ex.body_params)):
                for pname, _ in params:
                    pid = f"param:{node.id}:{pname}"
                    if pid in m.nodes and m.nodes[pid].attrs.get("location") != loc:
                        pid = f"param:{node.id}:{loc}:{pname}"        # `id` in the query and in the form
                    pn = m.add_node(pid, "parameter", 4, pname, location=loc, types=[])
                    t = seen_types.get((loc, pname))
                    if t and t not in pn.attrs.setdefault("types", []):
                        pn.attrs["types"].append(t)
                        pn.attrs["types"].sort()
                    m.evidence(pid, i)
                    m.add_edge(node.id, pid, "USES_PARAMETER", "OBSERVED", i)
        if kind == "endpoint" and ex.resp_fields and ex.status is not None:
            fields = node.attrs.setdefault("response_fields", {}).setdefault(str(ex.status), {})
            for fname, ftype in ex.resp_fields:
                types = fields.setdefault(fname, [])
                if ftype not in types:
                    types.append(ftype)
                    types.sort()

    # A path that only ever answered 404/410 is not part of the app: a scanner or a typo asked
    # for something that is not there. Keep the requests (they are evidence), drop the nodes.
    gone = [nid for nid, n in m.nodes.items()
            if n.type in ("route", "endpoint") and n.attrs.get("statuses")
            and all(st in (404, 410) for st in n.attrs["statuses"])]
    for nid in gone:
        del m.nodes[nid]
        runtime_seen.discard(nid)
    if gone:
        dead = set(gone)
        m.edges = [e for e in m.edges if e.src not in dead and e.dst not in dead]
        m._edge_index = {(e.src, e.dst, e.type): e for e in m.edges}
        for nid in [k for k in m.nodes if k.startswith("param:") and _param_of(k, dead)]:
            del m.nodes[nid]
        for key in [k for k, v in route_of_page.items() if v in dead]:
            del route_of_page[key]
    m.stats["not_found_paths_dropped"] = len(gone)

    # ---- pass 2: referer edges and static references ----
    by_key: dict[str, list[str]] = defaultdict(list)
    for nid in sorted(runtime_seen):
        by_key[match_key(m.nodes[nid].attrs["path"])].append(nid)

    for ex in exchanges:
        i = ex.index
        if not in_scope(ex.host, m.scope):
            continue
        kind = classify(ex)
        src = _node_for(m, ex, kind)
        # Referer: which page was open when this request was made
        if src and ex.referer_host and in_scope(ex.referer_host, m.scope):
            page = route_of_page.get((ex.referer_host, ex.referer_path))
            if page and page != src:
                etype = {"endpoint": "CALLS", "script": "INCLUDES"}.get(kind, "NAVIGATES_TO")
                m.add_edge(page, src, etype, "OBSERVED", i)

    app_hosts = {n.attrs["host"] for n in m.nodes.values() if n.type in ("route", "endpoint")}
    unclear: dict[tuple, tuple[set, set]] = {}
    for ex in exchanges:
        if not ex.js_refs or is_probe(ex):
            continue
        i = ex.index
        first_party = in_scope(ex.host, m.scope)
        kind = classify(ex) if first_party else ("script" if _is_js(ex) else None)
        src = _node_for(m, ex, kind) if kind else None
        if src is None:
            continue
        base_host = _page_host(m, ex, kind, app_hosts)
        for method, host, path, ref_kind in ex.js_refs:
            var_base = host == VAR_BASE
            if var_base:
                host = None                 # matched against any host; never pinned to the page's
            if host and not in_scope(host, m.scope):
                tp_id = f"host:{host}"
                m.add_node(tp_id, "third_party", 5, host, scope="external", requests=0)
                m.evidence(tp_id, i)
                m.add_edge(src, tp_id, "REFERENCES", "INFERRED", i)
                continue
            if host is None and not first_party:
                continue    # vendor code: its relative paths are the vendor's business
            pool = by_key.get(match_key(path), [])
            at, method, cands, fits = _resolve(m, pool, method, host, path, ref_kind,
                                               None if var_base else base_host)
            if fits:                                 # it fits more than one endpoint: cite none of them
                hit = unclear.setdefault((method or "*", path), (set(), set()))
                hit[0].update(fits)
                hit[1].add(i)
                continue
            if cands:
                for nid in cands:
                    referenced.add(nid)
                    m.evidence(nid, i)
                    m.add_edge(src, nid, "REFERENCES", "INFERRED", i)
                continue
            target_host = at
            meth = method or "*"
            eid = f"endpoint:{meth}:{target_host}:{path}"
            prefix = "" if target_host == primary else target_host
            node = m.add_node(eid, "endpoint", 4, f"{meth} {prefix}{path}",
                              method=method, host=target_host, path=path,
                              method_known=method is not None, statuses=[],
                              status_by_role={}, credentials=[],
                              anonymous_requests=0, requests=0)
            m.evidence(eid, i)
            referenced.add(eid)
            m.add_edge(src, eid, "REFERENCES", "INFERRED", i)

    _link_script_assets(m, exchanges)
    m.stack = _build_stack(m, exchanges)
    _reconcile(m, referenced, runtime_seen)
    _emit_unknowns(m, exchanges)
    _emit_unclear(m, unclear)
    for n in m.nodes.values():
        n.evidence.sort()
    for e in m.edges:
        e.evidence.sort()
    return m


def _page_host(m: Model, ex: Exchange, kind: str, app_hosts: set) -> str | None:
    """The host a relative URL in this code runs against: the page's, not the script's. None when the capture does
    not say, as for a script on a static host requested with no Referer while several apps were walked."""
    if kind != "script":
        return ex.host
    # a module imported by another script names that script as its Referer, which says nothing about the page
    from_script = re.search(r"\.(?:m?js|css)$", (ex.referer_path or "").partition("?")[0])
    if ex.referer_host and in_scope(ex.referer_host, m.scope) and not from_script:
        return ex.referer_host
    if ex.host in app_hosts:
        return ex.host
    if len(app_hosts) == 1:
        return next(iter(app_hosts))
    return None if app_hosts or not in_scope(ex.host, m.scope) else ex.host


def _resolve(m: Model, pool: list[str], method, host, path: str, ref_kind: str, page_host):
    """Which observed endpoints a code reference names: (host, method, node ids, unclear node ids).

    `pool` holds every observed endpoint on this path. No ids at all means none of them, so the reference stands
    for a path nobody requested; unclear ids mean several fit and nothing in the capture says which."""
    attr = lambda nid, k: m.nodes[nid].attrs[k]
    hosts = {attr(nid, "host") for nid in pool}
    at = host or page_host
    if not host and (page_host is None or (page_host not in hosts and ref_kind in ("call", "string"))):
        # a variable base URL, or a client that may prepend one: the path alone has to tell
        if len(hosts) > 1:
            return None, method, [], [nid for nid in pool if method in (None, attr(nid, "method"))] or pool
        at = next(iter(hosts)) if hosts else page_host or VAR_BASE
    here = [nid for nid in pool if attr(nid, "host") == at]
    here = [nid for nid in here if attr(nid, "path") == path] or here        # `/a` before `/a/`
    if method is None and here:
        seen = {attr(nid, "method") for nid in here}
        if ref_kind == "fetch_get":
            method = "GET"
        elif len(seen) > 1:
            return at, None, [], here
        else:
            return at, None, here, []
    return at, method, [nid for nid in here if method is None or attr(nid, "method") == method], []


def _emit_unclear(m: Model, unclear: dict) -> None:
    for (method, path), (fits, seen_in) in sorted(unclear.items()):
        for n in fits:
            if m.nodes[n].attrs.get("api_state") == "RUNTIME_ONLY":
                m.nodes[n].attrs["path_named"] = True      # "never named in code" would be wrong as well
        names = sorted({f"{m.nodes[n].attrs['method']} {m.nodes[n].attrs['host']}{m.nodes[n].attrs['path']}"
                        for n in fits})
        more = f" and {len(names) - 6} more" if len(names) > 6 else ""
        m.unknowns.append(Unknown(
            "REFERENCE_AMBIGUOUS", f"reference:{method} {path}",
            [f"code names {'' if method == '*' else method + ' '}{path} ({', '.join(f'ev_{i}' for i in sorted(seen_in)[:5])})",
             f"it could be {', '.join(names[:6])}{more}"],
            "which of these endpoints the code calls",
            "read the call in the script for its method and base URL, or use the feature and capture the request",
        ))


def _node_for(m: Model, ex: Exchange, kind: str | None) -> str | None:
    if kind == "script":
        nid = f"script:{ex.host}{ex.path_template}"
    elif kind == "route":
        nid = f"route:{ex.host}{ex.path_template}"
    elif kind == "endpoint":
        nid = f"endpoint:{ex.method}:{ex.host}:{ex.path_template}"
    else:
        return None
    return nid if nid in m.nodes else None


def _add_status(node: Node, status) -> None:
    if status is not None and status not in node.attrs["statuses"]:
        node.attrs["statuses"].append(status)
        node.attrs["statuses"].sort()


def _auth_label(cred: str) -> str:
    if cred.startswith("cookie:"):
        return f"session cookie {cred[7:]}"
    if cred.startswith("header:"):
        return f"credential header {cred[7:]}"
    if cred.startswith("query:"):
        return f"credential in query {cred[6:]}"
    return f"Authorization: {cred}"


def _add_secret(m: Model, s: dict, idx: int) -> None:
    key = (s["kind"], s["hmac_12"])
    existing = m._secret_index.get(key)
    if existing is not None:
        existing["count"] += 1
        if idx not in existing["evidence"] and len(existing["evidence"]) < 10:
            existing["evidence"].append(idx)
        return
    entry = {**s, "count": 1, "evidence": [idx]}
    m._secret_index[key] = entry
    m.secrets.append(entry)


def _build_stack(m: Model, exchanges: list[Exchange]) -> list[dict]:
    """The technologies the capture shows, each tied to the requests that showed it."""
    from .stack import CATEGORIES, SERVICE_KIND, vendors_for
    agg: dict[tuple[str, str], dict] = {}

    def entry(name, cat, how, ver="", kind=""):
        e = agg.setdefault((cat, name), {"name": name, "category": cat, "kind": kind,
                                         "version": "", "how": how, "evidence": []})
        if ver and not e["version"]:
            e["version"] = ver
        return e

    for ex in exchanges:
        if is_probe(ex) or not in_scope(ex.host, m.scope):
            continue
        for name, cat, how, ver in ex.stack:
            e = entry(name, cat, how, ver, SERVICE_KIND.get(name, ""))
            if ex.index not in e["evidence"] and len(e["evidence"]) < 10:
                e["evidence"].append(ex.index)
    tps = [n for n in m.nodes.values() if n.type == "third_party"]
    by_host = {n.label: n for n in tps}
    for vendor, kind, host in vendors_for(sorted(by_host)):
        cat = "Edge & CDN" if kind == "Edge & CDN" else "Services"
        e = entry(vendor, cat, "third-party host", "", "" if cat == "Edge & CDN" else kind)
        for i in by_host[host].evidence[:10]:
            if i not in e["evidence"] and len(e["evidence"]) < 10:
                e["evidence"].append(i)
    rank = {c: i for i, c in enumerate(CATEGORIES)}
    out = sorted(agg.values(), key=lambda e: (rank.get(e["category"], 99), e["name"].lower()))
    for e in out:
        e["evidence"].sort()
    return out


def _link_script_assets(m: Model, exchanges: list[Exchange]) -> None:
    """Layer 3: workers a script spawns, and the source map it names (INFERRED from code)."""
    seen = {(ex.host, ex.path_template) for ex in exchanges
            if ex.status is not None and ex.status < 400 and not is_probe(ex)}
    for ex in exchanges:
        if not ex.js_assets or is_probe(ex) or not in_scope(ex.host, m.scope):
            continue
        src = f"script:{ex.host}{ex.path_template}"
        if src not in m.nodes:
            continue
        for kind, host, path in ex.js_assets:
            if not in_scope(host, m.scope):
                continue
            if kind == "sourcemap":
                captured = (host, path) in seen
                m.nodes[src].attrs["sourcemap"] = {"host": host, "path": path, "captured": captured}
                m.evidence(src, ex.index)
                if not captured:
                    m.unknowns.append(Unknown(
                        "SOURCE_MAP_NOT_CAPTURED", src,
                        [f"the script names a source map ({path}) that is not in the capture"],
                        "original source file names and structure",
                        "request the .map file in an authorized session and re-capture",
                    ))
                continue
            wid = f"script:{host}{path}"
            node = m.add_node(wid, "script", 3, path.split("/")[-1] or "worker.js",
                              host=host, scope="first-party")
            node.attrs.setdefault("worker", kind)
            m.evidence(wid, ex.index)
            m.add_edge(src, wid, "SPAWNS", "INFERRED", ex.index)


def _reconcile(m: Model, referenced: set[str], runtime_seen: set[str]) -> None:
    """Label each endpoint STATIC_ONLY / RUNTIME_ONLY / BOTH."""
    for nid, node in m.nodes.items():
        if node.type != "endpoint":
            continue
        in_js = nid in referenced
        in_rt = nid in runtime_seen
        if in_js and in_rt:
            node.attrs["api_state"] = "BOTH"
        elif in_js:
            node.attrs["api_state"] = "STATIC_ONLY"
        else:
            node.attrs["api_state"] = "RUNTIME_ONLY"


def capture_account(m: Model) -> dict:
    """Where every record of the capture went. Each has one disposition, so
    records = modeled + noise + excluded + rejected; `unaccounted` appears only if that ever fails."""
    s = m.stats
    noise = s.get("probe_requests", 0) + s.get("bot_detection_requests", 0)
    kept, excluded, rejected = len(m.evidence_log), s.get("filtered", 0), s.get("skipped", 0)
    reasons = dict(sorted((s.get("rejected") or {}).items()))
    if rejected > sum(reasons.values()):                 # an input saved before reasons were kept
        reasons["unreadable"] = reasons.get("unreadable", 0) + rejected - sum(reasons.values())
    out = {
        "records": s.get("items", kept + rejected) + excluded,
        "modeled": kept - noise, "noise": noise, "excluded": excluded, "rejected": rejected,
        # a data: URL is not lost traffic; a request with no answer, or a damaged record, is
        "complete": not any(n for r, n in reasons.items() if r != "not_http"),
        "rejected_reasons": reasons, "rejected_at": list(s.get("rejected_at") or []),
        "bodies_not_read": {side: dict(sorted(by.items())) for side, by in sorted((s.get("bodies_not_read") or {}).items())},
    }
    lost = out["records"] - kept - excluded - rejected
    if lost:
        out["unaccounted"], out["complete"] = lost, False
    return out


def describe_rejected(account: dict) -> list[str]:
    """["2 never got a response (a.har records 3, 9)", ...]: reasons and record numbers, never content."""
    lines = []
    for reason, n in account["rejected_reasons"].items():
        where: dict[str, list[int]] = {}
        for r in account["rejected_at"]:
            if r["reason"] == reason:
                where.setdefault(r["source"], []).append(r["record"])
        listed = [f"{src} record{'s' if len(nums) > 1 else ''} {', '.join(map(str, nums[:8]))}"
                  + (", …" if len(nums) > 8 else "") for src, nums in where.items()]
        lines.append(f"{n} {REJECTED.get(reason, reason)}" + (f" ({'; '.join(listed)})" if listed else ""))
    return lines


def _emit_skipped(m: Model) -> None:
    account = capture_account(m)
    if account["complete"]:
        return
    only_unanswered = not account["rejected_reasons"].get("unreadable") and not account.get("unaccounted")
    m.unknowns.append(Unknown(
        "CAPTURE_ITEMS_SKIPPED", f"app:{m.name}",
        [f"{account['rejected']} of {account['records']} records are not in the model", *describe_rejected(account)],
        "what those requests would have shown",
        "repeat those actions while capturing: a blocked or cancelled request records no answer" if only_unanswered
        else "re-export the history; check the export for damage",
    ))


_GAP_WORDS = {"missing": "the capture does not hold {}", "unreadable": "{} could not be decoded",
              "partial": "{} stops before its end"}


def _emit_unread(m: Model, exchanges: list[Exchange]) -> None:
    """Bodies the model could not read. Without this, a script saved without its text looks like a script that
    names nothing, and an answer saved without its body looks like an empty one."""
    read: set[str] = set()
    unread: dict[str, tuple[str, Exchange]] = {}
    capped: set[str] = set()
    others: dict[str, dict[str, list[int]]] = {}
    for ex in exchanges:
        if is_probe(ex) or ex.beacon or not in_scope(ex.host, m.scope):
            continue
        gap = ex.body_gap.get("response", "")
        sid = f"script:{ex.host}{ex.path_template}"
        if sid in m.nodes and _is_js(ex):
            if not gap and ex.status == 304:
                gap = "cached"                           # the browser had it already: no text was sent
            if gap:
                unread.setdefault(sid, (gap, ex))
            elif ex.scan_truncated:
                capped.add(sid)
            else:
                read.add(sid)
            continue
        kind = {"route": "page", "endpoint": "API response"}.get(classify(ex))
        if gap and kind:
            others.setdefault(gap, {}).setdefault(kind, []).append(ex.index)
        if ex.body_gap.get("request"):
            others.setdefault(ex.body_gap["request"], {}).setdefault("request body", []).append(ex.index)

    for sid in sorted(set(unread) | capped):
        if sid in read:
            continue                                     # another request did bring the whole script
        gap, ex = unread.get(sid, ("", None))
        if not gap or gap == "partial":
            m.unknowns.append(Unknown(
                "SCRIPT_PARTIALLY_SCANNED", sid,
                [_GAP_WORDS["partial"].format("the script's text") if gap else "script body exceeded the scan cap"],
                "endpoints referenced past the part that was read",
                "capture the script again in full" if gap else "extract the bundle and scan it separately",
            ))
            continue
        know = ("every request for it was answered 304 Not Modified, which carries no text" if gap == "cached"
                else _GAP_WORDS[gap].format("the script's text"))
        m.unknowns.append(Unknown(
            "SCRIPT_NOT_READ", sid, [know],
            "which endpoints, workers and source maps this script names",
            "capture it again with the browser cache off" if gap == "cached"
            else "export again with response bodies (a HAR saved with content), or capture the script again",
        ))
    if others:
        know = []
        for gap, kinds in sorted(others.items()):
            what = " and ".join(f"{len(ids)} {k if len(ids) == 1 else 'request bodies' if k == 'request body' else k + 's'}"
                                for k, ids in sorted(kinds.items()))
            first = sorted(i for ids in kinds.values() for i in ids)[:5]
            know.append(f"{_GAP_WORDS[gap].format('the body')}: {what} (ev_{', ev_'.join(map(str, first))}"
                        + (", …" if sum(map(len, kinds.values())) > 5 else "") + ")")
        m.unknowns.append(Unknown(
            "BODIES_NOT_READ", f"app:{m.name}", know,
            "the fields, links and forms those bodies hold; they are not known to be empty",
            "export again with response bodies (a HAR saved with content)",
        ))


def _emit_unknowns(m: Model, exchanges: list[Exchange]) -> None:
    creds_seen = any(ex.credentials for ex in exchanges)
    if not m.roles and not creds_seen:
        m.unknowns.append(Unknown(
            "AUTHENTICATED_STATE_NOT_OBSERVED", f"app:{m.name}",
            ["no credentials were sent in the capture", "capture had no role tag"],
            "how the app behaves for a logged-in user",
            "re-ingest an authenticated capture with --role",
        ))
    elif not m.roles:
        m.unknowns.append(Unknown(
            "ROLE_NOT_TAGGED", f"app:{m.name}",
            ["credentials were sent", "capture had no role tag"],
            "which user/role the traffic belongs to, so access cannot be compared",
            "re-ingest each account's capture with --role <name>",
        ))
    _emit_skipped(m)
    _emit_unread(m, exchanges)
    for node in m.nodes.values():
        if node.type != "endpoint":
            continue
        state = node.attrs.get("api_state")
        if state == "STATIC_ONLY":
            know = ["referenced in code", "never observed at runtime"]
            if not node.attrs.get("method_known", True):
                know.append("HTTP method not determinable from the reference")
            m.unknowns.append(Unknown(
                "API_PURPOSE_UNKNOWN", node.id, know,
                "what this endpoint does and whether it is reachable",
                "request it directly in an authorised session",
            ))
        statuses = node.attrs.get("statuses") or []
        if statuses and all(s >= 400 for s in statuses):
            m.unknowns.append(Unknown(
                "ENDPOINT_ONLY_ERRORED", node.id,
                [f"observed statuses: {', '.join(map(str, statuses))}"],
                "how it behaves with valid input and authorization",
                "exercise the feature normally in an authorised session",
            ))
        if node.roles:
            m.unknowns.append(Unknown(
                "AUTHORIZATION_UNKNOWN", node.id,
                [f"reached by role(s): {', '.join(node.roles)}"],
                "whether access is authorization-checked",
                "replay across two in-scope accounts and compare",
            ))


# ------------------------------------------------------------- cross-role -----

def _ok(statuses) -> bool:
    return any(200 <= s < 300 for s in statuses or [])


def outcome(statuses) -> str:
    """What the capture shows one role got, in observational terms. Never a verdict."""
    st = [s for s in statuses or [] if isinstance(s, int) and s > 0]
    if not st:
        return "insufficient evidence"
    ok = any(200 <= s < 300 for s in st)
    denied = [s for s in st if s in (401, 403)]
    if ok and denied:
        return "mixed responses"
    if ok:
        return "2xx observed"
    if denied and len(denied) < len(st):
        return "mixed error responses"          # e.g. 403 and 500: not one consistent denial
    if denied and all(s == 401 for s in denied):
        return "authentication required or rejected (401)"
    if denied:
        return "access denied in capture (403)"
    return "no 2xx observed"


# the authorization question each kind of divergence raises, named the way an API tester names it
CROSS_ROLE_FAMILY = {
    "low_reached_privileged": "function-level authorization (OWASP API5)",
    "object_reads": "object-level authorization (OWASP API1)",
    "low_writes": "function-level authorization (OWASP API5)",
    "high_only": "untested authorization",
    "enforced": "a control: authorization held here",
    "low_mixed_errors": "inconsistent handling: authorization unclear",
    "low_no_success": "no explicit denial: authorization unclear",
    "shared_same_success": "data exposure between roles (OWASP API3)",
}
_OBJECT_KEY = re.compile(r"\{(?:id|uuid|hash|code|token)\}")
_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def cross_role(m: Model, low: str, high: str) -> dict:
    """Compare what a low and a high role reached. Output is hypotheses, never findings.

    low_reached_privileged   the low role got a 2xx from a privileged-looking path.
    object_reads             the low role got a 2xx from an endpoint keyed by an object id:
                             ask for the high role's object as the low role (BOLA).
    low_writes               the low role sent a write request (POST, PUT, PATCH, DELETE) and got a 2xx.
                             A 2xx does not show that state changed; that needs checking.
    high_only                the high role reached it, the low role never tried: replay it.
    enforced                 every low-role response was 401/403 where the high role got 2xx:
                             the control to compare every other replay against.
    low_mixed_errors         the low role got 401/403 and other errors (e.g. 500), never a 2xx, where
                             the high role got 2xx: not one consistent denial.

    low_no_success           the low role got only redirects or errors other than 401/403 (e.g. a 302 to
                             a login page, a 404) where the high role got 2xx.

    `pages` holds the same lists for page routes (HTML and other GET resources that are not API endpoints),
    with their own `headline`. A path that answered as a page to one role and as an API to the other is
    compared once, as the endpoint, over the requests of both.

    The same endpoint never lands in both low_reached_privileged and enforced. Every entry
    carries `outcome`: what each role got, in words (e.g. "mixed responses"), and its `evidence`
    cites one request for each distinct status each role got, so every outcome it reports is cited.
    shared_same_success      both roles got a 2xx: compare what each was shown.

    Each entry carries `family` (the authorization question), `unknown` and a safe `next` check.
    """
    kinds = ("low_reached_privileged", "object_reads", "low_writes", "high_only", "enforced",
             "low_mixed_errors", "low_no_success", "shared_same_success")
    apis: dict[str, list] = {k: [] for k in kinds}
    pages: dict[str, list] = {k: [] for k in kinds if k != "low_writes"}        # a page is only ever read
    meta = {e["id"]: e for e in m.evidence_log.meta()}
    # the script that names an endpoint is evidence of the endpoint, not a request to it: never an outcome
    code_refs: dict[str, set] = {}
    for e in m.edges:
        if e.type == "REFERENCES":
            code_refs.setdefault(e.dst, set()).update(e.evidence)

    # What each role got for a GET of each path, from the request log: a page node keeps no status per role.
    gets: dict[tuple, list[int]] = {}
    for i, e in meta.items():
        if (e.get("method") or "").upper() in ("GET", "HEAD"):
            gets.setdefault((e.get("host"), e.get("path")), []).append(i)

    def by_role(ids) -> dict[str, list[int]]:
        got: dict[str, set] = {}
        for i in ids:
            if meta[i].get("role"):
                got.setdefault(meta[i]["role"], set()).update(
                    [meta[i]["status"]] if meta[i].get("status") is not None else [])
        return {role: sorted(st) for role, st in got.items()}

    def evs(node, first_role, ids=None):
        """One request per distinct status per role (first_role's first, so a "low reached privileged"
        line leads with the low role's request), then more of first_role's up to three. Only requests
        sent to this endpoint count: not the code that names it."""
        method = (node.attrs.get("method") or "*").upper()
        sent = ids or [i for i in node.evidence if i in meta and i not in code_refs.get(node.id, ())
                       and (method == "*" or (meta[i].get("method") or "").upper() == method)]
        out = []
        for role in (first_role, low, high):
            seen = set()
            for i in sent:
                if i in meta and meta[i].get("role") == role and meta[i].get("status") not in seen:
                    seen.add(meta[i].get("status"))
                    if i not in out:
                        out.append(i)
        for i in sent:
            if len(out) >= 3:
                break
            if i not in out and meta[i].get("role") == first_role:
                out.append(i)
        return out or node.evidence[:3]

    for node in m.nodes.values():
        if node.type not in ("endpoint", "operation", "route"):
            continue
        path = node.attrs.get("path", node.label)
        method = (node.attrs.get("method") or "").upper()
        host = node.attrs.get("host")
        page = node.type == "route"
        if page and f"endpoint:GET:{host}:{path}" in m.nodes:
            continue                                # compared once, as the endpoint
        ids = None
        if page or (node.type == "endpoint" and method == "GET" and f"route:{host}{path}" in m.nodes):
            ids = gets.get((host, path))
        sbr = by_role(ids) if ids else node.attrs.get("status_by_role", {})
        roles = set(sbr) if ids else set(node.roles)
        rl, rh = low in roles, high in roles
        if not (rl or rh):
            continue
        out = pages if page else apis
        label = node.label
        if page:
            label = ("HEAD " if ids and all((meta[i].get("method") or "").upper() == "HEAD" for i in ids)
                     else "GET ") + label
        entry = {"endpoint": label, "id": node.id,
                 "evidence": evs(node, low if rl else high, ids),
                 "statuses": {r: sbr.get(r, []) for r in (low, high) if r in sbr},
                 "outcome": {r: outcome(sbr.get(r)) if r in roles else "unobserved for this role"
                             for r in (low, high)}}
        low_ok, high_ok = _ok(sbr.get(low)), _ok(sbr.get(high))
        tag = lambda kind, **kw: {**entry, "kind": kind, "family": CROSS_ROLE_FAMILY[kind], **kw}
        if rh and not rl:
            out["high_only"].append(tag("high_only",
                unknown=f"whether '{low}' can reach it",
                next=f"replay as '{low}' and compare with '{high}'"))
        elif rl and low_ok and PRIV_RE.search(path):
            out["low_reached_privileged"].append(tag("low_reached_privileged",
                unknown="whether the low-role response was authorised or a leak"
                        + (" (it was also denied at times)" if any(
                            s in (401, 403) for s in sbr.get(low, [])) else ""),
                next=f"compare '{low}' and '{high}' response bodies"))
        elif rl and rh and low_ok and high_ok:
            out["shared_same_success"].append(tag("shared_same_success",
                unknown="whether both roles see the same data",
                next="diff the two responses for role-specific fields"))
        if rl and low_ok and method in _WRITE_METHODS:
            on_object = bool(_OBJECT_KEY.search(path))
            out["low_writes"].append(tag("low_writes",
                unknown=f"whether '{low}' may {method} here" + (" on a record it does not own" if on_object else "")
                        + "; a 2xx alone does not show that anything was stored",
                next=f"confirm in the app's design that '{low}' may {method} here; if not, "
                     f"repeat it as '{low}' on a test record you own"))
        elif rl and low_ok and _OBJECT_KEY.search(path):
            out["object_reads"].append(tag("object_reads",
                unknown=f"whether '{low}' can open an object that belongs to '{high}'",
                next=(f"as '{low}', request an id seen in '{high}' traffic" if rh else
                      f"as '{low}', request an id that belongs to another test account")
                     + "; another account's data coming back is the gap, a 403/404 is the control working"))
        low_st = [x for x in sbr.get(low, []) if isinstance(x, int) and x > 0]
        if rl and rh and high_ok and not low_ok and low_st and any(x in (401, 403) for x in low_st) \
                and not all(x in (401, 403) for x in low_st):
            out["low_mixed_errors"].append(tag("low_mixed_errors",
                unknown=f"why '{low}' got both a denial and other errors ({', '.join(map(str, sorted(set(low_st))))})",
                next=f"replay as '{low}' with the same input and see which response is stable"))
        elif rl and rh and high_ok and not low_ok and low_st and all(x in (401, 403) for x in low_st):
            out["enforced"].append(tag("enforced",
                unknown="whether every route to this data is guarded the same way",
                next=f"use this '{low}' response as the denial to compare other replays with"))
        elif rl and rh and high_ok and not low_ok and low_st:
            out["low_no_success"].append(tag("low_no_success",
                unknown=f"whether '{low}' was refused or the request failed for another reason",
                next=f"replay as '{low}' and see where a redirect leads or what the error says; "
                     "a redirect to login is the control working"))
    for xs in (*apis.values(), *pages.values()):
        xs.sort(key=lambda e: e["endpoint"])
    return {"low": low, "high": high,
            "roles_present": sorted(m.roles),
            "surface": apis["low_reached_privileged"] + apis["high_only"],
            "headline": {k: len(xs) for k, xs in apis.items()},
            **apis,
            "pages": {"headline": {k: len(xs) for k, xs in pages.items()}, **pages}}


# ------------------------------------------------------------ serialise -------

# Version of the model.json shape. Bump on any breaking change.
MODEL_SCHEMA_VERSION = 1


def to_dict(m: Model, evidence: bool = True) -> dict:
    """The model as plain data. `evidence=False` leaves the request log out (dump_model streams it)."""
    from .. import __version__
    d = {
        "tool": "proxy2model",
        "version": __version__,
        "schema": MODEL_SCHEMA_VERSION,
        "app": m.name,
        "scope": m.scope,
        "counts": m.counts(),
        "stats": m.stats,
        "nodes": [asdict(n) for n in m.nodes.values()],
        "edges": [asdict(e) for e in m.edges],
        "unknowns": [asdict(u) for u in m.unknowns],
        "roles": sorted(m.roles),
        "secrets": m.secrets,
        "evidence": list(m.evidence_log) if evidence else [],
        "stack": m.stack,
    }
    if m.archive:
        d["archive"] = m.archive        # archived, not observed: a separate source, kept apart from the graph
    return d


def dump_model(m: Model, indent: int | None = None, ensure_ascii: bool = True):
    """Yield the text of json.dumps(to_dict(m), indent=indent) piece by piece. The request log, by far the
    largest part, is unpacked and written one entry at a time instead of existing as one huge list."""
    kw = {"indent": indent, "ensure_ascii": ensure_ascii}
    pad = " " * indent if indent else ""
    d = to_dict(m, evidence=False)
    keys = list(d)
    yield "{\n" if indent else "{"
    for n, k in enumerate(keys):
        yield (pad if indent else "") + json.dumps(k, ensure_ascii=ensure_ascii) + ": "
        if k != "evidence":
            yield json.dumps(d[k], **kw).replace("\n", "\n" + pad)
        elif not len(m.evidence_log):
            yield "[]"
        else:
            yield "[\n" if indent else "["
            for i, e in enumerate(m.evidence_log):
                if i:
                    yield ",\n" if indent else ", "
                txt = json.dumps(e, **kw)
                yield (pad * 2 + txt.replace("\n", "\n" + pad * 2)) if indent else txt
            yield ("\n" + pad + "]") if indent else "]"
        if n < len(keys) - 1:
            yield ",\n" if indent else ", "
    yield "\n}" if indent else "}"


def _without_common_crawl(arc: dict | None) -> dict | None:
    """Models built by 2.3/2.4 may hold Common Crawl in their archive layer. It is no longer asked, so its
    source entry and the templates only it held are dropped when the model is read (Wayback rows stay)."""
    if not arc or "commoncrawl" not in (arc.get("sources") or {}) and not any(
            "commoncrawl" in (t.get("sources") or []) for t in arc.get("templates") or []):
        return arc
    arc = dict(arc)
    arc["sources"] = {k: v for k, v in (arc.get("sources") or {}).items() if k != "commoncrawl"}
    kept = []
    for t in arc.get("templates") or []:
        src = [x for x in t.get("sources") or [] if x != "commoncrawl"]
        if src:
            kept.append({**t, "sources": src})
    if len(kept) != len(arc.get("templates") or []):
        arc["templates"] = kept
        counts = dict(arc.get("counts") or {})
        counts["templates"] = len(kept)
        for st in ("ARCHIVED_ONLY", "ARCHIVED_NOT_FOUND", "ARCHIVED_AND_CAPTURED"):
            if st in counts:
                counts[st] = sum(1 for t in kept if t.get("state") == st)
        arc["counts"] = counts
    else:
        arc["templates"] = kept
    return arc


def from_dict(data: dict) -> Model:
    """Rebuild a Model from model.json (for query / cross-role / animate)."""
    if not isinstance(data, dict) or "app" not in data or "nodes" not in data:
        raise ValueError("not a proxy2model model.json (missing app/nodes)")
    schema = data.get("schema", 1)
    if isinstance(schema, int) and schema > MODEL_SCHEMA_VERSION:
        raise ValueError(
            f"model.json schema {schema} is newer than this proxy2model "
            f"(understands {MODEL_SCHEMA_VERSION}); upgrade the package")
    m = Model(data["app"])
    for nd in data["nodes"]:
        n = Node(**{k: nd[k] for k in ("id", "type", "layer", "label")},
                 attrs=nd.get("attrs", {}), evidence=nd.get("evidence", []),
                 roles=nd.get("roles", []))
        m.nodes[n.id] = n
    for ed in data["edges"]:
        e = Edge(**ed)
        m.edges.append(e)
        m._edge_index[(e.src, e.dst, e.type)] = e
    for u in data["unknowns"]:
        m.unknowns.append(Unknown(**u))
    m.roles = set(data.get("roles", []))
    m.secrets = data.get("secrets", [])
    for s in m.secrets:
        if "kind" in s and "hmac_12" in s:
            m._secret_index[(s["kind"], s["hmac_12"])] = s
    m.scope = data.get("scope", [])
    m.stats = data.get("stats", {})
    m.evidence_log = EvidenceLog.from_entries(data.get("evidence", []))
    m.stack = data.get("stack", [])
    m.archive = _without_common_crawl(data.get("archive") or None)
    return m
