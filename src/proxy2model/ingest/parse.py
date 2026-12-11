"""
Parse captured traffic into redacted HTTP exchanges.

Every input (a Burp "Save items" XML, a Logger++ CSV, a HAR, a live push, a crawl) is read as
Burp-style <item> elements, so one parser and one redaction path serve them all.

Burp stores each proxied request/response as an <item> with base64-encoded
request and response blobs. This module streams the file (so multi-GB exports
don't blow memory), decodes each blob, splits head/body, and hands back a
plain dataclass with every value already redacted (see redact.py).

Everything the model needs from a *body* (endpoint references in JS/HTML,
GraphQL operation names) is extracted here, from the full body. What survives
of a body is the fully redacted, capped excerpt in `ev` — the report's
request/response panes — with every value masked by name and by shape.

Nothing here writes to disk. Redaction happens before an Exchange leaves this
module, so no raw secret ever reaches the model or the report.
"""

from __future__ import annotations

import base64
import codecs
import functools
import json
import os
import re
import urllib.parse
import zlib
from dataclasses import dataclass, field
from xml.etree.ElementTree import iterparse

from .htmlfacts import html_facts
from .infer import param_types, value_type
from .extract import MAX_SCAN_BYTES, extract_html_refs, extract_js_refs, extract_script_assets, url_host
from ..core.stack import detect as detect_stack
from .redact import (
    REDACTED,
    SecretFingerprint,
    classify_segment,
    mask_name,
    redact_body,
    redact_headers,
    redact_named,
    redact_params,
    redact_path,
    route_template,
    template_path,  # noqa: F401  (re-exported: parse.template_path is public API)
)

BODY_KEEP = 20000
CODE_KEEP = 40000           # a script the report shows beautified: keep more of it

_SESSION_COOKIE_HINTS = ("sess", "sid", "auth", "token", "jwt", "remember", "login", "user")
# Analytics, ads and consent cookies: names that can look like a session (_hjSessionUser_..., _uetsid) but
# identify a browser to a vendor, not an account.
_TRACKING_COOKIE = re.compile(
    r"^(?:_ga|_gid|_gat|_gcl_|_gac_|__utm|_hj|_fbp|_fbc|_uet|_clck|_clsk|ajs_|amplitude|amp_|mp_|_mkto_trk|"
    r"hubspotutk|__hs|__hssc|__hssrc|__hstc|_pk_|_pk_id|_pk_ses|intercom-|_tt_|_ttp|_pin_|_scid|_sctr|_rdt_|"
    r"li_fat_id|li_sugr|_dc_gtm|optanon|OptanonConsent|eupubconsent|cookieconsent|CookieConsent|"
    r"_vwo|_vis_opt|_hp2_|_lr_|_fs_|fs_uid|_zitok|__cf_bm|_cfuvid|__adroll|__ar_v4|_ce\.|cebs|_biz_|"
    r"visitor_id|ln_or|_an_uid|_ym_|yandexuid|_dd_s|rl_|_parsely|__qca|__gads|__gpi|IDE$|DSID$|NID$|1P_JAR$|"
    r"MUID$|MR$|CLID$|ANONCHK$|SM$|bcookie$|bscookie$|lidc$|AnalyticsSyncHistory$|UserMatchHistory$|test_cookie$|"
    r"utm_(?:source|medium|campaign|term|content)$)",
    re.I,
)
_CREDENTIAL_HEADER_HINTS = ("api-key", "apikey", "auth-token", "access-token", "x-token")
_TECH_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
                 "x-generator", "x-runtime", "x-framework")


def ev_pack(ev: dict) -> bytes:
    """The request and response panes as compressed JSON: redacted text packs ~5x, and a large capture
    otherwise holds every pane as Python dicts and lists. Empty stays empty."""
    if not ev:
        return b""
    return zlib.compress(json.dumps({"request": ev.get("request"), "response": ev.get("response")},
                                    ensure_ascii=False).encode("utf-8"), 1)


def ev_unpack(z: bytes) -> dict:
    return json.loads(zlib.decompress(z).decode("utf-8")) if z else {}


@dataclass
class Exchange:
    """One redacted request/response pair."""
    index: int
    method: str
    scheme: str
    host: str
    port: int
    path: str                 # redacted path incl. redacted query
    path_template: str        # /api/users/{id}
    status: int | None
    mime: str
    req_headers: list[tuple[str, str]] = field(default_factory=list)
    resp_headers: list[tuple[str, str]] = field(default_factory=list)
    query_params: list[tuple[str, str]] = field(default_factory=list)
    body_params: list[tuple[str, str]] = field(default_factory=list)
    req_body: str = ""
    resp_body: str = ""
    role: str | None = None
    secrets: list[SecretFingerprint] = field(default_factory=list)
    # provenance: which export file and which <item> in it
    source: str = ""
    item: int = -1
    # metadata extracted before redaction (names and shapes only)
    referer_host: str | None = None
    referer_path: str | None = None
    cookie_names: list[str] = field(default_factory=list)
    set_cookies: list[dict] = field(default_factory=list)
    credentials: list[str] = field(default_factory=list)
    tech: list[tuple[str, str]] = field(default_factory=list)
    js_refs: list[tuple] = field(default_factory=list)
    js_assets: list[tuple] = field(default_factory=list)      # source maps, workers a script names
    page: dict | None = None  # an HTML page's title, links and forms, read from the whole page (ingest/htmlfacts.py)
    stack: list[tuple] = field(default_factory=list)          # (name, category, how, version) the response shows
    scan_truncated: bool = False
    # why a body is not here to read, per side: {"response": "missing" | "unreadable" | "partial"}. Empty when the
    # capture holds it, a genuinely empty body included
    body_gap: dict[str, str] = field(default_factory=dict)
    gql_ops: list[str] = field(default_factory=list)
    preflight: bool = False
    # (location, name, type) read from the raw values before masking: labels only
    param_types: list[tuple] = field(default_factory=list)
    # (name, type) of each field of a JSON response (`$.user.id`, "integer"): names and types only
    resp_fields: list[tuple] = field(default_factory=list)
    # a bot-detection or challenge vendor's own traffic (see _bot_beacon): evidence, not the app's API
    beacon: str = ""
    # when the request was made, as the capture recorded it (ISO 8601; a Burp time has no offset)
    ts: str | None = None
    # a fully redacted view of the exchange, for the report's request/response
    # panes: request line, headers and body all masked; values never present.
    # kept compressed (see ev_pack); `ev` reads and writes it as a dict
    ev_z: bytes = b""

    @property
    def ev(self) -> dict:
        return ev_unpack(self.ev_z)

    @ev.setter
    def ev(self, value: dict) -> None:
        self.ev_z = ev_pack(value)

    @property
    def url(self) -> str:
        return f"{self.scheme}://{self.host}{self.path}"

    @property
    def endpoint_id(self) -> str:
        return f"{self.method}:{self.host}:{self.path_template}"

    # ---- persistence: names, shapes and the redacted `ev` panes — never a
    # raw value; `ev` bodies are masked by name and shape and capped ----
    def to_record(self) -> dict:
        return {
            "index": self.index, "source": self.source, "item": self.item,
            "method": self.method, "scheme": self.scheme, "host": self.host,
            "port": self.port, "path": self.path, "path_template": self.path_template,
            "status": self.status, "mime": self.mime, "role": self.role,
            "query_params": [n for n, _ in self.query_params],
            "body_params": [n for n, _ in self.body_params],
            "secrets": [s.as_dict() for s in self.secrets],
            "referer_host": self.referer_host, "referer_path": self.referer_path,
            "cookie_names": self.cookie_names, "set_cookies": self.set_cookies,
            "credentials": self.credentials, "tech": [list(t) for t in self.tech],
            "js_refs": [list(r) for r in self.js_refs],
            "js_assets": [list(r) for r in self.js_assets], "page": self.page,
            "stack": [list(r) for r in self.stack],
            "scan_truncated": self.scan_truncated, "body_gap": self.body_gap, "gql_ops": self.gql_ops,
            "preflight": self.preflight, "ev": self.ev,
            "param_types": [list(t) for t in self.param_types],
            "resp_fields": [list(t) for t in self.resp_fields], "beacon": self.beacon,
            "ts": self.ts,
        }

    @classmethod
    def from_record(cls, r: dict) -> "Exchange":
        return cls(
            index=r["index"], method=r["method"], scheme=r["scheme"], host=r["host"],
            port=r["port"], path=r["path"], path_template=r["path_template"],
            status=r["status"], mime=r["mime"], role=r.get("role"),
            query_params=[(n, "") for n in r.get("query_params", [])],
            body_params=[(n, "") for n in r.get("body_params", [])],
            secrets=[SecretFingerprint(s["kind"], s["hmac_12"], s["length"], s["entropy"])
                     for s in r.get("secrets", [])],
            source=r.get("source", ""), item=r.get("item", -1), ts=r.get("ts"),
            referer_host=r.get("referer_host"), referer_path=r.get("referer_path"),
            cookie_names=r.get("cookie_names", []), set_cookies=r.get("set_cookies", []),
            credentials=r.get("credentials", []),
            tech=[tuple(t) for t in r.get("tech", [])],
            js_refs=[tuple(x) for x in r.get("js_refs", [])],
            js_assets=[tuple(x) for x in r.get("js_assets", [])], page=r.get("page"),
            stack=[tuple(x) for x in r.get("stack", [])],
            scan_truncated=r.get("scan_truncated", False), body_gap=r.get("body_gap") or {},
            gql_ops=r.get("gql_ops", []), preflight=r.get("preflight", False),
            param_types=[tuple(t) for t in r.get("param_types", [])],
            resp_fields=[tuple(t) for t in r.get("resp_fields", [])], beacon=r.get("beacon", ""),
            ev_z=ev_pack(r.get("ev", {})),
        )


def _b64(text: str | None, is_b64: bool) -> bytes:
    if text is None:
        return b""
    if is_b64:
        try:
            return base64.b64decode(text)
        except Exception:
            pass
        # whitespace, missing padding or a cut-off tail (a spreadsheet cell limit): decode what is there
        t = re.sub(r"\s+", "", text)
        if len(t) % 4 == 1:
            t = t[:-1]
        try:
            return base64.b64decode(t + "=" * (-len(t) % 4))
        except Exception:
            return text.encode("utf-8", "replace")
    return text.encode("utf-8", "replace")


_B64_OK = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/= \t\r\n"


def _b64_damaged(text: str | None) -> bool:
    """Whether base64 holds characters it cannot. `b64decode` drops them and returns shifted bytes, no error."""
    t = (text or "").encode("utf-8", "replace")
    return bool(t.translate(None, _B64_OK)) or b"=" in t.rstrip(b"= \t\r\n")


# Cap decompressed size so a crafted export can't act as a decompression bomb.
_MAX_DECOMPRESS = 50 * 1024 * 1024


def _dechunk(body: bytes) -> bytes:
    """Reassemble a Transfer-Encoding: chunked body; return input on any error."""
    out, pos = [], 0
    try:
        while pos < len(body):
            eol = body.index(b"\r\n", pos)
            size = int(body[pos:eol].split(b";", 1)[0], 16)
            if size == 0:
                break
            chunk = body[eol + 2:eol + 2 + size]
            if len(chunk) < size:
                return body
            out.append(chunk)
            pos = eol + 2 + size + 2
            if sum(map(len, out)) > _MAX_DECOMPRESS:
                break
        return b"".join(out)
    except (ValueError, IndexError):
        return body


def _decompress(body: bytes, encoding: str) -> tuple[bytes, str]:
    """Decompress a body, bounded. Returns (body, gap): gap is "" when the whole body is there, "partial" when it
    stops early (or at the bound), "unreadable" when it cannot be decoded (damaged, or br/zstd without the
    optional library), so callers can say so instead of silently scanning compressed bytes."""
    enc = ",".join(t.strip() for t in encoding.lower().split(","))

    def inflate(wbits: int) -> tuple[bytes, str]:
        d = zlib.decompressobj(wbits)
        return d.decompress(body, _MAX_DECOMPRESS), "" if d.eof else "partial"

    try:
        if body[:2] == b"\x1f\x8b":
            return inflate(16 + zlib.MAX_WBITS)
        if not body:
            return body, ""
        if "deflate" in enc:
            try:
                return inflate(zlib.MAX_WBITS)
            except zlib.error:
                return inflate(-zlib.MAX_WBITS)
        if "br" in enc.split(","):
            import brotli  # type: ignore
            return brotli.decompress(body)[:_MAX_DECOMPRESS], ""
        if "zstd" in enc:
            import zstandard  # type: ignore
            return zstandard.ZstdDecompressor().decompress(body, max_output_size=_MAX_DECOMPRESS), ""
    except Exception:
        # some exports keep the header on a body they already decoded: text is text
        try:
            body.decode("utf-8")
        except UnicodeDecodeError:
            return body, "unreadable"
    return body, ""


def _short_body(method: str, status: int | None, headers, body: bytes) -> str:
    """"missing" or "partial" when a raw message holds less body than its Content-Length says, else ""."""
    if method == "HEAD" or status in (204, 304) or _header(headers, "content-encoding"):
        return ""
    declared = _int(_header(headers, "content-length"), 0)
    return "" if len(body) >= declared else "partial" if body else "missing"


def _split_http(raw: bytes) -> tuple[str, bytes]:
    """Split HTTP message into head (text) and body (bytes)."""
    sep = raw.find(b"\r\n\r\n")
    if sep == -1:
        sep = raw.find(b"\n\n")
        head, body = (raw[:sep], raw[sep + 2:]) if sep != -1 else (raw, b"")
    else:
        head, body = raw[:sep], raw[sep + 4:]
    return head.decode("latin-1", "replace"), body


def _parse_headers(head: str) -> tuple[str, list[tuple[str, str]]]:
    lines = head.split("\n")
    start = lines[0].strip() if lines else ""
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        line = line.rstrip("\r")
        if not line or ":" not in line:
            continue
        name, _, value = line.partition(":")
        headers.append((name.strip(), value.strip()))
    return start, headers


def _header(headers, name: str) -> str:
    low = name.lower()
    return next((v for k, v in headers if k.lower() == low), "")


def _parse_query(path: str) -> list[tuple[str, str]]:
    if "?" not in path:
        return []
    q = path.split("?", 1)[1].split("#", 1)[0]
    return [(mask_name(k), v) for k, v in urllib.parse.parse_qsl(q, keep_blank_values=True)]


def _parse_body_params(body: str, content_type: str) -> list[tuple[str, str]]:
    ct = content_type.lower()
    if "application/x-www-form-urlencoded" in ct:
        return [(mask_name(k), v) for k, v in urllib.parse.parse_qsl(body, keep_blank_values=True)]
    if "json" in ct:
        try:
            data = json.loads(body)
        except Exception:
            return []
        out: list[tuple[str, str]] = []

        def walk(obj, prefix="$", depth=0):
            if depth > 12:
                return
            if isinstance(obj, dict):
                for k, v in obj.items():
                    # a key can itself be a value (an email, a token used as a
                    # map key); collapse it so it never becomes a param name
                    kk = classify_segment(str(k)[:200]) or str(k)[:200]
                    walk(v, f"{prefix}.{kk}", depth + 1)
            elif isinstance(obj, list):
                for v in obj[:5]:              # items share one name: `$.events[].id`
                    walk(v, f"{prefix}[]", depth + 1)
            else:
                out.append((prefix, str(obj)))

        walk(data)
        return out
    return []


# the operation may follow fragments, and need not have a name: `{ me { id } }`, `mutation { logout }`
_GQL_OP_RE = re.compile(r"(?:^|\})\s*(query|mutation|subscription)\b\s*([A-Za-z_][A-Za-z0-9_]*)?")
_GQL_COMMENT = re.compile(r"#[^\n]*")
UNNAMED_OP = re.compile(r"^\(unnamed (query|mutation|subscription|persisted query)\)$")


# Bot-detection and challenge vendors post their sensor data to the app's own host, often on a
# random-looking path. Matched on the raw request; the label names the vendor, nothing more.
_BEACON_PATHS = (
    (re.compile(r"^/cdn-cgi/(challenge-platform|rum|bm/cv|trace)(/|$)"), "cloudflare"),
    (re.compile(r"^/_sec/(cp_challenge|verify)"), "akamai"),
    (re.compile(r"/api/v2/collector(/|$|\?)"), "perimeterx"),
    (re.compile(r"^/_Incapsula_Resource"), "imperva"),
)


def _bot_beacon(path: str, req_headers, body: str) -> str:
    if body[:200].lstrip().startswith('{"sensor_data"'):
        return "akamai"
    if any(k.lower().startswith("x-kpsdk-") for k, _ in req_headers):
        return "kasada"
    for rx, vendor in _BEACON_PATHS:
        if rx.search(path):
            return vendor
    return ""


_RESP_FIELDS_MAX = 200


def _resp_fields(body: bytes, content_type: str) -> list[tuple[str, str]]:
    """(JSONPath name, type) of each leaf of a JSON response. Types come from the raw values,
    which are then dropped; object keys that look like values become `{key}`."""
    head = body[:1].strip() if body else b""
    if not body or len(body) > 2 * 1024 * 1024 or not ("json" in content_type.lower() or head in (b"{", b"[")):
        return []
    try:
        data = json.loads(body)
    except ValueError:
        return []
    out: dict[str, str] = {}

    def walk(obj, prefix="$", depth=0):
        if depth > 8 or len(out) >= _RESP_FIELDS_MAX:
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                k = str(k)[:80]
                key = k if value_type(k) == "string" and not classify_segment(k) else "{key}"
                walk(v, f"{prefix}.{key}", depth + 1)
        elif isinstance(obj, list):
            for v in obj[:5]:
                walk(v, f"{prefix}[]", depth + 1)
        elif obj is not None:
            t = ("boolean" if isinstance(obj, bool) else "integer" if isinstance(obj, int)
                 else "number" if isinstance(obj, float) else value_type(str(obj)) or "string")
            out.setdefault(prefix, t)

    walk(data)
    return sorted(out.items())


def _gql_ops(path_template: str, body: str, ct: str, query_params=()) -> list[str]:
    """GraphQL operations a request sends: their names, or `(unnamed query)` for one without a name."""
    if "graphql" not in path_template.lower() and "gql" not in path_template.lower():
        return []
    try:
        data = json.loads(body) if body and "json" in ct.lower() else None
    except Exception:
        data = None
    if data is None:
        data = dict(query_params)                     # GET /graphql?query=…
        if "graphql" in ct.lower() and body:
            data["query"] = body
    ops: list[str] = []
    for obj in (data if isinstance(data, list) else [data]):
        if not isinstance(obj, dict):
            continue
        name = obj.get("operationName")
        if not name and isinstance(obj.get("query"), str) and obj["query"].strip():
            text = _GQL_COMMENT.sub("", obj["query"])
            m = None if text.lstrip().startswith("{") else _GQL_OP_RE.search(text)
            name = m.group(2) if m else None
            if not name and (m or text.lstrip().startswith("{")):
                ops.append(f"(unnamed {m.group(1) if m else 'query'})")
                continue
        elif not name and ("extensions" in obj and "persistedQuery" in str(obj["extensions"])):
            ops.append("(unnamed persisted query)")
            continue
        if isinstance(name, str) and re.match(r"^[A-Za-z_][A-Za-z0-9_]{0,80}$", name):
            ops.append(name)
    return ops


def _credentials(req_headers, cookie_names, query_params) -> list[str]:
    creds: list[str] = []
    auth = _header(req_headers, "authorization")
    if auth:
        scheme = auth.split(" ", 1)[0].lower() if " " in auth.strip() else "custom"
        creds.append(scheme if re.match(r"^[a-z0-9-]{2,30}$", scheme) else "custom")
    for k, _ in req_headers:
        low = k.lower()
        if low != "authorization" and any(h in low for h in _CREDENTIAL_HEADER_HINTS):
            creds.append(f"header:{low}")
    for c in cookie_names:
        if not _TRACKING_COOKIE.match(c) and any(h in c.lower() for h in _SESSION_COOKIE_HINTS):
            creds.append(f"cookie:{c}")
    for k, _ in query_params:
        low = k.lower()
        if low in ("api_key", "apikey", "access_token", "token", "key", "auth"):
            creds.append(f"query:{low}")
    return sorted(set(creds))


def _cookie_names(cookie_header: str) -> list[str]:
    names = []
    for part in cookie_header.split(";"):
        name = part.split("=", 1)[0].strip()
        if name and re.match(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,100}$", name):
            names.append(name)
    return names


def _exchange_secrets(req_headers, resp_headers) -> list[str]:
    """Cookie and credential values this exchange sent or set, longest first.

    Masking by name catches them in their own header; a server can echo the same value
    elsewhere (a session id in a body, a deployment cookie in `X-Deployment-Id`), so they are
    masked wherever they appear in the exchange. Short values (`1`, `en`) are left alone."""
    vals: set[str] = set()
    for k, v in req_headers:
        low = k.lower()
        if low == "cookie":
            vals |= {p.split("=", 1)[1].strip() for p in v.split(";") if "=" in p}
        elif low == "authorization" or any(h in low for h in _CREDENTIAL_HEADER_HINTS):
            vals |= {v.strip(), v.strip().split(" ")[-1]}
    for k, v in resp_headers:
        if k.lower() == "set-cookie" and "=" in v:
            vals.add(v.split(";", 1)[0].split("=", 1)[1].strip())
    out = set()
    for x in vals:
        if len(x) >= 8:
            out |= {x, urllib.parse.quote(x, safe=""), urllib.parse.unquote(x)}
    return sorted((x for x in out if len(x) >= 8), key=len, reverse=True)


def _scrubber(values) -> "callable":
    """Mask every one of `values` wherever it appears in a text: one regex pass, longest first."""
    values = tuple(sorted(set(values), key=len, reverse=True))
    if not values:
        return lambda text: text
    return _compiled_scrubber(values)


@functools.lru_cache(maxsize=8)
def _compiled_scrubber(values: tuple):
    rx = re.compile("|".join(map(re.escape, values)))
    return lambda text: rx.sub(REDACTED, text) if text else text


def _set_cookies(resp_headers) -> list[dict]:
    out = []
    for k, v in resp_headers:
        if k.lower() != "set-cookie" or "=" not in v:
            continue
        first, *attrs = v.split(";")
        name = first.split("=", 1)[0].strip()
        if not name:
            continue
        flags = {a.strip().split("=", 1)[0].lower(): a.strip() for a in attrs}
        samesite = flags.get("samesite", "")
        out.append({
            "name": name[:100],
            "httponly": "httponly" in flags,
            "secure": "secure" in flags,
            "samesite": samesite.split("=", 1)[1].strip() if "=" in samesite else None,
        })
    return out


def _referer(req_headers) -> tuple[str | None, str | None]:
    ref = _header(req_headers, "referer")
    if not ref:
        return None, None
    try:
        parts = urllib.parse.urlsplit(ref)
    except ValueError:
        return None, None
    host = url_host(parts)
    if not host:
        return None, None
    path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
    red, _ = redact_path(path)
    return host, route_template(red, template_path(parts.path or "/"))


def _is_js_response(mime: str, path_template: str, ct: str) -> bool:
    m = (mime + " " + ct).lower()
    return "script" in m or "ecmascript" in m or path_template.endswith((".js", ".mjs"))


def _is_html_response(mime: str, ct: str) -> bool:
    return "html" in (mime + " " + ct).lower()


def _text(elem) -> str | None:
    return elem.text if elem is not None else None


_XML_ENCODING = re.compile(rb"""^<\?xml[^>]*?\bencoding\s*=\s*["']([A-Za-z0-9._-]+)["']""")
# encodings in which `<!ENTITY` is the same bytes as in ASCII, so the raw file can be scanned as is
_ASCII_SAFE = {"utf-8", "ascii", "latin-1", "iso8859-1", "cp1252"}


def _xml_encoding(head: bytes) -> str:
    """The encoding the XML parser will read the file in: its byte-order mark, its first bytes, or its declaration."""
    for bom, name in ((codecs.BOM_UTF32_LE, "utf-32-le"), (codecs.BOM_UTF32_BE, "utf-32-be"),
                      (codecs.BOM_UTF8, "utf-8"), (codecs.BOM_UTF16_LE, "utf-16-le"),
                      (codecs.BOM_UTF16_BE, "utf-16-be")):
        if head.startswith(bom):
            return name
    if head.startswith(b"<\0?\0"):
        return "utf-16-le"
    if head.startswith(b"\0<\0?"):
        return "utf-16-be"
    m = _XML_ENCODING.match(head)
    return m.group(1).decode("ascii") if m else "utf-8"


def _check_no_entities(path: str) -> None:
    """Refuse exports that declare XML entities (billion-laughs / XXE shapes).

    Burp's own exports declare elements and attributes, never entities. The
    whole file is scanned in chunks, so a declaration cannot hide past a
    header-only check. `<!ENTITY` cannot occur inside Burp's base64 payloads.
    A file in UTF-16 or another encoding the parser accepts is decoded first,
    so the declaration cannot hide in bytes that are not ASCII.
    """
    with open(path, "rb") as f:
        head = f.read(1024)
        name = _xml_encoding(head)
        try:
            codec = codecs.lookup(name)
        except LookupError:
            raise ValueError(f"{path}: unknown XML encoding {name!r}")
        decode = (None if codec.name in _ASCII_SAFE
                  else codecs.getincrementaldecoder(codec.name)(errors="replace").decode)
        f.seek(0)
        needle, tail = (b"<!ENTITY", b"") if decode is None else ("<!ENTITY", "")
        while True:
            chunk = f.read(1 << 20)
            text = chunk if decode is None else decode(chunk, final=not chunk)
            if needle in (tail + text).upper():
                raise ValueError(
                    f"{path}: XML entity declarations are not allowed in a Burp export")
            if not chunk:
                break
            tail = (tail + text)[-8:]


class Rejected(ValueError):
    """A record that does not become an exchange. The reason is one of REJECTED."""


# why a record was not modeled: each is counted, and located by its record number, never by its content
REJECTED = {
    "no_response": "never got a response",
    "not_http": "not an HTTP request (a data: or blob: URL)",
    "unreadable": "could not be read",
}
REJECTED_LISTED = 50         # record numbers kept per build; the counts are always complete


def _reject(stats: dict, reason: str, source: str = "", item_no: int | None = None) -> None:
    stats["skipped"] += 1
    by = stats.setdefault("rejected", {})
    by[reason] = by.get(reason, 0) + 1
    at = stats.setdefault("rejected_at", [])
    if item_no is not None and len(at) < REJECTED_LISTED:
        at.append({"source": source, "record": item_no + 1, "reason": reason})


def add_stats(total: dict, more: dict) -> None:
    """Add one input's counts to the totals: what was read, what was set aside, and why."""
    for k in ("items", "parsed", "skipped", "filtered"):
        if k in more or k in total:
            total[k] = total.get(k, 0) + more.get(k, 0)
    for reason, n in (more.get("rejected") or {}).items():
        by = total.setdefault("rejected", {})
        by[reason] = by.get(reason, 0) + n
    if more.get("rejected_at"):
        total["rejected_at"] = (total.get("rejected_at", []) + more["rejected_at"])[:REJECTED_LISTED]


def _try_item(make, idx: int, role, known, collect) -> tuple["Exchange | None", str]:
    """(exchange, "") or (None, why). `make` returns the <item>, or raises Rejected with the reason."""
    try:
        ex = _parse_item(make(), idx, role, known, collect)
        return ex, "" if ex is not None else "unreadable"
    except Rejected as e:
        return None, str(e)
    except Exception:
        return None, "unreadable"


def parse_items(path: str, role: str | None = None, stats: dict | None = None,
                skip_tools: tuple = (), only_tools: tuple = ()):
    """Yield redacted Exchange objects from a Burp export. Streaming.

    Takes a Burp "Save items" XML, a Logger++ CSV, a HAR or a Caido JSON/CSV export (chosen
    by the file extension and its first bytes). If `stats` is given it is filled with
    items/parsed/skipped counts, and `rejected` / `rejected_at` say why and which when a
    record is skipped. `skip_tools` / `only_tools` filter a Logger++ CSV by its
    Tool column, and a Caido export by its source.
    """
    if stats is None:
        stats = {}
    for k in ("items", "parsed", "skipped"):
        stats.setdefault(k, 0)
    # A page script can send a value to a vendor (`fbp=…` in a URL, `visUuid="…"` in a body) before
    # the cookie that carries it is ever set. So the file is read twice: first every cookie and
    # credential value is collected from the headers, then each is masked wherever it appears.
    known: set[str] = set()
    for _ in _parse_path(path, role, {"items": 0, "parsed": 0, "skipped": 0}, (), (), known, True):
        pass
    yield from _parse_path(path, role, stats, skip_tools, only_tools, known, False)


def _parse_path(path, role, stats, skip_tools, only_tools, known, collect):
    if path.lower().endswith(".csv"):
        caido = _caido_csv_header(path)
        if caido is not None:
            yield from _parse_caido(path, role, stats, skip_tools, only_tools, caido, known, collect)
            return
        yield from _parse_logger_csv(path, role, stats, skip_tools, only_tools, known, collect)
        return
    if _looks_like_caido_json(path):
        yield from _parse_caido(path, role, stats, skip_tools, only_tools, None, known, collect)
        return
    if path.lower().endswith(".har") or _looks_like_har(path):
        yield from _parse_har(path, role, stats, known, collect)
        return
    _check_no_entities(path)
    source = os.path.basename(path)
    idx = 1                  # evidence ids start at 1
    item_no = 0
    root = None
    for event, elem in iterparse(path, events=("start", "end")):
        if event == "start":
            if root is None:
                root = elem
            continue
        if elem.tag != "item":
            continue
        stats["items"] += 1
        try:
            ex, why = _try_item(lambda: elem, idx, role, known, collect)
            if ex is None:
                _reject(stats, why, source, item_no)
            else:
                ex.source, ex.item = source, item_no
                idx += 1
                stats["parsed"] += 1
                yield ex
        finally:
            item_no += 1
            elem.clear()
            # drop the processed <item> from the tree, or the root keeps every
            # cleared element alive and memory grows with the export
            if root is not None:
                root.clear()


# ---------------------------------------------------------------- Logger++ CSV --

_CSV_NEEDED = ("Method", "Host", "Request", "Response")
# A spreadsheet cell holds at most 32,767 characters. A Logger++ CSV that has been through one
# has its longer responses cut there, with the rest spilling onto following rows.
_CELL_LIMIT = 32000


def _csv_rows(path: str):
    """Rows of a Logger++ CSV as dicts, with spilled-over cells put back together."""
    import csv
    csv.field_size_limit(2 ** 31 - 1)
    with open(path, newline="", encoding="utf-8", errors="replace") as fh:
        reader = csv.reader(fh)
        try:
            header = [h.strip() for h in next(reader)]
        except StopIteration:
            return
        missing = [c for c in _CSV_NEEDED if c not in header]
        if missing:
            raise ValueError(f"not a Logger++ CSV export (missing columns: {', '.join(missing)})")
        idx = {h: i for i, h in enumerate(header)}
        pending: dict | None = None
        spill: list[str] = []            # continuation cells, joined once (adding them one by one is n^2)

        def done(row: dict) -> dict:
            if spill:
                field = "Response" if row["Response"] else "Request"
                row[field] = row[field] + "".join(spill)
                spill.clear()
            return row

        for row in reader:
            if not any(c.strip() for c in row):
                continue
            row = row + [""] * (len(header) - len(row))
            first = row[0].strip()
            rest_empty = not any(c.strip() for c in row[1:])
            # a continuation: only the first cell is filled, and it is not a numeric request id
            if pending is not None and rest_empty and first and not first.isdigit():
                spill.append(first)       # to the Response, or to the Request when the Response cell is empty
                pending["_spilled"] = True
                continue
            if pending is not None:
                yield done(pending)
            pending = {h: row[i] for h, i in idx.items()}
            pending["_spilled"] = False
        if pending is not None:
            yield done(pending)


def _b64_text(value: str) -> tuple[str, bool]:
    """(`true`/`false` for the base64 attribute, text). Logger++ writes raw HTTP as base64."""
    v = value.strip()
    if not v:
        return "false", ""
    if v.startswith(("GET ", "POST ", "PUT ", "HEAD ", "HTTP/", "OPTIONS ", "DELETE ", "PATCH ")):
        return "false", value
    return "true", re.sub(r"\s+", "", v)


def _parse_logger_csv(path, role, stats, skip_tools, only_tools, known=None, collect=False):
    source = os.path.basename(path)
    skip = {t.strip().lower() for t in skip_tools if t.strip()}
    only = {t.strip().lower() for t in only_tools if t.strip()}
    tools: dict[str, int] = stats.setdefault("tools", {})
    from xml.etree.ElementTree import Element, SubElement
    idx = 1                  # evidence ids start at 1
    for item_no, row in enumerate(_csv_rows(path)):
        tool = (row.get("Tool") or "").strip() or "?"
        tools[tool] = tools.get(tool, 0) + 1
        if (skip and tool.lower() in skip) or (only and tool.lower() not in only):
            stats["filtered"] = stats.get("filtered", 0) + 1
            continue
        stats["items"] += 1

        def make(row=row):
            item = Element("item")
            qs = (row.get("Query") or "").strip()
            p = (row.get("Path") or "").strip()
            if not p:
                u = urllib.parse.urlsplit(row.get("URL") or "")
                p, qs = (u.path or "/") + ("?" + u.query if u.query else ""), ""
            if qs and "?" not in p:
                p = p + "?" + qs.lstrip("?")
            for tag, val in (("method", row.get("Method")), ("host", row.get("Host")),
                             ("port", row.get("Port")), ("protocol", row.get("Protocol")), ("path", p),
                             ("status", row.get("Status code")), ("mimetype", row.get("MIME type"))):
                SubElement(item, tag).text = (val or "").strip()
            for tag in ("Request", "Response"):
                b64, text = _b64_text(row.get(tag) or "")
                SubElement(item, tag.lower(), {"base64": b64}).text = text
            # a response that stops at the spreadsheet cell limit and never recovered is cut short
            if not row.get("_spilled") and _CELL_LIMIT <= len(row.get("Response") or "") < 32768:
                SubElement(item, "response_gap").text = "partial"
            return item

        ex, why = _try_item(make, idx, role, known, collect)
        if ex is None:
            _reject(stats, why, source, item_no)
            continue
        ex.source, ex.item = source, item_no
        idx += 1
        stats["parsed"] += 1
        yield ex


# ------------------------------------------------------------------------ HAR --

# a HAR holds decoded bodies, so the encodings that described the wire bytes no longer apply
_HAR_DROP = {"content-encoding", "transfer-encoding", "content-length"}


def _looks_like_har(path: str) -> bool:
    if not path.lower().endswith(".json"):
        return False
    try:
        with open(path, "rb") as f:
            head = f.read(4096).lstrip()
    except OSError:
        return False
    return head.startswith(b"{") and b'"log"' in head


def _har_headers(headers) -> list[tuple[str, str]]:
    out = []
    for h in headers or []:
        name = str((h or {}).get("name", "")).strip()
        if name and not name.startswith(":"):                       # HTTP/2 pseudo-headers
            out.append((name, str((h or {}).get("value", ""))))
    return out


def _har_body(content: dict, method: str, status: int, wire_size: int) -> tuple[bytes, str]:
    """(body, gap) of a HAR response. A HAR saved without content, or whose tool could not keep a body, leaves
    `text` out and still declares its size: that body is missing, not empty."""
    text = content.get("text")
    size = _int(str(content.get("size", "")), -1)
    if not text:
        if size < 0:
            size = wire_size                         # -1: the tool did not know
        if size > 0 and method != "HEAD":
            return b"", "missing"
        bodiless = method == "HEAD" or status < 200 or 300 <= status < 400 or status == 204
        return b"", "missing" if text is None and size < 0 and not bodiless else ""
    if content.get("encoding") == "base64":
        return (b"", "unreadable") if _b64_damaged(str(text)) else (_b64(str(text), True), "")
    body = str(text).encode("utf-8", "replace")
    # a tool with a size limit cuts the text. Sizes are approximate (a dropped BOM, a legacy charset), so only a
    # clear shortfall counts
    cut = size > 0 and len(body) + 16 < size * 0.95 and "utf-16" not in str(content.get("mimeType") or "").lower()
    return body, "partial" if cut else ""


def _har_item(entry: dict):
    """One HAR entry as the <item> element the rest of the parser reads."""
    from xml.etree.ElementTree import Element, SubElement
    rq, rs = entry.get("request") or {}, entry.get("response") or {}
    url = str(rq.get("url") or "")
    u = urllib.parse.urlsplit(url)
    host = (u.hostname or "").lower()
    scheme = (u.scheme or "https").lower()
    port = u.port or (443 if scheme == "https" else 80)
    path = (u.path or "/") + ("?" + u.query if u.query else "")
    status = int(rs.get("status") or 0)
    if u.scheme and scheme not in ("http", "https", "ws", "wss"):
        raise Rejected("not_http")
    if not host:
        raise Rejected("unreadable")
    if not status:
        raise Rejected("no_response")                                 # blocked, cancelled or failed
    method = str(rq.get("method") or "GET").upper()
    ver = str(rq.get("httpVersion") or "HTTP/1.1")
    ver = ver if ver.upper().startswith("HTTP/") and "." in ver else "HTTP/1.1"

    rq_headers = _har_headers(rq.get("headers"))
    if not any(k.lower() == "host" for k, _ in rq_headers):
        rq_headers.insert(0, ("Host", u.netloc.split("@")[-1] or host))
    body = (rq.get("postData") or {})
    body_text = body.get("text")
    if body_text is None and body.get("params"):
        body_text = urllib.parse.urlencode([(p.get("name", ""), p.get("value", "")) for p in body["params"]])
    raw_rq = f"{method} {path} {ver}\r\n".encode("latin-1", "replace")
    raw_rq += "".join(f"{k}: {v}\r\n" for k, v in rq_headers if k.lower() not in _HAR_DROP or k.lower() == "content-length").encode("latin-1", "replace")
    raw_rq += b"\r\n" + (body_text or "").encode("utf-8", "replace")

    content = rs.get("content") or {}
    rs_headers = [(k, v) for k, v in _har_headers(rs.get("headers")) if k.lower() not in _HAR_DROP]
    rs_body, rs_gap = _har_body(content, method, status, _int(str(rs.get("bodySize", "")), -1))
    rq_gap = "missing" if not body_text and method not in ("GET", "HEAD") and _int(str(rq.get("bodySize", "")), 0) > 0 else ""
    raw_rs = f"HTTP/1.1 {status} {rs.get('statusText') or ''}\r\n".encode("latin-1", "replace")
    raw_rs += "".join(f"{k}: {v}\r\n" for k, v in rs_headers).encode("latin-1", "replace") + b"\r\n" + rs_body

    item = Element("item")
    for tag, val in (("method", method), ("host", host), ("port", str(port)), ("protocol", scheme), ("path", path),
                     ("status", str(status)), ("mimetype", str(content.get("mimeType") or ""))):
        SubElement(item, tag).text = val
    if entry.get("startedDateTime"):
        SubElement(item, "time").text = str(entry["startedDateTime"])
    SubElement(item, "request", {"base64": "true"}).text = base64.b64encode(raw_rq).decode()
    SubElement(item, "response", {"base64": "true"}).text = base64.b64encode(raw_rs).decode()
    for tag, gap in (("request_gap", rq_gap), ("response_gap", rs_gap)):
        if gap:
            SubElement(item, tag).text = gap
    return item


class _JsonStream:
    """One JSON document read value by value, so only the value being read is ever in memory.

    A HAR keeps every response body inline; `json.load` would hold the whole capture (and then its
    parsed copy) at once. This walks the outer objects and hands out `log.entries` one entry at a time.
    """

    _WS = " \t\r\n"

    def __init__(self, f, chunk: int = 1 << 20):
        self.f, self.chunk = f, chunk
        self.buf, self.pos, self.eof = "", 0, False
        self.dec = json.JSONDecoder()

    def _more(self, want: int = 0) -> bool:
        if self.eof:
            return False
        if self.pos >= self.chunk:                   # drop what has been read
            self.buf, self.pos = self.buf[self.pos:], 0
        data = self.f.read(max(self.chunk, want))   # at least what is pending: a big value takes log(n) retries
        if not data:
            self.eof = True
            return False
        self.buf += data
        return True

    def peek(self) -> str:
        while True:
            while self.pos < len(self.buf) and self.buf[self.pos] in self._WS:
                self.pos += 1
            if self.pos < len(self.buf):
                return self.buf[self.pos]
            if not self._more():
                return ""

    def take(self, ch: str) -> None:
        got = self.peek()
        if got != ch:
            raise ValueError(f"expected {ch!r}, found {got or 'the end of the file'!r}")
        self.pos += 1

    def value(self):
        self.peek()
        while True:
            try:
                v, end = self.dec.raw_decode(self.buf, self.pos)
            except ValueError:
                if self._more(len(self.buf) - self.pos):
                    continue
                raise
            if end == len(self.buf) and self._more():  # a number may go on in the next chunk
                continue
            self.pos = end
            return v

    def keys(self):
        """The keys of an object; the caller reads each key's value before asking for the next."""
        self.take("{")
        if self.peek() == "}":
            self.pos += 1
            return
        while True:
            k = self.value()
            if not isinstance(k, str):
                raise ValueError("expected an object key")
            self.take(":")
            yield k
            if self.peek() == ",":
                self.pos += 1
                continue
            self.take("}")
            return

    def items(self):
        self.take("[")
        if self.peek() == "]":
            self.pos += 1
            return
        while True:
            yield self.value()
            if self.peek() == ",":
                self.pos += 1
                continue
            self.take("]")
            return

    def end(self) -> None:
        if self.peek():
            raise ValueError("extra data after the JSON document")


def _har_entries(f, chunk: int = 1 << 20):
    """`log.entries` of a HAR, one at a time. The rest of the file is read past, and checked to be JSON."""
    js = _JsonStream(f, chunk)
    found = False
    if js.peek() != "{":
        js.value()
        js.end()
        raise ValueError("not a HAR file (no log.entries)")
    for key in js.keys():
        if key == "log" and not found and js.peek() == "{":
            for k in js.keys():
                if k == "entries" and not found and js.peek() == "[":
                    found = True
                    yield from js.items()
                else:
                    js.value()
        else:
            js.value()
    js.end()
    if not found:
        raise ValueError("not a HAR file (no log.entries)")


def _parse_har(path, role, stats, known=None, collect=False):
    """A HAR file (browser DevTools, Hetty, mitmproxy, ZAP, Charles ...), read as if it were a Burp export.

    Streamed: entries are read and turned into exchanges one at a time, never the whole file at once.
    """
    source = os.path.basename(path)
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        yield from _har_exchanges(_har_entries(f), source, role, stats, known, collect)


def _har_exchanges(entries, source, role, stats, known=None, collect=False):
    idx = 1
    item_no = -1
    while True:
        try:
            entry = next(entries)
        except StopIteration:
            return
        except ValueError as e:
            raise ValueError(str(e) if str(e).startswith("not a HAR") else f"not a HAR file (not valid JSON: {e})")
        item_no += 1
        stats["items"] += 1
        ex, why = _try_item(lambda: _har_item(entry), idx, role, known, collect)
        if ex is None:
            _reject(stats, why, source, item_no)
            continue
        ex.source, ex.item = source, item_no
        idx += 1
        stats["parsed"] += 1
        yield ex


# ---------------------------------------------------------------------- Caido --

# Caido's HTTP history export: a JSON array of requests, each with its response nested under
# `response`, or a CSV with one row per pair and the response columns prefixed `response_`.
# `raw` holds the whole request or response, base64-encoded.
_CAIDO_CSV_NEEDED = ("host", "method", "raw", "response_raw")


def _looks_like_caido_json(path: str) -> bool:
    if not path.lower().endswith(".json"):
        return False
    try:
        with open(path, "rb") as f:
            head = f.read(4096).lstrip(b"\xef\xbb\xbf \t\r\n")
    except OSError:
        return False
    return head.startswith(b"[") and b'"raw"' in head and (b'"is_tls"' in head or b'"host"' in head)


def _caido_csv_header(path: str) -> list[str] | None:
    import csv
    try:
        with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
            header = [h.strip().lower() for h in next(csv.reader(fh), [])]
    except OSError:
        return None
    return header if all(c in header for c in _CAIDO_CSV_NEEDED) else None


def _truthy(v) -> bool:
    return v is True or str(v).strip().lower() in ("true", "1", "yes")


def _caido_item(rec: dict):
    """One Caido request (JSON object, or CSV row with `response_*` columns) as an <item> element."""
    from xml.etree.ElementTree import Element, SubElement
    rs = rec.get("response")
    if not isinstance(rs, dict):
        rs = {k[len("response_"):]: v for k, v in rec.items() if k.startswith("response_")}
    raw_rq, raw_rs = str(rec.get("raw") or "").strip(), str(rs.get("raw") or "").strip()
    host = str(rec.get("host") or "").strip().lower()
    status = _int(str(rs.get("status_code") or "").strip(), 0)
    if not host or not raw_rq:
        raise Rejected("unreadable")
    if not raw_rs or not status:
        raise Rejected("no_response")
    tls = _truthy(rec.get("is_tls"))
    path = str(rec.get("path") or "/").strip() or "/"
    query = str(rec.get("query") or "").strip().lstrip("?")
    if query and "?" not in path:
        path += "?" + query
    item = Element("item")
    for tag, val in (("method", str(rec.get("method") or "GET").upper()), ("host", host),
                     ("port", str(rec.get("port") or (443 if tls else 80))),
                     ("protocol", "https" if tls else "http"), ("path", path),
                     ("status", str(status)), ("mimetype", "")):
        SubElement(item, tag).text = val
    for tag, val in (("request", raw_rq), ("response", raw_rs)):
        b64, text = _b64_text(val)
        SubElement(item, tag, {"base64": b64}).text = text
    return item


def _caido_records(path: str, csv_header: list[str] | None):
    if csv_header is not None:
        import csv
        csv.field_size_limit(2 ** 31 - 1)
        with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
            reader = csv.reader(fh)
            next(reader, None)
            for row in reader:
                if any(c.strip() for c in row):
                    yield dict(zip(csv_header, row))
        return
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        try:
            yield from _JsonStream(f).items()
        except ValueError as e:
            raise ValueError(f"not a Caido export (not a valid JSON array: {e})")


def _parse_caido(path, role, stats, skip_tools, only_tools, csv_header=None, known=None, collect=False):
    """A Caido HTTP history export (JSON or CSV), read as if it were a Burp export. Streamed.

    `source` (intercept, replay, automate ...) plays the part of Logger++'s Tool column for
    `skip_tools` / `only_tools`.
    """
    source = os.path.basename(path)
    skip = {t.strip().lower() for t in skip_tools if t.strip()}
    only = {t.strip().lower() for t in only_tools if t.strip()}
    tools: dict[str, int] = stats.setdefault("tools", {})
    stats["format"] = "caido"
    idx = 1
    for item_no, rec in enumerate(_caido_records(path, csv_header)):
        if not isinstance(rec, dict):
            stats["items"] += 1
            _reject(stats, "unreadable", source, item_no)
            continue
        tool = str(rec.get("source") or "").strip() or "?"
        tools[tool] = tools.get(tool, 0) + 1
        if (skip and tool.lower() in skip) or (only and tool.lower() not in only):
            stats["filtered"] = stats.get("filtered", 0) + 1
            continue
        stats["items"] += 1
        ex, why = _try_item(lambda: _caido_item(rec), idx, role, known, collect)
        if ex is None:
            _reject(stats, why, source, item_no)
            continue
        ex.source, ex.item = source, item_no
        idx += 1
        stats["parsed"] += 1
        yield ex


def parse_elements(items, source: str, role: str | None = None, stats: dict | None = None,
                   known: set | None = None):
    """Like parse_items, for <item> elements already in memory (the crawler's output).

    The crawler hands over what it fetched without ever writing a raw
    request/response to disk; redaction still happens here, before an Exchange
    leaves this module. `known` keeps the cookie and credential values seen so far (pass the same
    set for every batch of one session); the batch is read for them before any of it is masked.
    """
    if known is None:
        known = set()
    items = list(items)
    for elem in items:
        try:
            _parse_item(elem, 0, role, known, True)
        except Exception:
            pass
    if stats is None:
        stats = {}
    for k in ("items", "parsed", "skipped"):
        stats.setdefault(k, 0)
    idx = 1                  # evidence ids start at 1
    for item_no, elem in enumerate(items):
        stats["items"] += 1
        ex, why = _try_item(lambda: elem, idx, role, known, False)
        if ex is None:
            _reject(stats, why)                  # no record number: these never were in a file
            continue
        ex.source, ex.item = source, item_no
        idx += 1
        stats["parsed"] += 1
        yield ex


def _int(text: str | None, default=None):
    t = (text or "").strip()
    return int(t) if t.isdigit() else default


_TS_ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?$")


def _ts(text: str | None) -> str | None:
    """A capture time as ISO 8601. HAR times already are; Burp writes `Thu Oct 01 02:32:04 IST 2026`, whose
    zone name is ambiguous (IST is India and Ireland), so it becomes the wall-clock time with no offset."""
    t = (text or "").strip()
    if not t:
        return None
    if _TS_ISO.match(t):
        return t
    parts = t.split()
    if len(parts) == 6:
        try:
            import datetime as _dt
            return _dt.datetime.strptime(" ".join(parts[:4] + parts[5:]), "%a %b %d %H:%M:%S %Y").isoformat()
        except ValueError:
            return None
    return None


def _parse_item(elem, idx: int, role: str | None, known: set | None = None, collect: bool = False) -> Exchange | None:
    """One <item> as a masked Exchange. `known` holds cookie and credential values seen anywhere in the
    capture; each is masked wherever it appears, not only beside its own name. With `collect`, the item
    only adds its values to `known` and nothing is built."""
    method = (_text(elem.find("method")) or "GET").strip().upper()
    host = (_text(elem.find("host")) or "").strip().lower()
    port = _int(_text(elem.find("port")), 0)
    protocol = (_text(elem.find("protocol")) or "https").strip().lower()
    path = (_text(elem.find("path")) or "").strip()
    if not path:
        url = (_text(elem.find("url")) or "").strip()
        parts = urllib.parse.urlsplit(url) if url else None
        path = ((parts.path or "/") + ("?" + parts.query if parts.query else "")) if parts else "/"
    status = _int(_text(elem.find("status")))
    mime = (_text(elem.find("mimetype")) or "").strip()
    if not host or not re.match(r"^[a-z0-9.\-:\[\]]{1,255}$", host):
        return None
    if not re.match(r"^[A-Z]{1,20}$", method):
        return None

    req_el = elem.find("request")
    resp_el = elem.find("response")
    req_raw = _b64(_text(req_el), req_el is not None and req_el.get("base64") == "true")
    resp_raw = _b64(_text(resp_el), resp_el is not None and resp_el.get("base64") == "true")

    req_head, req_body_b = _split_http(req_raw) if req_raw else ("", b"")
    resp_head, resp_body_b = _split_http(resp_raw) if resp_raw else ("", b"")
    req_start, req_headers = _parse_headers(req_head)
    resp_start, resp_headers = _parse_headers(resp_head)
    own_secrets = _exchange_secrets(req_headers, resp_headers)
    if known is not None:
        known.update(own_secrets)
        if collect:
            return None
    if status is None and resp_start.startswith("HTTP/"):
        status = _int(resp_start.split(" ")[1] if " " in resp_start else None)

    if "chunked" in _header(req_headers, "transfer-encoding").lower():
        req_body_b = _dechunk(req_body_b)
    if "chunked" in _header(resp_headers, "transfer-encoding").lower():
        resp_body_b = _dechunk(resp_body_b)
    req_short = _short_body(method, None, req_headers, req_body_b)
    resp_short = _short_body(method, status, resp_headers, resp_body_b)
    req_body_b, req_dec = _decompress(req_body_b, _header(req_headers, "content-encoding"))
    resp_body_b, resp_dec = _decompress(resp_body_b, _header(resp_headers, "content-encoding"))
    body_gap = {}
    for side, el, raw, short, dec in (("request", req_el, req_raw, req_short, req_dec),
                                      ("response", resp_el, resp_raw, resp_short, resp_dec)):
        damaged = el is not None and el.get("base64") == "true" and _b64_damaged(el.text)
        absent = side == "response" and not raw           # the export has the request and no response at all
        gap = _text(elem.find(side + "_gap")) or ("unreadable" if damaged else "missing" if absent else dec or short)
        if gap:
            body_gap[side] = gap
    if body_gap.get("request") == "unreadable":           # bytes that mean nothing: not scanned, not kept
        req_body_b = b""
    if body_gap.get("response") == "unreadable":
        resp_body_b = b""
    req_ct = _header(req_headers, "content-type")
    resp_ct = _header(resp_headers, "content-type")
    req_body_text = req_body_b.decode("utf-8", "replace")

    # ---- metadata that must be read before values are masked (names only) ----
    cookie_names = _cookie_names(_header(req_headers, "cookie"))
    set_cookies = _set_cookies(resp_headers)
    raw_query = _parse_query(path)
    credentials = _credentials(req_headers, cookie_names, raw_query)
    referer_host, referer_path = _referer(req_headers)
    preflight = method == "OPTIONS" and bool(_header(req_headers, "access-control-request-method"))

    secrets: list[SecretFingerprint] = []
    scrub = _scrubber(known if known else own_secrets)
    red_path, s0 = redact_path(path)
    red_path = scrub(red_path)
    ptemplate = route_template(red_path, template_path(red_path))
    tech = []
    for k, v in resp_headers:
        if k.lower() in _TECH_HEADERS and v:
            tech.append((k.lower(), v[:80]))

    req_headers_r, s1 = redact_headers(req_headers)
    resp_headers_r, s2 = redact_headers(resp_headers)
    req_headers_r = [(k, scrub(v)) for k, v in req_headers_r]
    resp_headers_r = [(k, scrub(v)) for k, v in resp_headers_r]
    raw_body_params = _parse_body_params(req_body_text, req_ct)
    ptypes = param_types("query", raw_query) + param_types("body", raw_body_params)
    beacon = _bot_beacon(path, req_headers, req_body_text)
    query_r, s3 = redact_params(raw_query)
    body_params_r, s4 = redact_params(raw_body_params)
    query_r = [(k, scrub(v)) for k, v in query_r]
    body_params_r = [(k, scrub(v)) for k, v in body_params_r]
    req_body_r, s5 = redact_body(req_body_text[:BODY_KEEP * 5])      # masked before it is cut, so no secret is cut in half
    req_body_r = scrub(req_body_r)[:BODY_KEEP]
    gql_ops = _gql_ops(ptemplate, req_body_r, req_ct, query_r)
    tech_r = []
    for k, v in tech:
        masked, s7 = redact_body(v)
        secrets.extend(s7)
        tech_r.append((k, scrub(masked)))

    # the whole response body is scanned (secrets + references), up to a cap
    is_js = _is_js_response(mime, ptemplate, resp_ct)
    is_html = _is_html_response(mime, resp_ct)
    scan_truncated = (is_js or is_html) and body_gap.get("response") == "partial"
    js_refs: set = set()
    js_assets: set = set()
    stack_text = ""
    page = None
    if is_js or is_html:
        scan_b = resp_body_b
        if len(scan_b) > MAX_SCAN_BYTES:
            scan_b, scan_truncated = scan_b[:MAX_SCAN_BYTES], True
        resp_full_r, s6 = redact_body(scan_b.decode("utf-8", "replace"))
        resp_full_r = scrub(resp_full_r)
        js_refs = extract_js_refs(resp_full_r) if is_js else extract_html_refs(resp_full_r)
        if is_js:
            hdr_map = next((v for k, v in resp_headers if k.lower() in ("sourcemap", "x-sourcemap")), None)
            js_assets = extract_script_assets(resp_full_r, host, ptemplate, hdr_map)
        resp_body_r = resp_full_r[:CODE_KEEP if is_js else BODY_KEEP]
        stack_text = resp_full_r
        if is_html:
            page = html_facts(resp_full_r, f"{protocol}://{host}{red_path}", host, ptemplate)
    else:
        resp_body_r, s6 = redact_body(resp_body_b[:BODY_KEEP * 5].decode("utf-8", "replace"))
        resp_body_r = scrub(resp_body_r)[:BODY_KEEP]
    resp_fields = [] if is_js or is_html else _resp_fields(resp_body_b, resp_ct)

    stack = detect_stack({k.lower(): v for k, v in resp_headers},
                         [c["name"] for c in set_cookies] + cookie_names, stack_text, red_path, is_js or is_html)

    for chunk in (s0, s1, s2, s3, s4, s5, s6):
        secrets.extend(chunk)

    # a fully redacted view of the exchange for the report's HTTP panes.
    # The request line is rebuilt with the redacted path; every header value
    # and both bodies are already masked. No raw value is present.
    _ver = req_start.split(" ")[-1] if req_start.count(" ") >= 2 else "HTTP/1.1"
    _EV_BODY = CODE_KEEP if is_js else BODY_KEEP if is_html else 6000      # scripts and pages show in full in the report
    _hdr = lambda hs: [[k, v if k.lower() in ("etag", "if-none-match", "if-match") else redact_named(v)]
                       for k, v in hs]   # scrub URLs in header values; an entity tag names a version, not a person
    ev = {
        "request": {
            "line": redact_named(f"{method} {red_path} {_ver}".strip()),
            "headers": _hdr(req_headers_r),
            "body": redact_named(req_body_r[:12000])[:6000],
            "truncated": len(req_body_r) > 6000,
        },
        "response": {
            "line": (resp_start or (f"HTTP/1.1 {status}" if status is not None else "")).strip(),
            "headers": _hdr(resp_headers_r),
            "body": redact_named(resp_body_r[:_EV_BODY * 2])[:_EV_BODY],
            "truncated": len(resp_body_r) > _EV_BODY or scan_truncated,
        },
    }
    for side, gap in body_gap.items():
        ev[side]["gap"] = gap

    return Exchange(
        index=idx,
        method=method,
        scheme=protocol,
        host=host,
        port=port,
        path=red_path,
        path_template=ptemplate,
        status=status,
        mime=mime,
        req_headers=req_headers_r,
        resp_headers=resp_headers_r,
        query_params=query_r,
        body_params=body_params_r,
        req_body=req_body_r,
        resp_body=resp_body_r,
        role=role,
        secrets=secrets,
        referer_host=referer_host,
        referer_path=referer_path,
        cookie_names=cookie_names,
        set_cookies=set_cookies,
        credentials=credentials,
        tech=tech_r,
        js_refs=sorted(js_refs, key=lambda r: (r[2], r[0] or "", r[1] or "", r[3])),
        js_assets=sorted(js_assets),
        page=page,
        stack=stack,
        scan_truncated=scan_truncated,
        body_gap=body_gap,
        gql_ops=gql_ops,
        preflight=preflight,
        param_types=ptypes,
        resp_fields=resp_fields,
        beacon=beacon,
        ts=_ts(_text(elem.find("time"))),
        ev_z=ev_pack(ev),
    )
