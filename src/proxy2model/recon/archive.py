"""
Historical URLs for a host from public web archives — opt-in, standard library only.

The Wayback Machine CDX API (web.archive.org) is asked which URLs on a host it
holds: one row per distinct URL (`collapse=urlkey`), static assets filtered out
server-side, paged with a resume key up to a hard cap.

Nothing is ever sent to the target itself: requesting an archived URL against
the live app would be active probing, and this module never does it. The
archives are third-party services, so the lookups run only when asked for
(`--archive`) and never when `PROXY2MODEL_OFFLINE=1`.

Archived URLs carry whatever was in them when they were archived: reset tokens,
session ids, emails in query strings. Every URL goes through the same redaction
as captured traffic (`ingest/redact.py`) before it is kept, so neither the cache
(`archive.json`) nor any output ever holds a raw value.

Every source is independently sandboxed: a failure is recorded as an `error` on
that source, never raised.
"""

from __future__ import annotations

import http.client
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone

from .. import __version__
from ..ingest.redact import redact_path
from ..core.table import plural as _plural

USER_AGENT = f"proxy2model-archive/{__version__} (+https://falc0n-researcher.github.io/proxy2model)"
WAYBACK_CDX = "https://web.archive.org/cdx/search/cdx"

FILE_NAME = "archive.json"
SOURCES = ("wayback",)
DEFAULT_CAP = 2000          # records kept per source, at most
DEFAULT_TIMEOUT = 20.0      # seconds per request
PAGE = 500                  # Wayback rows per page

# Static assets are left out by the archive itself, so they are never downloaded at all.
_ASSET_EXT = r"png|jpe?g|gif|svg|ico|webp|avif|bmp|css|woff2?|ttf|otf|eot|js|mjs|map|mp4|webm|mp3|wav|zip|gz"
_WB_FILTERS = (
    r"!mimetype:(image|font|audio|video)/.*|text/css|(application|text)/(x-)?javascript",
    rf"!original:.*\.({_ASSET_EXT})(\?.*)?$",
)


class Offline(RuntimeError):
    """PROXY2MODEL_OFFLINE=1: no network at all."""


def offline() -> bool:
    return os.environ.get("PROXY2MODEL_OFFLINE") == "1"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _get(url: str, timeout: float) -> str:
    """One GET to a public archive. Tests replace this; nothing else here touches the network."""
    if offline():
        raise Offline("PROXY2MODEL_OFFLINE=1")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(32 << 20).decode("utf-8", "replace")


# The archives are free public services under heavy load: a 504 or a dropped connection is common and
# usually gone seconds later.
_RETRY_STATUS = frozenset({429, 500, 502, 503, 504})
_WAITS = (2.0, 5.0)              # seconds before the 2nd and 3rd try
_sleep = time.sleep             # tests replace it


def _transient(e: Exception) -> bool:
    if isinstance(e, urllib.error.HTTPError):
        return e.code in _RETRY_STATUS
    return isinstance(e, (urllib.error.URLError, http.client.HTTPException, ConnectionError, TimeoutError,
                          OSError)) and not isinstance(e, Offline)


def _fetch(url: str, timeout: float, info: dict | None = None) -> str:
    """`_get` with up to two more tries when the archive is only busy; a real answer (404 included) is final.
    `info["retries"]` counts the extra tries, so a result says when the archive was struggling."""
    for i in range(len(_WAITS) + 1):
        try:
            return _get(url, timeout)
        except Exception as e:
            if i == len(_WAITS) or not _transient(e):
                raise
            if info is not None:
                info["retries"] = info.get("retries", 0) + 1
            _sleep(_WAITS[i])
    raise AssertionError("unreachable")


def _err(e: Exception) -> str:
    if isinstance(e, urllib.error.HTTPError):
        return f"HTTP {e.code}"
    return f"{type(e).__name__}: {e}"[:200]


# ------------------------------------------------------------- redaction -----

def clean_record(source: str, url: str, ts, status, mime, masked: Counter) -> dict | None:
    """One archive row as a redacted record, or None when it is not a usable http(s) URL.

    The path and query go through `redact_path`, exactly as a captured request line does: a token in
    the path becomes `{token}`, an email `{email}`, a sensitive query value `[REDACTED]`. User info
    (`user:pw@host`) and the fragment are dropped. `masked` counts what was masked, by kind."""
    try:
        u = urllib.parse.urlsplit(url.strip())
        host = (u.hostname or "").lower().rstrip(".")
        port = u.port
    except ValueError:
        return None
    if u.scheme not in ("http", "https") or not host:
        return None
    if port and port != (443 if u.scheme == "https" else 80):
        host = f"{host}:{port}"
    raw = (u.path or "/") + ("?" + u.query if u.query else "")
    path, prints = redact_path(raw)
    for p in prints:
        masked[p.kind] += 1
    ts = str(ts or "")
    rec = {"source": source, "url": f"{u.scheme}://{host}{path}",
           "ts": ts if ts.isdigit() and len(ts) >= 8 else ""}
    st = str(status or "")
    if st.isdigit():
        rec["status"] = int(st)
    if mime and mime not in ("-", "unk", "warc/revisit"):
        rec["mime"] = str(mime)[:80]
    return rec


# ------------------------------------------------------------- wayback -------

def fetch_wayback(host: str, *, cap: int = DEFAULT_CAP, timeout: float = DEFAULT_TIMEOUT,
                  masked: Counter | None = None) -> tuple[list[dict], dict]:
    """Distinct archived URLs under `host/`, one row per URL (its first capture), up to `cap`."""
    masked = masked if masked is not None else Counter()
    out: list[dict] = []
    info: dict = {"fetched_at": _now(), "pages": 0}
    resume = None
    started = time.monotonic()
    try:
        while len(out) < cap:
            params = [("url", f"{host}/*"), ("output", "json"),
                      ("fl", "original,timestamp,statuscode,mimetype"), ("collapse", "urlkey"),
                      *(("filter", f) for f in _WB_FILTERS),
                      ("limit", str(min(PAGE, cap - len(out)))), ("showResumeKey", "true")]
            if resume:
                params.append(("resumeKey", resume))
            body = _fetch(WAYBACK_CDX + "?" + urllib.parse.urlencode(params), timeout, info)
            info["pages"] += 1
            rows = json.loads(body) if body.strip() else []
            resume = None
            if rows and rows[0] and rows[0][0] == "original":
                rows = rows[1:]
            for i, row in enumerate(rows):
                if not row:                                   # [] then [resumeKey]: there is more
                    nxt = rows[i + 1] if i + 1 < len(rows) else None
                    resume = nxt[0] if nxt else None
                    break
                if len(row) < 4:
                    continue
                if len(out) >= cap:                           # the server ignored the limit: the cap still holds
                    resume = resume or "over-cap"
                    break
                rec = clean_record("wayback", row[0], row[1], row[2], row[3], masked)
                if rec:
                    out.append(rec)
            if not resume or len(out) >= cap:
                break
            if time.monotonic() - started > timeout * 4:      # a slow archive cannot hold a build for long
                info["stopped"] = "time budget"
                break
        if resume and len(out) >= cap:
            info["capped"] = cap
        elif resume:
            info["capped"] = len(out)
    except Exception as e:                                    # fail soft: the archive is optional
        info["error"] = _err(e)
    info["records"] = len(out)
    return out, info


# ------------------------------------------------------------ orchestrate ---

def collect(host: str, *, cap: int = DEFAULT_CAP, timeout: float = DEFAULT_TIMEOUT, sources=SOURCES) -> dict:
    """Ask the archives about one host. The result is what `archive.json` holds: redacted records only."""
    if offline():
        raise Offline("PROXY2MODEL_OFFLINE=1: archive lookups make network requests")
    host = host.strip().lower().split("/")[0]
    masked: Counter = Counter()
    records: list[dict] = []
    info: dict = {}
    if "wayback" in sources:
        rows, info["wayback"] = fetch_wayback(host, cap=cap, timeout=timeout, masked=masked)
        records += rows
    records.sort(key=lambda r: (r["url"], r["source"], r["ts"]))
    return {
        "tool": "proxy2model", "kind": "archive", "format": 1,
        "host": host, "collected_at": _now(),
        "settings": {"cap": cap, "sources": list(sources)},
        "sources": info,
        "masked": dict(sorted(masked.items())),
        "records": records,
        "note": "URLs public web archives hold for this host, redacted as captured traffic is; "
                "archived, not observed in any capture. No request was sent to the host itself.",
    }


def load(path: str) -> dict | None:
    """A saved archive.json, or None. Records are re-redacted on load, so a file written by hand or by an
    older version can never carry a raw value into an output."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("kind") != "archive" or not isinstance(data.get("records"), list):
        return None
    masked: Counter = Counter()
    clean = []
    # an archive.json from 2.3/2.4 may hold Common Crawl rows: that source is no longer used, so they go
    data["sources"] = {k: v for k, v in (data.get("sources") or {}).items() if k in SOURCES}
    for r in data["records"]:
        if isinstance(r, dict) and isinstance(r.get("url"), str) and r.get("source") in SOURCES + ("archive", None):
            rec = clean_record(str(r.get("source") or "archive"), r["url"], r.get("ts"),
                               r.get("status"), r.get("mime"), masked)
            if rec:
                clean.append(rec)
    data["records"] = clean
    return data


def summary_text(data: dict, top: int = 15) -> str:
    """A short text view for `osint --archive`."""
    from ..core.archived import templates_of
    L = ["Archive (historical URLs; archived, not observed)"]
    for name in SOURCES:
        s = (data.get("sources") or {}).get(name)
        if s is None:
            continue
        bits = [f"{_plural(s.get('records', 0), 'record')}"]
        if s.get("capped"):
            bits.append(f"capped at {s['capped']}")
        if s.get("error"):
            bits.append("error: " + s["error"])
        L.append(f"  {name:<16} {' · '.join(bits)}")
    if data.get("masked"):
        L.append(f"  {'masked':<16} " + ", ".join(f"{n} {k}" for k, n in data["masked"].items()))
    from ..core.table import table
    tpl = templates_of(data)
    L.append(f"  {'templates':<16} {len(tpl)}")
    if tpl:
        L += table(("path", "first", "last", "status"),
                   ((t["path"], t["first_seen"] or "?", t["last_seen"] or "?",
                     " ".join(map(str, t.get("statuses") or [])) or "?") for t in tpl[:top]),
                   indent=4, cap={0: 70})
    if len(tpl) > top:
        L.append(f"    … {len(tpl) - top} more (archive.json)")
    return "\n".join(L)
