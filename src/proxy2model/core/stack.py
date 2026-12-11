"""What an app is built on, read from the capture: servers, frameworks, CDNs and third-party services.

Every entry is a hint tied to the requests that showed it, never a version scan. Signatures are
deliberately few and conservative. Detection runs per response while parsing (headers, cookie names,
HTML and script markers), and third-party hosts are matched to vendors when the model is built.
"""

from __future__ import annotations

import json
import re
from importlib import resources

# The signatures live in data/stack.json.
_DATA = json.loads(resources.files("proxy2model").joinpath("data/stack.json").read_text(encoding="utf-8"))

CATEGORIES = list(_DATA["categories"])          # column order for the stack map
_HEADER_SIGNS = [tuple(x) for x in _DATA["header"]]        # (header, regex on its value, name, category)
_HEADER_NAME_SIGNS = [tuple(x) for x in _DATA["header_name"]]  # (regex on a header's name, name, category)
_COOKIE_SIGNS = [tuple(x) for x in _DATA["cookie"]]        # (cookie-name regex, name, category)
_BODY_SIGNS = [tuple(x) for x in _DATA["body"]]            # markers in HTML and script bodies
_PATH_SIGNS = [tuple(x) for x in _DATA["path"]]            # markers in a request's path and query
_VENDORS = [tuple(x) for x in _DATA["vendors"]]            # third-party host suffix -> (vendor, kind)
SERVICE_KIND = dict(_DATA["service_kind"])
_GENERATOR = re.compile(_DATA["generator"], re.I)
_RECAPTCHA = re.compile(_DATA["recaptcha"], re.I)

_HEAD = [(h, re.compile(rx, re.I), n, c) for h, rx, n, c in _HEADER_SIGNS]
_HNAME = [(re.compile(rx, re.I), n, c) for rx, n, c in _HEADER_NAME_SIGNS]
_COOK = [(re.compile(rx, re.I), n, c) for rx, n, c in _COOKIE_SIGNS]
_BODY = [(re.compile(rx, re.I), n, c) for rx, n, c in _BODY_SIGNS]
_PATH = [(re.compile(rx, re.I), n, c) for rx, n, c in _PATH_SIGNS]
_SCAN_CAP = 400_000


def detect(headers: dict[str, str], cookie_names: list[str], body: str, path: str,
           is_markup: bool) -> list[tuple[str, str, str, str]]:
    """Technologies one response shows: (name, category, how, version). Deterministic, deduplicated."""
    found: dict[tuple[str, str], tuple[str, str]] = {}

    def add(name, cat, how, ver=""):
        k = (name, cat)
        if k not in found or (ver and not found[k][1]):
            found[k] = (how, ver or (found[k][1] if k in found else ""))

    for h, rx, name, cat in _HEAD:
        v = headers.get(h)
        if v:
            m = rx.search(v)
            if m:
                add(name, cat, "header:" + h, (m.group(1) if m.groups() and m.group(1) else "")[:20])
    for h in sorted(headers):
        for rx, name, cat in _HNAME:
            if rx.search(h):
                add(name, cat, "header:" + h)
    for ck in cookie_names or []:
        for rx, name, cat in _COOK:
            if rx.search(ck):
                add(name, cat, "cookie")
    for rx, name, cat in _PATH:
        m = rx.search(path or "")
        if m:
            add(name, cat, "path", (m.group(1) if m.groups() and m.group(1) else "")[:20])
    if is_markup and body:
        text = body[:_SCAN_CAP]
        for rx, name, cat in _BODY:
            m = rx.search(text)
            if m:
                add(name, cat, "page", (m.group(1) if m.groups() and m.group(1) else "")[:20])
        g = _GENERATOR.search(text)
        if g:
            gen = g.group(1).strip()[:60]
            nm = re.match(r"([A-Za-z][\w .+-]*?)(?:\s+([\d][\w.]*))?$", gen)
            name, ver = (nm.group(1).strip(), nm.group(2) or "") if nm else (gen, "")
            low = name.lower()
            if low.startswith("wordpress"):
                name = "WordPress"
            add(name, "CMS & platform", "meta generator", ver)
        if _RECAPTCHA.search(text):
            add("reCAPTCHA", "Services", "page")
    return sorted((n, c, h, v) for (n, c), (h, v) in found.items())


def vendors_for(hosts: list[str]) -> list[tuple[str, str, str]]:
    """(vendor, kind, host) for hosts that belong to a known third-party service."""
    out, seen = [], set()
    for host in hosts:
        h = (host or "").lower()
        for suffix, vendor, kind in _VENDORS:
            if h == suffix or h.endswith("." + suffix):
                if (vendor, h) not in seen:
                    seen.add((vendor, h))
                    out.append((vendor, kind, h))
                break
    return out
