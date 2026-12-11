"""What an HTML page shows about the site: its title, the links it carries and the forms it submits.

Read from the whole page as it is parsed (the kept response pane is cut short, so a long homepage would lose most
of its links), and kept as names: link hosts and templated paths (no query), form actions and input names, never
a value.
"""

from __future__ import annotations

import html
import re
import urllib.parse

from .redact import mask_name, redact_named, template_path

MAX_LINKS = 1000
MAX_FORMS = 20
_SKIP_LINK = re.compile(r"^(?:#|mailto:|tel:|javascript:|data:)", re.I)
_ASSET_LINK = re.compile(r"\.(?:png|jpe?g|gif|svg|webp|ico|css|js|pdf|zip|mp4|woff2?)$", re.I)


def _clip(s: str, n: int = 160) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"


def _attr(tag: str, name: str):
    m = re.search(r"\s" + name + r"""\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", tag, re.I)
    return html.unescape(m.group(1) or m.group(2) or m.group(3) or "") if m else None


def html_facts(body: str, url: str, host: str, page_path: str) -> dict:
    """{"title", "links": [[host, path], ...], "forms": [...]} of one page. Links are every http(s) page it links
    to, in order and once each, whatever their host: which of them belong to the app is the reader's call."""
    t = re.search(r"<title[^>]*>([\s\S]{0,300}?)</title>", body, re.I)
    title = (_clip(re.sub(r"\s+", " ", redact_named(html.unescape(t.group(1)))).strip(), 120) or None) if t else None
    links: list[list[str]] = []
    seen: set[tuple[str, str]] = set()
    for m in re.finditer(r"""<a\s[^>]*?href\s*=\s*(?:"([^"]*)"|'([^']*)')""", body, re.I):
        if len(links) >= MAX_LINKS:
            break
        raw = html.unescape(m.group(1) if m.group(1) is not None else m.group(2)).strip()
        if not raw or _SKIP_LINK.match(raw):
            continue
        try:
            u = urllib.parse.urlsplit(urllib.parse.urljoin(url, raw))
            hostname = u.hostname
        except ValueError:
            continue
        if u.scheme not in ("http", "https") or not hostname or _ASSET_LINK.search(u.path):
            continue
        key = (hostname.lower(), template_path(u.path or "/"))
        if key not in seen:
            seen.add(key)
            links.append(list(key))
    forms = []
    for m in re.finditer(r"<form\b([^>]*)>([\s\S]*?)(?:</form>|$)", body, re.I):
        if len(forms) >= MAX_FORMS:
            break
        action = _attr(m.group(1), "action") or ""
        try:
            u = urllib.parse.urlsplit(urllib.parse.urljoin(url, action or url))
            action = ("" if (u.hostname or host) == host else (u.hostname or "")) + template_path(u.path or "/")
        except ValueError:
            pass
        inputs: list[str] = []
        for i in re.finditer(r"<(?:input|select|textarea|button)\b[^>]*>", m.group(2), re.I):
            n = _attr(i.group(0), "name")
            n = mask_name(n) if n else n
            if n and len(n) <= 80 and n not in inputs:
                inputs.append(n)
        forms.append({"page": host + page_path, "action": _clip(action),
                      "method": (_attr(m.group(1), "method") or "GET").upper()[:10], "inputs": inputs[:40]})
    return {"title": title, "links": links, "forms": forms}
