"""What `crawl` prints: the plan before it starts, one live line while it runs, and what happened after."""

from __future__ import annotations

import base64
import re
import urllib.parse
from collections import Counter

from . import ui


def _sub(label: str, text: str) -> str:
    """A labelled line under a stage: `ended     time limit (10 min)`"""
    return ui.style(label.ljust(8), "dim") + "  " + text


def _short(url: str, origin: str) -> str:
    """The part of a URL worth showing on one line: the path (and route) on the start origin, else the URL."""
    if url.startswith(origin):
        rest = url[len(origin):] or "/"
        return rest if rest.startswith(("/", "#", "?")) else "/" + rest
    return url


def header(args, cfg, crawler, browser_mode: bool) -> str:
    """`proxy2model · crawl · NAME` and what this run will do, before it sends anything."""
    if browser_mode:
        writes = ("read-only: GET only" if cfg.read_only else
                  "fills fields, sends no forms" if cfg.no_forms else "the app's own writes allowed")
        mode = "real browser · " + ("loads pages only" if cfg.no_interact else "clicks and safe form fills") \
            + " · " + writes
    else:
        mode = "no JavaScript (static) · " + ("GET and safe form posts" if cfg.submit_forms else "GET only")
    limits = [f"{ui.num(cfg.max_requests)} requests" if cfg.max_requests else "no request limit",
              ui.duration(cfg.max_seconds) if cfg.max_seconds and cfg.max_seconds % 60 else
              (f"{int(cfg.max_seconds // 60)} min" if cfg.max_seconds else "no time limit"),
              f"depth {cfg.max_depth}"]
    rows = [ui.row("target", ui.style(args.url, "bold", stream=None)),
            ui.row("scope", ", ".join(s.rsplit(":", 1)[0] if s.endswith((":443", ":80")) else s
                                      for s in crawler.scope)),
            ui.row("mode", mode),
            ui.row("limits", " · ".join(limits))]
    if cfg.auth_login:
        rows.append(ui.row("sign in", f"POST {cfg.auth_login}" + (f" · token from {cfg.auth_token}"
                                                                    if cfg.auth_token else "")))
    elif cfg.cookies or cfg.headers:
        rows.append(ui.row("sign in", " · ".join(x for x in (
            ui.plural(len(cfg.cookies), "cookie") if cfg.cookies else "",
            ui.plural(len(cfg.headers), "header") if cfg.headers else "") if x) + " given"))
    if cfg.journeys:
        rows.append(ui.row("journeys", ", ".join(j.name for j in cfg.journeys)
                           + ("  (no autonomous crawl)" if cfg.journey_only else "")))
    also = [x for x, on in (("osint", getattr(args, "osint", False)), ("archive", getattr(args, "archive", False)))
            if on]
    rows.append(ui.row("role", (args.role or "none") + ("     " + ui.style("also", "dim") + "  " + " · ".join(also)
                                                        if also else "")))
    return "\n".join(["", ui.title("crawl", args.webapp), "", *rows, ""])


def live(crawler, cfg, browser_mode: bool):
    """The live line: elapsed time, a bar against the nearer limit, counts, the page being worked on."""
    origin = f"{crawler.start.scheme}://{crawler.start.netloc}"

    def render(elapsed: float) -> str:
        st = crawler.stats
        frac = max(elapsed / cfg.max_seconds if cfg.max_seconds else 0,
                   st["requests"] / cfg.max_requests if cfg.max_requests else 0)
        bar = "━" * int(min(frac, 1) * 20) + "─" * (20 - int(min(frac, 1) * 20))
        if browser_mode:
            counts = [ui.plural(st["requests"], "req", "req"), ui.plural(st.get("states", 0), "page")]
            if st.get("clicks"):
                counts.append(ui.plural(st["clicks"], "click"))
            if st.get("forms_submitted"):
                counts.append(ui.plural(st["forms_submitted"], "form") + " sent")
        else:
            counts = [ui.plural(st["requests"], "req", "req"), ui.plural(st["pages"], "page"),
                      ui.plural(st["forms_found"], "form")]
        if st["errors"]:
            counts.append(ui.plural(st["errors"], "failed", "failed"))
        return (f"crawling  {ui.duration(elapsed):>5}  {bar}  " + " · ".join(counts)
                + "   " + _short(getattr(crawler, "current", "") or "", origin))
    return render


def _failures(failures: list) -> str:
    """`2× timeout /viewer/, 1× ERR_CERT_AUTHORITY_INVALID /dicom/`"""
    by = Counter(why for why, _ in failures)
    first = {}
    for why, url in failures:
        first.setdefault(why, url)
    return ", ".join(f"{n}× {why} {urllib.parse.urlsplit(first[why]).path or '/'}"
                     for why, n in by.most_common(3))


def result(crawler, res, cfg, browser_mode: bool, stopped: str | None) -> tuple[str, list[str], list[str]]:
    """(mark, lines for the crawl stage, notes): what the crawl did and what that means."""
    st = res.stats
    if browser_mode:
        main = [ui.plural(st["requests"], "request"), ui.plural(st.get("states", 0), "page state")]
        if st.get("clicks"):
            main.append(ui.plural(st["clicks"], "click"))
        sent = st.get("forms_submitted", 0)
        if sent:
            main.append(f"{ui.plural(sent, 'form')} submitted")
    else:
        main = [ui.plural(st["requests"], "request"), ui.plural(st["pages"], "page"),
                ui.plural(st["forms_found"], "form") + " found"]
    lines = [" · ".join(main)]
    left = getattr(crawler, "left", 0)
    ended = stopped or {"time": f"time limit ({ui.duration(cfg.max_seconds)})",
                        "requests": f"request limit ({ui.num(cfg.max_requests)})",
                        "done": "nothing left to visit"}[getattr(crawler, "ended", "done")]
    lines.append(_sub("ended", ended + (f" · {ui.plural(left, 'page')} still queued" if left and not stopped else "")))
    if st["errors"]:
        fails = getattr(crawler, "failures", [])
        lines.append(_sub("failed", _failures(fails) if fails else ui.plural(st["errors"], "request")))
    blocked = [(st.get("blocked_scope", 0) + (0 if browser_mode else st["skipped_out_of_scope"]), "out of scope"),
               (st.get("blocked_unsafe", 0) + st["skipped_unsafe"], "unsafe-looking"),
               (st.get("blocked_method", 0), "non-GET (read-only)"),
               (st.get("tabs_closed", 0), "new tabs")]
    blocked = [f"{ui.num(n)} {what}" for n, what in blocked if n]
    if blocked:
        lines.append(_sub("blocked", " · ".join(blocked) + ui.style("  (before sending)", "dim")))
    if cfg.journeys:
        ok = st["journey_steps"] - st["journey_failed"]
        lines.append(_sub("journeys", f"{ok} of {ui.plural(st['journey_steps'], 'step')} ran cleanly"))
    if ui.LEVEL == 2:
        skipped = [(st.get("clicks_skipped_dull", 0), "look-alike clicks"), (st["skipped_duplicate"], "duplicates"),
                   (st["skipped_cap"], "over a cap"), (st.get("blocked_asset_cap", 0), "assets over the cap"),
                   (st.get("dialogs_dismissed", 0), "dialogs dismissed"),
                   (st["js_refs_not_requested"], "non-GET code references not sent"),
                   (st["assets"], "assets loaded"), (st["js_probes"], "API calls")]
        lines.append(_sub("detail", " · ".join(f"{ui.num(n)} {w}" for n, w in skipped if n)))

    notes: list[str] = []
    signed_in = bool(cfg.auth_login or cfg.cookies or cfg.headers or cfg.local_storage or cfg.journeys)
    reached = st.get("states", 0) if browser_mode else st["pages"]
    refused = _refused(res, cfg)
    if refused:
        code, title, edge = refused
        lines.append(_sub("start", f"{code}" + (f" {title}" if title else "")
                          + (f" from {edge}" if edge else "")))
        notes.append(f"the start page answered {code}" + (f" ({title})" if title else "")
                     + (f" from {edge}'s edge, before the app saw the request" if edge else "")
                     + ": the site refused this client, so nothing behind it could be reached. Bot protection "
                       "often blocks automated browsers or some networks; ask for this address to be allowed, "
                       "or record yourself in a browser you drive with browse")
    elif st["requests"] and reached <= 1 and not cfg.journey_only:
        notes.append("only 1 page " + ("state " if browser_mode else "") + "was reached: "
                     + ("check the sign-in worked, or script the way in with --journey" if signed_in else
                        "this looks like a login wall. Sign in with --auth-login or --cookie, "
                        "or record yourself with browse")
                     + ("" if browser_mode else "; a JavaScript app needs Chrome (--browser on)"))
    limit_hit = left and not stopped and getattr(crawler, "ended", "done") != "done"
    flag = "--max-seconds" if getattr(crawler, "ended", "") == "time" else "--max-requests"
    if limit_hit and browser_mode and not st.get("clicks") and not cfg.no_interact:
        notes.append(f"the {'time' if flag == '--max-seconds' else 'request'} limit came while pages were still "
                     f"loading ({ui.plural(left, 'page')} queued), so nothing was clicked or submitted yet: "
                     f"the crawl reaches every page before it clicks. Raise {flag}")
    elif limit_hit:
        notes.append(f"stopped at the {'time' if flag == '--max-seconds' else 'request'} limit with "
                     f"{ui.plural(left, 'page')} still queued: raise {flag} for more")
    if browser_mode and st.get("forms_found", 0) and not st.get("forms_submitted", 0) and st.get("clicks") \
            and not (cfg.no_forms or cfg.read_only or cfg.no_interact):
        notes.append(f"{ui.plural(st['forms_found'], 'form')} found, none sent: they may want values the crawler "
                     "cannot guess; script them with --journey")
    if st["errors"] and st["errors"] >= max(3, st["requests"] // 3):
        notes.append("many requests failed: is the target up, and reachable from here?"
                     + (" --insecure accepts a certificate this machine does not trust"
                        if any("cert" in w.lower() for w, _ in getattr(crawler, "failures", [])) else ""))
    mark = "warn" if stopped or notes or st["errors"] else "ok"
    return mark, lines, notes


_EDGES = (("akamaighost", "Akamai"), ("cloudflare", "Cloudflare"), ("incapsula", "Imperva"),
          ("x-iinfo", "Imperva"), ("awselb", "AWS"), ("cloudfront", "AWS CloudFront"), ("sucuri", "Sucuri"),
          ("big-ip", "F5"), ("bigip", "F5"), ("fastly", "Fastly"), ("azure", "Azure Front Door"))


def _refused(res, cfg) -> tuple[int, str, str] | None:
    """(status, page title, edge) when the start page answered 401/403/429 or 5xx and nothing answered 2xx/3xx;
    None otherwise (a site that refuses one page but serves others is not refusing the client)."""
    items = getattr(res, "items", None) or []
    if not items or not getattr(cfg, "start", None):
        return None
    start = urllib.parse.urlsplit(cfg.start)
    want = ((start.hostname or "").lower(), start.path or "/")
    for item in items:
        try:
            if 0 < int(item.findtext("status") or 0) < 400:
                return None
        except ValueError:
            continue
    for item in items:
        try:
            path = (item.findtext("path") or "/").split("?")[0] or "/"
            if ((item.findtext("host") or "").lower(), path) != want:
                continue
            code = int(item.findtext("status") or 0)
        except (ValueError, AttributeError):
            continue
        if not (code in (401, 403, 429) or code >= 500):
            return None
        raw = item.findtext("response") or ""
        try:
            raw = base64.b64decode(raw).decode("latin-1") if (item.find("response").get("base64") == "true") else raw
        except (ValueError, AttributeError):
            raw = ""
        head, _, body = raw.partition("\r\n\r\n")
        title = re.search(r"<title[^>]*>\s*([^<]{1,60}?)\s*</title>", body, re.I)
        low = head.lower()
        edge = next((name for sign, name in _EDGES if sign in low), "")
        return code, (ui.visible(title.group(1)) if title else ""), edge
    return None
