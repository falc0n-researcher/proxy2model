"""
Passive/active OSINT for a target host — our own collector, standard library only.

`build` reads a capture you already made and never touches the network. This
module is the opposite kind of work: it reaches out to the target and to public
records to describe the host's *external* surface — DNS, TLS certificate, HTTP
security headers, technology hints, email authentication, certificate-transparency
subdomains, registration (RDAP) and a small set of common ports.

Because it sends traffic to the target and to third-party services (a DoH
resolver, a CT-log index, an RDAP server), it is never run by `build`. The CLI
exposes it as a separate `osint` command with an explicit authorization gate.

Every check is best-effort and independently sandboxed: a failure is recorded as
an `error` on that section, never raised, so one dead lookup can't sink the run.
Nothing here is called a vulnerability; observations are facts + light notes.
"""

from __future__ import annotations

import concurrent.futures
import json
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone

from .. import __version__

USER_AGENT = f"proxy2model-osint/{__version__} (+https://falc0n-researcher.github.io/proxy2model)"
DOH_URL = "https://dns.google/resolve"
# Certificate transparency: Cert Spotter (SSLMate) answers in a second or two and pages with a cursor; crt.sh is
# asked only when it fails (crt.sh is often slow or down under load). Both are free and need no key.
CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names"
CERTSPOTTER_PAGES = 5         # 100 certificates a page at most; the unauthenticated limit is a few queries a minute
CT_URL = "https://crt.sh/?q=%25.{domain}&output=json"
RDAP_BOOTSTRAP = "https://rdap.org/domain/{domain}"
ARCHIVE_URL = "https://archive.org/wayback/available?url={url}"

DNS_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA")
COMMON_PORTS = {
    21: "ftp", 22: "ssh", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
    143: "imap", 443: "https", 445: "smb", 587: "smtp-submission", 993: "imaps",
    995: "pop3s", 3000: "http-alt", 3306: "mysql", 3389: "rdp", 5432: "postgres",
    6379: "redis", 8000: "http-alt", 8080: "http-proxy", 8443: "https-alt",
    9200: "elasticsearch", 27017: "mongodb",
}

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS — forces HTTPS",
    "content-security-policy": "CSP — restricts resource origins",
    "x-frame-options": "clickjacking protection",
    "x-content-type-options": "MIME-sniffing protection",
    "referrer-policy": "controls Referer leakage",
    "permissions-policy": "restricts browser features",
    "cross-origin-opener-policy": "cross-origin isolation",
    "cross-origin-resource-policy": "cross-origin resource control",
}

# Response-header / body signatures → a technology name. Intentionally small and
# conservative; a hint is a hint, not a version scanner.
_TECH_HEADER_SIGNS = [
    ("server", re.compile(r"nginx", re.I), "nginx"),
    ("server", re.compile(r"apache", re.I), "Apache"),
    ("server", re.compile(r"cloudflare", re.I), "Cloudflare"),
    ("server", re.compile(r"gunicorn", re.I), "Gunicorn"),
    ("server", re.compile(r"envoy", re.I), "Envoy"),
    ("server", re.compile(r"microsoft-iis", re.I), "IIS"),
    ("server", re.compile(r"\bcowboy\b", re.I), "Cowboy/Erlang"),
    ("x-powered-by", re.compile(r"php", re.I), "PHP"),
    ("x-powered-by", re.compile(r"express", re.I), "Express"),
    ("x-powered-by", re.compile(r"asp\.net", re.I), "ASP.NET"),
    ("x-powered-by", re.compile(r"next\.js", re.I), "Next.js"),
    ("x-aspnet-version", re.compile(r"."), "ASP.NET"),
    ("x-generator", re.compile(r"drupal", re.I), "Drupal"),
    ("x-drupal-cache", re.compile(r"."), "Drupal"),
    ("x-shopify-stage", re.compile(r"."), "Shopify"),
    ("x-vercel-id", re.compile(r"."), "Vercel"),
    ("x-served-by", re.compile(r"cache", re.I), "Fastly/Varnish"),
    ("via", re.compile(r"varnish", re.I), "Varnish"),
    ("set-cookie", re.compile(r"laravel_session", re.I), "Laravel"),
    ("set-cookie", re.compile(r"csrftoken|django", re.I), "Django"),
    ("set-cookie", re.compile(r"JSESSIONID", re.I), "Java/Servlet"),
    ("set-cookie", re.compile(r"connect\.sid", re.I), "Express"),
    ("set-cookie", re.compile(r"_shopify", re.I), "Shopify"),
]
_TECH_BODY_SIGNS = [
    (re.compile(r"/_next/static/", re.I), "Next.js"),
    (re.compile(r"window\.__NUXT__", re.I), "Nuxt.js"),
    (re.compile(r"ng-version=", re.I), "Angular"),
    (re.compile(r"data-reactroot|__REACT_DEVTOOLS", re.I), "React"),
    (re.compile(r"wp-content/|wp-includes/", re.I), "WordPress"),
    (re.compile(r"/sites/default/files|Drupal.settings", re.I), "Drupal"),
    (re.compile(r"cdn\.shopify\.com", re.I), "Shopify"),
    (re.compile(r"static\.parastorage\.com|X-Wix", re.I), "Wix"),
    (re.compile(r"gstatic\.com/recaptcha|grecaptcha", re.I), "reCAPTCHA"),
    (re.compile(r"vue(?:\.runtime)?(?:\.min)?\.js|data-v-[0-9a-f]{8}", re.I), "Vue.js"),
]


@dataclass
class OsintResult:
    host: str
    domain: str
    generated_at: str
    dns: dict = field(default_factory=dict)
    tls: dict = field(default_factory=dict)
    http: dict = field(default_factory=dict)
    technology: list = field(default_factory=list)
    email_security: dict = field(default_factory=dict)
    subdomains: dict = field(default_factory=dict)
    registration: dict = field(default_factory=dict)
    files: dict = field(default_factory=dict)
    archive: dict = field(default_factory=dict)
    ports: dict = field(default_factory=dict)
    ip_geo: dict = field(default_factory=dict)
    notes: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _get_json(url: str, timeout: float):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


# ------------------------------------------------------------------ DNS ------

def _doh(name: str, rtype: str, timeout: float) -> list[str]:
    data = _get_json(f"{DOH_URL}?name={urllib.parse.quote(name)}&type={rtype}", timeout)
    out = []
    for ans in data.get("Answer", []) or []:
        val = ans.get("data", "").strip()
        if val:
            out.append(val.strip('"') if rtype == "TXT" else val.rstrip("."))
    return out


def collect_dns(domain: str, host: str, timeout: float) -> dict:
    """Each record type is looked up independently, so one failed lookup
    cannot sink the rest."""
    records: dict = {}
    errors = []
    for rtype in DNS_TYPES:
        name = host if rtype in ("A", "AAAA", "CNAME") else domain
        try:
            vals = _doh(name, rtype, timeout)
            if vals:
                records[rtype] = vals
        except Exception as e:
            errors.append(f"{rtype}: {type(e).__name__}")
    if host != domain:
        for rtype in ("A", "AAAA", "CNAME"):
            try:
                vals = _doh(domain, rtype, timeout)
                if vals:
                    records.setdefault("apex_" + rtype, vals)
            except Exception as e:
                errors.append(f"apex_{rtype}: {type(e).__name__}")
    if errors:
        records["error"] = "; ".join(errors[:4])
        records["failed"] = [x.split(":")[0] for x in errors]      # which lookups have no answer, not an empty one
    return records


# ------------------------------------------------------------------ TLS ------

def _rdn(seq) -> dict:
    out = {}
    for rdn in seq or ():
        for k, v in rdn:
            out[k] = v
    return out


def collect_tls(host: str, port: int, timeout: float) -> dict:
    info: dict = {}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
                info["tls_version"] = ss.version()
                cipher = ss.cipher()
                if cipher:
                    info["cipher"] = cipher[0]
        subject = _rdn(cert.get("subject"))
        issuer = _rdn(cert.get("issuer"))
        info["subject_cn"] = subject.get("commonName")
        info["issuer"] = issuer.get("organizationName") or issuer.get("commonName")
        info["not_before"] = cert.get("notBefore")
        info["not_after"] = cert.get("notAfter")
        sans = [v for t, v in cert.get("subjectAltName", ()) if t == "DNS"]
        info["san"] = sorted(set(sans))[:60]
        try:
            exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (exp - datetime.now(timezone.utc)).days
            info["days_until_expiry"] = days
            if days < 0:
                info["note"] = "certificate is expired"
            elif days < 14:
                info["note"] = f"certificate expires in {days} days"
        except Exception:
            pass
    except ssl.SSLCertVerificationError as e:
        info["error"] = f"certificate verification failed: {e.verify_message or e}"
        # still record what the handshake itself can tell us
        try:
            ctx2 = ssl.create_default_context()
            ctx2.check_hostname = False
            ctx2.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx2.wrap_socket(sock, server_hostname=host) as ss:
                    info["tls_version"] = ss.version()
                    cipher = ss.cipher()
                    if cipher:
                        info["cipher"] = cipher[0]
        except Exception:
            pass
    except Exception as e:
        info["error"] = f"{type(e).__name__}: {e}"
    return info


# ------------------------------------------------------------------ HTTP -----

def _fetch(url: str, timeout: float):
    """Fetch a URL. A 4xx/5xx still returns its status, headers and body —
    a 403 front page carries security headers worth reading. The header object
    is the raw message, so duplicate Set-Cookie headers survive (get_all)."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
    try:
        r = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        r = e
    with r:
        body = r.read(300_000)
        return r.status, r.headers, body.decode("utf-8", "replace"), r.geturl()


def collect_http(host: str, timeout: float) -> tuple[dict, str]:
    out: dict = {}
    body = ""
    try:
        status, headers, body, final = _fetch(f"https://{host}/", timeout)
        low = {k.lower(): v for k, v in headers.items()}
        out["status"] = status
        out["final_url"] = final
        present, missing = {}, []
        for h, why in SECURITY_HEADERS.items():
            if h in low:
                present[h] = low[h][:200]
            else:
                missing.append(h)
        out["security_headers_present"] = present
        out["security_headers_missing"] = missing
        interesting = ("server", "x-powered-by", "via", "x-cache", "cf-ray",
                       "x-frame-options", "content-type")
        out["headers"] = {k: low[k][:200] for k in interesting if k in low}
        cookies = headers.get_all("set-cookie") if hasattr(headers, "get_all") else []
        flags = []
        for c in cookies or []:
            name = c.split("=", 1)[0].strip()
            lc = c.lower()
            flags.append({"name": name[:80], "secure": "secure" in lc,
                          "httponly": "httponly" in lc,
                          "samesite": bool(re.search(r"samesite", lc))})
        if flags:
            out["cookies"] = flags
        out["_low_headers"] = low       # consumed by tech + email checks, stripped later
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
    return out, body


def fingerprint_tech(low_headers: dict, body: str) -> list[dict]:
    found: dict[str, str] = {}
    for hname, rx, tech in _TECH_HEADER_SIGNS:
        val = low_headers.get(hname)
        if val and rx.search(val):
            found.setdefault(tech, f"header:{hname}")
    for rx, tech in _TECH_BODY_SIGNS:
        if body and rx.search(body):
            found.setdefault(tech, "body")
    gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', body or "", re.I)
    if gen:
        found.setdefault(gen.group(1).strip()[:60], "meta:generator")
    return [{"name": k, "evidence": v} for k, v in sorted(found.items())]


# ------------------------------------------------------- email security -----

def collect_email_security(domain: str, dns_txt: list[str], timeout: float, txt_failed: bool = False) -> dict:
    """A record not found is said only when the lookup answered; a lookup that failed leaves it unknown."""
    out: dict = {}
    try:
        spf = next((t for t in dns_txt if t.lower().startswith("v=spf1")), None)
        out["spf"] = spf
        if txt_failed:
            out["spf_note"] = "unknown: the TXT lookup failed"
        elif spf and re.search(r"[~-]all", spf):
            out["spf_note"] = "restrictive all qualifier present"
        elif spf:
            out["spf_note"] = "no restrictive all qualifier (+all/?all is weak)"
        else:
            out["spf_note"] = "no SPF record found"
        dmarc = _doh(f"_dmarc.{domain}", "TXT", timeout)
        rec = next((t for t in dmarc if t.lower().startswith("v=dmarc1")), None)
        out["dmarc"] = rec
        if rec:
            m = re.search(r"\bp\s*=\s*(none|quarantine|reject)", rec, re.I)
            out["dmarc_policy"] = m.group(1).lower() if m else "unset"
            if out["dmarc_policy"] == "none":
                out["dmarc_note"] = "policy p=none only monitors, does not block spoofing"
        else:
            out["dmarc_note"] = "no DMARC record found"
        for sel in ("default", "google", "selector1", "k1", "dkim"):
            got = _doh(f"{sel}._domainkey.{domain}", "TXT", timeout)
            if any("dkim1" in t.lower() or "p=" in t.lower() for t in got):
                out["dkim_selector_found"] = sel
                break
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
    return out


# ---------------------------------------------------------- subdomains ------

def _ct_names(domain: str, names) -> set[str]:
    """Names on the domain itself or under it, never `evilexample.com`; wildcards fold into their parent."""
    out = set()
    for n in names:
        n = str(n).strip().lower().lstrip("*.")
        if (n == domain or n.endswith("." + domain)) and re.match(r"^[a-z0-9._-]+$", n):
            out.add(n)
    return out


def _certspotter(domain: str, timeout: float) -> tuple[set[str], bool]:
    """(names, more): every DNS name on the certificates Cert Spotter holds for the domain, a few pages deep."""
    names: set[str] = set()
    after = None
    for _ in range(CERTSPOTTER_PAGES):
        url = CERTSPOTTER_URL.format(domain=urllib.parse.quote(domain)) + (f"&after={after}" if after else "")
        rows = _get_json(url, timeout)
        if not isinstance(rows, list):
            raise ValueError("unexpected answer")
        for row in rows:
            names |= _ct_names(domain, row.get("dns_names") or [])
        if not rows or not rows[-1].get("id"):
            return names, False
        after = rows[-1]["id"]
    return names, True


def _crtsh(domain: str, timeout: float) -> set[str]:
    data = _get_json(CT_URL.format(domain=domain), max(timeout, 15.0))
    return _ct_names(domain, (n for row in data or [] for n in str(row.get("name_value", "")).splitlines()))


def _why(e: Exception) -> str:
    if isinstance(e, urllib.error.HTTPError):
        return f"HTTP {e.code}"
    return type(e).__name__ if not str(e) else f"{type(e).__name__}: {e}"[:120]


def collect_subdomains(domain: str, timeout: float, cap: int = 200) -> dict:
    """Subdomains named in certificate transparency logs: Cert Spotter first, crt.sh only if it fails."""
    out: dict = {}
    errors = []
    for name, ask in (("Cert Spotter", lambda: _certspotter(domain, max(timeout, 10.0))),
                      ("crt.sh", lambda: (_crtsh(domain, timeout), False))):
        try:
            names, more = ask()
        except Exception as e:
            errors.append(f"{name}: {_why(e)}")
            continue
        ordered = sorted(names)
        out["count"] = len(ordered)
        out["source"] = f"certificate transparency logs ({name})"
        out["names"] = ordered[:cap]
        if len(ordered) > cap:
            out["capped"] = cap
        if more:
            out["partial"] = f"the first {CERTSPOTTER_PAGES} pages of certificates only"
        if errors:
            out["fallback"] = "; ".join(errors)
        return out
    out["error"] = "; ".join(errors)
    return out


# --------------------------------------------------------- registration -----

def collect_registration(domain: str, timeout: float) -> dict:
    out: dict = {}
    try:
        data = _get_json(RDAP_BOOTSTRAP.format(domain=domain), timeout)
        events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", []) or []}
        out["registration"] = events.get("registration")
        out["expiration"] = events.get("expiration")
        out["last_changed"] = events.get("last changed")
        out["status"] = data.get("status", [])[:8]
        registrar = None
        for ent in data.get("entities", []) or []:
            if "registrar" in (ent.get("roles") or []):
                for item in ent.get("vcardArray", [[], []])[1]:
                    if item and item[0] == "fn":
                        registrar = item[3]
        out["registrar"] = registrar
        ns = sorted({n.get("ldhName", "").lower().rstrip(".") for n in data.get("nameservers", []) or []})
        out["nameservers"] = [n for n in ns if n][:12]
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
    return out


# ------------------------------------------------------------- files --------

def collect_files(host: str, timeout: float) -> dict:
    out: dict = {}
    for path, key in (("/robots.txt", "robots"), ("/.well-known/security.txt", "security_txt"),
                      ("/sitemap.xml", "sitemap"), ("/.well-known/change-password", "change_password")):
        try:
            status, _h, body, _u = _fetch(f"https://{host}{path}", timeout)
            if status == 200 and body.strip() and "<html" not in body[:200].lower():
                if key == "robots":
                    disallow = re.findall(r"(?im)^\s*Disallow:\s*(\S+)", body)
                    sitemaps = re.findall(r"(?im)^\s*Sitemap:\s*(\S+)", body)
                    out["robots"] = {"present": True, "disallow": disallow[:40],
                                     "sitemaps": sitemaps[:10]}
                elif key == "security_txt":
                    out["security_txt"] = {"present": True,
                                           "fields": re.findall(r"(?im)^([A-Za-z-]+):", body)[:12]}
                else:
                    out[key] = {"present": True, "bytes": len(body)}
        except Exception:
            continue
    return out


# ------------------------------------------------------------ archive -------

def collect_archive(host: str, timeout: float) -> dict:
    try:
        data = _get_json(ARCHIVE_URL.format(url=urllib.parse.quote(f"http://{host}/")), timeout)
        snap = data.get("archived_snapshots", {}).get("closest")
        if snap:
            return {"archived": True, "last_snapshot": snap.get("timestamp"), "url": snap.get("url")}
        return {"archived": False}
    except Exception as e:
        return {"error": f"{type(e).__name__}: {e}"}


# -------------------------------------------------------------- ports -------

def _probe(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def collect_ports(host: str, timeout: float, ports=None) -> dict:
    ports = ports or COMMON_PORTS
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        futs = {ex.submit(_probe, host, p, timeout): p for p in ports}
        for fut in concurrent.futures.as_completed(futs):
            if fut.result():
                p = futs[fut]
                open_ports.append({"port": p, "service": ports.get(p, "?")})
    open_ports.sort(key=lambda d: d["port"])
    return {"scanned": len(ports), "open": open_ports,
            "note": "TCP connect only; a closed probe is not proof a service is absent"}


def _resolve_ip(host: str, dns: dict) -> str | None:
    a = dns.get("A") or []
    if a:
        return a[0]
    try:
        return socket.gethostbyname(host)
    except Exception:
        return None


def collect_ip_geo(ip: str, timeout: float) -> dict:
    if not ip:
        return {}
    try:
        data = _get_json(f"https://rdap.org/ip/{ip}", timeout)
        return {"ip": ip, "network": data.get("name"),
                "handle": data.get("handle"), "country": data.get("country"),
                "type": data.get("type")}
    except Exception as e:
        return {"ip": ip, "error": f"{type(e).__name__}: {e}"}


# ------------------------------------------------------------- orchestrate ---

def run(host: str, *, timeout: float = 6.0, want_ports: bool = False,
        want_subdomains: bool = True, port_timeout: float = 1.5) -> OsintResult:
    """Collect the OSINT surface for one host. Each section is independent."""
    from ..core.domains import registrable_domain

    host = host.strip().lower().split("/")[0].split(":")[0]
    domain = registrable_domain(host)
    res = OsintResult(host=host, domain=domain, generated_at=_now())

    res.dns = collect_dns(domain, host, timeout)
    ip = _resolve_ip(host, res.dns)

    res.tls = collect_tls(host, 443, timeout)
    res.http, body = collect_http(host, timeout)
    low = res.http.pop("_low_headers", {})
    res.technology = fingerprint_tech(low, body)
    res.email_security = collect_email_security(domain, res.dns.get("TXT", []), timeout,
                                                txt_failed="TXT" in res.dns.get("failed", []))
    if want_subdomains:
        res.subdomains = collect_subdomains(domain, timeout)
    res.registration = collect_registration(domain, timeout)
    res.files = collect_files(host, timeout)
    res.archive = collect_archive(host, timeout)
    if ip:
        res.ip_geo = collect_ip_geo(ip, timeout)
    if want_ports:
        res.ports = collect_ports(host, port_timeout)

    status = res.http.get("status")
    if isinstance(status, int) and status >= 400:
        res.notes.append(f"front page answered {status}: header and cookie observations "
                         "describe that error page, not the application")
    elif res.http.get("security_headers_missing"):
        k = len(res.http['security_headers_missing'])
        res.notes.append(f"{k} common security header{'' if k == 1 else 's'} not sent on the front page")
    if res.tls.get("note"):
        res.notes.append("TLS: " + res.tls["note"])
    if res.email_security.get("dmarc_note"):
        res.notes.append("Email: " + res.email_security["dmarc_note"])
    return res


def _day(v) -> str:
    """Any date the sources give (ISO 8601, `Jan  5 23:59:59 2027 GMT`, a Wayback `20261206195554`) as YYYY-MM-DD;
    anything else unchanged."""
    import datetime as _dt
    v = ("" if v is None else str(v)).strip()
    if re.fullmatch(r"\d{8}(\d{6})?", v):
        return f"{v[:4]}-{v[4:6]}-{v[6:8]}"
    if re.match(r"\d{4}-\d{2}-\d{2}", v):
        return v[:10]
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            return _dt.datetime.strptime(v, fmt).strftime("%Y-%m-%d")
        except ValueError:
            pass
    return v or "—"


def _cut(v: str, n: int = 96) -> str:
    v = str(v)
    return v if len(v) <= n else v[: n - 1] + "…"


def render_text(r: OsintResult) -> str:
    """A compact, human-readable summary in the CLI's shared style (UPPERCASE sections, aligned labels, tables).
    No value is invented; gaps say so."""
    from ..core.table import table, plural
    when = (r.generated_at or "?").replace("T", " ").replace("Z", " UTC")
    L: list[str] = [f"{r.host} · OSINT · domain {r.domain} · collected {when}"]

    def section(title):
        L.extend(["", title])

    def line(k, v):
        L.append(f"  {k:<14} {'—' if v in (None, '') else v}")

    def items(k, vals, width=84):                       # a list, wrapped under its label instead of cut off
        row, first = "", True
        for v in vals:
            if row and len(row) + len(v) + 2 > width:
                line(k if first else "", row + ",")
                row, first = "", False
            row = f"{row}, {v}" if row else v
        if row:
            line(k if first else "", row)

    section("DNS")
    if r.dns.get("error"):
        line("error", r.dns["error"])
    for t in DNS_TYPES:
        vals = r.dns.get(t) or []
        if not vals:
            continue
        if t == "TXT":                                   # long verification strings: one record per line
            for i, v in enumerate(vals[:8]):
                line(t if i == 0 else "", _cut(v))
            if len(vals) > 8:
                line("", f"… {len(vals) - 8} more")
        else:
            items(t, vals[:8] + ([f"… {len(vals) - 8} more"] if len(vals) > 8 else []))

    section("TLS")
    if r.tls.get("error"):
        line("error", r.tls["error"])
    else:
        days = r.tls.get("days_until_expiry")
        line("version", r.tls.get("tls_version"))
        line("issuer", r.tls.get("issuer"))
        line("expires", _day(r.tls.get("not_after")) + (f"  (in {plural(days, 'day')})" if isinstance(days, int) and
                                                         days >= 0 else "  (expired)" if isinstance(days, int) else ""))
        line("names", plural(len(r.tls.get("san", [])), "name") + " on the certificate")

    section("HTTP")
    if r.http.get("error"):
        line("error", r.http["error"])
    else:
        present = r.http.get("security_headers_present", {}) or {}
        missing = r.http.get("security_headers_missing", []) or []
        line("status", r.http.get("status"))
        line("server", r.http.get("headers", {}).get("server"))
        line("sec headers", f"{len(present)} present · {len(missing)} missing")
        items("present", list(present))
        items("missing", list(missing))

    if r.technology:
        section("TECHNOLOGY")
        line("detected", ", ".join(t["name"] for t in r.technology))

    section("EMAIL SECURITY")
    line("SPF", r.email_security.get("spf_note"))
    line("DMARC", r.email_security.get("dmarc_policy") or r.email_security.get("dmarc_note")
         or ("unknown: the lookup failed" if r.email_security.get("error") else None))
    if r.email_security.get("dkim_selector_found"):
        line("DKIM", f"selector '{r.email_security['dkim_selector_found']}' found")
    if r.email_security.get("error"):
        line("error", r.email_security["error"])

    sd = r.subdomains or {}
    if sd.get("count") is not None:
        src = re.search(r"\((.+)\)", sd.get("source") or "")
        section(f"SUBDOMAINS · {sd['count']}" + (f" · from {src.group(1)}" if src else ""))
        if sd.get("partial"):
            L.append(f"  note: {sd['partial']}")
        names = sd.get("names", [])[:30]
        if names:
            w = max(len(n) for n in names) + 2
            per = max(1, min(3, 100 // w))
            for i in range(0, len(names), per):
                L.append("  " + "".join(f"{n:<{w}}" for n in names[i:i + per]).rstrip())
        more = sd["count"] - len(names)
        if more > 0:
            L.append(f"  … {more} more (osint.json)")
    elif sd.get("error"):
        section("SUBDOMAINS")
        line("error", sd["error"])

    if r.registration and not r.registration.get("error"):
        section("REGISTRATION")
        line("registrar", r.registration.get("registrar"))
        line("created", _day(r.registration.get("registration")))
        line("expires", _day(r.registration.get("expiration")))

    if r.ip_geo and not r.ip_geo.get("error"):
        section("HOSTING")
        line("IP", r.ip_geo.get("ip"))
        line("network", r.ip_geo.get("network"))
        if r.ip_geo.get("country"):
            line("country", r.ip_geo.get("country"))

    if r.files:
        section("WELL-KNOWN FILES")
        if r.files.get("robots"):
            line("robots.txt", plural(len(r.files["robots"].get("disallow", [])), "Disallow rule"))
        if r.files.get("security_txt"):
            line("security.txt", "present")
        if r.files.get("sitemap"):
            line("sitemap.xml", "present")

    if r.archive.get("archived"):
        section("ARCHIVE")
        line("wayback", f"last snapshot {_day(r.archive.get('last_snapshot'))}")

    if r.ports.get("open"):
        section(f"OPEN PORTS · {len(r.ports['open'])} (TCP connect)")
        L += table(("port", "service"), ((p["port"], p["service"]) for p in r.ports["open"]), right=(0,))

    if r.notes:
        section("NOTES")
        L += [f"  • {n}" for n in r.notes]
    L += ["", "Observations only — nothing here is a vulnerability. Authorized targets only."]
    return "\n".join(L)
