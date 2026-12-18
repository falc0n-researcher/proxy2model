"""Commands that read a built model: query, q, graph, gaps, changes, openapi and the rest."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import sys

from ..atomic import atomic_write
from ..ingest.parse import parse_items
from ..core.model import build, from_dict, cross_role
from ..core.context import SOURCE, query as run_query
from ..report.animate import render_terminal, write_svg
from ..core.graph import (
    ReasonGraph, reason_graph, to_graphml, to_cypher, to_graph_json,
)
from ..core.methodology import (
    investigation_plan, methodology_package, rank_gaps,
    METHODOLOGY_PROMPT, FALSIFY_PROMPT,
)
from ..core.changes import diff_models
from ..export.openapi import to_openapi
from ..db import store, bql
from . import ui
from ..core.table import plural as _plural
from .common import (
    _init_key, _db_path, _model_path, _reload,
)


def cmd_q(args) -> int:
    path = _db_path(args)
    if path is None:
        return 2
    try:
        conn = bql.connect(path)
    except (ValueError, sqlite3.Error) as e:
        ui.fail(f"could not open {path}: {e}")
        return 2

    def run_one(text: str) -> int:
        try:
            res = bql.run_query(conn, text, limit=args.limit)
        except (bql.BQLError, sqlite3.Error) as e:
            ui.fail(f"error: {e}")
            return 2
        if args.format == "json":
            print(bql.render_json(res))
            return 0
        text_out = bql.render_text(res)
        if not res.rows and res.kind != "text":
            text_out += "\n" + "\n".join(bql.explain_empty(conn, text))
        print(ui.paint(text_out))
        return 0

    try:
        if args.query:
            return run_one(" ".join(args.query))
        print(f"proxy2model q · {args.webapp} · graph.db — `help` for the language, Ctrl-D to exit")
        while True:
            try:
                line = input("bql> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                return 0
            if line in ("exit", "quit"):
                return 0
            if line:
                run_one(line)
    finally:
        conn.close()


def cmd_query(args) -> int:
    path = _model_path(args)
    if path is None:
        return 2
    m = _reload(path)
    if m is None:
        return 2
    print(ui.paint(run_query(m, args.question)))
    return 0


def cmd_crossrole(args) -> int:
    path = _model_path(args)
    if path is None:
        return 2
    m = _reload(path)
    if m is None:
        return 2
    if args.low == args.high:
        ui.fail(f"--low and --high are both {args.low!r}; compare two different roles "
              f"(model has: {', '.join(sorted(m.roles)) or 'none'})")
        return 2
    missing = [r for r in (args.low, args.high) if r not in m.roles]
    if missing:
        ui.fail(f"role(s) not in this model: {', '.join(missing)} "
              f"(model has: {', '.join(sorted(m.roles)) or 'none'}).\n"
              f"Build each capture with --role <name> into the same --out/--webapp.")
        return 2
    result = cross_role(m, args.low, args.high)
    if args.json:
        print(json.dumps(result, indent=2))
        return 0

    with ui.painted():
        lo, hi, h = args.low, args.high, result["headline"]
        print(f"cross-role · {lo} vs {hi}: {h['low_reached_privileged']} privileged-looking answered 2xx · "
              f"{h['object_reads']} object reads to test · {h['low_writes']} write requests answered 2xx · "
              f"{h['high_only']} untested · {h['enforced']} enforced"
              + (f" · {h['low_mixed_errors']} mixed errors" if h['low_mixed_errors'] else "")
              + (f" · {h['low_no_success']} without a 2xx or a denial" if h['low_no_success'] else ""))
        pages = result["pages"]
        ph = pages["headline"]
        print(f"pages: {ph['low_reached_privileged']} privileged-looking answered 2xx · "
              f"{ph['object_reads']} object reads to test · {ph['high_only']} untested · {ph['enforced']} enforced"
              + (f" · {ph['low_mixed_errors']} mixed errors" if ph['low_mixed_errors'] else "")
              + (f" · {ph['low_no_success']} without a 2xx or a denial" if ph['low_no_success'] else "") + "\n")

        def show(title, items, limit=None):
            if not items:
                return
            from ..core.table import table
            print(f"{title} · {len(items)}  [{items[0]['family']}]")
            groups: dict = {}
            for it in items[:limit]:
                groups.setdefault((it["unknown"], it["next"]), []).append(it)
            for k, ((unknown, nxt), rows) in enumerate(groups.items()):
                if k:
                    print()
                print(f"  unknown: {unknown}")
                print(f"  next: {nxt}")
                for line in table(("method", "path", "status", "evidence"), (
                        (*(it["endpoint"].split(" ", 1) if " " in it["endpoint"] else ("", it["endpoint"])),
                         " · ".join(f"{r} {'/'.join(map(str, v)) if isinstance(v, list) else v}"
                                    for r, v in it["statuses"].items())
                         + ("  mixed for " + ", ".join(r for r, o in it.get("outcome", {}).items()
                                                       if o == "mixed responses")
                            if "mixed responses" in it.get("outcome", {}).values() else ""),
                         ", ".join(f"ev_{e}" for e in it["evidence"][:3])) for it in rows), cap={1: 60}):
                    print(line)
            if limit and len(items) > limit:
                print(f"  … {len(items) - limit} more (--limit N or --all, or --json for everything)")
            print()

        some = None if args.all else args.limit
        for res, on in ((result, ""), (pages, "pages · ")):
            show(f"{on}'{lo}' got 2xx from privileged-looking {'pages' if on else 'endpoints'}",
                 res["low_reached_privileged"])
            show(f"{on}'{lo}' read objects by id", res["object_reads"])
            show(f"{on}'{lo}' write requests answered 2xx (state change not shown)", res.get("low_writes"))
            show(f"{on}'{hi}' reached, '{lo}' never tried", res["high_only"], limit=some)
            show(f"{on}only 401/403 for '{lo}', 2xx for '{hi}'", res["enforced"])
            show(f"{on}401/403 and other errors for '{lo}', 2xx for '{hi}'", res["low_mixed_errors"])
            show(f"{on}redirects or other errors for '{lo}', 2xx for '{hi}'", res["low_no_success"])
            show(f"{on}both roles got 2xx", res["shared_same_success"], limit=some)
        print("note: each is a hypothesis to verify in an authorised session, not a finding.")
    return 0


def cmd_osint(args) -> int:
    from ..recon import osint as osint_mod

    host = args.host.strip().lower().replace("https://", "").replace("http://", "")
    host = host.split("/")[0].split(":")[0]
    if not re.match(r"^[a-z0-9.\-]{1,253}$", host) or "." not in host:
        ui.fail(f"not a hostname: {args.host!r}")
        return 2
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        ui.fail(f"{host} is an IP address — osint needs a hostname "
              "(DNS, certificate transparency and RDAP are domain lookups)")
        return 2
    archive_only = getattr(args, "archive_only", False)
    want_archive = archive_only or getattr(args, "archive", False)
    # Active recon reaches out to the target and to public services. Gate it.
    if not (args.yes or os.environ.get("PROXY2MODEL_OSINT_CONSENT") == "1"):
        what = ("the Wayback Machine about this host; nothing is sent to it"
                if archive_only else
                "live requests to the target and to public services (DNS, TLS, HTTP"
                + (", TCP ports" if args.ports else "") + ", CT logs, RDAP"
                + (", web archives" if want_archive else "") + ")")
        ui.fail(
            f"osint sends {what}.\n"
            f"Only run this against hosts you are authorized to test.\n"
            f"  target: {host}\n"
            "Re-run with --yes to confirm you have authorization.")
        return 2
    if os.environ.get("PROXY2MODEL_OFFLINE") == "1":
        ui.fail("osint makes network requests and PROXY2MODEL_OFFLINE=1 is set; unset it to run recon")
        return 2

    outdir = os.path.join(args.out, args.webapp) if args.webapp else None
    archive_data = None
    if want_archive:
        from ..recon import archive as arc
        archive_data = arc.collect(host, cap=args.archive_cap, timeout=args.archive_timeout)
    result = None
    if not archive_only:
        result = osint_mod.run(host, timeout=args.timeout, want_ports=args.ports,
                               want_subdomains=not args.no_subdomains)
    blob = json.dumps(result.to_dict(), indent=2) if result else None
    wrote = []
    try:
        if outdir:
            os.makedirs(outdir, exist_ok=True)
            if blob:
                wrote.append(os.path.join(outdir, "osint.json"))
                with atomic_write(wrote[-1]) as f:
                    f.write(blob)
            if archive_data is not None:
                from ..recon import archive as arc
                wrote.append(os.path.join(outdir, arc.FILE_NAME))
                with atomic_write(wrote[-1]) as f:
                    json.dump(archive_data, f, indent=1)
        if args.out_file and blob:
            with atomic_write(args.out_file) as f:
                f.write(blob)
            wrote.append(args.out_file)
    except OSError as e:
        ui.fail(f"could not write osint report: {e}")
        return 2
    if args.json:
        doc = result.to_dict() if result else {"host": host}
        if archive_data is not None:
            doc["archived_urls"] = archive_data            # redacted records; archived, not observed
        print(json.dumps(doc, indent=2))
    else:
        if result:
            print(ui.paint(osint_mod.render_text(result)))
        if archive_data is not None:
            from ..recon import archive as arc
            print(("\n" if result else "") + ui.paint(arc.summary_text(archive_data)))
    if wrote:
        print("\n" + "\n".join(f"wrote {w}" for w in wrote), file=sys.stderr)
        if args.webapp:
            mp = os.path.join(args.out, args.webapp, "model.json")
            if os.path.exists(mp) and result:
                try:
                    with open(mp, encoding="utf-8") as f:
                        model = from_dict(json.load(f))
                    dbs = store.write_db(model, os.path.join(args.out, args.webapp,
                                                             store.DB_NAME),
                                         osint=result.to_dict())
                    if dbs.get("damaged"):
                        print(f"warning: graph.db was damaged; kept it aside as {dbs['damaged']}",
                              file=sys.stderr)
                    print(f"graph.db updated ({dbs['external_nodes']} external nodes, "
                          f"{_plural(dbs['osint_runs'], 'recon run')} stored)", file=sys.stderr)
                except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as e:
                    print(f"could not update graph.db: {e}", file=sys.stderr)
            if archive_data is not None and _refold(args):
                return 0
            print("run the build again for this webapp to fold it into "
                  "report.html and context.json.", file=sys.stderr)
    return 0


def _refold(args) -> bool:
    """A model already built for --webapp: rebuild it from its saved inputs, so the new archive.json reaches
    the report, context.json and query without crawling or exporting again. False when there is none."""
    import argparse
    from .build import _claimed, _write_outputs
    from .common import _inputs_dir
    outdir = os.path.join(args.out, args.webapp)
    mp = os.path.join(outdir, "model.json")
    if not (os.path.exists(mp) and os.path.isdir(_inputs_dir(outdir)) and os.listdir(_inputs_dir(outdir))):
        return False
    try:
        with open(mp, encoding="utf-8") as f:
            scope = json.load(f).get("scope") or None
    except (OSError, ValueError):
        scope = None
    again = argparse.Namespace(webapp=args.webapp, out=args.out, scope=scope, lens="attention", cap=40,
                               label="archive refresh", log="saved inputs (archive refresh)")
    print("", file=sys.stderr)
    return _claimed(lambda a: _write_outputs(a, os.path.join(a.out, a.webapp)))(again) == 0


def _render_reason(rg, m) -> str:
    """A compact text overview of the graph's reasoning views."""
    from ..core.table import table
    L = [f"{m.name} · graph reasoning · {len(m.nodes)} nodes, {len(m.edges)} edges", ""]
    comms = rg.communities()
    L.append(f"COMMUNITIES — {len(comms)} functional areas")
    L += table(("id", "area", "nodes", "made_of"),
               ((c["id"], c["name"], c["size"], ", ".join(f"{v} {k}" for k, v in c["kinds"].items()))
                for c in comms[:8]), right=(2,))
    if len(comms) > 8:
        L.append(f"  … {len(comms) - 8} more (--format reason)")
    L.append("")
    L.append("HUBS — the load-bearing nodes")
    L += table(("links", "type", "node"), ((h["degree"], h["type"], h["label"]) for h in rg.hubs(8)), right=(0,))
    L.append("")
    zones = rg.trust_zones()
    L.append("TRUST ZONES — how identity reaches the surface")
    L += table(("zone", "endpoints"), ((z, len(rows)) for z, rows in zones.items()), right=(1,))
    L.append("")
    coup = rg.coupling()
    L.append(f"COUPLING — {_plural(len(coup['cross_community']), 'cross-area edge')}, "
             f"{len(coup['to_third_party'])} to third parties")
    L.append("")
    L.append("Source: model graph · Model call: none")
    return "\n".join(L)


def _render_walk(r: dict, kind: str) -> str:
    """graph --reach / --blast / --touched-by as tables (--format json keeps the raw structure)."""
    from ..core.table import table
    ev = lambda ids: ", ".join(f"ev_{i}" for i in (ids or [])[:3]) or "—"
    if kind == "reach":
        paths = r.get("paths") or []
        lines = [f"how {r['label']} is reached · {ui.plural(len(paths), 'path')}"
                 + ("  (it is an entry point itself)" if r.get("entry") else "")]
        if not paths:
            lines.append("  no path into it was found in the capture")
        for k, pth in enumerate(paths, 1):
            lines += ["", f"path {k} · from {pth.get('entry', '?')}"]
            lines += table(("hop", "from", "edge", "to", "state", "evidence"),
                           ((h_i, h["from"], h["edge"], h["to"], h.get("state") or "—", ev(h.get("evidence")))
                            for h_i, h in enumerate(pth.get("hops") or [], 1)), right=(0,), cap={1: 48, 3: 48})
    else:
        side = "downstream" if kind == "blast" else "upstream"
        groups = r.get(side) or {}
        n = sum(len(v) for v in groups.values())
        verb = "what depends on" if kind == "blast" else "what leads to"
        lines = [f"{verb} {r['label']} · {ui.plural(n, 'node')} within {ui.plural(r.get('depth') or 0, 'hop')}"]
        if not n:
            lines.append("  nothing connected in the capture")
        rows = [(x.get("hop", "?"), typ, x["label"], x.get("via") or "—", ev(x.get("evidence")))
                for typ, items in groups.items() for x in items]
        rows.sort(key=lambda t: (t[0], t[1], t[2]))
        if rows:
            lines += table(("hop", "type", "node", "via", "evidence"), rows, right=(0,), cap={2: 64})
    lines += ["", "Source: model graph · Model call: none  (--format json for the raw structure)"]
    return "\n".join(lines)


def cmd_graph(args) -> int:
    path = _model_path(args)
    if path is None:
        return 2
    m = _reload(path)
    if m is None:
        return 2
    rg = ReasonGraph(m)

    if args.reach or args.blast or args.touched_by:
        target = (args.reach or args.blast or args.touched_by).lower()
        # rank: prefer a label hit over an id hit, a meaningful node over a
        # parameter/operation/cookie, and the shortest label among equals
        leaf = ("parameter", "operation", "cookie")
        scored = []
        for nid, n in m.nodes.items():
            lbl = n.label.lower()
            if target in lbl:
                rank = 0 if lbl == target else 1
            elif target in nid.lower():
                rank = 2
            else:
                continue
            scored.append(((rank, n.type in leaf, len(n.label)), nid))
        if not scored:
            ui.fail(f"no node matches {target!r}")
            return 2
        scored.sort()
        nid = scored[0][1]
        if args.reach:
            result = rg.reach(nid)
        elif args.blast:
            result = rg.blast(nid, depth=args.depth)
        else:
            result = rg.touched_by(nid, depth=args.depth)
        if args.format == "json":
            print(json.dumps(result, indent=2))
        else:
            print(ui.paint(_render_walk(result, "reach" if args.reach else "blast" if args.blast else "touched-by")))
        return 0

    fmt = args.format
    if fmt == "graphml":
        out = to_graphml(m)
    elif fmt == "cypher":
        out = to_cypher(m)
    elif fmt == "json":
        out = json.dumps(to_graph_json(m), indent=2)
    elif fmt == "reason":
        out = json.dumps(reason_graph(m), indent=2)
    else:
        out = _render_reason(rg, m)

    if args.out_file:
        try:
            with atomic_write(args.out_file) as f:
                f.write(out)
        except OSError as e:
            ui.fail(f"could not write {args.out_file}: {e}")
            return 2
        print(f"wrote {args.out_file}", file=sys.stderr)
    else:
        print(ui.paint(out) if fmt == "overview" else out)
    return 0


def _render_plan(plan: dict) -> str:
    p = plan["posture"]
    L = [f"{plan['app']} · investigation scaffold · scope {', '.join(plan['scope']) or '?'}", ""]
    L.append(f"{p['endpoints']} endpoints · {p['feature_areas']} feature areas · "
             f"roles: {', '.join(p['roles']) or 'none'}")
    L.append(f"{p['static_only']} code-only · {p['privileged']} privileged · "
             f"{p['credentialed']} credentialed · {p['open_questions']} open questions")
    L.append("")
    L.append("RECON — establish first")
    for r in plan["recon"]:
        L.append(f"  • {r['step']}")
        L.append(f"      why: {r['why']}")
        L.append(f"      how: {r['how']}")
    L.append("")
    L.append("LINES OF INQUIRY — by leverage")
    for ln in plan["lines_of_inquiry"]:
        if not ln["endpoints"]:
            continue
        L.append(f"  [{ln['leverage']:>2}] {ln['area']} — {ln['why_it_matters']}")
        if ln["reach"]:
            L.append(f"       reached {'; '.join(ln['reach'])}")
        for s in ln["signals"][:5]:
            ev = ", ".join(f"ev_{i}" for i in s["evidence"])
            L.append(f"       • {s['endpoint']}: {s['observation']}  [{ev}]")
            L.append(f"         → {s['question']}")
            L.append(f"         next: {s['next']}")
        for q in ln["open_questions"][:4]:
            ent = f"{q['entity']}: " if q.get("entity") else ""
            L.append(f"       ? {ent}{q['unknown']} — {q['to_find_out']}")
        L.append("")
    if plan["watch"]["third_party_trust"]:
        L.append("WATCH — trust leaving the app")
        for e in plan["watch"]["third_party_trust"][:8]:
            L.append(f"  {e['from']} → {e['to']}  ({e['edge'].lower()})")
        L.append("")
    L.append("This is a scaffold, not the methodology. Hand it to an AI with "
             "`--prompt` to reason a sequenced, target-specific plan.")
    L.append("Source: model graph · Model call: none")
    return "\n".join(L)


def cmd_methodology(args) -> int:
    path = _model_path(args)
    if path is None:
        return 2
    m = _reload(path)
    if m is None:
        return 2
    if args.json:
        out = json.dumps(investigation_plan(m), indent=2)
    elif args.prompt:
        pkg = methodology_package(m)
        out = ("\n".join(METHODOLOGY_PROMPT) + "\n\n"
               + "MODEL AND SCAFFOLD (JSON):\n```json\n"
               + json.dumps({"plan_scaffold": pkg["plan_scaffold"],
                             "model": pkg["model"]}, separators=(",", ":")) + "\n```")
    else:
        out = _render_plan(investigation_plan(m))
    if args.out_file:
        try:
            with atomic_write(args.out_file) as f:
                f.write(out)
        except OSError as e:
            ui.fail(f"could not write {args.out_file}: {e}")
            return 2
        print(f"wrote {args.out_file}", file=sys.stderr)
    else:
        print(ui.paint(out) if not (args.json or args.prompt) else out)
    return 0


def cmd_export_v1(args) -> int:
    """The model in the shared v1 schema (schema/model-v1.schema.json), checked before it is written."""
    from ..core.v1 import to_v1, check, dumps
    path = _model_path(args)
    if path is None:
        return 2
    m = _reload(path)
    if m is None:
        return 2
    doc = to_v1(m)
    problems = check(doc)
    if problems:
        for p in problems:
            print(ui.error(p), file=sys.stderr)
        return 1
    if args.output in (None, "-"):
        sys.stdout.write(dumps(doc))
        return 0
    try:
        with atomic_write(args.output) as f:
            f.write(dumps(doc))
    except OSError as e:
        ui.fail(ui.error(f"could not write {args.output}: {e}"))
        return 2
    unreached = sum(e["state"] == "named_but_unreached" for e in doc["endpoints"])
    flagged = sum(e["cross_role_flag"] for e in doc["endpoints"])
    print(ui.ok(f"wrote {args.output}  ({len(doc['endpoints'])} endpoints, {unreached} named but unreached, "
                f"{flagged} cross-role flags, {len(doc['receipts'])} receipts)"), file=sys.stderr)
    return 0


def cmd_openapi(args) -> int:
    path = _model_path(args)
    if path is None:
        return 2
    m = _reload(path)
    if m is None:
        return 2
    spec = to_openapi(m, host=args.host, include_static=args.include_static)
    text = json.dumps(spec, indent=2)
    if args.output in (None, "-"):
        print(text)
        return 0
    try:
        with atomic_write(args.output) as f:
            f.write(text + "\n")
    except OSError as e:
        ui.fail(ui.error(f"could not write {args.output}: {e}"))
        return 2
    print(ui.ok(f"wrote {args.output}  ({len(spec['paths'])} paths, "
                f"{sum(len(v) for v in spec['paths'].values())} operations)"), file=sys.stderr)
    return 0


def cmd_gaps(args) -> int:
    path = _model_path(args)
    if path is None:
        return 2
    m = _reload(path)
    if m is None:
        return 2
    g = rank_gaps(m)
    if args.json:
        print(json.dumps(g, indent=2))
        return 0
    with ui.painted():
        print(f"{g['app']} · {len(g['gaps'])} open question{'' if len(g['gaps']) == 1 else 's'}, ranked by how much answering each improves the picture")
        print("note: [n] orders the list, a fixed number for the kind of gap and 1 more on a privileged-looking "
              "path. It is not a risk score.")
        print()
        if not g["gaps"]:
            print("no gap was found in this capture")
        w = len(f"#{len(g['gaps'])}")
        for i, gap in enumerate(g["gaps"], 1):
            if i > 1:
                print()
            ev = gap["evidence"] or []
            print(f"{'#' + str(i):<{w}}  [{gap['leverage']:>2}]  {gap['entity']}")
            print(f"      known:   {'; '.join(gap['we_know'])}"
                  + (f"  ({', '.join(f'ev_{x}' for x in ev[:3])}{f' +{len(ev) - 3}' if len(ev) > 3 else ''})"
                     if ev else ""))
            print(f"      unknown: {gap['unknown']}")
            print(f"      why:     {' · '.join(gap['why'])}")
            print(f"      next:    {gap['next']}")
        print()
        print("absence = a gap in observation, never a statement about the target")
        print(SOURCE)
    return 0


def cmd_changes(args) -> int:
    new = _reload(_model_path(args)) if _model_path(args) else None
    if new is None:
        return 2
    if bool(args.against) == bool(args.against_build):
        ui.fail("give exactly one of --against OLD_MODEL_JSON or --against-build "
              "(an id from graph.db's build history, or `previous`)")
        return 2
    try:
        if args.against:
            with open(args.against, encoding="utf-8") as f:
                old = from_dict(json.load(f))
        else:
            dbp = _db_path(args)
            if dbp is None:
                return 2
            conn = store.open_db(dbp)
            try:
                bid = None if args.against_build == "previous" else int(args.against_build)
                if bid is None:
                    rows = conn.execute("SELECT id FROM builds ORDER BY id DESC LIMIT 2").fetchall()
                    if len(rows) < 2:
                        ui.fail("graph.db holds only one build so far — build again after "
                              "the app changes")
                        return 2
                    bid = rows[1][0]
                snap = store.load_build(conn, bid)
            finally:
                conn.close()
            if snap is None:
                ui.fail(f"no build #{bid} in graph.db")
                return 2
            old = from_dict(snap)
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as e:
        what = f"--against {args.against}" if args.against else "the stored build"
        ui.fail(f"could not load {what}: {e}")
        return 2
    d = diff_models(old, new)
    if args.json:
        print(json.dumps(d, indent=2))
        return 0
    with ui.painted():
        print(f"{d['app']} — what changed  (+{d['totals']['appeared']} appeared, "
              f"~{d['totals']['changed']} changed, -{d['totals']['gone']} gone)")
        print()
        if not d["areas"]:
            print("No drift between these two models.")
            return 0
        for a in d["areas"]:
            print(f"● {a['area']}")
            for x in a["appeared"]:
                ev = ", ".join(f"ev_{i}" for i in x.get("evidence", []))
                print(f"   + {x['kind']:<11} {x['label']}")
                print(f"       {x['why']}" + (f"  [{ev}]" if ev else ""))
            for x in a["changed"]:
                ev = ", ".join(f"ev_{i}" for i in x.get("evidence", []))
                print(f"   ~ {x['kind']:<11} {x['label']}")
                print(f"       {x['why']}" + (f"  [{ev}]" if ev else ""))
            for x in a["gone"]:
                ev = ", ".join(f"ev_{i}" for i in x.get("evidence", []))
                print(f"   - {x['kind']:<11} {x['label']}")
                print(f"       {x['why']}" + (f"  [older build {ev}]" if ev else ""))
            print()
        print(d["note"])
        print(SOURCE)
    return 0


def cmd_falsify(args) -> int:
    path = _model_path(args)
    if path is None:
        return 2
    m = _reload(path)
    if m is None:
        return 2
    pkg = methodology_package(m, prompt=FALSIFY_PROMPT)
    out = ("\n".join(FALSIFY_PROMPT) + "\n\n"
           + "MODEL AND HYPOTHESES (JSON):\n```json\n"
           + json.dumps({"plan_scaffold": pkg["plan_scaffold"],
                         "model": pkg["model"]}, indent=2) + "\n```")
    if args.out_file:
        try:
            with atomic_write(args.out_file) as f:
                f.write(out)
        except OSError as e:
            ui.fail(f"could not write {args.out_file}: {e}")
            return 2
        print(f"wrote {args.out_file}", file=sys.stderr)
    else:
        print(out)
    return 0


def cmd_animate(args) -> int:
    """Standalone animation from an existing model or a fresh build."""
    if args.log:
        _init_key()
        try:
            m = build(list(parse_items(args.log)), name=args.webapp)
        except (OSError, ValueError, SyntaxError) as e:
            ui.fail(f"could not read {args.log}: {e}")
            return 2
    else:
        path = _model_path(args)
        if path is None:
            return 2
        m = _reload(path)
        if m is None:
            return 2
    if args.svg:
        try:
            write_svg(m, args.svg)
        except OSError as e:
            ui.fail(f"could not write {args.svg}: {e}")
            return 2
        print(f"wrote {args.svg}")
    else:
        render_terminal(m, fast=args.no_type)
    return 0
