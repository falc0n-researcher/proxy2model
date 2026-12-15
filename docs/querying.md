<img src="../assets/readme/doc-querying.svg" alt="proxy2model docs 04: Querying the model" width="100%">

### `//` Plain questions (no AI)

```
$ proxy2model query shop "code vs runtime"
code vs runtime: 10 endpoints
  STATE         ENDPOINTS  MEANING
  BOTH                  6  named in code and called in traffic
  STATIC_ONLY           1  named in code, never called in this capture
  RUNTIME_ONLY          3  called in traffic, not found in the code read

only named in code (never called in this capture)
  METHOD  PATH              EVIDENCE
  *       /api/admin/audit  ev_4

searched: 17 requests from burp-history-sample.xml · scope example.com
Source: Knowledge Graph · Model call: none
```

Every line cites the request behind it. `*` means the code names the path but not the method. Lists are tables with an UPPERCASE header row. On a terminal they are coloured: the state, the status class (2xx, 4xx, 5xx) and the evidence ids. Piped, redirected or with `NO_COLOR` set, the same columns come out as plain text, which is also what the MCP server returns.

| Intent | Answers |
| --- | --- |
| `list-apis` | every endpoint with state, statuses, evidence |
| `reconcile` | code vs runtime |
| `list-routes` | pages, SPA states, forms |
| `route-apis /x` | APIs a route calls |
| `provenance /api/checkout` | where an endpoint was seen |
| `third-parties` | off-scope hosts |
| `auth-surface` | credentials, roles, cookie flags |
| `unknowns` | the open questions: what the capture could not answer |
| `entity-evidence <name>` | evidence ids behind any node |
| `archived` | paths public web archives hold, by state; "what was archived but not seen now" (needs a build with `--archive`, see [archive.md](archive.md)) |

Also: `parameters`, `secrets` (masked), `privileged`, `errors`, `shape`. A short sentence works too: `which endpoints returned errors`, `who calls /api/orders/101`. `proxy2model query shop help` lists them.

Three outcomes are kept apart:

| Outcome | Looks like |
| --- | --- |
| an answer | the facts, then `searched:` (what was read) and `limit:` (what this capture cannot show) |
| nothing matched | `nothing matched: ...` or a count of 0, then `absence = a gap in observation, never a statement about the target` |
| not supported | `cannot answer ...`, with the words it does not understand and the closest question it can answer |

A question is answered only when every word in it is understood, so `missing rate limit on login` is refused instead of getting the list of unknowns. `q` does the same: an unknown field is an error, and a valid query with no matches says so. The Ask box in the report follows the same rules.

---

### `//` BQL

`graph.db` holds the whole model. `proxy2model q` queries it with filters and graph verbs:

```bash
proxy2model q shop 'req.method:POST AND resp.code.gte:400'
proxy2model q shop 'node.type:endpoint AND node.state:STATIC_ONLY'
proxy2model q shop 'reach "POST /api/checkout"'
proxy2model q shop 'provenance "POST /api/checkout"'   # every request behind it
proxy2model q shop 'static-only'                        # named in code, never seen in traffic
proxy2model q shop 'changed-since 1'                    # what moved since build 1
proxy2model q shop 'reaches-privileged user'            # admin-looking endpoints a role reached
proxy2model q shop 'sql SELECT type, count(*) FROM nodes GROUP BY type'
proxy2model q shop            # interactive; `help` lists the language
```

Fields are `req.*`, `resp.*`, `node.*`, `edge.*`. Operators: `eq ne cont ncont like regex gt gte lt lte`. Combine with `AND OR NOT ( )`. Values are bound as SQL parameters. The same console is in `report.html`.

---

### `//` Graph reach

```bash
proxy2model graph shop --reach /api/checkout     # entry point -> ... -> the endpoint, as a table per path
```

- `--reach NODE`: how a node is reached from an entry point.
- `--blast NODE` / `--touched-by NODE`: what it affects, or what leads into it. Both print a table of nodes by hop; add `--format json` for the raw structure.
- `--format json|graphml|cypher|reason`: export, or a single package for an AI.

`proxy2model graph shop` alone gives functional areas, trust zones and coupling.

---

### `//` Analyst commands

```bash
proxy2model gaps shop                               # unknowns in order, each with why it is placed there
proxy2model changes shop --against old/model.json   # drift by area, never "a bug"
proxy2model builds shop                              # the builds kept in graph.db (label one with --label)
proxy2model diff shop 3 7                            # new workflows, changed fingerprints, gone things
proxy2model falsify shop                            # prompt that tries to disprove each hypothesis
proxy2model methodology shop [--prompt]             # target-specific plan, or the AI prompt for it
```

#### What changed between builds

Every build is kept in `graph.db`. `diff` compares two of them (by default the last two). From the two bundled samples, built as `--role user` then `--role admin`:

```
shop: build 1 (2026-12-15) → build 2 (2026-12-15)
  1 new workflow · 0 new · 3 changed · 0 gone

NEW WORKFLOWS (connected additions)
  ▸ route shop.example.com/admin  (5 things: 1 endpoint, 2 parameters, 1 role)
      shop.example.com/admin → POST /api/admin/users → role: admin → +2 parameters
      joined to what was already there:
        FROM                   EDGE             TO
        POST /api/admin/users  SENT_CREDENTIAL  Authorization: bearer
        POST /api/admin/users  SENT_CREDENTIAL  session cookie session
        role: admin            REACHED          GET /api/admin/audit
      evidence ev_1, ev_2, ev_3, ev_4, ev_5

CHANGED
  ~ GET /api/admin/audit  [endpoint]
      named in code before, now walked in traffic (* /api/admin/audit → GET /api/admin/audit); code ev_9; traffic ev_5
      evidence ev_5, ev_9
  ~ GET /api/admin/users  [endpoint]
      statuses +200
      by role admin: none → 200
      roles +admin
      evidence ev_3, ev_19
  ~ GET /api/me  [endpoint]
      by role admin: none → 200
      roles +admin
      evidence ev_2, ev_9, ev_12
```

A new page, the script it loads, the endpoint that script names and its parameters are one workflow, not a dozen lines, with the links that join it to what was already there. A path the code named that traffic then reached is one change, with the code and the request cited apart. Gone means not in the newer capture: an export that missed a page looks the same as a feature that was removed. The same capture built twice gives the same files and no drift. `changes` reports the same facts grouped by feature area.

A build writes every file beside the old one and swaps them in only when all are ready, so stopping it (Ctrl-C, `kill`, a full disk) leaves the last good build. If it stops after `graph.db` took the new build but before the other files did, every command that reads the folder says so until the next build. Only one build at a time can write to a folder. In BQL, `node.first_build` and `node.last_build` (also `first_seen`, `last_seen`) say when a thing first and last appeared. Set `PROXY2MODEL_KEEP_BUILDS=N` to keep only the newest N builds.

To build as you go, save each export into one folder and run `proxy2model watch FOLDER -w shop`. Every new export becomes a build named after its file, and the change from the last build prints. Works with Burp Community.

All results are hypotheses to verify in an authorized session. The same five analyst roles are in the [`skill/`](../skill/) playbook. A sample report is in [`examples/juiceshop/report.html`](examples/juiceshop/report.html).

---

<sub>[← 03 · How it works](model.md) &nbsp;·&nbsp; [field manual](../README.md#-field-manual) &nbsp;·&nbsp; [05 · Using it with an AI →](ai.md)</sub>
