<img src="../assets/readme/doc-model.svg" alt="proxy2model docs 03: How it works" width="100%">

Traffic goes in, a model comes out. Parsing, redaction, modelling and querying are offline. Only `crawl`, `browse --active` and `osint` (and `build --osint`) send requests of their own. `PROXY2MODEL_OFFLINE=1` forces recon off.

```
export, browse or crawl  ->  parse  ->  redact  ->  model  ->  six-layer graph
                                                              |-- graph.db   (SQLite, queried with BQL)
                                                              |-- report.html
                                                              |-- context.json  (for an AI)
                                                              `-- model.json
```

---

### `//` 1. Parse

The parser streams the export one item at a time (Burp XML, Logger++ CSV and HAR alike), decodes base64, splits headers from bodies and undoes gzip/deflate. Paths are templated (`/api/users/123` becomes `/api/users/{id}`) so one endpoint is one node. Every record ends up modeled, set aside as noise, excluded by a tool filter, or rejected with a reason (no response, not HTTP, unreadable) and its record number; the build prints what was rejected and the `CAPTURE_ITEMS_SKIPPED` unknown keeps it.

A body the capture does not hold is never treated as an empty one. A script without its text raises `SCRIPT_NOT_READ`, and pages, API responses and request bodies raise `BODIES_NOT_READ`.

From each body (up to 10 MB; larger scripts raise `SCRIPT_PARTIALLY_SCANNED`) it extracts:

- API references in JavaScript: `fetch`, `axios`-style calls, `XHR.open`, template literals, string concatenation, absolute URLs
- form targets and inline scripts in HTML
- cookie names and flags, credential kinds sent, tech headers, GraphQL operation names
- the fields of JSON responses, as names and types (`$.user.id`: integer); a key that looks like a value becomes `{key}`

Posts from bot-detection and challenge vendors (Akamai, Cloudflare, PerimeterX, Kasada, Imperva) to the app's
own host are kept as evidence but are not endpoints.

---

### `//` 2. Redact

Every value is masked before an exchange leaves the parser. Names and shapes are kept.

- Sensitive headers and parameters (`Authorization`, `Cookie`, `password`, `token`, ...) become `[REDACTED]`.
- Secrets recognised by shape (JWTs, API keys, private keys, card numbers, emails) become `[REDACTED:kind]`.
- A value that looks like a random token is masked whatever it is called, in URLs, JSON and scripts. After a word such as `/reset/` or `/invite/`, any id is.
- **Not masked:** a secret that looks like an ordinary word under an ordinary name (`{"note":"hunter2"}`), record ids (`id`, `userId`, UUIDs), ETags, the file names of scripts and images, and the pixels of a screenshot.
- Path segments that are values become `{email}`, `{jwt}`, `{token}`, `{id}`, `{uuid}`, `{hash}`.

Each masked value is stored as a fingerprint: a keyed HMAC-SHA256 prefix, its length and its entropy. The key lives in `~/.config/proxy2model/`, outside the output directory, so fingerprints cannot be used to confirm a guess. `PROXY2MODEL_FP_KEY` overrides it. Tests check that no planted secret appears in any output file.

---

### `//` 3. Model

By default, every host under the registrable domain of the busiest host is first-party. `--scope` overrides this. Other hosts are third parties.

| Layer | Nodes | Built from |
| --- | --- | --- |
| 1 edge | host | every first-party request |
| 2 routes | route | GET HTML and navigation responses |
| 3 code | script | JavaScript responses, forms, inline scripts |
| 4 apis | endpoint, parameter, operation | API requests, form posts, GraphQL, code references |
| 5 trust | third_party, role, auth, cookie | off-scope hosts, `--role`, credentials, `Set-Cookie` |
| 6 unknowns | unknown | gaps the capture leaves |

Layer 3 also records workers (`new Worker`, `serviceWorker.register`, `importScripts`) as scripts linked by `SPAWNS` edges, and source maps (`sourceMappingURL`) as a `sourcemap` attribute on the script. If the `.map` file was not captured, the model raises `SOURCE_MAP_NOT_CAPTURED`.

---

### `//` Technology stack

While parsing, proxy2model reads what each response shows: `Server` and similar headers, cookie names, HTML and script markers, and the third-party hosts the app talks to. The result is a short list (edge or CDN, web server, language or framework, frontend, platform, services), each entry tied to the requests that showed it. These are hints from the capture, not a version scan. The report draws them as a stack map, and `context.json` carries them as `stack`.

---

### `//` 4. OBSERVED vs INFERRED

Every edge says how it is known.

| State | Meaning | Examples |
| --- | --- | --- |
| OBSERVED | seen in traffic | host `SERVES` route, route `CALLS` endpoint (from Referer), role `REACHED` node, `SETS_COOKIE` |
| INFERRED | read from code, not proven | script `REFERENCES` endpoint, script `SPAWNS` worker |
| EXTERNAL | from OSINT | host to IP, certificate, subdomain |

---

### `//` 5. Reconcile

Code references are matched to observed endpoints by templated path, then method, then host.

- `BOTH`: referenced in code and observed
- `STATIC_ONLY`: in the code, never called in the capture
- `RUNTIME_ONLY`: observed, with no code reference found

A reference whose method cannot be read is shown as `*`, never guessed as `GET`. A reference whose
base URL is a variable in the code (`${apiHost}/v1/accounts`) is shown as `{base}/v1/accounts`, never
pinned to the page's host, and left out of OpenAPI.

---

### `//` 6. Unknowns

The model names its gaps. Absence from the model means the capture did not show it; it does not mean the application lacks it.

| Unknown | When |
| --- | --- |
| `AUTHENTICATED_STATE_NOT_OBSERVED` | no credentials sent and no role tagged |
| `ROLE_NOT_TAGGED` | credentials sent but no `--role` |
| `API_PURPOSE_UNKNOWN` | a `STATIC_ONLY` endpoint |
| `AUTHORIZATION_UNKNOWN` | any endpoint a role reached |
| `ENDPOINT_ONLY_ERRORED` | every response was 4xx/5xx |
| `SCRIPT_NOT_READ` | the capture has a script but not its text, or only 304 answers for it |
| `BODIES_NOT_READ` | pages, API responses or request bodies are missing, damaged or cut short |
| `SCRIPT_PARTIALLY_SCANNED` | a script exceeded the scan cap or was cut short |
| `REFERENCE_AMBIGUOUS` | code names a path that fits several observed endpoints (another host or method), so none is cited |
| `SOURCE_MAP_NOT_CAPTURED` | a script names a source map that was not captured |
| `CAPTURE_ITEMS_SKIPPED` | requests with no response, or records that could not be read |

---

### `//` 7. Roles and evidence

Each `--role` build saves masked records to `inputs/<role>.jsonl` (`browse` saves to `inputs/browse.jsonl`), then rebuilds one model from everything saved. Rebuilding a role replaces only that role. A build without `--role`, or with `--fresh`, starts over.

Every claim cites an evidence id (`ev_1`, `ev_2`, ... numbered from 1). The report shows the same ids as EVD 1, EVD 2. The `evidence` table in `model.json` maps each id to its source file and item. Ids are renumbered when roles merge, so treat the outputs of one build as one set and re-copy after a rebuild.

---

### `//` 8. Outputs

- `graph.db`: the model as a SQLite graph, queried with [BQL](querying.md).
- `report.html`: an offline, self-contained report.
- `context.json`: the package for an AI. See [ai.md](ai.md).
- `openapi.json`: the observed API as OpenAPI 3.0, with a response schema wherever a JSON body was seen.
- `model.json`, `inputs/`, and `exports/` (graph.json, graph.graphml, build.svg).

---

### `//` 9. OSINT

`proxy2model osint <host> --yes` contacts the target and public services (DNS, TLS, HTTP headers, certificate transparency, RDAP). Subdomains come from certificate transparency: Cert Spotter (`api.certspotter.com`, free, about two seconds, certificates that are still valid) first, and crt.sh (slower, also expired certificates) only when Cert Spotter fails; the stage line names the one that answered, or why neither did. `build --osint` runs a light version on the primary public host and carries on if it fails. A plain `build` never does. Results are saved to `graph.db` as `EXTERNAL` nodes, kept apart from captured traffic.

`--archive` (on `build`, `crawl` and `osint`; `osint --archive-only` skips the live recon) asks the Wayback Machine which URLs it holds for the host. Nothing is sent to the host. The URLs are redacted like captured traffic, templated like it, and kept in their own layer (`archive` in `model.json`, ids `arc_N`) with the states `ARCHIVED_ONLY`, `ARCHIVED_NOT_FOUND` and `ARCHIVED_AND_CAPTURED`. They never become endpoint nodes. See [archive.md](archive.md).

---

### `//` 10. Crawling and browsing

`crawl` and `browse` record traffic themselves; it passes through the same parser and redaction as an export. See [crawling.md](crawling.md) and [capture.md](capture.md#-your-own-browser).

---

### `//` 11. What each format can lose

Every format becomes the same model; what a format never had, the model cannot show. A body that is not all
there is marked `missing`, `unreadable` or `partial`, counted under `BODIES_NOT_READ`, and never read as empty.

| Format | What it can lose |
| --- | --- |
| Burp XML | Nothing of its own: request and response are kept as sent. Requests with no response are skipped and counted. |
| Logger++ CSV | A response cut at the spreadsheet cell limit (32,000 characters) is marked `partial`. |
| Caido JSON or CSV | Records without a response are skipped and counted. |
| HAR | Rebuilt from fields, not raw bytes: HTTP/2 pseudo-headers and the response's encoding and length headers are dropped (the body is already decoded), and a form body saved only as fields is re-encoded. A HAR saved without content has `missing` bodies; a tool that cut a body leaves it `partial`. Requests that never got a response are skipped and counted. |
| `browse`, browser `crawl` | Images, fonts, media and stylesheets are not recorded. A body the browser would not return is `missing`; one over the size limit is `partial`. |

HAR is the common format: anything that saves HAR 1.2 (a browser, ZAP, mitmproxy, Hetty, Charles) can feed a build.

---

### `//` 12. What stays on disk, and what to check before sharing

Everything is local. A build keeps:

- the output folder: the files in section 8, and `inputs/`, the masked records of every capture, kept so a role
  can be rebuilt without the others;
- every earlier build, in `graph.db` (`PROXY2MODEL_KEEP_BUILDS=N` keeps only the newest N);
- the fingerprint key, in `~/.config/proxy2model/`, outside the output folder;
- with `browse --keep-login`, the browser profile and its real cookies in `~/.config/proxy2model/profiles/`.
  Without it the profile is deleted when the session ends.

The masking promise covers the output folder's text. It does not cover a screenshot (`screenshot.jpg`, pixels
are not masked), a kept browser profile, or `osint.json` (public records about the target, not masked).

Masked is not anonymous. Before sharing an output, check what it still names:

- the target: hostnames, scope and third parties;
- paths: record ids, user names and file names in a path stay in every request. An endpoint is named
  `/api/Users/{id}`, but the request behind it still reads `/api/Users/42`, and `/files/q3-layoffs.pdf` stays as it is;
- free text in a body under an ordinary name (`{"note":"..."}`), and script and image file names;
- parameter, header and cookie names, and the shape of every JSON body.

To share, prefer `context.json` or `report.html` from one build. `graph.db` holds every earlier build and
`inputs/` holds every record, so they show the most.

---

<sub>[← 02 · Crawling a running app](crawling.md) &nbsp;·&nbsp; [field manual](../README.md#-field-manual) &nbsp;·&nbsp; [04 · Querying the model →](querying.md)</sub>
