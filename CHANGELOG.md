# Changelog

## 2.7.0

`cross-role` compares every page and API endpoint the two roles requested, and an AI agent can see all of a long
answer.

### Fixed

- **`cross-role` compares pages too.** It looked only at API endpoints and did not say so, so a page that only the
  high role reached (`/metrics`, `/ftp/quarantine`) was missing from "never tried". Pages now get their own sections
  and summary line, and a `pages` object in `--json`; the endpoint lists keep their shape. Existing models need no
  rebuild. The MCP `cross_role` tool gives the same answer.
- **A path that is a page to one role and an API to the other is compared once.** A login redirect for the low role
  no longer leaves the endpoint listed as never tried by it.
- **Redirects and other errors are no longer left out.** Where the low role got only a 302, 404 or similar and the
  high role got a 2xx, `cross-role` lists it as neither reached nor denied (`low_no_success`).
- **An AI agent can see every entry of a long `cross_role` section.** The MCP tool stopped at 10 and pointed to `--all`,
  which an agent cannot pass. It now shows 50, takes a `limit` up to 1000, and says how many entries are left.
  On the command line, `--limit N` does the same; the default there is still 10.

## 2.6.1

A crawl no longer flips an app's own settings by following a toggle link.

### Fixed

- **A crawl no longer follows links that flip a server-side switch.** `toggle-…`/`toggle_…` and `enforce-ssl` in a
  path or query are now skipped like logout and delete (Mutillidae's `?do=toggle-enforce-ssl` moved the session to
  HTTPS and ended the crawl), and the browser does not click controls labelled "Enforce SSL" or "Toggle security".
  A read-only path such as `/api/feature-toggles` is still crawled.

## 2.6.0

A crawl needs fewer flags, certificate transparency answers in seconds through Cert Spotter, a site that
refuses the crawler is named instead of mistaken for a login wall, and the rest of the terminal output
follows the table style.

### Changed

- **A crawl needs fewer flags.** `crawl` is anonymous unless a cookie, header, token, login or journey is given,
  so its role defaults to `anon`; for a public host it runs `--osint` and `--archive` by default (turn them off
  with `--no-osint` / `--no-archive`). They stay off for localhost, private addresses and `.test`/`.local`
  names unless asked for. `build` from a file is unchanged and offline: there both stay opt-in.

- **The rest of the terminal output follows the table style.** `query … archived` lists each archive state
  under a summary table (STATE TEMPLATES MEANING), then ID PATH KIND SEEN STATUS IN_CAPTURE per state;
  `entity-evidence` and a route's `provenance` list their requests as EVIDENCE STATUS ROLE FROM tables;
  `osint` prints UPPERCASE sections, dates as YYYY-MM-DD, one TXT record per line and wrapped lists instead
  of one line hundreds of characters long; `q` shows node ids as names (`/vendor/chart.js`, not
  `script:host/vendor/chart.js`) and shortens long paths from the front so the file name stays visible.
- **`graph --reach`, `--blast` and `--touched-by` print tables.** One table per path for `--reach`, one table of
  nodes by hop for the other two. The JSON these printed before is `--format json`.
- **Errors look the same everywhere.** Every command's failure is `error: what went wrong` in red, followed by
  what to run next; a wrong or missing flag names the command and its one-line usage
  (`usage: proxy2model build LOG [options]`) instead of printing the root usage block.
- **Counts read as English.** `1 endpoint is …`, `3 files`, `2 paths`, never `endpoint(s)`, in the terminal, the
  BQL notes and the report's query console alike.

- **Certificate transparency asks Cert Spotter first.** Subdomains come from Cert Spotter (SSLMate's free API,
  about two seconds, certificates that are still valid, a few pages deep); crt.sh, which is slow and often
  unavailable, is asked only when Cert Spotter fails. The osint line names the source that answered
  (`12 subdomains (Cert Spotter)`), and when neither did, why (`no answer  CT logs (Cert Spotter: HTTP 429;
  crt.sh: HTTP 502)`).

### Fixed

- **Browser client hints were masked as personal data.** `Sec-CH-UA-Mobile: ?0` matched the `mobile` rule for
  phone numbers and was counted as a masked value on every request; `Sec-CH-*` headers are now left alone.
  Rebuild a model to drop it from `secrets`.
- **`gaps` ranks lined up only to #9.** The numbers are padded to the widest rank and each question is set apart.

- **A refused start page read as a login wall.** When the start page answers 401, 403, 429 or 5xx and nothing in
  the crawl answered normally, the crawl says so: `start  403 Access Denied from Akamai`, with a note that the
  site refused this client (often bot protection or the network) before the app saw the request. The edge is
  named from the response headers (Akamai, Cloudflare, Imperva, AWS, F5, Fastly, Sucuri, Azure Front Door).

## 2.5.0

Answers in the terminal are tables now, archive lookups ask the Wayback Machine only and retry when it is
busy, and a fresh archive answer reaches a built model without a new crawl.

### Changed

- **Tables and colour in every text answer.** `query`, `q`, `gaps`, `graph`, `builds`, `diff`, `changes`,
  `cross-role` and `methodology` print lists as aligned tables under an UPPERCASE header row (METHOD, PATH,
  STATE, STATUS, EVIDENCE, ...). On a terminal the state, the status class and the evidence ids are coloured,
  headings stand out, and the `searched:` / `limit:` footer is set apart and dimmed. Piped, redirected or with
  `NO_COLOR`, the same columns come out as plain text, and the MCP server returns that plain text.
- **`cross-role`** states each section's question once, above a table of the endpoints it covers, instead of
  repeating it under every row.
- **One name for one thing.** What the capture could not answer is called "open questions" in the build
  summary, `query unknowns` and `gaps`, as it already was in the report.
- **Common Crawl is no longer asked.** `--archive` asks the Wayback Machine only. `--archive-cc-indexes` is still
  accepted and ignored, with a warning. Common Crawl rows in an `archive.json` or a model from 2.3/2.4 are
  dropped when it is read.

### Fixed

- **The report's theme button showed only a circle.** The Reference sunburst's styles also matched the sun icon,
  whose rays were drawn in the background colour.
- **The report named one model twice** on the Reference view (a one-item breadcrumb above the same title), and
  the Endpoints filter "To check" counted endpoints in a lead while the To check view counts leads; the filter
  is now "In a lead".
- **A busy archive counted as a failure.** The Wayback Machine often answers 504 or drops the connection and then
  answers normally seconds later. A 429, 5xx, dropped connection or timeout is now tried up to 3 times with
  short waits; a real answer, including "No Captures found", is final.
- **Asking the archives again meant crawling again.** `osint HOST --archive-only -w NAME --yes` now rebuilds an
  existing model from its saved inputs, so the fresh answer reaches the report, `context.json` and `query`
  without a new crawl or export.
- **`query NAME archived` with nothing archived** printed a table of zeros. It now says what each archive
  answered ("no public archive holds a URL for HOST", or which one could not be asked) and how to ask again.

## 2.4.0

A terminal that says what the crawl will do, shows it working, and ends with what the result means; and
models named after the whole host, so two apps on one domain never share one. Every command, option and
field of 2.3.0 is kept; the default model name changed (see Changed).

### Changed

- **Terminal output, redesigned for `crawl` and `build`.** A header says what the crawl will do (target, scope,
  mode, limits, sign-in, role) before it sends anything. While it runs, one live line redraws in place with
  the elapsed time, a bar against the nearer limit, counts and the page being worked on; piped or in CI it
  prints a plain line every 15 seconds instead, with no control codes. Each stage (crawl, osint, archive,
  model) ends in one `✓`/`!`/`✗` line with its duration. Zero counts are left out, failures say why
  (`2× timeout /viewer/`), and notes say what a result means: a login wall when only one page was reached, a
  limit hit while pages were still loading, forms found but none sent. The summary ends with the report
  path, the other files on one line, and the next commands.
- **`-q` and `-v` on `crawl` and `build`.** `-q` prints only errors and the report path, for scripts; `-v`
  prints each page as it is crawled and every skip count.
- **crawl and browse name the model after the whole host** (`maxpacs.example.in`, `localhost-3000`; `www.`
  dropped, a non-default port kept), so two apps on one domain never share or overwrite a model. 2.3.0 used
  the domain's first label (`example`); a model built under that name stays where it is, and `-w example`
  still reaches it.

### Fixed

- **crawl without a browser ignored `--max-seconds`**; it now stops at the time limit like the browser
  crawl.
- **A page the browser could not load** (certificate, DNS, refused) was counted as loaded and never
  explained; it now counts as a failure with its reason.

## 2.3.0

A historical attack surface from public web archives, a crawl that submits forms on single-page apps and
spends its budget on new ground, and a crawl that stays on the target in every tab. Compatible with 2.2.2:
every command, option and field is kept. Defaults that changed are listed under Changed.

### Added

- **Historical attack surface (`--archive`).** `build`, `crawl` and `osint` can ask the Wayback Machine (CDX,
  `collapse=urlkey`, assets filtered server-side, paged up to a cap) and the newest Common Crawl indexes which
  URLs they hold for the host. Nothing is sent to the host. URLs are redacted like captured traffic before
  anything is written, templated like it, and kept as their own layer, never as endpoint nodes:
  `ARCHIVED_ONLY`, `ARCHIVED_NOT_FOUND` (every archive record 404/410) or `ARCHIVED_AND_CAPTURED` (cites the
  capture's requests). Answers are cached in `archive.json`, so a rebuild does not ask again
  (`--archive-refresh` does). Limits: `--archive-cap`, `--archive-timeout`, `--archive-cc-indexes`.
  `osint --archive-only` asks only the archives. The report gets a History view and an overview card,
  `context.json` a capped `archived` section with `coverage.sections.archived`, and `query` answers
  "what was archived but not seen now". See docs/archive.md.

### Changed

- **`osint` refuses to run when `PROXY2MODEL_OFFLINE=1`**, which means no network at all. Before, the
  variable only kept `build --osint` offline.
- **crawl names the model after the domain** (`-w` defaults to `shop` for shop.example.com, as `browse`
  does; still `app` for an IP address or localhost) and accepts `--no-open` like `browse`.
- **crawl and `browse --active` stop after 10 minutes by default** and build from what they have
  (`--max-seconds 0` removes the limit).

### Fixed

- **crawl stayed in scope only in its own tab.** A link or button that opens a new tab (share and social
  links, `window.open`) loaded the other site in full: crawling OWASP Juice Shop opened x.com, Reddit,
  YouTube and others, while the summary reported 4 requests blocked. The crawl's own Chrome now opens no new
  tab or window at all, the crawl tab cannot open one (which also covers `browse --active` in your own
  browser), and any tab it opens anyway is held and closed before it loads. The summary counts those tabs.
- **crawl submitted no forms on single-page apps.** On OWASP Juice Shop 0 of 69 forms were sent: the app keeps
  Submit disabled until every field validates, the filler's values did not (a 5-digit zip, a minimum length,
  a number's `min`), and pressing Enter in the search box first had already left the page. Fields now get
  values that meet their own pattern, length and range and pass the app's validation, forms are submitted
  through their own button before the search box is tried, and a form whose Submit stays disabled is left
  alone rather than forced. The contact, complaint and address forms now send their POSTs.
- **crawl spent its budget on look-alike clicks.** Each product card was clicked on every listing page
  (`GET /api/Products/{id}` 287 times in one run). A click that finds no new request, route or link is not
  repeated elsewhere, and after three on look-alike elements the rest of that kind are skipped; the summary
  counts them.
- **`/api/Cards/null` and the like were endpoints of their own.** A `null`, `undefined`, `NaN` or
  `[object Object]` path segment (an id the client never had) now joins the `{id}` endpoint it was meant for.
- **A Chrome that crashes or is closed mid-crawl** printed a traceback. The crawl now says so in one line and
  builds from what it fetched; if nothing was fetched it exits 2 with a hint.
- **browse could miss the start page.** The recorder said it was ready before the tab that was already open
  was recording, so on a busy machine the start page's `GET /` went out unrecorded (a Python 3.13 CI failure).
  It now waits for every open tab to record before the start page loads.

## 2.2.2

Evidence fixes from the second external review. Compatible with 2.2.1: every command, option and field is
kept; `cross-role` adds one kind.

### Fixed

- **cross-role citations cover every reported outcome**: each entry cites one request for each status each
  role got. Three 403s and then a 200 cited only the 403s, so the 200 that made it "reached" had no citation.
- **cross-role cites only requests to the endpoint**: the script that names an endpoint was cited as if it
  were a request to it (e.g. `GET /main.js` on `POST /api/Users`), and could read as a 200 for that role.
- **"enforced" means every low-role response was 401/403.** 403 and 500 together are now `low_mixed_errors`
  ("401/403 and other errors"), and `outcome` says "mixed error responses". In the Juice Shop sample,
  `POST /rest/user/login` (anonymous got 401 and 500) moves from enforced to mixed errors.
- **Focused AI copies say what they leave out**: "Endpoints only", "Open questions", "Reasoning graph" and
  "Hunting methodology" no longer reuse the whole package's coverage. A list not in the copy is marked
  `included: 0, in_this_export: false` and named in `coverage.export.sections_left_out`.
- **browse**: stopping a session (Ctrl-C) handles the events the browser has already sent before it exits,
  so the last requests are recorded, and says how many requests were still loading and are not recorded.
  The test that checks a second tab waits for that tab's own request instead of a fixed 3 seconds; it
  failed once on Python 3.10 in the 2.2.1 release run.

### Added

- `cross-role`: `low_mixed_errors` and its `headline` count.

## 2.2.1

A wording and accounting release: what the tool tells an AI and a reader now says exactly what the capture
shows, and no more. Compatible with 2.2.0: every command, option, field and endpoint id is unchanged; the
fields below are added.

### Fixed

- **Absence**: `context.json`, the report's AI prompt and the MCP server said an absence from the package was an
  absence from the capture, but the package is capped (e.g. 40 of 104 endpoints). They now share one rule:
  absence from the context does not establish absence from the capture, and absence from a complete capture
  does not establish absence from the application.
- **cross-role**: an endpoint the low role only got 401/403 from was counted as "privileged-looking reached"
  and as "enforced" at once. "Reached" now needs a 2xx; "enforced" needs the low role to have had no 2xx.
  Wording says what was observed: "answered 2xx", "write requests answered 2xx (state change not shown)".
  The report's priority cards and cross-role view follow the same rule.
- **Copy for AI** copies compact JSON (about 42% fewer characters for the Juice Shop model) and its token
  figure is now estimated on the exact text copied, prompt included, and labelled as an estimate. Export JSON
  still downloads indented JSON for people.
- **demo.sh** could stop at the cross-role step on Linux: `head` closed the pipe and `pipefail` ended the
  script. It reads with `sed` now, and CI runs the whole demo, from the checkout and from a fresh wheel install.
- README and docs: the token comparison now says what it measures (characters ÷ 4 on both sides; decoded text
  traffic is ~161k, ~440k only if image and font bodies are counted byte for byte).

### Added

- `context.json` → `coverage.sections`: per capped list, `total`, `included`, `omitted`, `complete` and
  `selection`. The `coverage` strings stay as they were.
- `context.json` → `token_estimate_method`, saying how `token_estimate` is computed.
- `cross-role --json`: each entry has `outcome` per role ("2xx observed", "access denied in capture (403)",
  "authentication required or rejected (401)", "mixed responses", "insufficient evidence", "unobserved for
  this role").
- MCP paged answers carry `coverage` (`total`, `included`, `omitted`, `complete`).

### Upgrade and rollback

`pip install -U proxy2model`. Models need no rebuild for the CLI; rebuild to refresh `report.html` and
`context.json`. To go back: `pip install proxy2model==2.2.0`.

## 2.2.0

A correctness release. Every answer says what it searched and what the capture could not show, a body the
capture does not hold is never read as empty, code is cited only for the endpoint it names, and a stopped build
leaves the last good one. It adds the v1 model (`model.v1.json`) for other tools. Nothing was removed: every
2.1.0 command, option and endpoint id still works.

### Added

- **The v1 model**: [`schema/model-v1.schema.json`](schema/model-v1.schema.json) (1.1.0), a versioned contract for
  tools that read a model. Every build writes `model.v1.json`; `proxy2model export-v1 APP` writes it from any model,
  older builds included. One entry per endpoint with parameters, status families, roles, a cross-role flag and the
  requests that prove it; `named_but_unreached` for what code names and the capture never reached; the site model
  (`surface`: pages, links, scripts, hosts, vendors, cookies and their flags, auth, stack, forms, security headers);
  GraphQL `operations` and `response_fields`; `capture`, the account of every record. Every claim cites a receipt.
- **MCP: five typed tools over the v1 model**: `list_endpoints`, `endpoint_detail`, `unreached_surface`,
  `auth_matrix`, `evidence`. Thirteen tools in all, read-only.
- **Every record is accounted for**: modeled, set aside as noise, filtered by tool, or rejected with a reason and its
  record number. The build prints it; `context.json` (`coverage.records`) and `model.v1.json` (`capture`) carry it.
- `context.json` keeps the capture's limits at any `--cap` (`limitations`), and adds GraphQL operations, record
  numbers and unusable records by file and number.
- `diff` says when two builds were made by different versions of proxy2model: part of that drift is the tool's.
- `gaps` explains its order (`why:`); `query` reads real paths (`/api/orders/101`) and lists each request with its
  status, role and record number.
- Evidence entries keep cookie names (never values), page title, links and forms, and the capture time (`ts`).
- Stack signatures in `data/stack.json`, with more frameworks and 60 more vendors. Scanner probes and
  bot-detection traffic are counted, never modelled as pages or endpoints.
- `openapi.json` marks body schemas `x-proxy2model-schema: sample-derived`.
- Docs: what each format can lose, what stays on disk, and what to check before sharing an output
  (`docs/model.md` sections 11 and 12). `scripts/build_examples.sh` rebuilds the published examples reproducibly.

### Fixed

- **Secrets that got past masking.** A made-up secret planted in 72 places reached the outputs from 33. Now masked: a
  token in any URL path (`Referer`, `Location`, links, JSON), a token-shaped value under an ordinary name, more
  credential headers, inline GraphQL arguments, nested JSON, `setItem("token", ...)`, textareas, page titles, and a
  secret cut in half where a body is shortened. `/reset/`, `/verify/` and `/invite/` links are masked whatever the
  value. Record ids and ETags are kept.
- **A captured name can no longer control your terminal**: escape codes are printed as text by every command.
- **A body the capture does not hold is no longer read as empty**, in any format, `browse` and browser `crawl`
  included: `missing`, `unreadable` and `partial` are told apart, and `SCRIPT_NOT_READ` / `BODIES_NOT_READ` say so.
- **Code is cited only for the endpoint it names.** A relative URL belongs to its page's host, a path named without
  a method is not proof for every method, and a reference that fits several endpoints is `REFERENCE_AMBIGUOUS`
  instead of a guess. Ports are kept apart. GraphQL operations without a name are kept.
- **`query` answers only the question asked**, refuses what it does not understand with the closest supported
  question, and tells "nothing matched" from "not supported". The report's Ask box follows the same rules.
- **A stopped build leaves the last good build**: every file waits beside its target until all are ready. Ctrl-C
  exits 130 and SIGTERM 143 without a traceback; one build at a time writes to a folder, `browse` included, and
  `watch` waits for a busy folder.
- `changes` listed "No drift" when only a status, cookie flag or server changed. `diff` reads one change as one line
  and cites code and traffic apart; gone things cite the older build.
- `model.v1.json` receipt URLs carry a non-default port.
- Commands: the "next" hint now carries `--out`; `osint` offline says "unknown" instead of "no SPF record found";
  `cross-role` refuses one role on both sides; `--cap` must be at least 1; a role build that replaces an untagged
  capture says so; piping into `head` stops quietly (exit 141); a full disk is reported as a write error.
- A browser profile left by a killed `browse` or `crawl` (it holds that session's cookies) is removed by the next one.
- Analytics cookies are never taken for a session. Pages are read whole for titles, links and forms.
- The source archive runs its own tests; the published examples and the README figures match a current build.

### Known limitations

- Masked is not anonymous: hostnames, paths (record ids and names in them), free text under ordinary names, and
  every name and JSON shape stay. Screenshots, kept login profiles and `osint.json` are not masked. See
  `docs/model.md` section 12 before sharing an output.
- Output grows with the capture: every exchange is kept as evidence (164 MB of capture gives about 500 MB).
- `gaps` lists every gap; there is no limit option yet.
- Tested on Python 3.11 on macOS. CI runs Python 3.10 to 3.13 on Ubuntu.

### Upgrade

- `pip install -U proxy2model`. Output folders from 2.1.0 work as they are: every command reads them, and a new
  build adds to their history.
- **Rebuild models made with an earlier version before sharing them**: earlier versions let some secrets through.
- The same capture reads differently after the upgrade. On the Juice Shop sample, 18 code-to-traffic links that
  2.1.0 guessed are gone and 6 references are marked ambiguous, so 18 endpoints move from `BOTH` to
  `RUNTIME_ONLY`. `diff` across the upgrade says so; rebuild both captures to compare only the app.
- Endpoint ids are unchanged, except on a host seen on several ports, whose extra ports get ids of their own.
  New fields are additions; none was removed or renamed.

### Rollback

- `pip install proxy2model==2.1.0`. 2.1.0 reads 2.2.0 output folders (query, q, cross-role, builds, diff) and
  can rebuild into them; it ignores `model.v1.json` and the new fields. It does not have the masking fixes above.

## 2.1.0

- **`cross-role` names the authorization question.** Besides privileged-looking paths reached and
  what only the higher role tried, it lists objects the lower role read by id (BOLA questions),
  state it changed, and where it was denied (the control), each tagged with its family (OWASP API1,
  API5, API3) and a safe next check. A one-line headline counts each; `--all` lists every entry.
- **`./demo.sh` is the Juice Shop walk-through** from a fresh clone, with nothing to install: four
  roles built, anonymous compared with a user, the login's new surface diffed, the report opened.
- The README leads with the demo, cross-role, `context.json` for AI, and diff.

## 2.0.1

Masking fixes found on a real Caido capture. Upgrade if you build from captures with tracking
scripts or OTP flows: 2.0.0 could write some of these values to its outputs.

- **Cookie and credential values are masked wherever they appear.** Page scripts send tracking ids
  to vendors (`fbp=…` in a URL, `visUuid="…"` in a page) before the cookie that carries them is set.
  An export is now read for every cookie, Set-Cookie and credential value first, and each is masked
  everywhere. `browse` keeps them in memory only and masks what it saved earlier when the session ends.
- **Escaped JSON is masked by name.** `\"token\":\"…\"` inside a script string was left as it was.
- **Personal fields are masked by name:** phone, mobile, email, date of birth, Aadhaar, PAN,
  passport, GSTIN, and `hmac` signatures. A phone number has no shape to catch it by.
- Caido HTTP history exports (JSON and CSV) are checked against a real 880-request capture.

## 2.0.0

proxy2model is the new name of burp2model. Its history up to 1.3.0 is in
[falc0n-researcher/burp2model](https://github.com/falc0n-researcher/burp2model).

- **Renamed.** Package, command and module are `proxy2model`; output goes to `proxy2model-out/`.
  `BURP2MODEL_*` variables and an existing `~/.config/burp2model/fingerprint.key` still work.
- **`browse`: record your own browser.** Opens Chrome with a fresh profile, asks for the URL, scope
  (`*.example.com`) and mode, and records every in-scope request of every tab, popup, frame and
  worker while you use the app. The model rebuilds as you go. **Active** mode also crawls in a
  background tab of the same browser, sharing your login, GET only unless `--allow-writes`. It asks
  for a role, can keep the login between sessions (`--keep-login`), skips images, fonts and
  stylesheets, records WebSocket handshakes, and ends with the code-only endpoints to visit next.
- **Caido exports.** A Caido HTTP history export (JSON or CSV) builds like a Burp export; its
  `source` filters with `--skip-tools` / `--only-tools`. `watch` also picks up `*.json`.
- **Report.** An **Endpoints** page lists the whole API in one sortable table (seen in traffic or
  only in code, status, parameters, credential, roles, leads) with the request below. Leads that
  share a reason, and open questions that share an unknown, say it once. With one role captured,
  the access-control questions point to the one capture that answers them. Links use the names the
  nav shows (`#map`, `#requests`, `#check`, `#endpoints`). An endpoint named only in code shows
  `ANY`, not `*`. Numbers in beautified code stay on their line, and To check opens at once.
- **MCP server.** `mcp` serves built models to an AI agent (Claude Code, Claude Desktop, Cursor ...)
  with the same cited answers as the CLI. Read-only.
- **OpenAPI.** Every build writes `openapi.json`, with response schemas read from JSON bodies;
  `openapi` exports it on demand.
- **Less noise.** Bot-detection and challenge posts (Akamai, Cloudflare, PerimeterX, Kasada, Imperva)
  are not counted as endpoints. A reference whose base URL is a variable is shown as `{base}/...`
  instead of being pinned to the page's host.
- **Parameter value types.** Each parameter records the kinds of value it was seen with
  (jwt, uuid, email, integer, number, boolean, base64, string), read before masking. Items of a JSON
  array share one name (`$.events[].id`) instead of one parameter per item.
- **Echoed secrets are masked.** A cookie or credential value is masked wherever else the exchange
  repeats it (found in a real capture: a cookie echoed in a response header).
- **Structured output.** `graph.json`, `graph.graphml` and `build.svg` moved to `exports/`. The
  terminal shows what was read, what the model holds and where it went; `proxy2model` alone lists
  the six everyday commands.
- **Requires Python 3.10.**
- **The Burp extension is gone.** The command line tool reads Burp exports as before.
