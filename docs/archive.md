# Historical surface: what public archives hold

A capture shows what you walked. Public web archives show what the app *used to* expose: old API versions, retired pages, export endpoints, reset links. `--archive` asks the Wayback Machine which URLs it holds for a host and sets the answer beside the model as a **separate source of evidence: archived, never observed**.

```bash
proxy2model build history.xml -w shop --archive          # during a build (primary host)
proxy2model crawl https://shop.example.com/ -w shop --yes            # on by default for a public host
proxy2model osint shop.example.com --archive-only -w shop --yes   # ask again; refreshes a built model
proxy2model query shop "what was archived but not seen now"
```

---

### `//` What is asked, and what is not

| Source | Query | Kept |
| --- | --- | --- |
| Wayback Machine CDX API (`web.archive.org`) | `url=HOST/*`, `collapse=urlkey` (one row per distinct URL), `fl=original,timestamp,statuscode,mimetype`, images/fonts/CSS/JS filtered out by the archive, paged with a resume key | up to `--archive-cap` records (default 2,000) |

- **Nothing is sent to the host.** Requesting an archived URL against the live app would be active probing, so it is never done. Check one yourself, in an authorized session, if it matters.
- **Opt-in.** A plain `build` never asks. `PROXY2MODEL_OFFLINE=1` means no network at all: `--archive` is skipped and `osint` refuses to run.
- **Bounded.** Each request has a timeout (`--archive-timeout`, default 20 s), paging stops at the cap or after a time budget, and a busy archive (429, 5xx, a dropped connection, a timeout) is asked up to 3 times, and a failure is recorded and reported, never fatal. Common Crawl was asked too before 2.5; its rows in an older `archive.json` are dropped when it is read.
- **Cached.** The answers are saved, already redacted, in `OUT/WEBAPP/archive.json`. Later builds reuse it without asking again, with or without `--archive`. `--archive-refresh` asks again; a different primary host asks again too.

---

### `//` Redaction

Archived URLs keep whatever was in them when they were archived: reset tokens, session ids, emails in query strings. Each one goes through the same redaction as a captured request line (`ingest/redact.py`) **before it is written anywhere**, `archive.json` included:

```
https://shop.example.com/rest/user/reset-password?email=alice%40example.com&token=Zx9kQ2pLm7RtQ81
  -> https://shop.example.com/rest/user/reset-password?email=[REDACTED]&token=[REDACTED]
https://shop.example.com/reset/Zx9kQ2pLm7RtQ81aB      -> /reset/{token}
https://user:pw@shop.example.com/login                 -> https://shop.example.com/login
```

What was masked is counted by kind (`masked` in `archive.json`, `masked_values` in the model); the values are not kept. A hand-edited `archive.json` is redacted again when it is read.

---

### `//` Templates and states

Archived URLs are templated exactly as captured requests are: ids, UUIDs and tokens become placeholders (`/api/Users/42` -> `/api/Users/{id}`), page-selecting query parameters are kept, sibling slugs fold. Static assets and scanner-shaped paths (`../../etc/passwd`) are left out. Each template then gets one state, by host and template against the model's routes and endpoints:

| State | Means |
| --- | --- |
| `ARCHIVED_ONLY` | an archive holds it; this capture has no request for it. Whether the app still serves it is unknown. If code in the capture names it, `named_in_code` cites that code. |
| `ARCHIVED_NOT_FOUND` | not in this capture, and every archive record held for it answered 404 or 410 |
| `ARCHIVED_AND_CAPTURED` | the same template is in this capture; the entry cites the capture's own requests (`ev_N`) |

Archived templates never become endpoint or route nodes, so `STATIC_ONLY` / `RUNTIME_ONLY` / `BOTH`, the map, `openapi.json` and the graph describe only what the capture and its code show. They live in a layer of their own (`archive` in `model.json`), each with an id `arc_N`, its sources, first and last seen dates, the statuses the archives recorded and a redacted sample URL.

**First and last seen** are the earliest and latest archive records retrieved for a template. The Wayback Machine returns one row per URL, its first capture, so a URL may have been archived again later than `last_seen` says.

---

### `//` Where it shows up

- **report.html**: a *History* view (counts by state, then every template with first/last seen, archive status, source and whether it is in this capture) and a *Historical surface* card on the overview. The Ask box answers "what was archived but not seen now".
- **context.json**: a capped `archived` list (archived-only first) with `coverage.sections.archived`, an `archive` summary (sources, counts, provenance), an extra rule that archived is never observed, and limitations naming failed or capped sources.
- **query**: `archived` (also "what was archived but not seen now", "wayback history"). A path card (`provenance /api/x`) lists the archived template beside the endpoint; a path the capture lacks shows its archived template, labelled "archived, not observed".

---

### `//` Limits

- One host per lookup (the primary host in a build; the given host in `osint`). Other hosts of the app are not included.
- Archives see what crawlers could reach without signing in. An archived surface is not the app's full history, and a path missing from it is not proof it never existed.
- An archive record shows a URL existed when it was archived. It is not evidence the app serves it now, and not evidence anyone sent it in your capture.
