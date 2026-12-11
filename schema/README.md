# proxy2model model schema, v1

[`model-v1.schema.json`](model-v1.schema.json) is the contract for tools that read a model: a CI check, a dashboard, an AI agent. Every build writes
`model.v1.json`, whatever the traffic came from (Burp, Caido, Logger++, HAR, `browse`, `crawl`), and
`proxy2model export-v1 APP` writes it from any saved model. The MCP server's typed tools read the same document.

```
Model     { schema_version, generator, target, captured_at, roles, capture, endpoints:[Endpoint], receipts, notes:[Note] }
Endpoint  { id, method, host, path_template, params:[Param], status_families, state, named_in_js,
            roles_seen, status_by_role, cross_role_flag, cross_role_reason, evidence:[EvidenceRef] }
Param     { name, location: query|body|header|path|cookie, example, evidence_ref }
EvidenceRef { source, request_digest, ts, kind: traffic|js_reference }
Receipt   { request_digest, source, method, url, status, role, ts, request, response }   # masked
```

## The rule

**No endpoint, parameter or claim without at least one evidence reference, and every reference resolves.**

- `Endpoint.evidence` has `minItems: 1`; every `Param` carries an `evidence_ref`.
- Every `request_digest` cited anywhere has an entry in `receipts`.
- `state: observed` needs a `traffic` reference; `named_but_unreached` is backed only by `js_reference`s.

JSON Schema cannot express the last two, so `proxy2model.core.v1.check` does, and the tests
run it on every fixture.

## Canonical rules

**Endpoint id.** `"ep_" + sha256("METHOD host path_template")[:12]` in lower-case hex, with a single space between
the three parts. The same endpoint has the same id in every capture.

**Path template.** Query and fragment are dropped. A segment that is a value becomes a placeholder:
all digits → `{id}`; a UUID → `{uuid}`; 24+ hex → `{hash}`; a JWT, email, API key or card → `{jwt}`, `{email}`, ...;
an upper-case code with letters and digits (8–24) → `{code}`; a long high-entropy token → `{token}`.
A `${expr}` in a template literal, or a trailing `/` concatenation point in code, becomes `{param}`.

**State.** `observed`: at least one request in the capture hit it (any status but an all-404/410 path, which is
dropped as not part of the app). `named_but_unreached`: the page's code names it and no request hit it; its method is
`*` when the call site does not say.

**Status families.** `2xx`, `4xx`, ... of the statuses observed, sorted. `status_by_role` is the same per role.

**Cross-role.** Only when the model has two or more roles, and only for observed endpoints:
- `partial_reach` — some roles reached it, at least one never did. The roles that never tried are an untested
  authorization question.
- `status_divergence` — every role reached it and their status families differ (one got `2xx`, another `403`).

Otherwise `cross_role_flag` is `false` and `cross_role_reason` is `null`. A flag is a question to test, never a finding.

**Request digest.** `"sha256:" + sha256(source_name + "\n" + seq + "\n" + METHOD + " " + masked_url + "\n" + masked_body)`
where `source_name` is the capture file name (or `browse`, `crawl`), `seq` the request's position in it, and the URL and
body are the masked forms that also appear in the receipt. The URL carries the port when the host was seen on one port
that is not its scheme's default (`http://localhost:3000/...`); `target` does the same. Endpoint ids never include it. A digest names one captured request; it never contains or
reveals a value.

**Masking.** Receipts and examples hold masked values only: credentials, cookies and sensitive parameters become
`[REDACTED]`, secrets recognised by shape become `[REDACTED:kind]`. Names and shapes are kept.

**Ordering.** Endpoints by `host`, `path_template`, `method`; params by `location`, `name`; roles sorted; evidence
traffic first, then by capture order. The same input gives byte-identical output.

**Surface (1.1.0, optional).** `surface` holds what the capture shows besides endpoints: pages (and first-party
links never opened), scripts, hosts, third parties by registrable domain, cookies (names and attributes, never
values; analytics cookies are `tracking`, never a session), auth schemes and sign-in flows, the stack, security
headers on HTML pages, every parameter and every form. `counts.probes` and `counts.bot_detection` say how many
requests were set aside as a scanner's payloads or bot-detection sensor traffic: counted, cited in `receipts` when
another item cites them, but never pages, parameters or endpoints. A page that only answered 404/410 is not a page. Each item cites at least one `traffic` reference that
resolves in `receipts`. A document without it is still valid.

**Capture (1.1.0, optional).** `capture` says where every record of the input went:
`records = modeled + noise + excluded + rejected`, with a reason for each rejected one (`no_response`, `not_http`,
`unreadable`) and its record number. A receipt's `record` is that same number, from 1. A pane's `gap` says why its
body cannot be read (`missing`, `unreadable`, `partial`); an empty `body` with no `gap` was genuinely empty.

**Endpoint extras (1.1.0, optional).** `operations` lists the GraphQL operation names an endpoint's requests sent, and `unnamed_operations` the kinds sent without a name. `path_named_in_js` marks an observed endpoint whose path the code names without saying which method or host it calls.
`response_fields` maps each status code to the JSON leaves its responses had, as JSONPaths (`$.user.id`,
`$.items[].sku`), each with the types its values had (`integer`, `email`, `uuid`, ...). Types are read before
masking and the values dropped; object keys that look like values become `{key}`.

## Versioning

`schema_version` is SemVer. Adding an optional field is a minor bump; anything a v1 reader would reject or
misread is a major bump and a new `model-v2.schema.json`. A reader accepts any `1.x`.

## Fixtures

[`fixtures/`](fixtures) holds two HAR captures of one small app (an anonymous and a signed-in session) and
`expected-endpoints.json`, the endpoints proxy2model must find in them (checked by
`tests/test_v1_schema.py`).
