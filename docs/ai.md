<img src="../assets/readme/doc-ai.svg" alt="proxy2model docs 05: Using it with an AI" width="100%">

Give an AI the evidence package instead of raw traffic.

```bash
proxy2model history.xml --webapp shop
cat proxy2model-out/shop/context.json
```

---

### `//` Or let an agent ask (MCP)

`proxy2model mcp` serves your built models to any MCP client (Claude Code, Claude Desktop, Cursor, ...).
The agent gets the same cited answers as the CLI: `list_models`, `query`, `bql`, `cross_role`, `builds`,
`diff`, `gaps`, `openapi`. It is read-only and only sees the folder you give it.

Five more tools answer in JSON over the [v1 model](https://github.com/falc0n-researcher/proxy2model/tree/main/schema).
Inputs are typed and checked, lists are capped, bodies are cut at 4,000 characters:

| Tool | Answers |
| --- | --- |
| `list_endpoints(app, filter, limit)` | endpoints by `state`, `method`, `host`, `path_contains`, `role`, `cross_role_only` |
| `endpoint_detail(app, id)` | one endpoint: params with masked examples, status by role, every evidence reference |
| `unreached_surface(app)` | what the app's code names that the capture never reached, and the script that names it |
| `auth_matrix(app, flagged_only)` | endpoint × role: the status families each role got, `null` where it never tried |
| `evidence(app, ref)` | the masked request and response behind a `request_digest` |

```bash
claude mcp add proxy2model -- proxy2model mcp --out /absolute/path/to/proxy2model-out
```

Other clients take the same command in their config:

```json
{"mcpServers": {"proxy2model": {"command": "proxy2model", "args": ["mcp", "--out", "/absolute/path/to/proxy2model-out"]}}}
```

---

### `//` What is in it

- limitations: what the whole capture could not show (scripts not read, bodies missing, records it could not use, no roles), kept at any `--cap`
- shape: counts, with `endpoints_observed` apart from `endpoints_code_only` (named in code, never requested)
- endpoints: state (`STATIC_ONLY`, `RUNTIME_ONLY`, `BOTH`), statuses, parameter names, roles, credential kinds, callers
- routes, scripts, third parties, GraphQL operations
- trust: auth schemes, cookies and their flags
- secrets: kind, length and entropy only, never the value
- unknowns: each gap with what is known and the next step; those about the whole capture are never cut
- archived (only after `--archive`): templates public web archives hold, each `arc_N` with its state, sources and first/last seen, archived-only first and capped like the rest; an `archive` summary says where they came from. They are never observed: only an `ev_N` shows something happened in the capture
- coverage and evidence: every `ev_N` cited, resolved to method, host, path, status, role and its file's `record` number; unusable records by file and number, never content

---

### `//` Rules it carries

- Cite an evidence id for every claim.
- Do not name an endpoint, route or parameter that is not in the package.
- State unknowns; do not guess authorization behaviour.
- Output hypotheses and how to test them, not findings.
- `REFERENCES` edges are inferred from code; only observed facts happened.
- With `--archive`: entries in `archived` come from public web archives; call them archived, never observed.
- Absence from the package is not absence from the capture: lists are capped, and `coverage.sections` says, per list, how many were included, how many omitted and whether it is complete. Absence from a complete capture is still not absence from the application.

---

### `//` Lenses

Each section holds 40 items by default (`--cap N`). `--lens` decides what survives:

| `--lens` | Keeps |
| --- | --- |
| `attention` (default) | all, ordered by interest: code-only, privileged-looking, role-reached first |
| `auth` | endpoints that carried credentials or were reached by a role |
| `all` | all, in model order |

---

### `//` Prompting

Ask for a plan grounded in the package: "What does each endpoint reach, how can the open questions be checked safely, and what stays uncertain? Cite evidence ids. Name nothing that is not in the package."

The package is provider-agnostic. Paste it into any chat model or give the file to a coding agent. A no-install playbook that walks an AI through the method is in [`skill/`](../skill/).

---

### `//` Size

The package grows with the app's structure, not its bytes: about 6k tokens for the 17-request sample, about 38k for the 417-request Juice Shop capture, whose decoded text traffic is about 161k (about 440k if image and font bodies are counted byte for byte). These are estimates, characters ÷ 4, the same for both sides; a real tokenizer usually counts dense JSON higher, so measure with your model's tokenizer before relying on a figure. `token_estimate` in `context.json` is this estimate for the bare package; the report's **Copy for AI** shows the estimate for the exact text it copies, prompt included, and copies compact JSON. The package is capped, and `coverage.sections` says, per list, what was cut.

---

<sub>[← 04 · Querying the model](querying.md) &nbsp;·&nbsp; [field manual](../README.md#-field-manual)</sub>
