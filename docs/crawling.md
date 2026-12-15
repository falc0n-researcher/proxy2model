<img src="../assets/readme/doc-crawling.svg" alt="proxy2model docs 02: Crawling a running app" width="100%">

`proxy2model crawl` builds the same model from a live app, with no proxy and no export, and no one at the keyboard (to use the app yourself while it records, see `browse` in [capture.md](capture.md#-your-own-browser)). With Chrome or Chromium installed it runs the app in a real browser, so JavaScript executes and the real XHR/fetch traffic is recorded. It clicks through menus and buttons, submits safe forms, follows hash and history routes, then requests the GET endpoints the scripts name that the UI never fired. Without a browser it falls back to a static crawler (links, forms, sitemap, assets).

```bash
proxy2model crawl https://shop.example.com/ -w shop --yes      # role anon, osint and archive by default
proxy2model crawl https://shop.example.com/ -w shop --yes --role user \
    --auth-login /rest/user/login --auth-body @login.json --auth-token authentication.token
proxy2model cross-role shop --low anon --high user
```

Traffic passes through the same parser and redaction as an export, in memory. Nothing raw is written; `--save-xml` is an opt-in raw export. Defaults are 3,000 requests, 10 minutes, depth 12 and 25 clicks per page state; the model is named after the whole host (`shop.example.com`, `localhost-3000`), so two apps on one domain never share a model, unless `-w` names it. When a limit is reached, or Chrome stops, the crawl builds from what it fetched. Forms are filled with values each field accepts (its own pattern, length and range), so a Submit button the app keeps disabled until the form is valid becomes clickable; a form whose Submit stays disabled is left alone. A click that finds nothing new (no new request, route or link) is not repeated on other pages, and after three such clicks on look-alike elements (product cards, table rows) the rest of that kind are skipped. Tune with `--max-requests` (0 removes the cap), `--max-seconds`, `--max-clicks`, `--depth`, `--per-template-cap`, `--threads` and `--delay`.

While it runs, one line shows the elapsed time, a bar against the nearer limit (time or requests), the counts so far and the page being worked on; piped or in CI it prints a plain line every 15 seconds instead. Each stage ends in a `✓`, `!` or `✗` line, failures say why, and a `note` says what a result means, such as a login wall when only one page was reached. `-q` prints only errors and the report path; `-v` adds every page and every skip count.

A crawl needs fewer flags than a build. With no cookie, header, token, login or journey it is anonymous, so its role is `anon` unless `--role` says otherwise. For a public host it also runs light recon (`--osint`: DNS, TLS, headers, certificate transparency) and asks the Wayback Machine which URLs it holds (`--archive`): the historical surface, set beside what the crawl reached, archived and never observed, asked of the archive and never the target (see [archive.md](archive.md)). Turn either off with `--no-osint` or `--no-archive`. For localhost, a private address or a `.test`/`.local` name both stay off unless asked for, since public services know nothing about them. A build from a file stays offline: there both are opt-in.

---

### `//` Safety

Only crawl targets you are authorized to test.

| It always | It never |
| --- | --- |
| refuses to run without `--yes` and prints the target first | crawls without that confirmation |
| stays on the start origin plus `--scope` hosts; out-of-scope requests are blocked before they are sent | follows a link off-scope (subdomains only with `--include-subdomains`) |
| skips destructive-looking URLs and never clicks `logout`, `delete`, `remove`, `purge`, ... | follows them to see what happens |
| answers `confirm()` with cancel and denies downloads | accepts a confirmation for you |
| never submits a form with a password field | types a password it was not given |
| lets the app make its own in-scope requests | allows a non-GET under `--read-only` |

---

### `//` Screenshot

An anonymous browser crawl also captures the start page and shows it on the report overview. A crawl that is
signed in, or that runs a journey, does not, because a signed-in page can show someone's data and pixels are
not masked. Use `--screenshot FILE` (on `build` or `crawl`) to attach your own PNG, JPEG or WebP, or
`--no-screenshot` to skip the capture. The picture is saved as `screenshot.jpg` next to the report.

---

### `//` Journeys

A crawler cannot register, log in or check out on its own. A journey is a short JSON file that does, in the same browser session, before the crawl:

```json
{ "name": "customer",
  "steps": [
    {"request": {"method": "POST", "path": "/rest/user/login",
                 "json": {"email": "${env:SHOP_EMAIL}", "password": "${env:SHOP_PASSWORD}"},
                 "extract": {"token": "authentication.token"}}, "required": true},
    {"set_header": {"Authorization": "Bearer ${token}"}},
    {"goto": "/#/basket"},
    {"click": {"text": "Checkout"}}
  ] }
```

```bash
SHOP_EMAIL=... SHOP_PASSWORD=... proxy2model crawl https://shop.example.com/ -w shop --yes \
    --role user --journey checkout.json
```

Steps: `goto` `click` `fill` `press` `wait` `wait_for` `wait_idle` `request` `set_header` `set_storage` `set_cookie` `scroll`. `extract` saves reply fields as variables, `expect` checks the status, and `${env:NAME}` and `--var name=value` supply values. Files are validated before anything is sent. A failed step is reported by number; the journey continues unless the step is `"required": true`. Journey steps skip the destructive-looking filter but still obey scope, `--read-only` and `--yes`. `--journey-only` skips the autonomous crawl. A sample is in [`samples/journeys/`](../samples/journeys/).

---

### `//` What to expect

A crawler reaches what it can click and what the scripts name. Sign-ups, checkouts and other
state-changing flows need a journey or a real session (`browse`, or an export).

---

<sub>[← 01 · Capturing traffic](capture.md) &nbsp;·&nbsp; [field manual](../README.md#-field-manual) &nbsp;·&nbsp; [03 · How it works →](model.md)</sub>
