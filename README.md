<div align="center">

# AppSec Scanner

### Investigate findings. Verify the evidence.

A local application security toolkit for web scanning, access-control checks,
source analysis, and a read-only results dashboard.

[![Scanner checks](https://github.com/can-yazicioglu/appsec-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/can-yazicioglu/appsec-scanner/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Version](https://img.shields.io/badge/version-0.4.0-0d9488)](https://github.com/can-yazicioglu/appsec-scanner/tree/v0.4.0)
[![MIT License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[Quick start](#quick-start) · [Capabilities](#capabilities) · [Documentation](#documentation) · [Contributing](CONTRIBUTING.md)

</div>

![Read-only dashboard displaying labeled synthetic fixture records](docs/assets/dashboard-fixture.png)

<p align="center"><em>Dashboard preview using synthetic fixture records. Scans run from the CLI.</em></p>

## Why this project?

Security findings need context. AppSec Scanner keeps **severity** and **confidence**
separate, distinguishing verified behavior from indicators that need manual review.
It brings bounded testing, minimized evidence, SQLite history, and JSON exports
into one local workflow.

Built with Python, Requests, BeautifulSoup, optional Playwright, SQLite, and Flask.
A portfolio and learning project with explicitly documented coverage.

## Capabilities

| Area | What it does | Evidence standard |
| --- | --- | --- |
| Web discovery | Static links/forms, SPA traffic, explicit endpoints | Exact hostname allowlist and bounded requests |
| XSS | Reflection checks and supported GET query execution in Chromium | Expected probe alert required for confirmation |
| SQL injection | Repeated baseline, boolean, and control comparisons | Stable differential behavior; errors alone stay suspected |
| IDOR | Explicit JSON resources across two verified accounts | Matching resource identity and protected content required |
| Source analysis | Python/JavaScript SQL construction, eval, secret-like literals. Opt-in C/C++ shell commands and format strings built from non-literal values, and buffer copies, writes and reads without a size limit | Suspected findings; source is never executed |
| Dashboard | Stored scans, findings, filters, JSON exports | Local, read-only SQLite access |

## Quick start

Requires **Python 3.11+**. Try a local source fixture first; no Docker or browser required.

```sh
git clone https://github.com/can-yazicioglu/appsec-scanner.git
cd appsec-scanner
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
appsec source-scan tests/fixtures/source --output results/source-fixture.json
appsec dashboard
```

Open **http://127.0.0.1:5000**. On Windows PowerShell, activate with
`.venv\Scripts\Activate.ps1`.

### Web scanning with a local Juice Shop lab

Requires Docker Compose and the optional browser dependencies:

```sh
python -m pip install -e '.[dev,browser]'
python -m playwright install --with-deps chromium
docker compose up -d juice-shop
appsec scan --config examples/juice-shop.json --output results/juice-shop.json
appsec scans
appsec export SCAN_ID --output results/export.json
appsec dashboard
```

Replace `SCAN_ID` with an ID from `appsec scans`. Docker builds and live
Juice Shop/DVWA runs remain unverified in the [verification record](docs/verification.md).

Only scan systems you own or have approval to test. Every run requires an
explicit exact hostname allowlist. Subdomains are not implicitly approved.
`--static` discovers HTML links/forms; `--spa` renders pages and observes API
traffic; `--manual --endpoint 'http://127.0.0.1:3000/path?q=test'` targets explicit
GET inputs. POST form/JSON endpoints require config plus `--allow-post`.
POST requests can change application state. These modes share scope enforcement.

Exit codes: 0 completed, 1 invalid configuration/storage operation, 2 partial or
failed scan. A completed scan describes only the selected bounded checks; it
does not certify an application secure. Inspect errors and limitations.

Defaults: 20 pages, depth 3, 40 endpoints, 8 parameters per endpoint, 400 total
requests, 180-second scan budget, 5-second per-request timeout, 1 MB response
limit (the Juice Shop example allows 8 MB for SPA assets), 5 redirects, 500 ms SPA settle time. Budgets include verification and
authentication. No brute-force resource enumeration or data extraction.
The wall-clock budget is cooperative; see [architecture](docs/architecture.md).
`--max-response-bytes` can adjust body limits up to 20 MB. `--allow-post` gates
injected POST probes; SPA application scripts can make ordinary POST requests.

## Evidence and mappings

Severity estimates impact; confidence records proof. Reflection and database
errors alone are **suspected**. XSS becomes confirmed only after Playwright
observes an alert containing the probe's unpredictable identifier. GET query
execution is supported; POST reflection remains suspected. SQLi requires three
stable baseline/true/false/independent-control rounds, including reversed order;
dynamic responses conservatively remain unconfirmed. No timing-based claims.

Mappings explicitly use **OWASP Top 10:2021**, not a mixture of editions.
[A03 Injection](https://top10.owasp.org/2021/A03_2021-Injection/) covers XSS, SQLi,
SQL construction, eval, shell commands, format strings and the C/C++ buffer size rules.
[A01 Broken Access Control](https://top10.owasp.org/2021/A01_2021-Broken_Access_Control/)
covers IDOR, and [A07 Identification and Authentication Failures](https://top10.owasp.org/2021/A07_2021-Identification_and_Authentication_Failures/)
covers suspected hardcoded credentials. The 2021 list has no memory-safety category,
so the buffer size rules use A03, whose mapped CWEs include CWE-20 Improper Input
Validation. Pattern findings are contextual mappings, not claims that a complete
OWASP category was assessed.

The [data contract](docs/data-contract.md) defines persistence and export.
Secrets are redacted before persistence, and response evidence is minimized.
Keep real credentials in environment variables or ignored `local/` files.

## Authentication and dashboard (v0.2)

```sh
# Set these interactively in your shell; don't commit actual values.
read -r -p 'Test account email: ' APPSEC_EMAIL; export APPSEC_EMAIL
read -r -s -p 'Test account password: ' APPSEC_PASSWORD; export APPSEC_PASSWORD
appsec scan --config examples/juice-shop.json --auth examples/auth-juice-shop.json
appsec --db results/appsec.db dashboard --port 5000
```

Open http://127.0.0.1:5000. The dashboard reads existing results and exports JSON;
scans remain CLI-driven. It uses SQLite read-only connections and has no scan
initiation or mutation routes. Use on loopback; it is not a multiuser hosted app.

Authentication accepts `cookies`, `bearer_token`, limited auth `headers`, and
origin-scoped `local_storage`. `${ENV_NAME}` values are resolved without logging
them. Automated `login` supports form or JSON, optional HTML CSRF field fetching,
and a JSON `token_path` with optional `token_cookie` and `local_storage_key`.
The Juice Shop example sets both because the inspected whoami route reads a
token cookie. Login requires a `verify` endpoint with explicit JSON field
or body-content assertions. HTTP 200 alone is insufficient. See example configs
and [component documentation](docs/dashboard.md). MFA, CAPTCHA and arbitrary
interactive SSO are not automated; supply an existing authorized test session.

Authenticated requests, SPA discovery and browser XSS verification share the
session. Credentials are confined to the exact target origin; cross-origin
redirects are blocked even when both hosts are approved. Browser HTTP uses the
scoped requests transport (with TLS verification), service workers/WebSockets
are blocked. This changes browser transport behavior; streaming, client TLS,
redirect-relative navigation and unusual cookie flows may differ from a normal
browser. Scope is a hostname policy, not a DNS pinning/network firewall policy.

## IDOR and DVWA (v0.3)

See [target setup and coverage](docs/targets.md) for the pinned DVWA 2.5 Docker
profile, database initialization, low-security settings and authenticated scan.

The IDOR check accepts exactly two isolated accounts with explicit verified
identities and an explicit list of resources. Each resource declares its owner,
other account, expected other-account outcome (`deny` or `allow`), JSON identity
fields and separate protected-content assertions. Owner access is checked first
in each of two rounds. The non-owner must retrieve matching resource identity
**and protected content** to confirm a denied access violation. Status alone,
login HTML, failed owner baselines and intentionally shared access do not confirm
IDOR. Read-only JSON GET resources only; no ID enumeration or write operations.
Assertions must identify private content according to the application's actual
policy; a public ID/name alone is insufficient.

Run the controlled fixture in one terminal with `python -m tests.fixtures.lab`.
In another, set the synthetic fixture values (these are not real credentials):

```sh
export FIXTURE_OWNER_SESSION=fixture-session-alice
export FIXTURE_OTHER_SESSION=fixture-session-bob
export FIXTURE_PRIVATE_VALUE=fixture-private-alice
appsec scan --config examples/idor-fixture.json --output results/idor.json
```

Copy the example to ignored `local/` for your own authorized API. Credentials
remain environment-backed; protected assertion values never appear in exports.

## Local source scanning (v0.4)

```sh
appsec source-scan /path/to/authorized/source --output results/source.json
appsec source-scan tests/fixtures/source --output results/source-fixture.json
appsec source-scan tests/fixtures/native --language c --language cpp --output results/native-fixture.json
appsec --db results/appsec.db dashboard
```

Python uses the standard-library AST; JavaScript uses lightweight lexical and
pattern checks. Rules flag constructed SQL strings, direct `eval` calls and
literal values assigned to secret-like names. Every result is **suspected** and
requires manual review. No taint/data-flow analysis, dependency audit, full
JavaScript syntax validation or exploitability proof is claimed. Indirect calls,
obfuscation, unusual syntax and cross-file flows can be missed; fixtures and
constant expressions may be false positives. Source is never imported/executed.

Locations are source-relative paths and one-based lines. Quoted source literals
and comments are masked before evidence is stored, including multiline literals,
and in JavaScript so are template literals with their `${}` substitutions and
regular expression literals. Whether a JavaScript `/` divides or starts a regular
expression depends on the code before it: it starts one after `=`, `(`, `return`,
a block or the condition of an `if`, and divides after a name, a number, a
literal, `)`, `]` or the `}` of an object literal. JSX in `.js` files is read
too: the `/` of a closing tag such as `</div>` starts no regular expression, a
quote right after a word, as in `Don't`, opens no string, and attribute strings
may span lines. A quoted string that is never closed masks the rest of its line,
and a comment or template literal that is never closed masks the rest of the
file. A template literal counts as constructed SQL by its own text, not by the
code in its substitutions. Evidence quotes the reported line. Lines end at LF or
CRLF, and in Python also at a lone CR, as Python counts them. Form feeds and
Unicode line separators such as U+2028 do not end a line, so they do not move
evidence or its masks to another line.
Symlinks are skipped; `.git`, `.venv`, `venv`, `node_modules`, build directories
and Python caches are excluded. Default bounds: 500 files, 1 MB/file, 10 MB total;
CLI flags can adjust them. Supported extensions: `.py`, `.js`, `.mjs`, `.cjs`, and
the C and C++ extensions listed below. Parse/read errors, unexpected internal errors
and reached limits produce failed/partial status. UTF-8 source only, with or without
a byte order mark.

### C and C++ (unreleased)

```sh
appsec source-scan /path/to/authorized/source --language c --language cpp
```

Directory scans read Python and JavaScript unless `--language` is given, so
existing scans keep their results. Each `--language` adds one of `python`,
`javascript`, `c` or `cpp`, and naming any language replaces the default set. `c`
selects `.c` and `.h` files. `cpp` selects `.cc`, `.cpp`, `.cxx`, `.hh`, `.hpp`,
`.hxx`, and as in GCC the upper-case `.C` and `.H`. A single file is scanned by its
extension. If `--language` is also given and leaves out that file's language, the
scan is refused.

C and C++ files use a lexical scanner. Comments, string and character literals and
C++ raw strings are masked before matching. A string or character literal that is
never closed masks the rest of its line, and an unclosed block comment or raw string
masks the rest of the file. Lines end at LF or CRLF. Five rules report calls:

* `command-execution`: `system` and `popen` with a command that is not a string
  literal, including `std::system` and the Windows `_popen`, `_wsystem`, `_wpopen`,
  `_tsystem` and `_tpopen` forms. `system(NULL)`, which only checks that a shell
  exists, is not reported, also with a cast such as `(char *)NULL`.
* `format-string`: a format that is not a string literal in `printf`, `fprintf`,
  `sprintf`, `snprintf`, `dprintf`, `asprintf`, `syslog`, the wide `wprintf`,
  `fwprintf` and `swprintf`, and the Windows `_tprintf`, `_ftprintf`, `_snprintf`
  and `_snwprintf`.
* `unbounded-copy`: a source that is not a string literal in `strcpy`, `strcat`,
  `stpcpy`, the wide `wcscpy`, `wcscat` and `wcpcpy`, and the Windows `_tcscpy`,
  `_tcscat`, `_mbscpy`, `_mbscat`, `lstrcpy` and `lstrcat` forms. None of them is
  given the size of its destination.
* `unbounded-write`: `sprintf`, `vsprintf` and the Windows `_stprintf`,
  `_vstprintf`, `wsprintf` and `wvsprintf` forms, unless the format is a literal
  whose every conversion has a maximum length that the format sets. Integers,
  characters, pointers, `%e`, `%g`, `%a` and a `%s` with a precision such as
  `%.32s` have one. A `%s` without a precision, `%f`, which prints all 309 integer
  digits of the largest double, the Windows `%Z` for counted strings, a width or
  precision taken from an argument as in `%.*s`, and a format that is not a readable
  literal do not.
* `unbounded-read`: `gets` and its `_getws` and `_getts` forms, which never limit
  their input, and a `%s`, `%S` or `%[` conversion without a maximum field width in
  the format of `scanf`, `fscanf`, `sscanf`, the wide `wscanf`, `fwscanf` and
  `swscanf`, and the Windows `_tscanf`, `_ftscanf` and `_stscanf`. A width as in
  `%63s`, assignment suppression as in `%*s` and the POSIX `%ms`, which allocates
  the buffer, are not reported.

These count as literal: adjacent literals, `__FILE__` and the other predefined
string macros, a macro joined to a literal as in `"%" PRIu64` or `PROG ": %s"`, an
object-like macro whose every definition in the same file is literal by these rules,
parentheses or a cast around a literal, the gettext lookups `_`, `gettext`,
`dgettext`, `dcgettext`, `ngettext`, `dngettext` and `dcngettext`, the gettext
marker `N_`, and the Windows `_T`, `_TEXT`, `__T`, `TEXT` and `__TEXT` macros around
a literal. A translation can be longer than its original, so for `unbounded-copy`
and `unbounded-write` a gettext lookup is not literal. `N_` only marks a literal for
translation and the Windows macros only make it wide, so they keep its length. The
formats of `unbounded-write` and `unbounded-read` are read from their literals,
escapes included, with the `inttypes.h` `PRI` and `SCN` macros, parentheses, casts,
`N_` and the Windows macros. `unbounded-read` also reads every choice of a gettext
lookup, because a translation keeps the conversions of its original. Any other macro
in a format leaves it unread, as in `"%" OFF_FMT "u"`, and so does a string macro
defined in the same file, so `sprintf` reports it and `scanf` does not. A call with
a literal before its command, format or source argument, such as the C++
`swprintf(buffer, L"%ls", text)` overload or `sscanf` of a literal string, is left
alone. Explicit member calls such as `obj.printf(...)` and `ptr->system(...)`,
functions in other namespaces or class templates, and declarations are not reported.

All five rules map to A03 Injection and every result is suspected. The buffer size
rules look for CWE-120, classic buffer overflows, and `gets` is also CWE-242, an
inherently dangerous function. They know no buffer sizes and follow no data flow. A
copy into a buffer that was sized for it, as after `malloc(strlen(s) + 1)`, is
reported, and a short literal or a `%d` can still overflow a smaller buffer. Calls
that take a size, such as `strncpy`, `snprintf` and `memcpy`, are not checked. Files
are never compiled or preprocessed. Macros from included headers or other files are
not expanded, so `printf(FMT)` is reported when `FMT` comes from a header.
Conditional compilation is not evaluated and macro bodies are skipped. The `v`
variants such as `vprintf` and `vscanf` are not checked by `format-string` and
`unbounded-read`, because they forward a format that a wrapper function received,
and calls of such wrappers are not followed. A `vsprintf` with such a format is
reported, because that format can print text of any length. A choice between
literals, as in `done ? "%d" : "%u"`, is not literal, so `unbounded-read` leaves it
unread and the other rules report it. An identifier directly before the name, alone
or followed by `*` or `&`, reads as a return type, so a statement macro without a
semicolon or an expression such as `mask & system(cmd)` hides that call. Inside a
class, a call of a member function named `system` or `printf` without `this->` is
reported. The fixtures in `tests/fixtures/native` are text only and are never built.

## Reproduce the portfolio demo

Install the browser extras first if you used only the source-scanning quick start.

```sh
python -m pip install -e '.[dev,browser]'
python -m playwright install --with-deps chromium
python -m examples.generate_samples
appsec --db results/fixture-demo.db dashboard
```

The generator starts an ephemeral loopback fixture, makes actual DAST/IDOR
requests, runs Chromium execution verification, scans the source fixtures, and
writes three clearly named JSON samples under `examples/`. It also leaves results
in `results/fixture-demo.db` for the dashboard. The checked-in samples demonstrate
four DAST findings (two confirmed, two suspected), one confirmed fixture IDOR
finding, and six suspected SAST findings. They are **not Juice Shop/DVWA results**.

## Development

```sh
pytest -q
ruff check appsec tests examples
docker compose --profile tools run --rm scanner
docker compose --profile tools up -d dashboard
```

Run the container scanner at least once before starting the container dashboard.
They share the named `results` volume; the dashboard mounts it read-only. Local
CLI runs use `results/appsec.db` instead. Container export:
`docker compose --profile tools run --rm scanner export SCAN_ID > results/export.json`.

Controlled test fixtures are deliberately vulnerable and bind loopback only.
Target findings are never inferred from fixture results. PortSwigger support is
a future direction beyond v0.4.

## Documentation

| Guide | Contents |
| --- | --- |
| [Architecture](docs/architecture.md) | Scope, transport, budgets, and scan pipeline |
| [Data contract](docs/data-contract.md) | Finding schema, confidence, storage, export |
| [Dashboard](docs/dashboard.md) | Views, filters, local operation |
| [Target setup](docs/targets.md) | Juice Shop and DVWA setup and coverage gaps |
| [Verification record](docs/verification.md) | Observed checks and remaining limitations |

## Contributing

Bug reports, documentation improvements, and focused pull requests are welcome.
See [CONTRIBUTING.md](CONTRIBUTING.md). For vulnerabilities in the scanner itself,
see [SECURITY.md](SECURITY.md).

## License

[MIT License](LICENSE) · Copyright © 2026 Can Yazicioglu.
Third-party dependencies and lab targets retain their own licenses.


## Author and current profile

[Can Yazıcıoğlu](https://canyazicioglu.com) · [Research](https://canyazicioglu.com/research.html) · [LinkedIn](https://www.linkedin.com/in/canyaziciogluln/) · [ORCID](https://orcid.org/0009-0002-5685-7479)
