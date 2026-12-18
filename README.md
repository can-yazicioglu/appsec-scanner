<div align="center">

# AppSec Scanner

### Investigate findings. Verify the evidence.

A local application security toolkit for web scanning, access-control checks,
source analysis, ELF hardening checks, and a read-only results dashboard.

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
| Binary hardening | ELF executables and shared libraries without PIE, a non-executable stack, RELRO, immediate binding, a stack protector or FORTIFY_SOURCE, with text relocations, or with library search paths relative to the working directory | Suspected findings read from ELF headers. Files are never run |
| Dashboard | Stored scans, findings, filters, JSON exports | Local, read-only SQLite access |
| SARIF export | SARIF 2.1.0 logs for GitHub code scanning and other SARIF readers | The same redacted findings as the JSON export, with scan errors and limitations |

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

A command that exits 1 says what is wrong, as in `appsec: max_pages must be between
1 and 200` or `appsec: auth: headers must be a JSON object`. The message names the
option, field, environment variable or file at fault and never quotes a configured
value, so credentials in a configuration file stay out of terminals and CI logs.
Files and databases that cannot be read are named with the system's reason. `scan`
checks its settings before it opens the database. Any other error shows only its type.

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
covers suspected hardcoded credentials. [A05 Security Misconfiguration](https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/)
covers missing hardening and library search paths relative to the working directory in
built ELF files. The 2021 list has no memory-safety category,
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
`.git`, `.venv`, `venv`, `node_modules`, build directories and Python caches are
excluded, and so are links to folders. Folders are opened through the folder above
them and files through their folder, so symbolic links are not followed, also when a
folder or file is swapped for a link during the scan. Other links, FIFOs, sockets
and devices whose names have a supported extension are skipped with a limitation,
which leaves the scan partial. A folder that cannot be opened or listed and a file
that cannot be read are errors, and the scan goes on with the rest. Folders more
than 100 levels below the scanned folder are skipped with one limitation. On
Windows, where Python cannot open a file through its folder, folders are listed and
files opened by path. Links and junctions are skipped when their folder is listed. A
folder swapped for one after that is still listed, but each file is checked just
before it is opened, and a file whose path leads outside the scanned folder is
skipped with a limitation. Only a link swapped in between that check and the open
can still be read through. Default bounds: 500 files, 1 MB/file, 10 MB total;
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

### ELF hardening checks (unreleased)

```sh
appsec binary-scan /path/to/authorized/build/output --output results/binary.json
appsec binary-scan /usr/bin/ssh
```

`binary-scan` reads Linux ELF executables and shared libraries and reports missing
compiler and linker hardening, as checksec and Debian's `hardening-check` do, and
library search paths that make a program load libraries from the folder it is run
from. It reads the ELF header, program headers, dynamic section, section headers and
dynamic symbol table of each file with bounded reads, in Python and without other
tools. Files are never loaded, linked or run. Binary scans read files with
`os.pread` and open them through their folder, so they run on Linux, macOS and other
Unix systems, and on Windows the command exits 1. 32 and 64-bit files of either byte
order are read for any machine. The rules describe Linux user programs. Kernel
images, firmware and other bare-metal files are judged by the same rules, so their
findings may not apply.

| Rule | Reported when | Severity |
| --- | --- | --- |
| `no-pie` | the file is a fixed-address executable (ELF type `EXEC`), so address space layout randomization cannot move it | low |
| `executable-stack` | the `GNU_STACK` program header allows execution, or is missing, which glibc treats as a request for executable stacks on most machines. glibc 2.39 defaults to a non-executable stack on 64-bit PowerPC, 64-bit Arm, RISC-V and LoongArch, so a missing header is not reported there | medium |
| `writable-executable-segment` | a `LOAD` segment is both writable and executable | medium |
| `text-relocations` | the dynamic section has a `TEXTREL` entry or the `DF_TEXTREL` flag, so the loader makes the code of the file writable while it writes addresses into it | low |
| `no-relro` | no `GNU_RELRO` program header covers any bytes | low |
| `partial-relro` | RELRO is present and the file has procedure linkage table relocations (`JMPREL`), but no `BIND_NOW`, `DF_BIND_NOW` or `DF_1_NOW`, so the linker left the function addresses in `.got.plt` writable | low |
| `no-stack-protector` | the file imports functions, but no dynamic symbol is `__stack_chk_fail`, `__stack_chk_guard` or `__intel_security_cookie` | low |
| `no-fortify` | the file needs glibc's `libc.so.6` and imports functions that glibc 2.39 can check, such as `memcpy` or `strcpy`, but no `__*_chk` function | low |
| `relative-library-path` | the `RUNPATH` of the file, or its `RPATH` when it has no `RUNPATH`, holds an entry that the loader looks up relative to the working directory: an empty entry, or one that starts with neither `/` nor the `$ORIGIN` variable | medium, high for set-user-ID and set-group-ID programs whose loader still reads such an entry with raised rights |

When a header appears twice, the last one counts, as in the kernel and the GNU
loader. Each finding points at the file, with its path relative to the scanned
folder, a null line and the rule as its pattern ID. There is no source snippet. The
verification facts give the ELF class, byte order, machine and type, and the
values the rule read, such as the `GNU_STACK` flags or up to 12 of the imported
functions that FORTIFY could check. Findings map to A05 Security Misconfiguration
and stay suspected. Missing hardening makes other bugs easier to exploit but is not
a vulnerability on its own. A library search path relative to the working directory
is a weakness of its own, but whether it can be exploited depends on the folders
that the program is run from and on who can write to them.

Library search paths are read as the GNU C library's loader reads them. It reads
the path at the address in `DT_STRTAB` plus the entry, without checking `DT_STRSZ`,
splits it at colons, reads an empty entry, such as the one in `:/usr/lib` or
`/usr/lib:`, as the working directory, and ignores an empty path. `$ORIGIN` and
`${ORIGIN}` expand to the folder of the file, while `$PLATFORM` and `$LIB` expand to
relative names, such as `haswell` and `lib/x86_64-linux-gnu` on the Ubuntu 24.04
machine where this was checked, and other names, such as `$ORIGINAL` or `$FOO`, stay
as written. The loader searches these folders before the system library folders, so
a library put in such a folder runs with the rights of the user who runs the program.

The kernel runs a set-user-ID program, or a set-group-ID program with group execute
permission, with the rights of the file's owner or group, and its loader then works
in secure mode. In that mode the GNU loader drops the relative entries that use
`$ORIGIN` and still reads the other ones, so such a program is reported as high when
a relative entry is left, and as medium otherwise. A shared library does not run as a program
and stays medium. File capabilities are not read.

Files that need musl's C library, `libc.so` as musl-gcc links it or `libc.musl-*` as
on Alpine, are read as musl reads them: it splits at newlines too, skips empty
entries and folders that can never fit its 512-byte path buffer, ignores a path that
names anything but `$ORIGIN`, and in secure mode ignores a program's whole path if it
uses `$ORIGIN`. The needed library names that decide this are read like the path.
Android programs also need `libc.so` and are read the same way, which was not checked
against Android's loader.

The verification facts name the dynamic tag that was read and give up to 12 of the
relative entries, each cut at 256 bytes, and their count, whether the kernel raises
the rights of the file as a program (`setuid_or_setgid`) and, if so, how many of the
relative entries secure mode leaves (`secure_mode_entry_count`). A path is read up to
64 KiB and no further than the bytes of its segment in the file. A writable segment
that is longer in memory than in the file goes on in zeros, so a path that reaches its
end ends there. When the read stops before the path ends, the last entry that was read
is not checked, and a musl path is not checked at all.

A folder scan examines every regular file below it, up to `--max-files` (default
10,000, at most 100,000), and skips files that are not ELF executables or shared
libraries, such as object files, core files and separate debug files, whose code
sections are empty, as `objcopy --only-keep-debug` writes them. Each folder is
opened through the folder above it and symbolic links are never followed, also when
a folder is swapped for a link during the scan. Links are skipped without a note,
because library folders hold many version links whose targets are scanned anyway.
`.git`, `.venv`, `venv`, `node_modules` and `__pycache__` are skipped, but `build`
and `dist` folders are scanned. A folder or file that cannot be read is an error,
and the scan goes on with the rest. Folders more than 100 levels below the scanned
folder are skipped with one limitation. Bytes of a file name that are not UTF-8 are
stored as `\xNN` escapes. A single file must start with the ELF magic number, or the
command exits 1.

The stack protector and FORTIFY checks read the dynamic symbol table. They skip Go
programs, found by a `.go.buildinfo`, `.note.go.buildid` or `.gopclntab` section,
and Rust programs, because neither language uses these C mechanisms. A Rust program
is found by `rustc version` in its `.comment` section or, as distribution packages
often strip that section, by two texts of the Rust standard library in its `.rodata`
section: the `RUST_BACKTRACE` variable name and a `library/std/src/` source path.
That section is searched only when a symbol check would report the file. A static
Go program is not checked for RELRO either, as it has no global offset table to
protect. Programs that are statically linked or import no functions, and files whose
section headers or dynamic symbol table cannot be read, get a scan limitation such
as `Stack protector and FORTIFY not checked, statically linked: bin/tool`, which
leaves the scan partial. A shared library that imports no functions is not checked
for them, without a note. Only files that name glibc's `libc.so.6` among their
needed libraries are judged for FORTIFY. Static PIE programs and programs for the
musl loader resolve every function at startup, but without `-z now` the linker still
leaves the function addresses in `.got.plt` writable, so they are reported for
partial RELRO like others.

Both symbol checks infer the build from what the linker kept. A function gets a
stack canary only when the chosen option asks for one, and `-fstack-protector-strong`
skips functions without arrays or address-taken locals, so a small program built
with it can be reported. A program built with FORTIFY can be reported when no call
had a buffer size known at compile time. A program that mixes C or C++ with Rust
code, such as Chromium, counts as Rust and is not checked. Debug information and
recorded compiler options are not read. Malformed files are errors with a fixed
reason, such as `Cannot analyze bin/tool: the dynamic segment is empty.`, and leave
the scan partial, or failed when nothing was analyzed. Reads stop at the Linux
loader's 64 KiB of program headers, 1 MiB of dynamic entries, 64 KiB of `.comment`,
64 KiB of a library search path and 64 MiB for each section header, symbol and
string table and for the `.rodata` search. Names are compared up to 256 bytes, so a
crafted string table cannot make each lookup copy more.

## SARIF export (unreleased)

```sh
appsec source-scan . --format sarif --output results/appsec.sarif
appsec source-scan tests/fixtures/source --format sarif --path-prefix tests/fixtures/source --output results/source.sarif
appsec export SCAN_ID --format sarif --output results/export.sarif
```

`--format sarif` writes a [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
log instead of the JSON export, for GitHub code scanning, editors and other tools that
read SARIF. `export` takes it, and so do `scan`, `source-scan` and `binary-scan` for
their `--output` file. Without `--output` a scan command refuses it, because the
command prints only a summary. JSON stays the default. The log holds the same redacted
findings as the JSON export, one result each, and no time of its own, so exporting a
scan twice gives the same file.

Each rule with results is listed once. Its ID is the check ID, its name a Pascal-case
form of it such as `SqlConstruction`, and its texts are the title, description and
remediation of its findings. Web rules, whose titles depend on the confidence, get one
description that covers both. Rules carry the tag `security`, the OWASP category such as
`OWASP-A03:2021`, and the CWE IDs they look for, written as GitHub and CodeQL write them:
`external/cwe/cwe-089` for SQL construction and SQL injection, `cwe-095` for `eval`,
`cwe-798` for hardcoded secrets, `cwe-078` for shell commands, `cwe-134` for format
strings, `cwe-120` for the three buffer size rules and also `cwe-242` for
`unbounded-read`, which covers `gets`, `cwe-079` for cross-site scripting, `cwe-639`
for IDOR and `cwe-427` for library search paths relative to the working directory. The
other binary rules report a missing protection rather than a weakness and have no CWE
tag. A finding's severity becomes the result's level: `error` for critical and high,
`warning` for medium and `note` for low and informational. A rule's highest severity
gives the `security-severity` score that GitHub sorts alerts by: 9.5 for critical, 8.0
for high, 5.5 for medium and 2.0 for low. The message of a suspected finding ends with
`Suspected, manual review required.`, and each result keeps the severity and confidence
in its properties and the finding ID as its `guid`.

Source findings point at their file and line. Binary findings concern a whole file, so
they point at the file without a line. Paths stay relative to the scanned folder, or to
the folder that holds a scanned file, under the base `%SRCROOT%`, and characters that a
URI cannot hold, such as spaces, are percent-encoded. A file name that is not UTF-8
keeps the `\xNN` escapes it is stored with, so its URI names no file. GitHub reads a
relative path from the root of the repository, so scan from that root, as in
`appsec source-scan .`, or give the scanned folder's path in the repository with
`--path-prefix`. The scan does not keep the prefix, so give it to `export` again. Web
findings point at their URL, with the method and parameter in the message. Redaction
can leave `[REDACTED]` anywhere in a stored URL, even in its host, and that is
percent-encoded too. GitHub code scanning takes results in files only and rejects an
upload whose locations are web URLs, so upload the logs of source and binary scans
there.

The scan's errors become error notifications and its limitations warning notifications,
and the invocation counts as successful only for a completed scan. The run's properties
hold the scan ID, type, scope and status and the export filters. To send a log to
GitHub, upload it with the `github/codeql-action/upload-sarif` action, which also gives
results with a line the fingerprints that GitHub uses to follow an alert across commits.
Binary findings get none, and GitHub's documentation warns that results without
fingerprints can show up as duplicate alerts. Give each upload its own `category` when
one workflow uploads more than one log. GitHub closes an alert that a later log of the
same category no longer holds, so upload logs of completed scans only. A partial or
failed scan exits 2, which stops a workflow job before its later steps unless they are
set to run anyway.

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
