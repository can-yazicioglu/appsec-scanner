# Data contract — schema 1

CX owns this contract, migrations and writes. CL explicitly agreed to this
interface on 2026-09-24 before implementation. CL owns serialization and UI.

## Migration and storage

SQLite `PRAGMA user_version=1`. Forward, transactional migrations only; reject
newer versions. Back up before any future migration; no automatic downgrade.
Foreign keys enabled. SQL parameters are always bound.

`scans`: `id TEXT PRIMARY KEY` (UUID), `scope TEXT NOT NULL` (redacted target URL
or source scope), `scan_type TEXT NOT NULL` (`DAST`, `SAST`),
`started_at TEXT NOT NULL`, `finished_at TEXT NULL`, `status TEXT NOT NULL`
(`running`, `completed`, `partial`, `failed`), `errors TEXT NOT NULL` and
`limitations TEXT NOT NULL` (JSON arrays of strings).

`findings`: `id TEXT PRIMARY KEY` (UUID), `scan_id TEXT NOT NULL REFERENCES
scans(id)`, `fingerprint TEXT NOT NULL` (internal SHA256 identity),
`check_id TEXT NOT NULL`, `title TEXT NOT NULL`, `severity TEXT NOT NULL`
(`critical`, `high`, `medium`, `low`, `informational`), `confidence TEXT NOT NULL`
(`confirmed`, `suspected`), `owasp TEXT NOT NULL` (JSON object),
`description TEXT NOT NULL`, `remediation TEXT NOT NULL`,
`reproduction_steps TEXT NOT NULL` (JSON string array), `location TEXT NOT NULL`
(JSON object), `evidence TEXT NOT NULL` (JSON object), `created_at TEXT NOT NULL`.
`UNIQUE(scan_id, fingerprint)`. Severity is impact; confidence is evidence quality.
Suspected means manual review required, including **all** SAST findings.

OWASP object: `edition: "2021"`, `category: "A03:2021"`, `name: "Injection"`
(other mappings documented in README). Accepted categories are A01, A03, A05 and
A07 of 2021. No mixing editions.

Location has all keys: `kind` (`DAST`/`SAST`), `url`, `method`, `parameter`,
`input_location` (`query`/`form`/`json`/null), `file_path`, `line`, `pattern_id`.
Except kind, all may be null. DAST uses URL, uppercase HTTP method, optional
parameter/input location. SAST uses source-relative POSIX path, 1-based integer
line and rule pattern ID. Binary hardening findings, whose check IDs start with
`binary.`, are SAST findings about a whole file: scan-relative POSIX path, null
line and rule pattern ID. Bytes of a file name that are not UTF-8 are written as
`\xNN` escapes. Unavailable or inapplicable = JSON null, never an empty string or
invented value.

Evidence has all keys: `request` (object/null), `response` (object/null), `source`
(string/null), `observations` (string array), `verification` (object with `method`
and check-specific facts). Request: method, redacted URL, parameter, payload as
applicable. Response: status, media type and relevant redacted excerpt as
applicable. Verification records probe identity, repeated observations and
limitations; reflection/database errors alone cannot establish confirmation.

Timestamps are UTC ISO 8601 with milliseconds and trailing `Z`.
Finding identity is scan + check + normalized, redacted location; repeated probes merge,
preserve original ID/time and never downgrade confirmed to suspected. Different
scans retain independent findings. Fingerprint is not exported.

Redact **before** persistence. Known configured credentials/tokens (including
URL-encoded variants), secret-bearing keys, Authorization/Cookie/Set-Cookie and
common password/token assignments use `[REDACTED]`. HTTP evidence is deliberately
minimal: matched probe/error excerpts or counts/digests, never full response
bodies. Secret-rule source evidence masks literal values. Exception messages
are sanitized; never log raw authentication responses. This is minimization,
not a general DLP guarantee; use local test data. Credentials stay in ignored
`local/` files or environment variables.

## Public repository interface

`from appsec.repository import Repository`

`Repository(path, redactor=None, *, read_only=False)` opens/initializes storage;
read_only uses SQLite URI `mode=ro` plus `query_only` and rejects missing or
noncurrent schemas without migration. `.close()` and context manager
supported. Returned values are ordinary JSON-compatible dicts, independent of
the connection. Dashboard and exporter use only these reads:

* `list_scans(*, status=None, scan_type=None, limit=100, offset=0)` returns scans
  newest first (started_at DESC, id DESC). Limit 1–1000, offset >=0.
* `get_scan(scan_id)` returns a scan or None.
* `list_findings(scan_id, *, severity=None, confidence=None, check_id=None)`
  returns findings ordered critical to informational, then created_at, id.
  Filters are exact equality, combined with AND; invalid enums raise ValueError.
  Unknown scan yields [].
* `get_finding(finding_id)` returns a finding or None.

Scan dict contains exactly the scan fields above, with JSON arrays decoded.
Finding dict contains all finding fields above except internal fingerprint,
with JSON structures decoded. Unknown identifiers are never synthesized.

Writes owned by CX: `start_scan(scope, scan_type) -> str`,
`finish_scan(scan_id, status, *, errors=None, limitations=None)`,
`add_finding(scan_id, finding) -> str` (finding normalized at persistence boundary).

## CL exporter (v0.1)

`from appsec.exporter import export_scan`

`export_scan(repository, scan_id, *, severity=None, owasp_category=None, confidence=None, check_id=None) -> dict` returns:
`{"schema_version": 1, "exported_at": "...Z", "scan": {...}, "filters": {...}, "findings": [...]}`.
The additive `filters` field was reviewed and accepted by CX and CL during the
v0.1 checkpoint. Both filter arguments accept a string or iterable of strings.
`filters` always contains `severity`, `owasp_category`, `confidence`, and `check_id`, each a canonical list
or null (unfiltered). OR within a dimension, AND across dimensions. No filters
means all findings. Invalid enum/category/type values raise ValueError. Check IDs
are exact identifiers; unknown IDs match nothing. These extra dimensions were
agreed by CX/CL during v0.2 integration. Dashboard
views and downloads must apply the same filters. `dumps_export(envelope)` returns
the shared UTF-8-compatible indented JSON string with trailing newline.
Missing scan raises ValueError. Include all findings, including suspected;
preserve nulls, Unicode, lists and numbers, no HTML markup or internal SQL.
CLI writes UTF-8 JSON with indentation and newline. Dashboard uses same function
at `/scans/<id>/export.json`; missing IDs produce HTTP 404. Export errors are not
silently converted to empty scans. Dashboard creates no scans and performs no
updates. Factory: `appsec.dashboard.create_app(database_path)`.

## SARIF export (unreleased)

`from appsec.sarif import export_sarif, sarif_log`

`export_sarif(repository, scan_id, *, path_prefix=None, severity=None, owasp_category=None, confidence=None, check_id=None) -> dict`
returns a SARIF 2.1.0 log of one stored scan. `sarif_log(envelope, *, path_prefix=None)`
builds it from the `export_scan` envelope with the same filters, so it holds the
same redacted findings. Errors are those of `export_scan`, plus
`InvalidPathPrefixError`, a ValueError, for a prefix that is not a string, is
absolute, starts with a Windows drive or holds a `..` segment. The prefix is
checked before the scan is read. `dumps_export(log)` writes it like the JSON
export. The log adds no time of its own, so two logs of the same scan and filters
are equal. The JSON export above is unchanged and stays the CLI default. The CLI
writes SARIF with `--format sarif` on `export`, and on `scan`, `source-scan` and
`binary-scan` together with `--output`. It refuses `--path-prefix` without
`--format sarif`, an invalid prefix and a scan command with `--format sarif` but no
`--output`, with exit 1 before it opens the database.

One run holds the scan:

* `tool.driver`: name `AppSec Scanner`, `semanticVersion` (the package version),
  `informationUri` and one rule for each check ID with results, sorted by ID, which
  `ruleIndex` counts in. A rule has a Pascal-case `name`, the title as
  `shortDescription`, the description as `fullDescription` and the remediation as
  `help`. Web rules, whose titles depend on the confidence, have fixed texts. The
  highest severity among the rule's findings gives `defaultConfiguration.level` and
  `properties.security-severity` (critical 9.5, high 8.0, medium 5.5, low 2.0,
  none for informational). `properties.tags` holds `security`, `OWASP-<category>`
  and `external/cwe/cwe-NNN` for the CWE IDs that README lists.
* `invocations[0]`: `executionSuccessful` is true only for `completed`.
  `startTimeUtc` and, once finished, `endTimeUtc` are the scan's times. Errors become
  `error` and limitations `warning` notifications, in stored order.
* `results`, in export order: `ruleId`, `ruleIndex`, `level` from the finding's
  severity (critical and high `error`, medium `warning`, low and informational
  `note`), `message.text`, one location, `guid` (the finding ID when it is a UUID)
  and `properties` with `severity` and `confidence`. The message is the title, then
  for web findings the parameter, method and URL, and for suspected findings
  `Suspected, manual review required.`
* SAST and binary locations: the optional prefix and the scan-relative path, each
  segment percent-encoded, as `artifactLocation.uri` with `uriBaseId` `%SRCROOT%`,
  which `originalUriBaseIds` describes. `\xNN` escapes of a name that is not UTF-8
  stay as they are stored. `region.startLine` is the line. Binary findings have no
  region. DAST locations: the redacted URL as a valid URI, split by the pattern of
  RFC 3986 appendix B because redaction can reach its host or port, with each part
  percent-encoded where a URI needs it. A bracketed IPv6 address, a numeric port and
  existing escapes are kept. `webRequest` holds the stored URL and the method.
* `run.properties`: `scanId`, `scanType`, `scope`, `status` and the export
  `filters`.

Left out: export and finding times, evidence, reproduction steps, snippets,
`webResponse`, fingerprints (the GitHub upload action computes them from the source
files for results with a line, so binary results get none) and `automationDetails`.
Later versions may add properties. Existing ones keep their meaning.

## Input errors (unreleased)

`from appsec.errors import InputError`

`InputError` is a `ValueError` for input that cannot be used as given, such as a scan
setting out of range, a file that holds no JSON object or a database schema newer than
this version. Its message names options, fields, environment variables and paths but
never quotes a configured value, such as a URL or header from a configuration file,
and the CLI prints it after `appsec: `. `ScopeError`, `ScanNotFoundError`,
`InvalidFilterError` and `InvalidPathPrefixError` subclass it and stay `ValueError`s.
`ScanConfig.validate()` raises it, also for an environment variable named in `auth` or
an IDOR account that is not set. `load_json(path)` raises it for a file that is not
UTF-8 JSON, nests too deeply or holds no object, while `OSError` from reading the file
passes through. The CLI also prints the system's reason for an `OSError` or
`sqlite3.Error` with the file it names. Messages of other exceptions can quote input,
so the CLI shows only their type.
