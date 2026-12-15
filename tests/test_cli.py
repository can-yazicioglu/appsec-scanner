"""The CLI says what is wrong with its input and never quotes a configured value."""

import errno
import json
import os
import sqlite3

import pytest

from appsec import cli, scanner
from appsec.cli import main
from appsec.config import ScanConfig, load_json
from appsec.errors import InputError
from appsec.exporter import InvalidFilterError, ScanNotFoundError
from appsec.repository import Repository
from appsec.sarif import InvalidPathPrefixError
from appsec.scope import Scope, ScopeError

# A configured value that must never reach the terminal.
SECRET = "fixture-secret-8f3a"
TARGET = "http://127.0.0.1:9/"
BASE = {"target": TARGET, "allowed_hosts": ["127.0.0.1"]}
AUTH = {"headers": {"Authorization": f"Bearer {SECRET}"}, "cookies": {"session": SECRET}}
GENERIC = "configuration/storage error ({}); check paths, required fields and scope."
UNKNOWN = (
    "The configuration has a field that is not one of allow_post, allowed_hosts, auth, "
    "browser_wait_ms, checks, endpoints, idor, max_depth, max_endpoints, max_pages, "
    "max_parameters, max_requests, max_response_bytes, max_seconds, mode, target, timeout, "
    "verify_xss"
)


def run(capsys, *arguments):
    """Run the CLI and return its exit code and the text it wrote to stdout and stderr."""
    code = main(list(arguments))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def write(path, value):
    """Write value to path, as JSON unless it is already text or bytes, and return the path."""
    if isinstance(value, bytes):
        path.write_bytes(value)
    else:
        path.write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8")
    return str(path)


ACCOUNT = {
    "cookies": {"session": SECRET},
    "verify": {"url": TARGET + "me", "json": {"user": "alice"}, "identity_path": "user"},
}
RESOURCE = {
    "url": TARGET + "item/1",
    "owner": "alice",
    "other": "bob",
    "expected_other": "deny",
    "identity_match": {"id": 1},
    "protected_match": {"secret": SECRET},
}


@pytest.mark.parametrize(
    ("config", "message"),
    [
        (
            {"allowed_hosts": ["127.0.0.1"]},
            "A scan needs a target URL, given after scan or as target in --config",
        ),
        ({**BASE, "target": None}, "A scan needs a target URL, given after scan or as target in --config"),
        (
            {"target": TARGET, "auth": AUTH},
            "A scan needs an approved host, given with --allow-host or as allowed_hosts in --config",
        ),
        ({**BASE, "max_pagez": 3}, "Unknown configuration field max_pagez. Did you mean max_pages?"),
        ({**BASE, "allow-post": True}, "Unknown configuration field allow-post. Did you mean allow_post?"),
        # Only a near misspelling of a field is quoted, since a value can end up as a name.
        ({**BASE, "allow-host": ["127.0.0.1"]}, UNKNOWN),
        ({**BASE, "cookies": {"session": SECRET}}, UNKNOWN),
        ({**BASE, f"Bearer {SECRET}": 1}, UNKNOWN),
        ({**BASE, "tok_" + "a1B2" * 9: 1}, UNKNOWN),
        ({**BASE, "staging.internal.example.com": 1}, UNKNOWN),
        ({**BASE, "max_page\n": 1}, UNKNOWN),
        ({**BASE, "max_pages": SECRET}, "max_pages must be between 1 and 200"),
        ({**BASE, "timeout": [SECRET]}, "timeout must be between 0.1 and 60"),
        ({**BASE, "max_seconds": None}, "max_seconds must be between 1 and 3600"),
        ({**BASE, "allowed_hosts": "127.0.0.1"}, "allowed_hosts must be a list of hostnames"),
        ({**BASE, "allowed_hosts": [SECRET, 1]}, "allowed_hosts must be a list of hostnames"),
        ({**BASE, "allowed_hosts": 5}, "allowed_hosts must be a list of hostnames"),
        ({**BASE, "allowed_hosts": ["a..b"]}, "Invalid hostname"),
        ({**BASE, "allowed_hosts": []}, "At least one explicit approved host is required"),
        ({**BASE, "target": 5}, "Invalid or unapproved target URL"),
        ({**BASE, "target": f"http://example.com/?token={SECRET}"}, "Invalid or unapproved target URL"),
        ({**BASE, "checks": 5}, "Checks must select xss, sqli or idor"),
        ({**BASE, "endpoints": 5}, "endpoints must be a list of objects that each have a url"),
        (
            {**BASE, "endpoints": [{"path": SECRET}]},
            "endpoints must be a list of objects that each have a url",
        ),
        (
            {**BASE, "endpoints": [{"url": TARGET, "metod": "GET"}]},
            "Unknown endpoint field metod. Did you mean method?",
        ),
        (
            {**BASE, "endpoints": [{"url": TARGET, "method": 5}]},
            "Endpoints support GET query or POST form/JSON",
        ),
        (
            {**BASE, "endpoints": [{"url": TARGET, "inputs": [SECRET]}]},
            "Endpoint inputs must be a JSON object",
        ),
        ({**BASE, "endpoints": [{"url": TARGET, "inputs": None}]}, "Endpoint inputs must be a JSON object"),
        (
            {**BASE, "endpoints": [{"url": TARGET, "method": "POST", "input_location": "query"}]},
            "GET requires query, and POST requires form or json",
        ),
        ({**BASE, "mode": "manual"}, "Manual mode requires explicit endpoints"),
        ({**BASE, "auth": [SECRET]}, "auth must be a JSON object"),
        ({**BASE, "auth": {"headers": f"Bearer {SECRET}"}}, "auth: headers must be a JSON object"),
        ({**BASE, "auth": {**AUTH, "cookies": None}}, "auth: cookies must be a JSON object"),
        ({**BASE, "auth": {**AUTH, "local_storage": [SECRET]}}, "auth: local_storage must be a JSON object"),
        ({**BASE, "auth": {**AUTH, "login": SECRET}}, "auth: login must be a JSON object"),
        (
            {**BASE, "auth": {**AUTH, "login": {"fields": {"password": SECRET}}}},
            "auth: login must be a JSON object with a url",
        ),
        (
            {**BASE, "auth": {**AUTH, "login": {"url": TARGET, "fields": [SECRET]}}},
            "auth: login fields must be a JSON object",
        ),
        ({**BASE, "auth": {**AUTH, "verify": SECRET}}, "auth: verify must be a JSON object with a url"),
        (
            {
                **BASE,
                "auth": {**AUTH, "login": {"url": TARGET, "csrf": {"field": "t"}}, "verify": {"url": TARGET}},
            },
            "auth: login csrf must be a JSON object with a url",
        ),
        (
            {**BASE, "auth": {**AUTH, "verify": {"url": "http://127.0.0.2/me"}}},
            "Invalid or unapproved target URL",
        ),
        (
            {
                **BASE,
                "checks": ["idor"],
                "idor": {"accounts": {"alice": ACCOUNT, "bob": [SECRET]}, "resources": []},
            },
            "IDOR account 2 must be a JSON object",
        ),
        (
            {
                **BASE,
                "checks": ["idor"],
                "idor": {
                    "accounts": {"alice": ACCOUNT, "x y": {**ACCOUNT, "headers": SECRET}},
                    "resources": [],
                },
            },
            "IDOR account 2: headers must be a JSON object",
        ),
        (
            {
                **BASE,
                "checks": ["idor"],
                "idor": {"accounts": {"alice": ACCOUNT, "bob": {**ACCOUNT, "verify": None}}, "resources": []},
            },
            "Each IDOR account needs an asserted JSON identity and identity_path",
        ),
        (
            {
                **BASE,
                "checks": ["idor"],
                "idor": {
                    "accounts": {
                        "alice": ACCOUNT,
                        "bob": {**ACCOUNT, "verify": {"url": TARGET, "json": 5, "identity_path": ["user"]}},
                    },
                    "resources": [],
                },
            },
            "Each IDOR account needs an asserted JSON identity and identity_path",
        ),
        (
            {
                **BASE,
                "checks": ["idor"],
                "idor": {"accounts": {"alice": ACCOUNT, "bob": ACCOUNT}, "resources": [{"owner": "alice"}]},
            },
            "Each IDOR resource must be a JSON object with a url",
        ),
        (
            {
                **BASE,
                "checks": ["idor"],
                "idor": {
                    "accounts": {"alice": ACCOUNT, "bob": ACCOUNT},
                    "resources": [{**RESOURCE, "owner": [SECRET]}],
                },
            },
            "Unknown resource account",
        ),
        ({**BASE, "idor": {"accounts": [SECRET]}}, "IDOR requires accounts and explicit resources"),
        # Accounts that the IDOR check does not use must still keep their secrets in objects.
        (
            {**BASE, "idor": {"accounts": {"alice": ACCOUNT, "bob": {"cookies": SECRET}}}},
            "IDOR account 2: cookies must be a JSON object",
        ),
        (
            {**BASE, "idor": {"accounts": {"alice": {"login": {"fields": [SECRET]}}}}},
            "IDOR account 1: login fields must be a JSON object",
        ),
        (
            {**BASE, "idor": {"accounts": {"alice": {"login": True}}}},
            "IDOR account 1: login must be a JSON object",
        ),
    ],
)
def test_scan_settings_say_what_is_wrong_before_a_database_is_made(tmp_path, capsys, config, message):
    database = tmp_path / "store.db"
    path = write(tmp_path / "scan.json", config)
    code, out, err = run(capsys, "--db", str(database), "scan", "--config", path)
    assert (code, out, err) == (1, "", f"appsec: {message}\n")
    assert SECRET not in err
    assert not database.exists()


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('{"target": "http://127.0.0.1:9/",', "is not valid JSON (line 1, column 34)"),
        (
            f'{{"auth": {{"headers": {{"Authorization": "Bearer {SECRET}"\n}} "target": 1}}',
            "is not valid JSON (line 2, column 3)",
        ),
        (b'{"target": "http://127.0.0.1:9/", "allowed_hosts": ["\xff"]}', "is not UTF-8 text"),
        ("[1, 2]", "must hold a JSON object"),
        ("null", "must hold a JSON object"),
        (f'"{SECRET}"', "must hold a JSON object"),
        ("[" * 100_000 + "]" * 100_000, "holds JSON nested too deeply"),
    ],
)
def test_config_file_that_is_no_json_object_is_named(tmp_path, capsys, text, message):
    path = write(tmp_path / "scan.json", text)
    code, out, err = run(capsys, "--db", str(tmp_path / "store.db"), "scan", "--config", path)
    assert (code, out, err) == (1, "", f"appsec: {path} {message}\n")
    assert SECRET not in err


def test_config_file_with_a_byte_order_mark_is_read(tmp_path, capsys):
    path = write(tmp_path / "scan.json", b"\xef\xbb\xbf" + json.dumps({**BASE, "max_pages": 0}).encode())
    code, out, err = run(capsys, "--db", str(tmp_path / "store.db"), "scan", "--config", path)
    assert (code, out, err) == (1, "", "appsec: max_pages must be between 1 and 200\n")


@pytest.mark.parametrize("option", ["--config", "--auth"])
def test_missing_config_or_auth_file_is_named_with_the_reason(tmp_path, capsys, option):
    missing = str(tmp_path / "missing.json")
    arguments = ["scan", TARGET, "--allow-host", "127.0.0.1", option, missing]
    code, out, err = run(capsys, "--db", str(tmp_path / "store.db"), *arguments)
    assert (code, out, err) == (1, "", f"appsec: {missing}: {os.strerror(errno.ENOENT)}\n")


@pytest.mark.parametrize("auth", [None, [], False, 0, '""', {"headers": f"Bearer {SECRET}"}])
def test_auth_file_must_hold_an_object_of_objects(tmp_path, capsys, auth):
    # Main ran the scan without authentication when the file held no object, as here.
    path = write(tmp_path / "auth.json", auth)
    arguments = ["scan", TARGET, "--allow-host", "127.0.0.1", "--auth", path]
    code, out, err = run(capsys, "--db", str(tmp_path / "store.db"), *arguments)
    shaped = isinstance(auth, dict)
    expected = "auth: headers must be a JSON object" if shaped else f"{path} must hold a JSON object"
    assert (code, out, err) == (1, "", f"appsec: {expected}\n")
    assert SECRET not in err


def test_cli_options_are_checked_like_config_fields(tmp_path, capsys):
    database = str(tmp_path / "store.db")
    for arguments, message in (
        (["scan"], "A scan needs a target URL, given after scan or as target in --config"),
        (
            ["scan", TARGET],
            "A scan needs an approved host, given with --allow-host or as allowed_hosts in --config",
        ),
        (["scan", TARGET, "--allow-host", "a..b"], "Invalid hostname"),
        (["scan", "http://example.com/", "--allow-host", "127.0.0.1"], "Invalid or unapproved target URL"),
        (
            ["scan", TARGET, "--allow-host", "127.0.0.1", "--max-pages", "0"],
            "max_pages must be between 1 and 200",
        ),
        (
            ["scan", TARGET, "--allow-host", "127.0.0.1", "--manual"],
            "Manual mode requires explicit endpoints",
        ),
    ):
        assert run(capsys, "--db", database, *arguments) == (1, "", f"appsec: {message}\n")
    message = "endpoints must be a list of objects that each have a url"
    for endpoints in ({"url": TARGET}, 5, None):
        config = write(tmp_path / "scan.json", {**BASE, "endpoints": endpoints})
        arguments = ["scan", "--config", config, "--endpoint", TARGET + "x?q=1"]
        assert run(capsys, "--db", database, *arguments) == (1, "", f"appsec: {message}\n")
    assert not os.path.exists(database)


class Started(Exception):
    """Raised in place of the first request of a scan that got past every check."""


def scan_starts(tmp_path, monkeypatch, *arguments):
    """Run a scan command up to its first request and return the statuses of the stored scans."""

    def first_request(*_args, **_kwargs):
        raise Started

    monkeypatch.setattr(scanner, "SafeSession", first_request)
    database = str(tmp_path / "store.db")
    with pytest.raises(Started):
        main(["--db", database, *arguments])
    with Repository(database) as repository:
        return [scan["status"] for scan in repository.list_scans()]


@pytest.mark.parametrize(
    ("config", "options"),
    [
        # An account that the IDOR check does not use needs no login or verification url.
        (
            {
                **BASE,
                "idor": {
                    "accounts": {"alice": {"cookies": {"session": "s"}, "verify": {"json": {"user": "a"}}}}
                },
            },
            [],
        ),
        ({**BASE, "idor": {"accounts": {"alice": {"verify": True, "login": {"csrf": 5}}}}}, []),
        # POST endpoints keep their inputs as given until they are probed.
        (
            {
                **BASE,
                "mode": "manual",
                "endpoints": [{"url": TARGET, "method": "POST", "input_location": "form", "inputs": ["a"]}],
            },
            [],
        ),
        (
            {
                **BASE,
                "mode": "manual",
                "allow_post": True,
                "endpoints": [{"url": TARGET, "method": "POST", "input_location": "json", "inputs": None}],
            },
            [],
        ),
        # Empty endpoints add nothing to those given with --endpoint.
        ({**BASE, "endpoints": {}}, ["--manual", "--endpoint", TARGET + "?q=1"]),
        ({**BASE, "endpoints": ""}, ["--manual", "--endpoint", TARGET + "?q=1"]),
        # Settings that are empty or false are left out, and numbers may be booleans or floats.
        ({**BASE, "auth": None, "idor": {}, "endpoints": {}}, []),
        ({**BASE, "max_pages": True, "max_depth": 2.5, "verify_xss": 1}, []),
    ],
)
def test_settings_that_worked_before_still_start_a_scan(tmp_path, monkeypatch, config, options):
    path = write(tmp_path / "scan.json", config)
    assert scan_starts(tmp_path, monkeypatch, "scan", "--config", path, *options) == ["running"]


def test_auth_file_with_an_empty_object_still_starts_a_scan(tmp_path, monkeypatch):
    path = write(tmp_path / "auth.json", {})
    arguments = ["scan", TARGET, "--allow-host", "127.0.0.1", "--auth", path]
    assert scan_starts(tmp_path, monkeypatch, *arguments) == ["running"]


def test_idor_resource_variables_are_read_when_the_check_runs(tmp_path, monkeypatch):
    monkeypatch.delenv("APPSEC_TEST_UNSET_VARIABLE", raising=False)
    resource = {**RESOURCE, "protected_match": {"secret": "${APPSEC_TEST_UNSET_VARIABLE}"}}
    idor = {"accounts": {"alice": ACCOUNT, "bob": ACCOUNT}, "resources": [resource]}
    path = write(tmp_path / "scan.json", {**BASE, "checks": ["idor"], "idor": idor})
    assert scan_starts(tmp_path, monkeypatch, "scan", "--config", path) == ["running"]


@pytest.mark.parametrize("where", ["auth", "idor"])
def test_missing_environment_variable_is_named_but_not_its_value(tmp_path, capsys, monkeypatch, where):
    monkeypatch.delenv("APPSEC_TEST_UNSET_VARIABLE", raising=False)
    monkeypatch.setenv("APPSEC_TEST_SET_VARIABLE", SECRET)
    auth = {"cookies": {"a": "${APPSEC_TEST_SET_VARIABLE}", "b": "${APPSEC_TEST_UNSET_VARIABLE}"}}
    # An account of IDOR settings that the IDOR check does not use is read before a scan too.
    config = {**BASE, "auth": auth} if where == "auth" else {**BASE, "idor": {"accounts": {"alice": auth}}}
    database = tmp_path / "store.db"
    path = write(tmp_path / "scan.json", config)
    code, out, err = run(capsys, "--db", str(database), "scan", "--config", path)
    message = "The configuration uses environment variable APPSEC_TEST_UNSET_VARIABLE, which is not set"
    assert (code, out, err) == (1, "", f"appsec: {message}\n")
    assert SECRET not in err
    assert not database.exists()


def test_source_and_binary_scan_mistakes_are_explained(tmp_path, capsys):
    database = str(tmp_path / "store.db")
    text = write(tmp_path / "notes.txt", "text")
    for arguments, message in (
        (
            ["source-scan", str(tmp_path / "missing")],
            "Source must be an explicit existing regular file or directory, not a symlink",
        ),
        (["source-scan", text], "Source files must be Python, JavaScript, C or C++"),
        (["source-scan", str(tmp_path), "--max-files", "0"], "max_files must be between 1 and 10000"),
        (
            ["source-scan", str(tmp_path), "--max-file-bytes", "0"],
            "max_file_bytes must be between 1 and 10000000",
        ),
        (
            ["source-scan", str(tmp_path), "--max-total-bytes", "100000001"],
            "max_total_bytes must be between 1 and 100000000",
        ),
        (["binary-scan", text], "Binary files must be ELF executables or shared libraries"),
        (["binary-scan", str(tmp_path), "--max-files", "0"], "max_files must be between 1 and 100000"),
        (["export", "no-such-scan"], "Scan not found: no-such-scan"),
    ):
        assert run(capsys, "--db", database, *arguments) == (1, "", f"appsec: {message}\n")


def test_database_problems_are_one_line_without_a_traceback(tmp_path, capsys):
    not_sqlite = write(tmp_path / "notes.db", "not a database")
    code, out, err = run(capsys, "--db", not_sqlite, "scans")
    assert (code, out, err) == (1, "", f"appsec: database {not_sqlite}: file is not a database\n")
    folder = tmp_path / "folder.db"
    folder.mkdir()
    code, out, err = run(capsys, "--db", str(folder), "scans")
    assert (code, out, err) == (1, "", f"appsec: database {folder}: unable to open database file\n")
    newer = tmp_path / "newer.db"
    with sqlite3.connect(newer) as connection:
        connection.execute("PRAGMA user_version = 2")
    connection.close()
    code, out, err = run(capsys, "--db", str(newer), "scans")
    assert (code, out, err) == (1, "", "appsec: Database schema is newer than this application\n")


def test_export_that_cannot_be_written_names_the_file(tmp_path, capsys):
    database = str(tmp_path / "store.db")
    assert main(["--db", database, "source-scan", "tests/fixtures/source"]) == 0
    scan_id = json.loads(capsys.readouterr().out)["scan_id"]
    folder = tmp_path / "exports"
    folder.mkdir()
    code, out, err = run(capsys, "--db", database, "export", scan_id, "--output", str(folder))
    assert (code, out, err) == (1, "", f"appsec: {folder}: {os.strerror(errno.EISDIR)}\n")


def test_other_errors_still_show_only_their_type(tmp_path, capsys, monkeypatch):
    def fail(*_args, **_kwargs):
        raise ValueError(f"invalid literal for int() with base 10: '{SECRET}'")

    monkeypatch.setattr(cli, "run_source_scan", fail)
    code, out, err = run(capsys, "--db", str(tmp_path / "store.db"), "source-scan", "tests/fixtures/source")
    assert (code, out, err) == (1, "", f"appsec: {GENERIC.format('ValueError')}\n")


def test_a_string_of_hosts_is_refused_instead_of_read_letter_by_letter():
    # Main approved the hosts a, c, h, l, o, s and t for "localhost", and not localhost itself.
    with pytest.raises(ScopeError, match="allowed_hosts must be a list of hostnames"):
        Scope("localhost")


def test_input_errors_stay_value_errors_for_python_callers(tmp_path):
    for kind in (ScopeError, ScanNotFoundError, InvalidFilterError, InvalidPathPrefixError):
        assert issubclass(kind, InputError) and issubclass(kind, ValueError)
    with pytest.raises(ValueError, match="max_pages must be between 1 and 200"):
        ScanConfig(TARGET, ["127.0.0.1"], max_pages="many").validate()
    with pytest.raises(FileNotFoundError):
        load_json(tmp_path / "missing.json")
    assert load_json(write(tmp_path / "scan.json", BASE)) == BASE
