import json
import os
import re
import uuid
from copy import deepcopy
from urllib.parse import unquote

import pytest

from appsec import __version__, binary, sast
from appsec.cli import main
from appsec.exporter import dumps_export, export_scan
from appsec.repository import Repository
from appsec.sarif import (
    CWES,
    LEVELS,
    SECURITY_SEVERITIES,
    WEB_RULES,
    InvalidPathPrefixError,
    export_sarif,
    path_prefix_parts,
    rule_name,
    sarif_log,
)
from tests.elf_files import HARDENED_DYNAMIC, build_elf
from tests.test_binary import GAPS

SUSPECTED = " Suspected, manual review required."
# The characters a URI may hold, and a percent sign that starts no escape.
URI_CHARACTERS = re.compile(r"[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]*")
STRAY_PERCENT = re.compile(r"%(?![0-9A-Fa-f]{2})")
NO_FILTERS = {"severity": None, "owasp_category": None, "confidence": None, "check_id": None}


def web_finding(
    check_id,
    title,
    *,
    severity="high",
    confidence="confirmed",
    url,
    method="GET",
    parameter=None,
    input_location=None,
    status=200,
    category="A03:2021",
    name="Injection",
):
    return {
        "id": str(uuid.uuid4()),
        "scan_id": "scan-1",
        "check_id": check_id,
        "title": title,
        "severity": severity,
        "confidence": confidence,
        "owasp": {"edition": "2021", "category": category, "name": name},
        "description": f"{title} described for this finding.",
        "remediation": f"Fix {check_id}.",
        "reproduction_steps": ["Send the recorded probe."],
        "location": {
            "kind": "DAST",
            "url": url,
            "method": method,
            "parameter": parameter,
            "input_location": input_location,
            "file_path": None,
            "line": None,
            "pattern_id": None,
        },
        "evidence": {
            "request": {"method": method, "url": url},
            "response": {"status": status},
            "source": None,
            "observations": [],
            "verification": {"method": "test"},
        },
        "created_at": "2026-12-13T09:00:01.000Z",
    }


def source_finding(file_path, *, check_id="sast.eval", line=1, finding_id=None, severity="high"):
    return {
        "id": finding_id or str(uuid.uuid4()),
        "scan_id": "scan-1",
        "check_id": check_id,
        "title": "Use of eval",
        "severity": severity,
        "confidence": "suspected",
        "owasp": {"edition": "2021", "category": "A03:2021", "name": "Injection"},
        "description": "An eval call may interpret executable input.",
        "remediation": "Replace eval with explicit parsing.",
        "reproduction_steps": [f"Review {file_path} at line {line}."],
        "location": {
            "kind": "SAST",
            "url": None,
            "method": None,
            "parameter": None,
            "input_location": None,
            "file_path": file_path,
            "line": line,
            "pattern_id": check_id.split(".", 1)[1],
        },
        "evidence": {
            "request": None,
            "response": None,
            "source": "eval(x)",
            "observations": [],
            "verification": {"method": "static-pattern"},
        },
        "created_at": "2026-12-13T09:00:01.000Z",
    }


def envelope(
    findings,
    *,
    scan_type="SAST",
    status="completed",
    errors=(),
    limitations=(),
    finished_at="2026-12-13T09:00:02.000Z",
    filters=None,
):
    return {
        "schema_version": 1,
        "exported_at": "2026-12-13T09:00:03.000Z",
        "scan": {
            "id": "scan-1",
            "scope": "src" if scan_type == "SAST" else "http://127.0.0.1:8765/",
            "scan_type": scan_type,
            "started_at": "2026-12-13T09:00:00.000Z",
            "finished_at": finished_at,
            "status": status,
            "errors": list(errors),
            "limitations": list(limitations),
        },
        "filters": filters or dict(NO_FILTERS),
        "findings": findings,
    }


def only_run(log):
    assert log["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert log["version"] == "2.1.0"
    [run] = log["runs"]
    return run


def check_references(run):
    """Every result names a rule by the id and the index of one rule entry."""
    rules = run["tool"]["driver"]["rules"]
    ids = [rule["id"] for rule in rules]
    assert ids == sorted(set(ids))
    assert {result["ruleId"] for result in run["results"]} == set(ids)
    for result in run["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]


def test_source_scan_log_holds_every_exported_finding_as_a_result():
    with Repository(":memory:") as repository:
        scan_id = sast.run_source_scan("tests/fixtures/source", repository)
        export = export_scan(repository, scan_id)
        log = export_sarif(repository, scan_id)
        assert export_sarif(repository, scan_id) == log
    run = only_run(log)
    assert json.loads(dumps_export(log)) == log
    assert run["tool"]["driver"] == {
        "name": "AppSec Scanner",
        "semanticVersion": __version__,
        "informationUri": "https://github.com/can-yazicioglu/appsec-scanner",
        "rules": run["tool"]["driver"]["rules"],
    }
    check_references(run)
    findings = export["findings"]
    assert len(findings) == 6
    assert [result["guid"] for result in run["results"]] == [finding["id"] for finding in findings]
    for finding, result in zip(findings, run["results"]):
        assert result["ruleId"] == finding["check_id"]
        assert result["level"] == "error"
        assert result["message"] == {"text": finding["title"] + "." + SUSPECTED}
        assert result["locations"] == [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": finding["location"]["file_path"], "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": finding["location"]["line"]},
                }
            }
        ]
        assert result["properties"] == {"severity": "high", "confidence": "suspected"}
        assert "webRequest" not in result
    rules = {rule["id"]: rule for rule in run["tool"]["driver"]["rules"]}
    assert sorted(rules) == ["sast.eval", "sast.hardcoded-secret", "sast.sql-construction"]
    for finding in findings:
        rule = rules[finding["check_id"]]
        assert rule["shortDescription"] == {"text": finding["title"]}
        assert rule["fullDescription"] == {"text": finding["description"]}
        assert rule["help"] == {"text": finding["remediation"]}
        assert rule["defaultConfiguration"] == {"level": "error"}
        assert rule["properties"]["security-severity"] == "8.0"
    assert rules["sast.eval"]["name"] == "Eval"
    assert rules["sast.eval"]["properties"]["tags"] == ["security", "OWASP-A03:2021", "external/cwe/cwe-095"]
    assert rules["sast.hardcoded-secret"]["properties"]["tags"] == [
        "security",
        "OWASP-A07:2021",
        "external/cwe/cwe-798",
    ]
    assert rules["sast.sql-construction"]["name"] == "SqlConstruction"
    assert run["invocations"] == [
        {
            "executionSuccessful": True,
            "startTimeUtc": export["scan"]["started_at"],
            "endTimeUtc": export["scan"]["finished_at"],
        }
    ]
    assert run["originalUriBaseIds"] == {
        "%SRCROOT%": {
            "description": {"text": "The scanned folder, or the folder that holds the scanned file."}
        }
    }
    assert run["properties"] == {
        "scanId": scan_id,
        "scanType": "SAST",
        "scope": "tests/fixtures/source",
        "status": "completed",
        "filters": NO_FILTERS,
    }


@pytest.mark.skipif(not (binary.DESCRIPTORS and hasattr(os, "pread")), reason="binary scans need os.pread")
def test_binary_findings_point_at_the_whole_file(tmp_path):
    program = tmp_path / "build" / "bin" / "app"
    program.parent.mkdir(parents=True)
    program.write_bytes(
        bytes(build_elf(elf_type=2, dynamic=(("JMPREL", 0x1000), ("PLTRELSZ", 24), ("FLAGS", 0x8))))
    )
    with Repository(":memory:") as repository:
        scan_id = binary.run_binary_scan(tmp_path / "build", repository)
        [finding] = repository.list_findings(scan_id)
        run = only_run(export_sarif(repository, scan_id, path_prefix="out"))
    [rule] = run["tool"]["driver"]["rules"]
    assert rule["id"] == "binary.no-pie" and rule["name"] == "NoPie"
    assert rule["shortDescription"] == {"text": binary.RULES["no-pie"][0]}
    assert rule["properties"] == {"tags": ["security", "OWASP-A05:2021"], "security-severity": "2.0"}
    [result] = run["results"]
    assert result["level"] == "note"
    assert result["guid"] == finding["id"]
    assert result["message"] == {"text": "Executable is not position independent." + SUSPECTED}
    assert result["locations"] == [
        {"physicalLocation": {"artifactLocation": {"uri": "out/bin/app", "uriBaseId": "%SRCROOT%"}}}
    ]
    output = tmp_path / "binary.sarif"
    arguments = ["binary-scan", str(tmp_path / "build"), "--format", "sarif", "--path-prefix", "out"]
    assert main(["--db", str(tmp_path / "store.db"), *arguments, "--output", str(output)]) == 0
    [result] = only_run(json.loads(output.read_text(encoding="utf-8")))["results"]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "out/bin/app"


@pytest.mark.skipif(not (binary.DESCRIPTORS and hasattr(os, "pread")), reason="binary scans need os.pread")
def test_library_search_path_findings_carry_their_weakness(tmp_path):
    programs = tmp_path / "bin"
    programs.mkdir()
    program = programs / "app"
    program.write_bytes(bytes(build_elf(dynamic=HARDENED_DYNAMIC + (("RUNPATH", "lib"),))))
    with Repository(":memory:") as repository:
        run = only_run(export_sarif(repository, binary.run_binary_scan(programs, repository)))
    [rule] = run["tool"]["driver"]["rules"]
    assert (rule["id"], rule["name"]) == ("binary.relative-library-path", "RelativeLibraryPath")
    assert rule["properties"] == {
        "tags": ["security", "OWASP-A05:2021", "external/cwe/cwe-427"],
        "security-severity": "5.5",
    }
    assert rule["defaultConfiguration"] == {"level": "warning"}
    [result] = run["results"]
    assert result["level"] == "warning" and result["properties"]["severity"] == "medium"
    assert result["message"]["text"] == "Library search path relative to the working directory." + SUSPECTED
    program.chmod(0o4755)
    if not program.stat().st_mode & 0o4000:
        pytest.skip("this file system does not keep the set-user-ID bit")
    with Repository(":memory:") as repository:
        run = only_run(export_sarif(repository, binary.run_binary_scan(programs, repository)))
    [rule] = run["tool"]["driver"]["rules"]
    assert rule["properties"]["security-severity"] == "8.0" and run["results"][0]["level"] == "error"


def test_web_findings_point_at_their_url_and_request():
    findings = [
        web_finding(
            "dast.xss.reflected",
            "Reflected cross-site scripting",
            url="http://127.0.0.1:8765/xss",
            parameter="q",
            input_location="query",
        ),
        web_finding(
            "dast.xss.reflected",
            "Reflected input indicator",
            severity="medium",
            confidence="suspected",
            url="http://127.0.0.1:8765/form",
            method="POST",
            parameter="name",
            input_location="form",
        ),
        web_finding(
            "dast.sqli",
            "Database error indicator",
            confidence="suspected",
            url="http://[::1]:8765/search ü/[a]?q=[REDACTED]&x=a b|ü#top",
            parameter="q",
            status=500,
        ),
        web_finding(
            "dast.idor.read",
            "Cross-account protected resource access",
            url="http://127.0.0.1:8765/resource/1",
            category="A01:2021",
            name="Broken Access Control",
        ),
    ]
    run = only_run(sarif_log(envelope(findings, scan_type="DAST")))
    check_references(run)
    assert "originalUriBaseIds" not in run
    rules = {rule["id"]: rule for rule in run["tool"]["driver"]["rules"]}
    for rule_id, (title, description) in WEB_RULES.items():
        assert rules[rule_id]["shortDescription"] == {"text": title}
        assert rules[rule_id]["fullDescription"] == {"text": description}
        assert rules[rule_id]["help"] == {"text": f"Fix {rule_id}."}
    xss = rules["dast.xss.reflected"]
    assert xss["name"] == "XssReflected"
    assert xss["defaultConfiguration"] == {"level": "error"}
    assert xss["properties"] == {
        "tags": ["security", "OWASP-A03:2021", "external/cwe/cwe-079"],
        "security-severity": "8.0",
    }
    assert rules["dast.idor.read"]["properties"]["tags"] == [
        "security",
        "OWASP-A01:2021",
        "external/cwe/cwe-639",
    ]
    reflected, indicator, error, idor = run["results"]
    assert reflected["message"]["text"] == (
        "Reflected cross-site scripting in query parameter 'q' of GET http://127.0.0.1:8765/xss."
    )
    assert reflected["locations"] == [
        {"physicalLocation": {"artifactLocation": {"uri": "http://127.0.0.1:8765/xss"}}}
    ]
    assert reflected["webRequest"] == {"target": "http://127.0.0.1:8765/xss", "method": "GET"}
    assert (reflected["level"], indicator["level"]) == ("error", "warning")
    assert indicator["message"]["text"] == (
        "Reflected input indicator in form parameter 'name' of POST http://127.0.0.1:8765/form." + SUSPECTED
    )
    assert indicator["properties"] == {"severity": "medium", "confidence": "suspected"}
    assert error["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == (
        "http://[::1]:8765/search%20%C3%BC/%5Ba%5D?q=%5BREDACTED%5D&x=a%20b%7C%C3%BC#top"
    )
    assert error["webRequest"]["target"] == "http://[::1]:8765/search ü/[a]?q=[REDACTED]&x=a b|ü#top"
    assert idor["message"]["text"] == (
        "Cross-account protected resource access at GET http://127.0.0.1:8765/resource/1."
    )
    assert all("region" not in result["locations"][0]["physicalLocation"] for result in run["results"])
    assert all("webResponse" not in result for result in run["results"])


def test_file_paths_become_uri_references_that_decode_to_the_stored_path():
    paths = [
        "a b#c%d?.py",
        "x:y.py",
        "ü/ä.js",
        "\\xff\\xfe.py",
        "sub dir/(1)+[2]{3}^.py",
        "plain/name-1_.~py",
    ]
    log = sarif_log(envelope([source_finding(path) for path in paths]), path_prefix="tools/x y")
    uris = [
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for result in log["runs"][0]["results"]
    ]
    assert uris == [
        "tools/x%20y/a%20b%23c%25d%3F.py",
        "tools/x%20y/x%3Ay.py",
        "tools/x%20y/%C3%BC/%C3%A4.js",
        "tools/x%20y/%5Cxff%5Cxfe.py",
        "tools/x%20y/sub%20dir/(1)+%5B2%5D%7B3%7D%5E.py",
        "tools/x%20y/plain/name-1_.~py",
    ]
    assert [unquote(uri) for uri in uris] == ["tools/x y/" + path for path in paths]
    assert all(re.fullmatch(r"[A-Za-z0-9\-._~!$&'()*+,;=@/%]+", uri) for uri in uris)
    description = log["runs"][0]["originalUriBaseIds"]["%SRCROOT%"]["description"]["text"]
    assert description == "The folder that holds tools/x y, such as the root of its repository."


@pytest.mark.parametrize(
    ("prefix", "parts"),
    [
        (None, []),
        ("", []),
        (".", []),
        ("src/", ["src"]),
        ("./src//api/.", ["src", "api"]),
        ("src\\api\\", ["src", "api"]),
        ("café/x y", ["café", "x y"]),
    ],
)
def test_path_prefix_names_relative_folders(prefix, parts):
    assert path_prefix_parts(prefix) == parts


@pytest.mark.parametrize(
    "prefix", ["/abs", "\\server\\share", "C:/src", "c:src", "../src", "src/../..", "a\\..\\b", 3, b"src"]
)
def test_path_prefix_rejects_absolute_and_parent_paths(prefix):
    with pytest.raises(InvalidPathPrefixError, match="relative folder path"):
        path_prefix_parts(prefix)
    assert issubclass(InvalidPathPrefixError, ValueError)


def test_invalid_path_prefix_is_refused_before_the_scan_is_read():
    class Unreadable:
        def get_scan(self, scan_id):
            raise AssertionError("read")

        def list_findings(self, scan_id):
            raise AssertionError("read")

    with pytest.raises(InvalidPathPrefixError):
        export_sarif(Unreadable(), "scan-1", path_prefix="../outside")
    with pytest.raises(InvalidPathPrefixError):
        sarif_log(envelope([source_finding("a.py")]), path_prefix="/etc")


@pytest.mark.parametrize(
    ("status", "finished_at", "successful"),
    [
        ("completed", "2026-12-13T09:00:02.000Z", True),
        ("partial", "2026-12-13T09:00:02.000Z", False),
        ("failed", "2026-12-13T09:00:02.000Z", False),
        ("running", None, False),
    ],
)
def test_scan_status_errors_and_limitations_become_the_invocation(status, finished_at, successful):
    errors = ["Cannot analyze bad.py: UnicodeDecodeError; source detail withheld."]
    limitations = ["Source file count limit reached.", "Skipped symlink/nonregular source: link.py"]
    run = only_run(
        sarif_log(
            envelope([], status=status, errors=errors, limitations=limitations, finished_at=finished_at)
        )
    )
    [invocation] = run["invocations"]
    assert invocation["executionSuccessful"] is successful
    assert invocation["startTimeUtc"] == "2026-12-13T09:00:00.000Z"
    if finished_at:
        assert invocation["endTimeUtc"] == finished_at
    else:
        assert "endTimeUtc" not in invocation
    assert invocation["toolExecutionNotifications"] == [
        {"level": "error", "message": {"text": errors[0]}},
        {"level": "warning", "message": {"text": limitations[0]}},
        {"level": "warning", "message": {"text": limitations[1]}},
    ]
    assert run["results"] == [] and run["tool"]["driver"]["rules"] == []
    assert "originalUriBaseIds" not in run
    assert run["properties"]["status"] == status


def test_filters_select_results_and_rules_and_are_recorded():
    with Repository(":memory:") as repository:
        scan_id = sast.run_source_scan("tests/fixtures/source", repository)
        log = export_sarif(repository, scan_id, check_id="sast.eval", confidence="suspected")
    run = only_run(log)
    assert [rule["id"] for rule in run["tool"]["driver"]["rules"]] == ["sast.eval"]
    assert [result["ruleId"] for result in run["results"]] == ["sast.eval", "sast.eval"]
    assert {result["ruleIndex"] for result in run["results"]} == {0}
    assert run["properties"]["filters"] == {
        "severity": None,
        "owasp_category": None,
        "confidence": ["suspected"],
        "check_id": ["sast.eval"],
    }


def test_rule_severity_is_the_highest_of_its_results_and_unknown_rules_use_their_findings():
    medium = web_finding(
        "dast.xss.reflected",
        "Reflected input indicator",
        severity="medium",
        confidence="suspected",
        url="http://127.0.0.1:8765/a",
        parameter="q",
    )
    custom = source_finding("lib/a.py", check_id="custom.rule-one", severity="informational")
    low = source_finding("lib/b.py", severity="low")
    high = source_finding("lib/c.py", severity="high")
    run = only_run(sarif_log(envelope([medium, custom, low, high])))
    rules = {rule["id"]: rule for rule in run["tool"]["driver"]["rules"]}
    assert rules["dast.xss.reflected"]["properties"]["security-severity"] == "5.5"
    assert rules["dast.xss.reflected"]["defaultConfiguration"] == {"level": "warning"}
    assert rules["sast.eval"]["properties"]["security-severity"] == "8.0"
    assert rules["sast.eval"]["defaultConfiguration"] == {"level": "error"}
    assert rules["custom.rule-one"] == {
        "id": "custom.rule-one",
        "name": "CustomRuleOne",
        "shortDescription": {"text": "Use of eval"},
        "fullDescription": {"text": "An eval call may interpret executable input."},
        "help": {"text": "Replace eval with explicit parsing."},
        "defaultConfiguration": {"level": "note"},
        "properties": {"tags": ["security", "OWASP-A03:2021"]},
    }
    assert [result["level"] for result in run["results"]] == ["warning", "note", "note", "error"]


def test_levels_and_security_severities_follow_github_ranges():
    assert LEVELS == {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "informational": "note",
    }
    ranges = {"critical": (9.1, 10.0), "high": (7.0, 8.9), "medium": (4.0, 6.9), "low": (0.1, 3.9)}
    assert set(SECURITY_SEVERITIES) == set(ranges)
    for severity, (low, high) in ranges.items():
        assert low <= float(SECURITY_SEVERITIES[severity]) <= high


def test_rule_names_and_weaknesses_suit_sarif_readers():
    rule_ids = (
        ["sast." + rule for rule in sast.RULES]
        + ["binary." + rule for rule in binary.RULES]
        + list(WEB_RULES)
    )
    for rule_id in rule_ids:
        name = rule_name(rule_id)
        assert re.fullmatch(r"[A-Z][A-Za-z0-9]*", name) and name != rule_id
    assert set(CWES) <= set(rule_ids)
    assert {"sast." + rule for rule in sast.RULES} <= set(CWES)
    assert [rule_id for rule_id in CWES if rule_id.startswith("binary.")] == ["binary.relative-library-path"]
    assert CWES["binary.relative-library-path"] == (427,)
    assert rule_name("Eval") == "Eval" and rule_name("other.x-y") == "OtherXY"


def test_rule_texts_of_stored_findings_fit_github_limits(tmp_path):
    programs = tmp_path / "bin"
    programs.mkdir()
    for case, (_rule, changes) in GAPS.items():
        (programs / case).write_bytes(bytes(build_elf(**changes)))
    with Repository(":memory:") as repository:
        scan_ids = [
            sast.run_source_scan("tests/fixtures/source", repository),
            sast.run_source_scan("tests/fixtures/native", repository, languages=("c", "cpp")),
            binary.run_binary_scan(programs, repository),
        ]
        rules = {
            rule["id"]: rule
            for scan_id in scan_ids
            for rule in only_run(export_sarif(repository, scan_id))["tool"]["driver"]["rules"]
        }
    assert set(rules) == {"sast." + rule for rule in sast.RULES} | {"binary." + rule for rule in binary.RULES}
    # GitHub code scanning keeps at most 1024 characters of each description.
    texts = [rule[key]["text"] for rule in rules.values() for key in ("shortDescription", "fullDescription")]
    texts += [text for pair in WEB_RULES.values() for text in pair]
    assert all(0 < len(text) <= 1024 for text in texts)
    assert all(rule["help"]["text"] for rule in rules.values())


@pytest.mark.parametrize(
    ("url", "uri"),
    [
        (
            "http://127.[REDACTED].[REDACTED].1:37729/sql",
            "http://127.%5BREDACTED%5D.%5BREDACTED%5D.1:37729/sql",
        ),
        ("http://127.0.0.1:[REDACTED]/a", "http://127.0.0.1%3A%5BREDACTED%5D/a"),
        ("http://[::[REDACTED]]:8765/a", "http://%5B%3A%3A%5BREDACTED%5D%5D:8765/a"),
        ("http://[::1]x:80/a", "http://%5B%3A%3A1%5Dx:80/a"),
        ("http://[fe80::1%25eth0]:80/a", "http://%5Bfe80%3A%3A1%25eth0%5D:80/a"),
        ("http://user:[REDACTED]@[::1]/a", "http://user:%5BREDACTED%5D@[::1]/a"),
        ("http://127.0.0.1:8765/p/50%off?q=100%&r=%41", "http://127.0.0.1:8765/p/50%25off?q=100%25&r=%41"),
        ("http://bücher.example/straße#a#b", "http://b%C3%BCcher.example/stra%C3%9Fe#a%23b"),
        ("[REDACTED]://host/a", "%5BREDACTED%5D%3A//host/a"),
    ],
)
def test_stored_web_urls_become_valid_uris(url, uri):
    finding = web_finding("dast.sqli", "SQL injection", url=url, parameter="id")
    [result] = only_run(sarif_log(envelope([finding], scan_type="DAST")))["results"]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == uri
    assert URI_CHARACTERS.fullmatch(uri) and not STRAY_PERCENT.search(uri)
    assert result["webRequest"]["target"] == url
    assert result["message"]["text"] == f"SQL injection in parameter 'id' of GET {url}."


def test_finding_ids_that_are_not_uuids_get_no_guid():
    findings = [source_finding("a.py", finding_id="finding-1"), source_finding("b.py")]
    first, second = only_run(sarif_log(envelope(findings)))["results"]
    assert "guid" not in first and second["guid"] == findings[1]["id"]


def test_the_log_is_built_from_the_envelope_without_changing_it():
    original = envelope([source_finding("a.py"), web_finding("dast.sqli", "SQL injection", url="http://h/x")])
    copy = deepcopy(original)
    sarif_log(original, path_prefix="src")
    assert original == copy


def test_cli_writes_sarif_for_scans_and_exports_and_keeps_json_by_default(tmp_path, capsys):
    database, sarif, json_output = tmp_path / "store.db", tmp_path / "out.sarif", tmp_path / "out.json"
    base = ["--db", str(database)]
    assert (
        main([*base, "source-scan", "tests/fixtures/source", "--format", "sarif", "--output", str(sarif)])
        == 0
    )
    summary = json.loads(capsys.readouterr().out)
    log = json.loads(sarif.read_text(encoding="utf-8"))
    run = only_run(log)
    assert (
        run["properties"]["scanId"] == summary["scan_id"] and len(run["results"]) == summary["findings"] == 6
    )
    assert main([*base, "export", summary["scan_id"], "--format", "sarif"]) == 0
    assert capsys.readouterr().out == sarif.read_text(encoding="utf-8")
    assert (
        main(
            [
                *base,
                "export",
                summary["scan_id"],
                "--format",
                "sarif",
                "--path-prefix",
                "tests/fixtures/source",
            ]
        )
        == 0
    )
    prefixed = only_run(json.loads(capsys.readouterr().out))
    assert {
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for result in prefixed["results"]
    } == {"tests/fixtures/source/insecure.js", "tests/fixtures/source/insecure.py"}
    scanned = tmp_path / "prefixed.sarif"
    arguments = ["source-scan", "tests/fixtures/source", "--format", "sarif", "--output", str(scanned)]
    assert main([*base, *arguments, "--path-prefix", "tests/fixtures/source"]) == 0
    capsys.readouterr()
    assert {
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for result in only_run(json.loads(scanned.read_text(encoding="utf-8")))["results"]
    } == {"tests/fixtures/source/insecure.js", "tests/fixtures/source/insecure.py"}
    assert main([*base, "export", summary["scan_id"], "--output", str(json_output)]) == 0
    exported = json.loads(json_output.read_text(encoding="utf-8"))
    assert exported["schema_version"] == 1 and exported["scan"]["id"] == summary["scan_id"]
    assert main([*base, "source-scan", "tests/fixtures/source", "--output", str(json_output)]) == 0
    assert json.loads(json_output.read_text(encoding="utf-8"))["schema_version"] == 1


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        (
            ["source-scan", "tests/fixtures/source", "--format", "sarif"],
            "--format sarif needs --output, because source-scan prints only a summary.",
        ),
        (
            ["source-scan", "tests/fixtures/source", "--path-prefix", "src", "--output", "out.json"],
            "--path-prefix needs --format sarif.",
        ),
        (["export", "scan-1", "--path-prefix", "src"], "--path-prefix needs --format sarif."),
        (
            [
                "source-scan",
                "tests/fixtures/source",
                "--format",
                "sarif",
                "--output",
                "out.sarif",
                "--path-prefix",
                "../private-marker",
            ],
            "--path-prefix: The path prefix must be a relative folder path without '..' segments.",
        ),
        (
            ["binary-scan", "/usr/bin/ls", "--format", "sarif"],
            "--format sarif needs --output, because binary-scan prints only a summary.",
        ),
        (
            ["scan", "http://127.0.0.1:9", "--allow-host", "127.0.0.1", "--format", "sarif"],
            "--format sarif needs --output, because scan prints only a summary.",
        ),
    ],
)
def test_cli_refuses_export_options_that_do_not_fit_before_scanning(tmp_path, capsys, arguments, message):
    database = tmp_path / "store.db"
    assert main(["--db", str(database), *arguments]) == 1
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == f"appsec: {message}\n"
    assert "private-marker" not in captured.err
    assert not database.exists()


def test_cli_web_scan_writes_sarif(lab, tmp_path, capsys):
    output = tmp_path / "web.sarif"
    arguments = [
        "--db",
        str(tmp_path / "store.db"),
        "scan",
        lab[0],
        "--allow-host",
        "127.0.0.1",
        "--manual",
        "--endpoint",
        lab[0] + "/sql?id=1",
        "--check",
        "sqli",
        "--format",
        "sarif",
        "--output",
        str(output),
    ]
    assert main(arguments) == 0
    run = only_run(json.loads(output.read_text(encoding="utf-8")))
    [result] = run["results"]
    assert result["ruleId"] == "dast.sqli" and result["properties"]["confidence"] == "confirmed"
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == lab[0] + "/sql"
    assert result["message"]["text"] == f"SQL injection in query parameter 'id' of GET {lab[0]}/sql."
    assert run["properties"]["scanType"] == "DAST" and run["invocations"][0]["executionSuccessful"] is True
    assert json.loads(capsys.readouterr().out)["findings"] == 1


def test_cli_web_scan_writes_sarif_when_redaction_reached_the_host(lab, tmp_path, capsys):
    base, app = lab

    @app.after_request
    def set_level(response):
        # Cookie values are registered as secrets, so a cookie whose value is 0 makes
        # redaction rewrite the zeros of 127.0.0.1 in the stored URL.
        response.set_cookie("security_level", "0")
        return response

    output = tmp_path / "web.sarif"
    arguments = [
        "--db",
        str(tmp_path / "store.db"),
        "scan",
        base,
        "--allow-host",
        "127.0.0.1",
        "--manual",
        "--endpoint",
        base + "/sql?id=1",
        "--check",
        "sqli",
        "--format",
        "sarif",
        "--output",
        str(output),
    ]
    assert main(arguments) == 0
    port = base.rsplit(":", 1)[1]
    [result] = only_run(json.loads(output.read_text(encoding="utf-8")))["results"]
    assert result["webRequest"]["target"] == f"http://127.[REDACTED].[REDACTED].1:{port}/sql"
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == (
        f"http://127.%5BREDACTED%5D.%5BREDACTED%5D.1:{port}/sql"
    )
    assert json.loads(capsys.readouterr().out)["findings"] == 1
