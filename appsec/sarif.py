"""SARIF 2.1.0 logs of stored scans, for GitHub code scanning and other SARIF readers.

A log is built from the envelope that ``export_scan`` returns, so it holds the same
redacted findings and records the same filters. It adds no time of its own, so two
logs of the same scan and filters are identical.

Source and binary findings point at files. Their paths stay relative to the scanned
folder, or to the folder that holds a scanned file, under the base ``%SRCROOT%``.
GitHub reads a relative path from the root of the repository, so a scan of a folder
inside a repository needs that folder as ``path_prefix``. Web findings point at their
URL. GitHub code scanning takes findings in files only and rejects a log with URLs.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import quote

from . import __version__
from .errors import InputError
from .exporter import ExportRepository, export_scan
from .models import SEVERITIES

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_NAME = "AppSec Scanner"
TOOL_URI = "https://github.com/can-yazicioglu/appsec-scanner"
SOURCE_ROOT = "%SRCROOT%"

LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "informational": "note"}
# GitHub code scanning reads a score over 9.0 as critical, 7.0 to 8.9 as high, 4.0 to
# 6.9 as medium and 0.1 to 3.9 as low. Informational rules get no score, so GitHub
# does not count their results as security alerts.
SECURITY_SEVERITIES = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "2.0"}

# Weaknesses each rule looks for, written as GitHub and CodeQL tag them. Binary
# hardening rules report a missing protection, not a weakness, so they have none. A
# library search path relative to the working directory is CWE-427: a fixed search
# path with an element that others can control.
CWES = {
    "sast.sql-construction": (89,),
    "sast.eval": (95,),
    "sast.hardcoded-secret": (798,),
    "sast.command-execution": (78,),
    "sast.format-string": (134,),
    "sast.unbounded-copy": (120,),
    "sast.unbounded-write": (120,),
    "sast.unbounded-read": (120, 242),
    "dast.xss.reflected": (79,),
    "dast.sqli": (89,),
    "dast.idor.read": (639,),
    "binary.relative-library-path": (427,),
}

# The title and description of a web finding depend on whether the check confirmed it,
# so these rules are described here. Every other rule takes the title and description
# of its findings, which are the same for all findings of the rule.
WEB_RULES = {
    "dast.xss.reflected": (
        "Reflected cross-site scripting",
        "A unique probe sent in a request parameter appeared in the response. The finding is "
        "confirmed when Chromium runs the probe and shows its alert, which is checked for GET "
        "query inputs. Other reflections stay suspected and need manual review.",
    ),
    "dast.sqli": (
        "SQL injection",
        "The finding is confirmed when three rounds of baseline, true, false and independent "
        "true-control requests, one of them in reverse order, give stable successful responses "
        "in which only the false request differs. A database error caused by a quote stays "
        "suspected and needs manual review.",
    ),
    "dast.idor.read": (
        "Cross-account protected resource access",
        "A second verified account, which the configuration says must be denied, read the "
        "identity fields and protected content of a resource. The finding is confirmed when "
        "this happened in both of two rounds, and suspected when it happened in one.",
    ),
}

# The pattern that the SARIF schema gives for result.guid.
GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}")
# Characters that a path segment may hold as they are, beyond letters, digits and
# "_.-~". A colon is left out because a first segment with one reads as a URI scheme.
SEGMENT_SAFE = "!$&'()*+,;=@"
# What a host name may hold as it is. Redaction can put [REDACTED] in a stored host or
# port, so the host is percent-encoded rather than trusted.
HOST_SAFE = "!$&'()*+,;="
PATH_SAFE = "/" + SEGMENT_SAFE + ":"
QUERY_SAFE = "/?" + SEGMENT_SAFE + ":"
# The parts of any URI reference, from RFC 3986 appendix B, which never fails to match.
URI_PARTS = re.compile(r"(?:([^:/?#]+):)?(?://([^/?#]*))?([^?#]*)(?:\?([^#]*))?(?:#(.*))?", re.DOTALL)
SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*")
HOST_PORT = re.compile(r"(.*):([0-9]*)", re.DOTALL)
PORT = re.compile(r"(?::[0-9]*)?")
STRAY_PERCENT = re.compile(r"%(?![0-9A-Fa-f]{2})")


class InvalidPathPrefixError(InputError):
    """A path prefix is absolute, holds '..' or is not text."""

    def __init__(self):
        super().__init__("The path prefix must be a relative folder path without '..' segments.")


def path_prefix_parts(prefix: str | None) -> list[str]:
    """Return the folder names of a relative path prefix.

    Slashes and backslashes both separate names, and empty and '.' names are dropped,
    so 'src/' and './src' both give ['src']. Raises InvalidPathPrefixError for an absolute
    path, a path on a Windows drive, a '..' name or a value that is not text.
    """
    if prefix is None:
        return []
    if not isinstance(prefix, str):
        raise InvalidPathPrefixError()
    text = prefix.replace("\\", "/")
    if text.startswith("/") or re.match(r"[A-Za-z]:", text):
        raise InvalidPathPrefixError()
    parts = [part for part in text.split("/") if part not in ("", ".")]
    if ".." in parts:
        raise InvalidPathPrefixError()
    return parts


def sarif_log(export: dict[str, Any], *, path_prefix: str | None = None) -> dict[str, Any]:
    """Return a SARIF 2.1.0 log with one run that holds the findings of an export envelope.

    ``path_prefix`` is put in front of every file path, for example the scanned folder's
    path in its repository. Raises InvalidPathPrefixError for an invalid prefix.
    """
    prefix = path_prefix_parts(path_prefix)
    scan, findings = export["scan"], export["findings"]
    by_rule: dict[str, list[dict[str, Any]]] = {}
    for finding in findings:
        by_rule.setdefault(finding["check_id"], []).append(finding)
    rule_ids = sorted(by_rule)
    index = {rule_id: position for position, rule_id in enumerate(rule_ids)}
    rules = [_rule(rule_id, by_rule[rule_id]) for rule_id in rule_ids]
    results = [_result(finding, index[finding["check_id"]], prefix) for finding in findings]

    invocation: dict[str, Any] = {
        "executionSuccessful": scan["status"] == "completed",
        "startTimeUtc": scan["started_at"],
    }
    if scan["finished_at"]:
        invocation["endTimeUtc"] = scan["finished_at"]
    notifications = [_notification("error", text) for text in scan["errors"]]
    notifications += [_notification("warning", text) for text in scan["limitations"]]
    if notifications:
        invocation["toolExecutionNotifications"] = notifications

    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": TOOL_NAME,
                "semanticVersion": __version__,
                "informationUri": TOOL_URI,
                "rules": rules,
            }
        },
        "invocations": [invocation],
    }
    if any(finding["location"]["kind"] == "SAST" for finding in findings):
        if prefix:
            root = f"The folder that holds {'/'.join(prefix)}, such as the root of its repository."
        else:
            root = "The scanned folder, or the folder that holds the scanned file."
        run["originalUriBaseIds"] = {SOURCE_ROOT: {"description": {"text": root}}}
    run["results"] = results
    run["properties"] = {
        "scanId": scan["id"],
        "scanType": scan["scan_type"],
        "scope": scan["scope"],
        "status": scan["status"],
        "filters": export["filters"],
    }
    return {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": [run]}


def export_sarif(
    repository: ExportRepository,
    scan_id: str,
    *,
    path_prefix: str | None = None,
    severity: Iterable[str] | None = None,
    owasp_category: Iterable[str] | None = None,
    confidence: Iterable[str] | None = None,
    check_id: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Return the SARIF log of one stored scan, with the filters of ``export_scan``.

    Raises the errors of ``export_scan`` and InvalidPathPrefixError, all ValueErrors.
    The prefix is checked before the scan is read.
    """
    path_prefix_parts(path_prefix)
    export = export_scan(
        repository,
        scan_id,
        severity=severity,
        owasp_category=owasp_category,
        confidence=confidence,
        check_id=check_id,
    )
    return sarif_log(export, path_prefix=path_prefix)


def rule_name(rule_id: str) -> str:
    """Return a Pascal-case name for a rule, such as SqlConstruction for sast.sql-construction."""
    family, dot, rest = rule_id.partition(".")
    words = re.split(r"[^A-Za-z0-9]+", rest if dot and family in ("sast", "binary", "dast") else rule_id)
    return "".join(word[:1].upper() + word[1:] for word in words if word)


def _rule(rule_id: str, findings: list[dict[str, Any]]) -> dict[str, Any]:
    first = findings[0]
    title, description = WEB_RULES.get(rule_id, (first["title"], first["description"]))
    severity = min((f["severity"] for f in findings), key=SEVERITIES.index)
    tags = ["security"]
    tags += sorted({"OWASP-" + f["owasp"]["category"] for f in findings})
    tags += [f"external/cwe/cwe-{number:03d}" for number in CWES.get(rule_id, ())]
    properties: dict[str, Any] = {"tags": tags}
    if severity in SECURITY_SEVERITIES:
        properties["security-severity"] = SECURITY_SEVERITIES[severity]
    rule: dict[str, Any] = {"id": rule_id}
    name = rule_name(rule_id)
    if name != rule_id:
        rule["name"] = name
    rule.update(
        shortDescription={"text": title},
        fullDescription={"text": description},
        help={"text": first["remediation"]},
        defaultConfiguration={"level": LEVELS[severity]},
        properties=properties,
    )
    return rule


def _result(finding: dict[str, Any], rule_index: int, prefix: list[str]) -> dict[str, Any]:
    location = finding["location"]
    message = finding["title"].rstrip()
    web = location["kind"] == "DAST"
    if web:
        physical: dict[str, Any] = {"artifactLocation": {"uri": _url(location["url"])}}
        if location["parameter"]:
            where = f"parameter '{location['parameter']}'"
            if location["input_location"]:
                where = f"{location['input_location']} {where}"
            message += f" in {where} of {location['method']} {location['url']}"
        else:
            message += f" at {location['method']} {location['url']}"
    else:
        segments = [*prefix, *location["file_path"].split("/")]
        artifact = {
            "uri": "/".join(quote(part, safe=SEGMENT_SAFE) for part in segments),
            "uriBaseId": SOURCE_ROOT,
        }
        physical = {"artifactLocation": artifact}
        # A binary finding concerns a whole file and has no line, so it gets no region.
        if location["line"] is not None:
            physical["region"] = {"startLine": location["line"]}
    if not message.endswith((".", "!", "?")):
        message += "."
    if finding["confidence"] == "suspected":
        message += " Suspected, manual review required."
    result: dict[str, Any] = {
        "ruleId": finding["check_id"],
        "ruleIndex": rule_index,
        "level": LEVELS[finding["severity"]],
        "message": {"text": message},
        "locations": [{"physicalLocation": physical}],
    }
    if isinstance(finding["id"], str) and GUID.fullmatch(finding["id"]):
        result["guid"] = finding["id"]
    if web:
        result["webRequest"] = {"target": location["url"], "method": location["method"]}
    result["properties"] = {"severity": finding["severity"], "confidence": finding["confidence"]}
    return result


def _url(url: str) -> str:
    """Return a stored URL as a URI, percent-encoding what its part may not hold.

    Redaction can put [REDACTED] anywhere in a stored URL, the host and port included,
    so the URL is split by the pattern of RFC 3986 instead of being parsed. A bracketed
    IPv6 address, a numeric port and existing percent escapes are kept. A text that does
    not start with a valid scheme becomes one encoded relative reference.
    """
    scheme, authority, path, query, fragment = URI_PARTS.fullmatch(url).groups()
    if scheme is None or not SCHEME.fullmatch(scheme):
        return _encode(url, HOST_SAFE + "/")
    text = scheme + ":"
    if authority is not None:
        text += "//" + _authority(authority)
    text += _encode(path, PATH_SAFE)
    if query is not None:
        text += "?" + _encode(query, QUERY_SAFE)
    if fragment is not None:
        text += "#" + _encode(fragment, QUERY_SAFE)
    return text


def _authority(authority: str) -> str:
    userinfo, at, host_port = authority.rpartition("@")
    text = _encode(userinfo, HOST_SAFE + ":") + at
    if host_port.startswith("["):
        address, bracket, rest = host_port[1:].partition("]")
        if bracket and _ipv6(address) and PORT.fullmatch(rest):
            return text + host_port
    match = HOST_PORT.fullmatch(host_port)
    if match:
        return text + _encode(match[1], HOST_SAFE) + ":" + match[2]
    return text + _encode(host_port, HOST_SAFE)


def _ipv6(address: str) -> bool:
    if "%" in address:
        return False
    try:
        ipaddress.IPv6Address(address)
    except ValueError:
        return False
    return True


def _encode(text: str, safe: str) -> str:
    """Percent-encode text, keeping the characters in safe and existing escapes."""
    return quote(STRAY_PERCENT.sub("%25", text), safe=safe + "%")


def _notification(level: str, text: str) -> dict[str, Any]:
    return {"level": level, "message": {"text": text}}
