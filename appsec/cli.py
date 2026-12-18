import argparse
import json
import sqlite3
import sys
from dataclasses import fields
from pathlib import Path

from .binary import run_binary_scan
from .config import ScanConfig, load_json
from .errors import InputError, unknown_field
from .exporter import dumps_export, export_scan
from .repository import Repository
from .sarif import InvalidPathPrefixError, export_sarif, path_prefix_parts
from .sast import SOURCE_LANGUAGES, run_source_scan
from .scanner import run_scan

EXPORT_FORMATS = ("json", "sarif")


def write_text(text, path=None):
    if path:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(text, encoding="utf-8")
    else:
        print(text, end="")


def write_json(value, path=None):
    write_text(dumps_export(value), path)


def export_text(repository, scan_id, export_format="json", path_prefix=None):
    """Return a stored scan as the text of its export in the chosen format."""
    if export_format == "sarif":
        return dumps_export(export_sarif(repository, scan_id, path_prefix=path_prefix))
    return dumps_export(export_scan(repository, scan_id))


def report(repository, scan_id, output, export_format="json", path_prefix=None):
    """Write the optional export, print the scan summary and return the exit code."""
    if output:
        write_text(export_text(repository, scan_id, export_format, path_prefix), output)
    scan = repository.get_scan(scan_id)
    print(
        json.dumps(
            {"scan_id": scan_id, "status": scan["status"], "findings": len(repository.list_findings(scan_id))}
        )
    )
    return 0 if scan["status"] == "completed" else 2


def add_format_options(command):
    command.add_argument(
        "--format",
        dest="export_format",
        choices=EXPORT_FORMATS,
        default="json",
        help="Export format: json (default) or sarif, SARIF 2.1.0 for GitHub code scanning",
    )
    command.add_argument(
        "--path-prefix",
        help="With --format sarif, a folder to put in front of each file path, "
        "such as the scanned folder's path in its repository",
    )


def format_problem(args):
    """Return why the export options cannot be used together, or None.

    The text names options only, never their values.
    """
    if args.path_prefix is not None:
        if args.export_format != "sarif":
            return "--path-prefix needs --format sarif."
        try:
            path_prefix_parts(args.path_prefix)
        except InvalidPathPrefixError as exc:
            return f"--path-prefix: {exc}"
    if args.command != "export" and not args.output and args.export_format != "json":
        return f"--format {args.export_format} needs --output, because {args.command} prints only a summary."
    return None


def scan_config(args):
    """Return the checked settings of a scan command, from --config and the other options.

    Options override the fields of the --config file, and --auth replaces its auth field.
    Raises InputError for a mistake in them, before any database is opened.
    """
    values = load_json(args.config) if args.config else {}
    known = {item.name for item in fields(ScanConfig)}
    for name in values:
        if name not in known:
            raise unknown_field("configuration", name, known)
    for key in known:
        val = getattr(args, key, None)
        if val is not None and key != "auth":
            values[key] = val
    if args.allow_host:
        values["allowed_hosts"] = args.allow_host
    if args.auth:
        values["auth"] = load_json(args.auth)
    if args.endpoint:
        try:
            values["endpoints"] = [*values.get("endpoints", []), *({"url": u} for u in args.endpoint)]
        except TypeError:
            # Endpoints that are not a list, such as a number, that --endpoint cannot add to.
            raise InputError("endpoints must be a list of objects that each have a url") from None
    if values.get("target") is None:
        raise InputError("A scan needs a target URL, given after scan or as target in --config")
    if values.get("allowed_hosts") is None:
        raise InputError(
            "A scan needs an approved host, given with --allow-host or as allowed_hosts in --config"
        )
    config = ScanConfig(**values)
    config.validate()
    return config


def os_error_text(exc):
    """Describe an OSError by the file it names and the system's reason for it."""
    reason = exc.strerror or type(exc).__name__
    return reason if exc.filename is None else f"{exc.filename}: {reason}"


def parser():
    root = argparse.ArgumentParser(description="Local AppSec scanner — approved targets only")
    root.add_argument("--db", default="results/appsec.db", help="SQLite results path")
    commands = root.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="Run a bounded DAST scan")
    scan.add_argument("target", nargs="?")
    scan.add_argument("--config")
    scan.add_argument("--allow-host", action="append")
    modes = scan.add_mutually_exclusive_group()
    modes.add_argument("--static", dest="mode", action="store_const", const="static")
    modes.add_argument("--spa", dest="mode", action="store_const", const="spa")
    modes.add_argument("--manual", dest="mode", action="store_const", const="manual")
    scan.add_argument("--endpoint", action="append", help="Additional GET endpoint including query inputs")
    scan.add_argument("--check", dest="checks", action="append", choices=["xss", "sqli", "idor"])
    scan.add_argument("--verify-xss", action="store_true", default=None)
    scan.add_argument("--allow-post", action="store_true", default=None)
    scan.add_argument("--auth", help="JSON authentication file (keep in ignored local/)")
    for name in (
        "max-pages",
        "max-depth",
        "max-endpoints",
        "max-parameters",
        "max-requests",
        "max-response-bytes",
        "browser-wait-ms",
    ):
        scan.add_argument("--" + name, type=int)
    for name in ("max-seconds", "timeout"):
        scan.add_argument("--" + name, type=float)
    scan.add_argument("--output", help="Also export this scan, as JSON unless --format says otherwise")
    add_format_options(scan)
    export = commands.add_parser("export", help="Export a persisted scan")
    export.add_argument("scan_id")
    export.add_argument("--output")
    add_format_options(export)
    commands.add_parser("scans", help="List recent scans")
    source = commands.add_parser(
        "source-scan", help="Review explicit local Python, JavaScript, C or C++ source without executing it"
    )
    source.add_argument("source")
    source.add_argument(
        "--language",
        dest="languages",
        action="append",
        choices=SOURCE_LANGUAGES,
        help="Language to read from a directory, repeatable (default: python and javascript)",
    )
    source.add_argument("--max-files", type=int, default=500)
    source.add_argument("--max-file-bytes", type=int, default=1_000_000)
    source.add_argument("--max-total-bytes", type=int, default=10_000_000)
    source.add_argument("--output")
    add_format_options(source)
    binary = commands.add_parser(
        "binary-scan",
        help="Check local ELF executables and shared libraries for missing hardening and library search "
        "paths relative to the working directory without running them",
    )
    binary.add_argument("path")
    binary.add_argument(
        "--max-files",
        type=int,
        default=10_000,
        help="Regular files to examine in a directory (default 10000)",
    )
    binary.add_argument("--output")
    add_format_options(binary)
    dashboard = commands.add_parser("dashboard", help="Serve the read-only local dashboard")
    dashboard.add_argument("--host", default="127.0.0.1")
    dashboard.add_argument("--port", type=int, default=5000)
    return root


def main(argv=None):
    args = parser().parse_args(argv)
    problem = format_problem(args) if hasattr(args, "export_format") else None
    if problem:
        print(f"appsec: {problem}", file=sys.stderr)
        return 1
    try:
        if args.command == "dashboard":
            from .dashboard import create_app

            create_app(args.db).run(host=args.host, port=args.port, debug=False)
            return 0
        # Checked before the database is opened, so that a mistake creates no database.
        config = scan_config(args) if args.command == "scan" else None
        with Repository(args.db) as repository:
            if args.command == "source-scan":
                scan_id = run_source_scan(
                    args.source,
                    repository,
                    languages=args.languages,
                    max_files=args.max_files,
                    max_file_bytes=args.max_file_bytes,
                    max_total_bytes=args.max_total_bytes,
                )
                return report(repository, scan_id, args.output, args.export_format, args.path_prefix)
            if args.command == "binary-scan":
                scan_id = run_binary_scan(args.path, repository, max_files=args.max_files)
                return report(repository, scan_id, args.output, args.export_format, args.path_prefix)
            if args.command == "scan":
                scan_id = run_scan(config, repository)
                return report(repository, scan_id, args.output, args.export_format, args.path_prefix)
            if args.command == "export":
                write_text(
                    export_text(repository, args.scan_id, args.export_format, args.path_prefix), args.output
                )
            elif args.command == "scans":
                write_json(repository.list_scans())
        return 0
    except InputError as exc:
        # Fixed text that names options, fields and paths, but no configured value.
        print(f"appsec: {exc}", file=sys.stderr)
        return 1
    except sqlite3.Error as exc:
        # SQLite's own reasons, such as "file is not a database", quote no stored data.
        print(f"appsec: database {args.db}: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"appsec: {os_error_text(exc)}", file=sys.stderr)
        return 1
    except (ValueError, TypeError, KeyError) as exc:
        # Config can contain secrets; don't print its values or parser diagnostics.
        print(
            f"appsec: configuration/storage error ({type(exc).__name__}); check paths, required fields and scope.",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
