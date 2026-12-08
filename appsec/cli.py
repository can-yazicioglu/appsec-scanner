import argparse
import json
import sys
from pathlib import Path

from .binary import run_binary_scan
from .config import ScanConfig, load_json
from .exporter import dumps_export, export_scan
from .repository import Repository
from .sast import SOURCE_LANGUAGES, run_source_scan
from .scanner import run_scan


def write_json(value, path=None):
    text = dumps_export(value)
    if path:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(text, encoding="utf-8")
    else:
        print(text, end="")


def report(repository, scan_id, output):
    """Write the optional export, print the scan summary and return the exit code."""
    if output:
        write_json(export_scan(repository, scan_id), output)
    scan = repository.get_scan(scan_id)
    print(
        json.dumps(
            {"scan_id": scan_id, "status": scan["status"], "findings": len(repository.list_findings(scan_id))}
        )
    )
    return 0 if scan["status"] == "completed" else 2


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
    scan.add_argument("--output", help="Also export this scan as JSON")
    export = commands.add_parser("export", help="Export a persisted scan")
    export.add_argument("scan_id")
    export.add_argument("--output")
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
    binary = commands.add_parser(
        "binary-scan",
        help="Check local ELF executables and shared libraries for missing hardening without running them",
    )
    binary.add_argument("path")
    binary.add_argument(
        "--max-files",
        type=int,
        default=10_000,
        help="Regular files to examine in a directory (default 10000)",
    )
    binary.add_argument("--output")
    dashboard = commands.add_parser("dashboard", help="Serve the read-only local dashboard")
    dashboard.add_argument("--host", default="127.0.0.1")
    dashboard.add_argument("--port", type=int, default=5000)
    return root


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "dashboard":
            from .dashboard import create_app

            create_app(args.db).run(host=args.host, port=args.port, debug=False)
            return 0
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
                return report(repository, scan_id, args.output)
            if args.command == "binary-scan":
                scan_id = run_binary_scan(args.path, repository, max_files=args.max_files)
                return report(repository, scan_id, args.output)
            if args.command == "scan":
                values = load_json(args.config) if args.config else {}
                for key in ScanConfig.__dataclass_fields__:
                    val = getattr(args, key, None)
                    if val is not None and key != "auth":
                        values[key] = val
                if args.allow_host:
                    values["allowed_hosts"] = args.allow_host
                if args.auth:
                    values["auth"] = load_json(args.auth)
                if args.endpoint:
                    values["endpoints"] = [*values.get("endpoints", []), *({"url": u} for u in args.endpoint)]
                return report(repository, run_scan(ScanConfig(**values), repository), args.output)
            if args.command == "export":
                write_json(export_scan(repository, args.scan_id), args.output)
            elif args.command == "scans":
                write_json(repository.list_scans())
        return 0
    except (ValueError, TypeError, OSError, KeyError) as exc:
        # Config can contain secrets; don't print its values or parser diagnostics.
        print(
            f"appsec: configuration/storage error ({type(exc).__name__}); check paths, required fields and scope.",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
