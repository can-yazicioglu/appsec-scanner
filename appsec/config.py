import json
from dataclasses import dataclass, field, fields
from pathlib import Path

from .discovery import Endpoint
from .errors import InputError, unknown_field, within
from .scope import Scope

ENDPOINT_FIELDS = frozenset(item.name for item in fields(Endpoint))


@dataclass
class ScanConfig:
    target: str
    allowed_hosts: list[str]
    mode: str = "static"
    max_pages: int = 20
    max_depth: int = 3
    max_endpoints: int = 40
    max_parameters: int = 8
    max_requests: int = 400
    max_response_bytes: int = 1_000_000
    max_seconds: float = 180
    timeout: float = 5
    browser_wait_ms: int = 500
    verify_xss: bool = False
    allow_post: bool = False
    checks: list[str] = field(default_factory=lambda: ["xss", "sqli"])
    endpoints: list[dict] = field(default_factory=list)
    auth: dict | None = None
    idor: dict | None = None

    def validate(self):
        scope = Scope(self.allowed_hosts)
        self.target = scope.require(self.target)
        if self.mode not in ("static", "spa", "manual"):
            raise InputError("Mode must be static, spa or manual")
        for name, lower, upper in (
            ("max_pages", 1, 200),
            ("max_depth", 0, 10),
            ("max_endpoints", 1, 200),
            ("max_parameters", 1, 30),
            ("max_requests", 1, 5000),
            ("max_response_bytes", 1024, 20_000_000),
            ("max_seconds", 1, 3600),
            ("timeout", 0.1, 60),
            ("browser_wait_ms", 0, 10000),
        ):
            if not within(getattr(self, name), lower, upper):
                raise InputError(f"{name} must be between {lower} and {upper}")
        try:
            checks = list(self.checks)
        except TypeError:
            checks = []
        if not checks or any(c not in ("xss", "sqli", "idor") for c in checks):
            raise InputError("Checks must select xss, sqli or idor")
        try:
            endpoints = len(self.endpoints)
        except TypeError:
            raise InputError("endpoints must be a list of objects that each have a url") from None
        if endpoints > self.max_endpoints:
            raise InputError("Manual endpoints exceed max_endpoints")
        for endpoint in self.endpoints:
            if not isinstance(endpoint, dict) or not isinstance(endpoint.get("url"), str):
                raise InputError("endpoints must be a list of objects that each have a url")
            for name in endpoint:
                if name not in ENDPOINT_FIELDS:
                    raise unknown_field("endpoint", name, ENDPOINT_FIELDS)
            scope.require(endpoint["url"])
            Endpoint(**endpoint)
        from .auth import resolve_env, validate_auth

        if self.auth:
            validate_auth(scope, self.target, self.auth)
        if "idor" in self.checks:
            from .checks.idor import validate_idor

            validate_idor(scope, self.target, self.idor)
        elif self.idor:
            from .checks.idor import check_idor_accounts

            check_idor_accounts(self.idor)
        # A scan reads these variables before it starts, so one that is not set is a mistake
        # in the settings. Those of IDOR resources are read when the IDOR check runs.
        resolve_env(self.auth)
        if self.idor:
            resolve_env(self.idor["accounts"])
        if self.mode == "manual" and not self.endpoints and "idor" not in self.checks:
            raise InputError("Manual mode requires explicit endpoints")
        return scope


def load_json(path):
    """Return the JSON object in the file at path, as a config or auth file holds it.

    Raises OSError when the file cannot be read, and InputError when it is not UTF-8 JSON
    text, nests too deeply or holds something other than an object. The error never quotes
    the file's text.
    """
    text = Path(path).read_bytes()
    try:
        # A byte order mark, as some Windows editors write, is allowed.
        value = json.loads(text.decode("utf-8-sig"))
    except UnicodeDecodeError:
        raise InputError(f"{path} is not UTF-8 text") from None
    except json.JSONDecodeError as exc:
        raise InputError(f"{path} is not valid JSON (line {exc.lineno}, column {exc.colno})") from None
    except RecursionError:
        raise InputError(f"{path} holds JSON nested too deeply") from None
    if not isinstance(value, dict):
        raise InputError(f"{path} must hold a JSON object")
    return value
