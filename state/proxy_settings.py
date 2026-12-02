"""Recording-proxy settings and rules, edited from the dashboard's Proxy page.

One JSON file, ``<recorder dir>/proxy_settings.json``, read by both sides:

* the recorder addon (the directory is mounted into the recorder container)
  re-reads it when it changes, so rules apply to the next request without a
  restart;
* Taskmaster reads the redaction settings and the body cap when it stores flows.

Only ``upstream`` needs a recorder restart (it is a mitmdump start option).
Values never saved here fall back to the environment (``TASKMASTER_RECORDER_UPSTREAM``,
``TASKMASTER_TRAFFIC_MAX_BODY``, ``TASKMASTER_TRAFFIC_REDACT``).

Rules, evaluated in order (the matching logic is duplicated in the addon, which
runs standalone in the recorder container; keep the two in step):

* ``allow`` / ``block`` / ``ignore`` / ``passthrough``: the first enabled rule
  whose host (and path / method) matches decides. ``block`` refuses the request
  with a 403 from the proxy, ``ignore`` proxies without recording,
  ``passthrough`` tunnels TLS without interception (recorded as a capture gap),
  ``allow`` proxies and records. No match → ``default_action`` (allow or block,
  i.e. a scope allowlist).
* ``set_header`` / ``remove_header``: every matching enabled rule rewrites the
  request before it is sent (and recorded).
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import tempfile

ACTIONS = ("allow", "block", "ignore", "passthrough", "set_header", "remove_header")
DECISIONS = ("allow", "block", "ignore", "passthrough")
HEADER_ACTIONS = ("set_header", "remove_header")
METHODS = ("", "GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD")
FILENAME = "proxy_settings.json"
MAX_RULES = 200
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
# Headers the proxy itself needs; rewriting them would break attribution or framing.
_PROTECTED_HEADERS = {"proxy-authorization", "host", "content-length", "transfer-encoding"}


def settings_path() -> str:
    from tools.recorder import recorder_dir

    return os.path.join(recorder_dir(), FILENAME)


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() not in {"0", "false", "no", "off"}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def defaults() -> dict:
    return {
        "upstream": os.environ.get("TASKMASTER_RECORDER_UPSTREAM", ""),
        "max_body": _env_int("TASKMASTER_TRAFFIC_MAX_BODY", 1_048_576),
        "redact": _env_bool("TASKMASTER_TRAFFIC_REDACT", True),
        "redact_names": [],
        "default_action": "allow",
        "rules": [],
        "next_rule": 1,
    }


def load_settings() -> dict:
    """Saved settings over the environment defaults (an unreadable file counts as empty)."""
    settings = defaults()
    try:
        with open(settings_path(), encoding="utf-8") as fh:
            saved = json.load(fh)
    except (OSError, ValueError):
        saved = {}
    if isinstance(saved, dict):
        settings.update({k: v for k, v in saved.items() if k in settings})
    settings["saved"] = bool(saved)
    return settings


def _write(settings: dict) -> dict:
    path = settings_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    data = {k: v for k, v in settings.items() if k in defaults()}
    # Atomic replace: the addon may read the file at any moment.
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".proxy_settings.")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    os.chmod(tmp, 0o644)  # the recorder runs as a different user
    os.replace(tmp, path)
    return load_settings()


# --- Validation ----------------------------------------------------------------


def _validate_upstream(value: str) -> str:
    value = (value or "").strip()
    if value and not re.fullmatch(r"https?://[^\s/]+(:\d+)?/?", value):
        raise ValueError("Upstream proxy must look like http://host:port")
    return value.rstrip("/")


def update_settings(
    *, upstream=None, max_body=None, redact=None, redact_names=None, default_action=None
) -> dict:
    settings = load_settings()
    if upstream is not None:
        settings["upstream"] = _validate_upstream(upstream)
    if max_body is not None:
        try:
            max_body = int(max_body)
        except (TypeError, ValueError):
            raise ValueError("Max body size must be a number of bytes")
        if not 0 <= max_body <= 100 * 1_048_576:
            raise ValueError("Max body size must be between 0 and 100 MiB")
        settings["max_body"] = max_body
    if redact is not None:
        settings["redact"] = bool(redact)
    if redact_names is not None:
        if isinstance(redact_names, str):
            redact_names = re.split(r"[\s,]+", redact_names)
        names = sorted({n.strip().lower() for n in redact_names if n and n.strip()})
        if any(len(n) > 100 for n in names):
            raise ValueError("Redaction names must be at most 100 characters")
        settings["redact_names"] = names
    if default_action is not None:
        if default_action not in ("allow", "block"):
            raise ValueError("Default action must be allow or block")
        settings["default_action"] = default_action
    return _write(settings)


def _clean_rule(fields: dict) -> dict:
    action = (fields.get("action") or "").strip()
    if action not in ACTIONS:
        raise ValueError(f"Action must be one of: {', '.join(ACTIONS)}")
    host = (fields.get("host") or "").strip().lower()
    if not host or len(host) > 253 or re.search(r"[\s/]", host):
        raise ValueError("Host pattern is required (e.g. *.example.com or 10.0.0.*)")
    path = (fields.get("path") or "").strip()
    if path and not path.startswith(("/", "*")):
        raise ValueError("Path pattern must start with / or *")
    method = (fields.get("method") or "").strip().upper()
    if method not in METHODS:
        raise ValueError("Unknown method")
    if action == "passthrough" and (path or method):
        raise ValueError("Passthrough decides per connection: use a host pattern only")
    rule = {
        "action": action,
        "host": host,
        "path": path,
        "method": method,
        "header": "",
        "value": "",
        "note": (fields.get("note") or "").strip()[:200],
        "enabled": True,
    }
    if action in HEADER_ACTIONS:
        header = (fields.get("header") or "").strip()
        if not _HEADER_NAME_RE.match(header):
            raise ValueError("Header rules need a valid header name")
        if header.lower() in _PROTECTED_HEADERS:
            raise ValueError(f"{header} is managed by the proxy and can't be rewritten")
        value = fields.get("value") or ""
        if action == "set_header" and (not value or re.search(r"[\r\n]", value)):
            raise ValueError("Set header needs a single-line value")
        rule["header"], rule["value"] = header, value if action == "set_header" else ""
    return rule


def add_rule(fields: dict) -> dict:
    settings = load_settings()
    if len(settings["rules"]) >= MAX_RULES:
        raise ValueError(f"At most {MAX_RULES} rules")
    rule = _clean_rule(fields)
    rule["id"] = f"R-{settings['next_rule']}"
    settings["next_rule"] += 1
    settings["rules"].append(rule)
    _write(settings)
    return rule


def _index(settings: dict, rule_id: str) -> int:
    for i, rule in enumerate(settings["rules"]):
        if rule.get("id") == rule_id:
            return i
    raise ValueError(f"Unknown rule {rule_id}")


def toggle_rule(rule_id: str) -> dict:
    settings = load_settings()
    rule = settings["rules"][_index(settings, rule_id)]
    rule["enabled"] = not rule.get("enabled", True)
    _write(settings)
    return rule


def delete_rule(rule_id: str) -> None:
    settings = load_settings()
    settings["rules"].pop(_index(settings, rule_id))
    _write(settings)


def move_rule(rule_id: str, direction: str) -> None:
    settings = load_settings()
    i = _index(settings, rule_id)
    j = i - 1 if direction == "up" else i + 1
    rules = settings["rules"]
    if 0 <= j < len(rules):
        rules[i], rules[j] = rules[j], rules[i]
        _write(settings)


# --- Matching (mirrors executors/recorder/recorder_addon.py) --------------------


def rule_matches(rule: dict, host: str, path: str | None = None, method: str | None = None):
    """Whether an enabled rule applies. ``path``/``method`` None = connection level."""
    if not rule.get("enabled", True):
        return False
    if not fnmatch.fnmatchcase((host or "").lower(), rule.get("host") or ""):
        return False
    if path is None:  # CONNECT / TLS: only host-wide rules can decide
        return not rule.get("path") and not rule.get("method")
    if rule.get("method") and rule["method"] != (method or "").upper():
        return False
    pattern = rule.get("path")
    return not pattern or fnmatch.fnmatchcase(path.split("?", 1)[0], pattern)


def decide(settings: dict, host: str, path: str | None = None, method: str | None = None):
    """(decision, rule id or None) for a request (or a connection when path is None)."""
    for rule in settings.get("rules") or []:
        action = rule.get("action")
        if action not in DECISIONS:
            continue
        if path is None and action == "allow" and (rule.get("path") or rule.get("method")):
            # A path-scoped allow must let the connection through so the
            # request-level check can see the path.
            if rule_matches({**rule, "path": "", "method": ""}, host, None):
                return "allow", rule.get("id")
            continue
        if rule_matches(rule, host, path, method):
            if path is not None and action == "passthrough":
                continue  # already decided at the connection
            return action, rule.get("id")
    return settings.get("default_action") or "allow", None
