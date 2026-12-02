"""Recorded HTTP traffic: what the recording proxy saw, tied back to executions.

The recorder (mitmproxy + ``executors/recorder/recorder_addon.py``) authenticates
each agent by proxy credentials whose username is the agent's ``EXECUTOR_ID`` and
posts flows here in small batches (``record_traffic``). Each flow is attributed to
the execution that executor was running at the flow's timestamp, which also gives
it the engagement.

Capture gaps are recorded rather than hidden: a TLS handshake the client
refused (certificate pinning, an untrusted CA) is stored as ``capture =
"tls_failed"`` and an upstream failure as ``capture = "error"``, so "nothing
recorded" can be told apart from "nothing happened".

Secrets are redacted before anything is written (the dashboard's Proxy page can
switch it off or add names to mask; until saved there,
``TASKMASTER_TRAFFIC_REDACT=0`` switches it off): credential headers and cookie values become
``[REDACTED:<hash8>]`` (the hash lets two requests be matched without the value),
sensitive query/form/JSON fields are masked, and any secret value seen in a
header is also masked wherever it reappears in that flow's URL or bodies.
Bodies live in files under ``<runtime>/traffic/`` (never mounted into agents),
capped at the Proxy page's max body size (default ``TASKMASTER_TRAFFIC_MAX_BODY``).
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import config
from state.reporting import _new_id, _now
from state.storage import _connect
from state.surface import ingest_flow

logger = logging.getLogger(__name__)

CAPTURES = {"recorded", "error", "tls_failed", "blocked", "passthrough"}
# Captures that mean "the recorder could not see this traffic" (blocked requests
# were seen: the proxy refused them on a rule).
GAP_CAPTURES = ("error", "tls_failed", "passthrough")
MAX_BATCH = 500
DEFAULT_MAX_BODY = 1_048_576
# Bodies of these types are counted but not stored: they are large and never evidence.
_SKIP_BODY_TYPES = ("image/", "font/", "video/", "audio/")

_SECRET_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-amz-security-token",
}
_SECRET_NAME_RE = re.compile(
    r"(pass(word|wd)?|secret|token|api[-_]?key|session|auth(?!or)|credential|private[-_]?key"
    r"|otp)",
    re.IGNORECASE,
)
# The value must look like a credential, not "false" or "1": long enough to matter.
_MIN_SECRET_LEN = 6


def _settings() -> dict:
    """Proxy page settings (state/proxy_settings.py), falling back to the environment."""
    from state.proxy_settings import load_settings

    return load_settings()


def traffic_dir() -> str:
    return os.environ.get("TASKMASTER_TRAFFIC_DIR") or os.path.join(config.RUNTIME_DIR, "traffic")


# --- Redaction ----------------------------------------------------------------


def _mask(value: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:8]
    return f"[REDACTED:{digest}]"


class _Redactor:
    """Masks one flow's secrets, remembering each so later copies are masked too."""

    def __init__(self, extra_names=()) -> None:
        self.secrets: set[str] = set()
        # Operator-added names (Proxy page): exact, case-insensitive matches.
        self.extra_names = {n.lower() for n in extra_names}

    def secret_name(self, name: str) -> bool:
        return bool(_SECRET_NAME_RE.search(name)) or name.lower() in self.extra_names

    def value(self, value: str) -> str:
        if len(value) >= _MIN_SECRET_LEN:
            self.secrets.add(value)
        return _mask(value) if value else value

    def cookie_pairs(self, header: str, attributes: bool) -> str:
        """``a=1; b=2`` → names kept, values masked (Set-Cookie attributes kept)."""
        parts = header.split(";")
        out = []
        for index, part in enumerate(parts):
            name, sep, val = part.partition("=")
            is_value = index == 0 or not attributes
            if sep and is_value:
                out.append(f"{name}={self.value(val.strip())}")
            else:
                out.append(part)
        return ";".join(out)

    def header(self, name: str, value: str) -> str:
        lname = name.lower()
        if lname == "cookie":
            return self.cookie_pairs(value, attributes=False)
        if lname == "set-cookie":
            return self.cookie_pairs(value, attributes=True)
        if lname in ("authorization", "proxy-authorization"):
            scheme, sep, cred = value.partition(" ")
            if sep and cred:
                self.secrets.add(value)
                return f"{scheme} {self.value(cred)}"
            return self.value(value)
        if lname in _SECRET_HEADERS or self.secret_name(lname):
            return self.value(value)
        return value

    def pairs(self, query: str) -> str:
        """Mask sensitive fields in a query string / urlencoded form."""
        if not query or "=" not in query:
            return query
        fields = parse_qsl(query, keep_blank_values=True)
        if not any(self.secret_name(k) and v for k, v in fields):
            return query  # untouched: keep the original encoding byte for byte
        masked = [(k, self.value(v) if self.secret_name(k) and v else v) for k, v in fields]
        return urlencode(masked, safe="[]:")

    def url(self, url: str) -> str:
        parts = urlsplit(url)
        if parts.username or parts.password:
            netloc = parts.hostname or ""
            if parts.port:
                netloc += f":{parts.port}"
            parts = parts._replace(netloc=netloc)
        return urlunsplit(parts._replace(query=self.pairs(parts.query)))

    def json_value(self, data: Any) -> Any:
        if isinstance(data, dict):
            return {
                k: (
                    self.value(v)
                    if isinstance(v, str) and v and self.secret_name(str(k))
                    else self.json_value(v)
                )
                for k, v in data.items()
            }
        if isinstance(data, list):
            return [self.json_value(v) for v in data]
        return data

    def text_body(self, text: str, content_type: str) -> str:
        ctype = content_type.lower()
        if "json" in ctype:
            try:
                parsed = json.loads(text)
            except (json.JSONDecodeError, ValueError):
                parsed = None
            if parsed is not None:
                masked = self.json_value(parsed)
                return text if masked == parsed else json.dumps(masked)
        if "x-www-form-urlencoded" in ctype:
            return self.pairs(text)
        return text

    def residual(self, text: str) -> str:
        """Mask any recorded secret that reappears verbatim (e.g. a token echoed in a body)."""
        for secret in sorted(self.secrets, key=len, reverse=True):
            if secret in text:
                text = text.replace(secret, _mask(secret))
        return text


# --- Storage ------------------------------------------------------------------


def _iso(ts: Any) -> str:
    """Epoch seconds or an ISO string → ISO-8601 UTC; now if missing/invalid."""
    if isinstance(ts, (int, float)):
        return datetime.fromtimestamp(ts, timezone.utc).isoformat()
    if isinstance(ts, str) and ts:
        try:
            parsed = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc).isoformat()
        except ValueError:
            pass
    return _now()


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _header_list(raw: Any) -> list[list[str]]:
    """Headers as ``[[name, value], ...]`` from a list of pairs or a dict."""
    if isinstance(raw, dict):
        raw = list(raw.items())
    out = []
    for pair in raw or []:
        if isinstance(pair, (list, tuple)) and len(pair) == 2:
            out.append([str(pair[0]), str(pair[1])])
    return out


def _header(headers: list[list[str]], name: str) -> str:
    return next((v for k, v in headers if k.lower() == name.lower()), "")


def _decode_body(body: Any) -> tuple[bytes | None, bool]:
    """A body from the wire format ``{"text": ...}`` / ``{"b64": ...}`` → (bytes, is_text)."""
    if not isinstance(body, dict):
        return None, False
    if isinstance(body.get("text"), str):
        return body["text"].encode("utf-8"), True
    if isinstance(body.get("b64"), str):
        try:
            return base64.b64decode(body["b64"], validate=False), False
        except (ValueError, TypeError):
            return None, False
    return None, False


def _store_body(
    flow_id: str, suffix: str, body: Any, content_type: str, redactor, limit: int
) -> tuple:
    """Write one body; returns (path or None, truncated)."""
    data, is_text = _decode_body(body)
    if data is None or any(content_type.lower().startswith(t) for t in _SKIP_BODY_TYPES):
        return None, False
    truncated = len(data) > limit
    data = data[:limit]
    if is_text and redactor:
        text = data.decode("utf-8", "replace")
        data = redactor.residual(redactor.text_body(text, content_type)).encode("utf-8")
    os.makedirs(traffic_dir(), exist_ok=True)
    path = os.path.join(traffic_dir(), f"{flow_id}.{suffix}")
    with open(path, "wb") as fh:
        fh.write(data)
    return path, truncated


class _ExecutionResolver:
    """Which execution an executor was running at a given time (cached per call)."""

    def __init__(self, conn) -> None:
        self.conn = conn
        self.cache: dict[str, list[dict]] = {}

    def __call__(self, executor_id: str, ts: str) -> dict | None:
        if not executor_id:
            return None
        if executor_id not in self.cache:
            rows = self.conn.execute(
                "SELECT execution_id, engagement_id, status, created_at, updated_at, "
                "security_phase, target "
                "FROM executions WHERE executor_id = ? ORDER BY created_at DESC LIMIT 50",
                (executor_id,),
            ).fetchall()
            self.cache[executor_id] = [dict(r) for r in rows]
        rows = self.cache[executor_id]
        when = _parse_dt(ts)
        # A worker runs one execution at a time, so the one it holds now owns live
        # traffic; a late flow from a finished execution matches by time window.
        for row in rows:
            if row["status"] in ("CLAIMED", "RUNNING"):
                created = _parse_dt(row["created_at"])
                if not when or not created or created <= when:
                    return row
        for row in rows:
            created, updated = _parse_dt(row["created_at"]), _parse_dt(row["updated_at"])
            if when and created and updated and created <= when <= updated:
                return row
        return None


def _flow_row(flow: dict, resolve, redact, max_body: int) -> tuple[dict, dict | None]:
    flow_id = _new_id("flw")
    capture = flow.get("capture") if flow.get("capture") in CAPTURES else "recorded"
    ts = _iso(flow.get("ts"))
    executor_id = str(flow.get("executor_id") or "")[:200]
    execution = resolve(executor_id, ts)

    redactor = _Redactor(redact) if redact is not None else None
    req_headers = _header_list(flow.get("request_headers"))
    resp_headers = _header_list(flow.get("response_headers"))
    if redactor:
        req_headers = [[k, redactor.header(k, v)] for k, v in req_headers]
        resp_headers = [[k, redactor.header(k, v)] for k, v in resp_headers]
    url = str(flow.get("url") or "")
    path = str(flow.get("path") or "")
    if redactor:
        url = redactor.residual(redactor.url(url))
        path_parts = urlsplit(path)
        path = redactor.residual(
            urlunsplit(path_parts._replace(query=redactor.pairs(path_parts.query)))
        )

    req_type = _header(req_headers, "content-type")
    resp_type = _header(resp_headers, "content-type")
    req_path, req_trunc = _store_body(
        flow_id, "req", flow.get("request_body"), req_type, redactor, max_body
    )
    resp_path, resp_trunc = _store_body(
        flow_id, "resp", flow.get("response_body"), resp_type, redactor, max_body
    )

    def _int(value):
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    host = str(flow.get("host") or urlsplit(url).hostname or "").lower()
    return {
        "flow_id": flow_id,
        "execution_id": execution["execution_id"] if execution else None,
        "engagement_id": execution["engagement_id"] if execution else None,
        "executor_id": executor_id,
        "ts": ts,
        "duration_ms": _int(flow.get("duration_ms")),
        "capture": capture,
        "method": str(flow.get("method") or "").upper()[:16],
        "scheme": str(flow.get("scheme") or urlsplit(url).scheme or "").lower(),
        "host": host,
        "port": _int(flow.get("port")),
        "path": path,
        "url": url,
        "status_code": _int(flow.get("status_code")),
        "request_headers": json.dumps(req_headers),
        "response_headers": json.dumps(resp_headers),
        "request_body_path": req_path,
        "response_body_path": resp_path,
        "request_size": _int(flow.get("request_size")) or 0,
        "response_size": _int(flow.get("response_size")) or 0,
        "request_truncated": int(bool(req_trunc or flow.get("request_truncated"))),
        "response_truncated": int(bool(resp_trunc or flow.get("response_truncated"))),
        "content_type": resp_type.split(";")[0].strip()[:120],
        "error": (str(flow["error"])[:2000] if flow.get("error") else None),
        "redacted": int(bool(redactor)),
        "surface_item_id": None,
        "created_at": _now(),
    }, execution


def record_flows(flows: list) -> list[dict]:
    """Store a batch of flows from the recorder; returns the stored rows (without bodies)."""
    if not isinstance(flows, list):
        raise ValueError("flows must be a list")
    if len(flows) > MAX_BATCH:
        raise ValueError(f"at most {MAX_BATCH} flows per call")
    settings = _settings()
    # None = no redaction; otherwise the operator's extra secret names.
    redact = (settings.get("redact_names") or []) if settings["redact"] else None
    try:
        max_body = int(settings["max_body"])
    except (TypeError, ValueError):
        max_body = DEFAULT_MAX_BODY
    stored = []
    with _connect() as conn:
        resolve = _ExecutionResolver(conn)
        for flow in flows:
            if not isinstance(flow, dict):
                continue
            row, execution = _flow_row(flow, resolve, redact, max_body)
            if execution:
                row["surface_item_id"] = ingest_flow(conn, execution, row)
            cols = ", ".join(row)
            conn.execute(
                f"INSERT INTO traffic_flows ({cols}) VALUES ({', '.join('?' for _ in row)})",
                list(row.values()),
            )
            stored.append(row)
    return stored


# --- Reads --------------------------------------------------------------------


def _summary(row) -> dict:
    row = dict(row)
    for key in ("request_headers", "response_headers"):
        row.pop(key, None)
    row["request_truncated"] = bool(row["request_truncated"])
    row["response_truncated"] = bool(row["response_truncated"])
    row["redacted"] = bool(row["redacted"])
    row["has_request_body"] = bool(row.pop("request_body_path", None))
    row["has_response_body"] = bool(row.pop("response_body_path", None))
    return row


def list_flows(
    *,
    engagement_id: str | None = None,
    execution_id: str | None = None,
    host: str | None = None,
    url_contains: str | None = None,
    method: str | None = None,
    status_code: int | None = None,
    capture: str | None = None,
    surface_item_id: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    """Flow summaries (newest first) plus the total and per-host capture gaps."""
    clauses, params = [], []
    for column, value in (
        ("engagement_id", engagement_id),
        ("execution_id", execution_id),
        ("capture", capture),
        ("surface_item_id", surface_item_id),
    ):
        if value:
            clauses.append(f"{column} = ?")
            params.append(value)
    if host:
        clauses.append("host = ?")
        params.append(host.lower())
    if method:
        clauses.append("method = ?")
        params.append(method.upper())
    if status_code is not None:
        clauses.append("status_code = ?")
        params.append(int(status_code))
    if url_contains:
        clauses.append("INSTR(LOWER(url), ?) > 0")
        params.append(url_contains.lower())
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    limit = max(1, min(int(limit or 50), 500))
    offset = max(0, int(offset or 0))
    with _connect() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM traffic_flows {where}", params).fetchone()[0]
        rows = conn.execute(
            f"SELECT * FROM traffic_flows {where} ORDER BY ts DESC, created_at DESC "
            "LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
        gap_rows = conn.execute(
            f"SELECT host, capture, COUNT(*) AS n FROM traffic_flows {where}"
            f"{' AND' if where else ' WHERE'} capture IN ({', '.join('?' for _ in GAP_CAPTURES)}) "
            "GROUP BY host, capture",
            [*params, *GAP_CAPTURES],
        ).fetchall()
    gaps: dict[str, dict] = {}
    for row in gap_rows:
        gaps.setdefault(row["host"], {})[row["capture"]] = row["n"]
    return {"total": total, "flows": [_summary(r) for r in rows], "capture_gaps": gaps}


def _read_body(path: str | None, max_chars: int) -> dict | None:
    if not path:
        return None
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return {"missing": True}
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        encoded = base64.b64encode(data[:max_chars]).decode()
        return {"b64": encoded, "size": len(data), "clipped": len(data) > max_chars}
    return {"text": text[:max_chars], "size": len(data), "clipped": len(text) > max_chars}


def get_flow(flow_id: str, *, include_bodies: bool = True, max_body_chars: int = 20000) -> dict:
    """One flow with headers and (optionally) bodies, or None."""
    with _connect() as conn:
        row = conn.execute("SELECT * FROM traffic_flows WHERE flow_id = ?", (flow_id,)).fetchone()
    if not row:
        return None
    flow = _summary(row)
    flow["request_headers"] = json.loads(row["request_headers"] or "[]")
    flow["response_headers"] = json.loads(row["response_headers"] or "[]")
    if include_bodies:
        flow["request_body"] = _read_body(row["request_body_path"], max_body_chars)
        flow["response_body"] = _read_body(row["response_body_path"], max_body_chars)
    return flow
