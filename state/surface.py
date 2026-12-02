"""Surface inventory: the functionalities and endpoints mapped for an engagement.

Items are functionalities (``FN-n``), endpoints (``EP-n``, optionally under a
functionality) and network assets forming a tree above the endpoints:
domain (``DOM-n``) → host (``HOST-n``) → service (``SVC-n``, host:port/proto) →
app (``APP-n``, one web origin) → endpoint. IPs (``IP-n``) are roots of their own
services; a host's resolved addresses are kept in ``attrs.ips``. Storing an
endpoint, service or host creates the missing ancestors, so the tree fills in
from ordinary endpoint discovery. An endpoint's app is derived from its host
(``APP <host>``) rather than stored, because ``parent_id`` on an endpoint already
means its functionality. Links tie an item to the executions that ``discovered`` or
``tested`` it and to the report findings that it ``affects``. Coverage status
is derived from the links on read, never stored, so it can't drift.

Population rides on calls the orchestrator already makes:
- result envelopes carrying ``findings.endpoints`` are ingested on completion
  (``ingest_execution_endpoints``) as ``discovered`` links;
- ``surface_refs`` on ``request_security_action`` creates ``tested`` links;
- ``surface_refs`` on report findings creates ``affects`` links;
- envelopes carrying ``findings.assets`` (hosts, IPs, services, apps) are
  ingested the same way;
- recorded traffic (state/traffic.py) maps each in-scope request that proves an
  endpoint exists onto it: ``discovered`` in reconnaissance, ``tested`` in later
  phases (``ingest_flow``). A ``tested`` claim from an execution that was
  recorded but never requested the endpoint is reported as unverified;
- ``upsert_surface_items`` covers knowledge that isn't an execution (scoping
  docs, OpenAPI specs).

Asset coverage is rolled up the tree on read: an asset is ``vulnerable`` if
anything under it is, ``tested`` if it was tested itself or every leaf under it
was, and carries ``coverage = {total, covered}`` over its leaves.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
from typing import Any
from urllib.parse import urlsplit

from state.reporting import _clean_text, _new_id, _now
from state.storage import _connect, get_execution_by_id

logger = logging.getLogger(__name__)

ASSET_KINDS = ("domain", "host", "ip", "service", "app")
KINDS = {"functionality", "endpoint", *ASSET_KINDS}
RELS = {"discovered", "tested", "affects"}
SOURCES = {"skill", "sandbox", "llm", "import", "traffic"}
HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT"}
STATUS_ORDER = ["vulnerable", "tested", "in_progress", "discovered"]

_REF_PREFIX = {
    "functionality": "FN",
    "endpoint": "EP",
    "domain": "DOM",
    "host": "HOST",
    "ip": "IP",
    "service": "SVC",
    "app": "APP",
}
_REF_RE = re.compile(r"^(FN|EP|DOM|HOST|IP|SVC|APP)-\d+$", re.IGNORECASE)
# Display / sort order of kinds: the asset tree top-down, then the app layer.
KIND_ORDER = ["domain", "host", "ip", "service", "app", "functionality", "endpoint"]
# Second-level public suffixes under which the registrable domain has three
# labels. A heuristic, not the Public Suffix List: good enough to group hosts.
_MULTI_SUFFIX_TEXT = (
    "co.uk org.uk ac.uk gov.uk ltd.uk plc.uk me.uk com.au net.au org.au edu.au gov.au "
    "co.nz org.nz co.jp ne.jp or.jp co.kr co.in co.il co.za com.br com.cn com.hk com.mx "
    "com.sg com.tr com.tw com.ar com.my com.ph com.ua com.pl"
)
_MULTI_SUFFIXES = set(_MULTI_SUFFIX_TEXT.split())
# Extra keys accepted on an asset item and kept in ``attrs``.
_ATTR_KEYS = (
    "ips",
    "product",
    "version",
    "state",
    "title",
    "status_code",
    "technologies",
    "server",
    "cname",
    "banner",
)
_DEFAULT_PORTS = {"http": 80, "https": 443}
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)
_HEX_RE = re.compile(r"^[0-9a-f]{16,}$", re.IGNORECASE)
# Cap on endpoints ingested from one envelope: a runaway crawler shouldn't be
# able to flood the inventory.
MAX_INGEST = 2000


def _template_segment(segment: str) -> str:
    if segment.isdigit() or _UUID_RE.match(segment) or _HEX_RE.match(segment):
        return "{id}"
    return segment


def _host_from_target(target: str | None) -> str:
    """A usable default host from an execution target, or "" if it isn't one."""
    target = (target or "").strip()
    if not target or " " in target:
        return ""
    if "://" in target:
        return _split_host(urlsplit(target))
    if "." in target or ":" in target:
        return _split_host(urlsplit("//" + target))
    return ""


def _split_host(parts) -> str:
    host = (parts.hostname or "").lower()
    if not host:
        return ""
    scheme = (parts.scheme or "").lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    # Keep the port unless it's the scheme's default (80/443 for a bare host).
    defaults = {_DEFAULT_PORTS[scheme]} if scheme in _DEFAULT_PORTS else {80, 443}
    if port and port not in defaults:
        host = f"{host}:{port}"
    # Web schemes collapse together; app schemes (deeplinks) stay distinct.
    if scheme and scheme not in _DEFAULT_PORTS:
        host = f"{scheme}://{host}"
    return host


def normalize_endpoint(
    method: str | None, url_or_path: str, default_host: str = ""
) -> dict[str, str]:
    """Normalize an endpoint into ``{method, host, path, key, sample_url}``.

    ``url_or_path`` may be a full URL, a bare ``host/path`` or a path. A leading
    HTTP method in the string (``"POST /api/x"``) wins over ``method``. Query
    strings and fragments are dropped and id-like path segments become ``{id}``,
    so ``/users/42`` and ``/users/97`` are the same endpoint.
    """
    raw = (url_or_path or "").strip()
    head, _, rest = raw.partition(" ")
    if head.upper() in HTTP_METHODS | {"ANY"} and rest.strip():
        method, raw = head, rest.strip()
    method = (method or "ANY").strip().upper() or "ANY"
    if not raw:
        raise ValueError("endpoint requires a url or path")

    if "://" in raw:
        parts = urlsplit(raw)
        host = _split_host(parts)
    elif raw.startswith("/"):
        parts = urlsplit(raw)
        host = (default_host or "").lower()
    else:
        parts = urlsplit("//" + raw)
        host = _split_host(parts)

    segments = [_template_segment(s) for s in parts.path.split("/") if s]
    path = "/" + "/".join(segments)
    return {
        "method": method,
        "host": host,
        "path": path,
        "key": f"{method} {host}{path}",
        "sample_url": raw,
    }


def _functionality_key(name: str) -> str:
    return "FN " + " ".join(name.lower().split())


def _ref_number_sql(column: str = "ref") -> str:
    return f"CAST(SUBSTR({column}, INSTR({column}, '-') + 1) AS INTEGER)"


def _next_ref(conn, engagement_id: str, kind: str) -> str:
    prefix = _REF_PREFIX[kind]
    row = conn.execute(
        f"SELECT MAX({_ref_number_sql()}) FROM surface_items "
        "WHERE engagement_id = ? AND kind = ?",
        (engagement_id, kind),
    ).fetchone()
    return f"{prefix}-{(row[0] or 0) + 1}"


def _engagement_exists(conn, engagement_id: str) -> bool:
    return bool(
        conn.execute(
            "SELECT 1 FROM engagements WHERE engagement_id = ?", (engagement_id,)
        ).fetchone()
    )


def _item_by_ref(conn, engagement_id: str, ref: str) -> dict | None:
    row = conn.execute(
        "SELECT * FROM surface_items WHERE engagement_id = ? AND UPPER(ref) = UPPER(?)",
        (engagement_id, ref),
    ).fetchone()
    return dict(row) if row else None


def _merge_attrs(existing: dict, incoming: dict) -> dict:
    """Fill missing keys; union lists. Curated values are never overwritten."""
    merged = dict(existing)
    for key, value in incoming.items():
        if value in (None, "", [], {}):
            continue
        current = merged.get(key)
        if isinstance(current, list) and isinstance(value, list):
            merged[key] = current + [v for v in value if v not in current]
        elif current in (None, "", [], {}):
            merged[key] = value
    return merged


def _load_attrs(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    try:
        parsed = json.loads(raw) if raw else {}
    except (json.JSONDecodeError, TypeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _upsert(conn, engagement_id: str, fields: dict, source: str, created_by: str) -> dict:
    """Insert an item, or fill blanks on the existing one with the same key."""
    row = conn.execute(
        "SELECT * FROM surface_items WHERE engagement_id = ? AND key = ?",
        (engagement_id, fields["key"]),
    ).fetchone()
    now = _now()
    if row:
        existing = dict(row)
        existing["attrs"] = _load_attrs(existing.get("attrs"))
        # Never overwrite curated data with later discovery: only fill empties.
        fill = {
            k: v
            for k, v in fields.items()
            if k in ("name", "description", "attack_surface_ref", "parent_id", "sample_url")
            and v
            and not existing.get(k)
        }
        attrs = _merge_attrs(existing["attrs"], fields.get("attrs") or {})
        if attrs != existing["attrs"]:
            fill["attrs"] = attrs
        if fill:
            sets = ", ".join(f"{k} = ?" for k in fill)
            values = [json.dumps(v) if k == "attrs" else v for k, v in fill.items()]
            conn.execute(
                f"UPDATE surface_items SET {sets}, updated_at = ? WHERE item_id = ?",
                [*values, now, existing["item_id"]],
            )
            existing.update(fill)
        return existing

    item = {
        "item_id": _new_id("srf"),
        "engagement_id": engagement_id,
        "ref": _next_ref(conn, engagement_id, fields["kind"]),
        "kind": fields["kind"],
        "name": fields.get("name") or "",
        "method": fields.get("method") or "ANY",
        "host": fields.get("host") or "",
        "path": fields.get("path") or "",
        "key": fields["key"],
        "sample_url": fields.get("sample_url"),
        "parent_id": fields.get("parent_id"),
        "attack_surface_ref": fields.get("attack_surface_ref") or "",
        "description": fields.get("description") or "",
        "attrs": fields.get("attrs") or {},
        "source": source,
        "created_at": now,
        "created_by": created_by,
        "updated_at": now,
    }
    cols = ", ".join(item)
    conn.execute(
        f"INSERT INTO surface_items ({cols}) VALUES ({', '.join('?' for _ in item)})",
        [json.dumps(v) if k == "attrs" else v for k, v in item.items()],
    )
    return item


# --- Asset tree ---------------------------------------------------------------


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def registrable_domain(hostname: str) -> str:
    """``api.eu.example.co.uk`` → ``example.co.uk`` (heuristic; see _MULTI_SUFFIXES)."""
    labels = [l for l in hostname.lower().strip(".").split(".") if l]
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in _MULTI_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _bare_host(value: str) -> str:
    """A hostname or IP from a host, ``host:port`` or URL string ("" if none)."""
    value = (value or "").strip().lower()
    if not value:
        return ""
    if "://" in value:
        return (urlsplit(value).hostname or "").strip(".")
    if _is_ip(value.strip("[]")):
        return value.strip("[]")
    return (urlsplit("//" + value).hostname or "").strip(".")


def _split_app_host(app_host: str) -> tuple[str, int | None]:
    """``h.example.com:8443`` → (``h.example.com``, 8443); IPv6 without a port as-is."""
    if app_host.count(":") == 1:
        name, _, port = app_host.partition(":")
        if port.isdigit():
            return name, int(port)
    return app_host, None


def _asset_fields(kind: str, value: str, **extra) -> dict:
    fields = {"kind": kind, "host": value, "key": f"{_REF_PREFIX[kind]} {value}"}
    fields.update({k: v for k, v in extra.items() if v})
    return fields


def _store_asset(conn, engagement_id, fields, source, created_by) -> dict:
    return _upsert(conn, engagement_id, fields, source, created_by)


def _host_chain(conn, engagement_id, hostname, source, created_by, attrs=None) -> dict:
    """The host (under its domain) or IP item for ``hostname``, created if missing."""
    if _is_ip(hostname):
        return _store_asset(
            conn, engagement_id, _asset_fields("ip", hostname, attrs=attrs), source, created_by
        )
    domain = _store_asset(
        conn,
        engagement_id,
        _asset_fields("domain", registrable_domain(hostname)),
        source,
        created_by,
    )
    attrs = dict(attrs or {})
    ips = [ip for ip in attrs.get("ips") or [] if isinstance(ip, str) and _is_ip(ip)]
    if ips:
        attrs["ips"] = ips
        for ip in ips:
            _store_asset(conn, engagement_id, _asset_fields("ip", ip), source, created_by)
    fields = _asset_fields("host", hostname, parent_id=domain["item_id"], attrs=attrs)
    return _store_asset(conn, engagement_id, fields, source, created_by)


def _service_chain(
    conn, engagement_id, hostname, port, proto, source, created_by, name="", attrs=None
) -> dict:
    parent = _host_chain(conn, engagement_id, hostname, source, created_by)
    fields = _asset_fields(
        "service",
        f"{hostname}:{port}/{proto or 'tcp'}",
        name=name,
        parent_id=parent["item_id"],
        attrs=attrs,
    )
    return _store_asset(conn, engagement_id, fields, source, created_by)


def _app_chain(conn, engagement_id, app_host, source, created_by, attrs=None) -> dict:
    """The app item for an endpoint-style host (``h:8443``, ``myapp://x``).

    A non-default port puts the app under that service; a default port (which
    endpoint normalization drops) puts it directly under the host.
    """
    parent_id = None
    if "://" not in app_host:
        hostname, port = _split_app_host(app_host)
        if port:
            parent = _service_chain(conn, engagement_id, hostname, port, "tcp", source, created_by)
        else:
            parent = _host_chain(conn, engagement_id, hostname, source, created_by)
        parent_id = parent["item_id"]
    fields = _asset_fields("app", app_host, parent_id=parent_id, attrs=attrs)
    return _store_asset(conn, engagement_id, fields, source, created_by)


def _attrs_from(item: dict) -> dict:
    attrs = dict(item.get("attrs") or {}) if isinstance(item.get("attrs"), dict) else {}
    for key in _ATTR_KEYS:
        if item.get(key) not in (None, "", []):
            attrs.setdefault(key, item[key])
    if "tech" in item and "technologies" not in attrs:
        attrs["technologies"] = item["tech"]
    if isinstance(attrs.get("ips"), str):
        attrs["ips"] = [attrs["ips"]]
    return attrs


def classify_asset(value: str) -> dict:
    """Read a bare asset string: a URL is an app, ``host:port`` a service, else a host/IP."""
    value = (value or "").strip()
    if "://" in value:
        return {"kind": "app", "url": value}
    name, port = _split_app_host(value)
    if port:
        return {"kind": "service", "host": name, "port": port}
    return {"kind": "ip" if _is_ip(value.strip("[]")) else "host", "name": value}


def _store_asset_item(conn, engagement_id, item, kind, source, created_by) -> dict:
    """Validate one asset input and store it with its ancestors."""
    attrs = _attrs_from(item)
    common = {
        "name": _clean_text(item.get("name")).strip(),
        "description": _clean_text(item.get("description")).strip(),
        "attack_surface_ref": _clean_text(item.get("attack_surface_ref")).strip(),
    }
    if kind == "app":
        raw = item.get("url") or item.get("host") or item.get("name") or ""
        raw = raw if "://" in raw else f"//{raw}"
        app_host = _split_host(urlsplit(raw))
        if not app_host:
            raise ValueError("app requires a url or host")
        stored = _app_chain(conn, engagement_id, app_host, source, created_by, attrs=attrs)
        sample = item.get("url")
    elif kind == "service":
        hostname = _bare_host(str(item.get("host") or item.get("ip") or ""))
        try:
            port = int(item.get("port"))
        except (TypeError, ValueError):
            raise ValueError("service requires a host and a numeric port") from None
        if not hostname:
            raise ValueError("service requires a host and a numeric port")
        stored = _service_chain(
            conn,
            engagement_id,
            hostname,
            port,
            str(item.get("proto") or item.get("protocol") or "tcp").lower(),
            source,
            created_by,
            name=_clean_text(item.get("service") or item.get("name")).strip(),
            attrs=attrs,
        )
        common["name"] = ""
        sample = None
    else:
        hostname = _bare_host(str(item.get("name") or item.get("host") or item.get("ip") or ""))
        if not hostname:
            raise ValueError(f"{kind} requires a name")
        if kind == "domain":
            if _is_ip(hostname):
                raise ValueError("a domain can't be an IP address")
            stored = _store_asset(
                conn,
                engagement_id,
                _asset_fields("domain", hostname, attrs=attrs),
                source,
                created_by,
            )
        else:
            # A "host" that is an IP is stored as an ip, and vice versa.
            stored = _host_chain(conn, engagement_id, hostname, source, created_by, attrs=attrs)
        common["name"] = ""
        sample = None
    fill = {k: v for k, v in common.items() if v}
    if sample:
        fill["sample_url"] = sample
    if fill:
        stored = _upsert(conn, engagement_id, {"key": stored["key"], **fill}, source, created_by)
    return stored


def _resolve_parent(conn, engagement_id: str, parent: Any, source: str, created_by: str):
    """A parent given as ``FN-n`` must exist; a name creates the functionality."""
    if not parent:
        return None
    parent = str(parent).strip()
    if _REF_RE.match(parent):
        item = _item_by_ref(conn, engagement_id, parent)
        if not item or item["kind"] != "functionality":
            raise ValueError(f"Unknown functionality ref: {parent}")
        return item["item_id"]
    fields = {"kind": "functionality", "name": parent, "key": _functionality_key(parent)}
    return _upsert(conn, engagement_id, fields, source, created_by)["item_id"]


def _store_item(conn, engagement_id, item, default_host, source, created_by) -> dict:
    """Validate, normalize and store one input (a string or dict) with its ancestors.

    A string is an endpoint. Asset kinds create their missing ancestors; an
    endpoint with a host also creates its app (and that app's ancestors).
    """
    if isinstance(item, str):
        item = {"url": item}
    if not isinstance(item, dict):
        raise ValueError("surface item must be a string or an object")
    kind = item.get("kind") or "endpoint"
    if kind not in KINDS:
        raise ValueError(f"kind must be one of: {', '.join(sorted(KINDS))}")
    if kind in ASSET_KINDS:
        return _store_asset_item(conn, engagement_id, item, kind, source, created_by)
    fields = _item_fields(conn, engagement_id, item, kind, default_host, source, created_by)
    stored = _upsert(conn, engagement_id, fields, source, created_by)
    if kind == "endpoint" and fields.get("host"):
        _app_chain(conn, engagement_id, fields["host"], source, created_by)
    return stored


def _item_fields(conn, engagement_id, item, kind, default_host, source, created_by) -> dict:
    """Column values for a functionality or endpoint input (a dict)."""

    fields: dict[str, Any] = {
        "kind": kind,
        "name": _clean_text(item.get("name")).strip(),
        "description": _clean_text(item.get("description")).strip(),
        "attack_surface_ref": _clean_text(item.get("attack_surface_ref")).strip(),
    }
    if kind == "functionality":
        if not fields["name"]:
            raise ValueError("functionality requires a name")
        fields["key"] = _functionality_key(fields["name"])
        return fields

    location = item.get("url") or item.get("path")
    if not location and item.get("host"):
        location = item["host"]
    fields.update(
        normalize_endpoint(
            item.get("method"), _clean_text(location), item.get("host") or default_host
        )
    )
    fields["parent_id"] = _resolve_parent(
        conn, engagement_id, item.get("parent"), source, created_by
    )
    return fields


def _link(conn, item_id, rel, execution_id=None, finding_id=None):
    if rel not in RELS:
        raise ValueError(f"rel must be one of: {', '.join(sorted(RELS))}")
    conn.execute(
        "INSERT OR IGNORE INTO surface_links "
        "(link_id, item_id, rel, execution_id, finding_id, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (_new_id("srl"), item_id, rel, execution_id, finding_id, _now()),
    )


def upsert_surface_items(
    engagement_id: str,
    items: list,
    *,
    source: str = "llm",
    execution_id: str | None = None,
    rel: str | None = None,
    default_host: str = "",
    created_by: str = "system",
) -> list[dict]:
    """Add (or merge) items; optionally link each one to ``execution_id`` as ``rel``."""
    if source not in SOURCES:
        raise ValueError(f"source must be one of: {', '.join(sorted(SOURCES))}")
    out = []
    with _connect() as conn:
        if not _engagement_exists(conn, engagement_id):
            raise ValueError(f"Unknown engagement_id: {engagement_id}")
        for item in items:
            stored = _store_item(conn, engagement_id, item, default_host, source, created_by)
            if rel and execution_id:
                _link(conn, stored["item_id"], rel, execution_id=execution_id)
            out.append(stored)
    return out


def resolve_surface_refs(
    engagement_id: str,
    refs: list[str],
    *,
    default_host: str = "",
    created_by: str = "system",
) -> list[dict]:
    """Resolve ``surface_refs`` to items.

    Refs (``EP-n``, ``FN-n``, ``HOST-n``, ``SVC-n``, ...) must already exist (a
    typo is an error, not a new item).
    Anything else is read as an endpoint (``"GET /api/x"``) and created if new.
    """
    out = []
    with _connect() as conn:
        if not _engagement_exists(conn, engagement_id):
            raise ValueError(f"Unknown engagement_id: {engagement_id}")
        for ref in refs:
            ref = str(ref).strip()
            if _REF_RE.match(ref):
                item = _item_by_ref(conn, engagement_id, ref)
                if not item:
                    raise ValueError(f"Unknown surface ref: {ref}")
            else:
                item = _store_item(conn, engagement_id, ref, default_host, "llm", created_by)
            out.append(item)
    return out


def link_surface(item_ids: list[str], rel: str, *, execution_id=None, finding_id=None) -> None:
    with _connect() as conn:
        for item_id in item_ids:
            _link(conn, item_id, rel, execution_id=execution_id, finding_id=finding_id)


def link_finding_surface(finding_id: str, engagement_id: str, refs: list[str]) -> list[str]:
    """Resolve ``refs`` and link them to a report finding as ``affects``; returns refs."""
    items = resolve_surface_refs(engagement_id, refs)
    link_surface([i["item_id"] for i in items], "affects", finding_id=finding_id)
    return [i["ref"] for i in items]


def _parse_envelope(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    try:
        parsed = json.loads(raw) if raw else None
    except (json.JSONDecodeError, TypeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _envelope_list(envelope, key: str) -> list:
    envelope = _parse_envelope(envelope)
    findings = envelope.get("findings")
    values = findings.get(key) if isinstance(findings, dict) else None
    if values is None:
        values = envelope.get(key)
    return values if isinstance(values, list) else []


def envelope_endpoints(envelope) -> list:
    """``findings.endpoints`` from an envelope (top-level ``endpoints`` also accepted)."""
    return _envelope_list(envelope, "endpoints")


def envelope_assets(envelope) -> list:
    """``findings.assets`` from an envelope; bare strings are classified by shape."""
    out = []
    for entry in _envelope_list(envelope, "assets"):
        if isinstance(entry, str):
            entry = classify_asset(entry)
        elif isinstance(entry, dict) and not entry.get("kind"):
            continue
        out.append(entry)
    return out


def ingest_execution_endpoints(execution_id: str) -> int:
    """Record the endpoints and assets an execution's envelope reports as ``discovered``.

    A no-op for executions not tagged to an engagement. Malformed entries are
    skipped rather than failing the whole batch. Returns the number ingested.
    """
    execution = get_execution_by_id(execution_id)
    if not execution or not execution.get("engagement_id"):
        return 0
    entries = envelope_assets(execution.get("result")) + envelope_endpoints(execution.get("result"))
    entries = entries[:MAX_INGEST]
    if not entries:
        return 0
    envelope = _parse_envelope(execution.get("result"))
    source = "sandbox" if envelope.get("skill") in ("python_sandbox", None) else "skill"
    default_host = _host_from_target(execution.get("target"))
    count = 0
    with _connect() as conn:
        for entry in entries:
            try:
                stored = _store_item(
                    conn, execution["engagement_id"], entry, default_host, source, "ingest"
                )
            except (ValueError, TypeError):
                continue
            _link(conn, stored["item_id"], "discovered", execution_id=execution_id)
            count += 1
    return count


# Requests that prove an endpoint exists; a 404 sweep must not flood the map.
_EXISTS_STATUSES = {401, 403}
# fmt: off
_STATIC_EXTENSIONS = {
    ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".webp", ".avif", ".bmp", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4",
    ".webm", ".mp3", ".wav",
}
# fmt: on
_STATIC_TYPES = ("image/", "font/", "video/", "audio/", "text/css")


def _in_scope(conn, engagement_id: str, host: str, target: str | None) -> bool:
    """The execution target's domain (or exact IP), or a host already in the asset tree."""
    host = (host or "").lower()
    if not host:
        return False
    target_host = _bare_host(target or "")
    if target_host:
        if _is_ip(target_host) or _is_ip(host):
            if host == target_host:
                return True
        elif registrable_domain(host) == registrable_domain(target_host):
            return True
    return bool(
        conn.execute(
            "SELECT 1 FROM surface_items WHERE engagement_id = ? AND kind IN ('host', 'ip') "
            "AND host = ?",
            (engagement_id, host),
        ).fetchone()
    )


def ingest_flow(conn, execution: dict, flow: dict) -> str | None:
    """Map one recorded flow onto its engagement's surface; returns the endpoint's item id.

    Runs inside the caller's connection (record_flows' transaction). Only
    recorded flows whose status proves the endpoint exists (< 400, 401, 403),
    that aren't static assets, and that are in scope are mapped.
    """
    engagement_id = execution.get("engagement_id")
    if not engagement_id or flow.get("capture") != "recorded" or not flow.get("method"):
        return None
    status = flow.get("status_code")
    if status is None or not (status < 400 or status in _EXISTS_STATUSES):
        return None
    if status == 407 or flow["method"] == "CONNECT":
        return None
    parts = urlsplit(flow.get("url") or "")
    if os.path.splitext(parts.path)[1].lower() in _STATIC_EXTENSIONS:
        return None
    if (flow.get("content_type") or "").lower().startswith(_STATIC_TYPES):
        return None
    if not _in_scope(conn, engagement_id, flow.get("host"), execution.get("target")):
        return None
    try:
        item = _store_item(
            conn,
            engagement_id,
            {"method": flow["method"], "url": flow["url"]},
            "",
            "traffic",
            "traffic",
        )
    except (ValueError, TypeError):
        return None
    rel = "discovered" if execution.get("security_phase") == "reconnaissance" else "tested"
    _link(conn, item["item_id"], rel, execution_id=execution["execution_id"])
    return item["item_id"]


def ingest_after_completion(execution_id: str) -> int:
    """Completion-hook wrapper: ingestion problems are logged, never raised.

    A malformed envelope must not turn a successful execution into a failed
    completion call, so this is what the completion tools call.
    """
    try:
        return ingest_execution_endpoints(execution_id)
    except Exception:
        logger.exception("surface ingestion failed for execution %s", execution_id)
        return 0


def _derive_status(links: list[dict]) -> str:
    if any(l["rel"] == "affects" and l.get("finding_status") != "false_positive" for l in links):
        return "vulnerable"
    tested = [l for l in links if l["rel"] == "tested"]
    if any(l.get("execution_status") == "COMPLETED" for l in tested):
        return "tested"
    if any(l.get("execution_status") in ("QUEUED", "CLAIMED", "RUNNING") for l in tested):
        return "in_progress"
    return "discovered"


def list_surface(engagement_id: str) -> list[dict]:
    """Every item for an engagement with its links and derived coverage status.

    Each item gains ``links`` (with execution phase/status and finding
    severity/status joined in), ``status``, ``phase_counts`` (distinct linked
    executions per phase) and, for functionalities, ``endpoint_count``.
    """
    with _connect() as conn:
        items = [
            dict(r)
            for r in conn.execute(
                f"SELECT * FROM surface_items WHERE engagement_id = ? ORDER BY {_ref_number_sql()}",
                (engagement_id,),
            ).fetchall()
        ]
        rows = conn.execute(
            "SELECT l.*, e.security_phase AS phase, e.status AS execution_status, "
            "f.title AS finding_title, f.severity AS finding_severity, "
            "f.status AS finding_status "
            "FROM surface_links l "
            "JOIN surface_items i ON i.item_id = l.item_id "
            "LEFT JOIN executions e ON e.execution_id = l.execution_id "
            "LEFT JOIN findings f ON f.finding_id = l.finding_id "
            "WHERE i.engagement_id = ? ORDER BY l.created_at",
            (engagement_id,),
        ).fetchall()
        traffic_rows = conn.execute(
            "SELECT surface_item_id, execution_id, COUNT(*) AS n FROM traffic_flows "
            "WHERE engagement_id = ? AND surface_item_id IS NOT NULL "
            "GROUP BY surface_item_id, execution_id",
            (engagement_id,),
        ).fetchall()
        recorded = {
            r[0]
            for r in conn.execute(
                "SELECT DISTINCT execution_id FROM traffic_flows "
                "WHERE engagement_id = ? AND execution_id IS NOT NULL",
                (engagement_id,),
            ).fetchall()
        }
        anchor_rows = conn.execute(
            "SELECT l.target_id, l.rel, n.status FROM exploration_links l "
            "JOIN exploration_nodes n ON n.node_id = l.node_id "
            "WHERE n.engagement_id = ? AND l.target_type = 'surface' "
            "AND l.rel IN ('targets', 'about')",
            (engagement_id,),
        ).fetchall()
    anchors: dict[str, dict] = {}
    for row in anchor_rows:
        entry = anchors.setdefault(row["target_id"], {"intents": {}, "facts": 0})
        if row["rel"] == "targets":
            entry["intents"][row["status"]] = entry["intents"].get(row["status"], 0) + 1
        elif row["status"] == "active":
            entry["facts"] += 1
    requests: dict[tuple, int] = {}
    for row in traffic_rows:
        requests[(row["surface_item_id"], row["execution_id"])] = row["n"]
    links: dict[str, list[dict]] = {}
    for row in rows:
        link = dict(row)
        execution_id = link.get("execution_id")
        link["requests"] = requests.get((link["item_id"], execution_id), 0)
        # Only a recorded execution can be checked against traffic.
        link["verified"] = (link["requests"] > 0) if execution_id in recorded else None
        links.setdefault(row["item_id"], []).append(link)
    item_requests: dict[str, int] = {}
    for (item_id, _), n in requests.items():
        item_requests[item_id] = item_requests.get(item_id, 0) + n

    items.sort(key=lambda i: KIND_ORDER.index(i["kind"]) if i["kind"] in KIND_ORDER else 99)
    by_id = {i["item_id"]: i for i in items}
    endpoint_children: dict[str, int] = {}
    for item in items:
        item["attrs"] = _load_attrs(item.get("attrs"))
        if item["kind"] == "endpoint" and item["parent_id"]:
            endpoint_children[item["parent_id"]] = endpoint_children.get(item["parent_id"], 0) + 1
    for item in items:
        item_links = links.get(item["item_id"], [])
        item["links"] = item_links
        item["status"] = _derive_status(item_links)
        phases: dict[str, set] = {}
        for link in item_links:
            if link.get("execution_id") and link.get("phase"):
                phases.setdefault(link["phase"], set()).add(link["execution_id"])
        item["phase_counts"] = {p: len(ids) for p, ids in phases.items()}
        item["endpoint_count"] = endpoint_children.get(item["item_id"], 0)
        item["requests"] = item_requests.get(item["item_id"], 0)
        # Exploration anchors: intents aimed here (by status), facts learned here.
        item["exploration"] = anchors.get(item["item_id"], {"intents": {}, "facts": 0})
        # Claimed tested (surface_refs) by an execution that was recorded but
        # never sent a request here: the claim isn't backed by traffic.
        item["unverified_tests"] = sorted(
            {
                l["execution_id"]
                for l in item_links
                if l["rel"] == "tested" and l["verified"] is False and item["kind"] == "endpoint"
            }
        )
    _roll_up_assets(items, by_id)
    return items


def _asset_children(items: list[dict], by_id: dict) -> dict[str, list[dict]]:
    """Asset-tree children: assets by ``parent_id``, endpoints by their app's host."""
    apps = {i["host"]: i["item_id"] for i in items if i["kind"] == "app"}
    children: dict[str, list[dict]] = {}
    for item in items:
        if item["kind"] in ASSET_KINDS:
            parent = by_id.get(item["parent_id"])
            if parent and parent["kind"] in ASSET_KINDS:
                children.setdefault(parent["item_id"], []).append(item)
        elif item["kind"] == "endpoint" and item["host"] in apps:
            item["app_id"] = apps[item["host"]]
            children.setdefault(apps[item["host"]], []).append(item)
    return children


def _roll_up_assets(items: list[dict], by_id: dict) -> None:
    """Give each asset a rolled-up ``status`` and ``coverage = {total, covered}`` of leaves."""
    children = _asset_children(items, by_id)
    done: dict[str, tuple[int, int]] = {}

    def visit(item, seen=()):
        item_id = item["item_id"]
        if item_id in done:
            return done[item_id]
        kids = [k for k in children.get(item_id, []) if k["item_id"] not in seen]
        own = item["status"]
        if not kids:
            result = (1, 1 if own in ("tested", "vulnerable") else 0)
        else:
            total = covered = 0
            statuses = set()
            for kid in kids:
                t, c = visit(kid, (*seen, item_id))
                total, covered = total + t, covered + c
                statuses.add(kid["status"])
            if item["kind"] in ASSET_KINDS:
                if own == "vulnerable" or "vulnerable" in statuses:
                    item["status"] = "vulnerable"
                elif own == "tested" or covered == total:
                    item["status"] = "tested"
                elif own == "in_progress" or "in_progress" in statuses:
                    item["status"] = "in_progress"
            result = (total, covered)
        if item["kind"] in ASSET_KINDS:
            item["coverage"] = {"total": result[0], "covered": result[1]}
        done[item_id] = result
        return result

    for item in items:
        if item["kind"] in ASSET_KINDS:
            visit(item)


def get_surface_item(engagement_id: str, item_id: str) -> dict | None:
    return next((i for i in list_surface(engagement_id) if i["item_id"] == item_id), None)
