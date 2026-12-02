"""Asset tree in the surface inventory: domain → host → service → app → endpoint."""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from state.reporting import create_engagement, create_finding
from state.state import create_execution, transition_execution
from state.storage import _connect, _ensure_db
from state.surface import (
    classify_asset,
    ingest_execution_endpoints,
    link_surface,
    list_surface,
    registrable_domain,
    resolve_surface_refs,
    upsert_surface_items,
)


@pytest.fixture(autouse=True)
def isolated_db(tmp_path, monkeypatch):
    monkeypatch.setenv("STATE_DB", str(tmp_path / "executions.db"))


@pytest.fixture
def eid():
    return create_engagement("ExampleCo Web Assessment")["engagement_id"]


def _by_key(eid):
    return {i["key"]: i for i in list_surface(eid)}


def _complete(execution_id, target, eid, envelope, phase="reconnaissance"):
    create_execution(execution_id, target, phase, {}, engagement_id=eid)
    transition_execution(execution_id, "CLAIMED", executor_id="w")
    transition_execution(execution_id, "RUNNING", executor_id="w")
    transition_execution(execution_id, "COMPLETED", executor_id="w", result=json.dumps(envelope))


@pytest.mark.parametrize(
    "host,domain",
    [
        ("api.eu.example.com", "example.com"),
        ("example.com", "example.com"),
        ("shop.example.co.uk", "example.co.uk"),
        ("intranet", "intranet"),
    ],
)
def test_registrable_domain(host, domain):
    assert registrable_domain(host) == domain


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("https://a.example.com:8443/x", {"kind": "app", "url": "https://a.example.com:8443/x"}),
        ("a.example.com:22", {"kind": "service", "host": "a.example.com", "port": 22}),
        ("10.0.0.5", {"kind": "ip", "name": "10.0.0.5"}),
        ("a.example.com", {"kind": "host", "name": "a.example.com"}),
    ],
)
def test_classify_asset(raw, expected):
    assert classify_asset(raw) == expected


def test_endpoint_creates_its_ancestors(eid):
    upsert_surface_items(eid, ["GET https://api.example.com/users/1"])
    items = _by_key(eid)
    assert set(items) == {
        "DOM example.com",
        "HOST api.example.com",
        "APP api.example.com",
        "GET api.example.com/users/{id}",
    }
    dom, host, app = (
        items["DOM example.com"],
        items["HOST api.example.com"],
        items["APP api.example.com"],
    )
    assert (dom["ref"], host["ref"], app["ref"]) == ("DOM-1", "HOST-1", "APP-1")
    assert host["parent_id"] == dom["item_id"]
    assert app["parent_id"] == host["item_id"]
    endpoint = items["GET api.example.com/users/{id}"]
    assert endpoint["parent_id"] is None  # parent_id stays the functionality slot
    assert endpoint["app_id"] == app["item_id"]


def test_non_default_port_goes_through_a_service(eid):
    upsert_surface_items(eid, ["https://admin.example.com:8443/login"])
    items = _by_key(eid)
    svc = items["SVC admin.example.com:8443/tcp"]
    assert svc["parent_id"] == items["HOST admin.example.com"]["item_id"]
    assert items["APP admin.example.com:8443"]["parent_id"] == svc["item_id"]


def test_ip_assets_and_resolved_addresses(eid):
    upsert_surface_items(
        eid,
        [
            {"kind": "host", "name": "api.example.com", "ips": ["203.0.113.7", "bogus"]},
            {
                "kind": "service",
                "host": "203.0.113.7",
                "port": 22,
                "service": "ssh",
                "product": "OpenSSH",
                "version": "9.6",
            },
        ],
    )
    items = _by_key(eid)
    host = items["HOST api.example.com"]
    assert host["attrs"]["ips"] == ["203.0.113.7"]
    ip = items["IP 203.0.113.7"]
    assert ip["parent_id"] is None
    ssh = items["SVC 203.0.113.7:22/tcp"]
    assert ssh["parent_id"] == ip["item_id"]
    assert ssh["name"] == "ssh"
    assert ssh["attrs"] == {"product": "OpenSSH", "version": "9.6"}

    # Re-discovery merges attrs (lists union) without overwriting curated values.
    upsert_surface_items(
        eid,
        [
            {"kind": "host", "name": "api.example.com", "ips": ["203.0.113.8"]},
            {"kind": "service", "host": "203.0.113.7", "port": 22, "version": "OTHER"},
        ],
    )
    items = _by_key(eid)
    assert items["HOST api.example.com"]["attrs"]["ips"] == ["203.0.113.7", "203.0.113.8"]
    assert items["SVC 203.0.113.7:22/tcp"]["attrs"]["version"] == "9.6"


def test_asset_validation(eid):
    with pytest.raises(ValueError, match="numeric port"):
        upsert_surface_items(eid, [{"kind": "service", "host": "a.example.com", "port": "x"}])
    with pytest.raises(ValueError, match="requires a name"):
        upsert_surface_items(eid, [{"kind": "host"}])
    with pytest.raises(ValueError, match="can't be an IP"):
        upsert_surface_items(eid, [{"kind": "domain", "name": "10.0.0.1"}])


def test_asset_refs_resolve(eid):
    upsert_surface_items(eid, [{"kind": "service", "host": "a.example.com", "port": 22}])
    (svc,) = resolve_surface_refs(eid, ["svc-1"])
    assert svc["key"] == "SVC a.example.com:22/tcp"
    with pytest.raises(ValueError, match="Unknown surface ref"):
        resolve_surface_refs(eid, ["HOST-9"])


def test_coverage_rolls_up(eid):
    eps = upsert_surface_items(
        eid, ["GET https://api.example.com/a", "GET https://api.example.com/b"]
    )
    upsert_surface_items(eid, [{"kind": "service", "host": "api.example.com", "port": 22}])
    items = _by_key(eid)
    host = items["HOST api.example.com"]
    assert host["coverage"] == {"total": 3, "covered": 0}
    assert host["status"] == "discovered"

    create_execution("t1", "api.example.com", "enumeration", {}, engagement_id=eid)
    link_surface([eps[0]["item_id"]], "tested", execution_id="t1")
    items = _by_key(eid)
    assert items["APP api.example.com"]["status"] == "in_progress"
    assert items["DOM example.com"]["status"] == "in_progress"

    for state in ("CLAIMED", "RUNNING", "COMPLETED"):
        transition_execution("t1", state, executor_id="w", result="{}")
    items = _by_key(eid)
    assert items["APP api.example.com"]["coverage"] == {"total": 2, "covered": 1}
    assert items["APP api.example.com"]["status"] == "discovered"  # partly covered
    assert items["HOST api.example.com"]["coverage"] == {"total": 3, "covered": 1}

    finding = create_finding(engagement_id=eid, title="IDOR", severity="High")
    link_surface([eps[1]["item_id"]], "affects", finding_id=finding["finding_id"])
    items = _by_key(eid)
    assert items["APP api.example.com"]["status"] == "vulnerable"
    assert items["DOM example.com"]["status"] == "vulnerable"
    assert items["APP api.example.com"]["coverage"] == {"total": 2, "covered": 2}


def test_ingest_assets_from_envelope(eid):
    envelope = {
        "skill": "network.NmapScan",
        "findings": {
            "assets": [
                "api.example.com",
                {"kind": "service", "host": "api.example.com", "port": 443, "service": "https"},
                {
                    "kind": "app",
                    "url": "https://api.example.com",
                    "title": "API",
                    "status_code": 200,
                },
                {"name": "kindless dict"},  # skipped
                {"kind": "service", "host": "x"},  # no port: skipped
            ],
            "endpoints": ["GET /health"],
        },
    }
    _complete("n1", "https://api.example.com", eid, envelope)
    assert ingest_execution_endpoints("n1") == 4
    items = _by_key(eid)
    assert items["APP api.example.com"]["attrs"] == {"title": "API", "status_code": 200}
    assert items["SVC api.example.com:443/tcp"]["name"] == "https"
    discovered = [l["execution_id"] for l in items["HOST api.example.com"]["links"]]
    assert discovered == ["n1"]
    # The domain was created as an ancestor, not reported: no discovered link.
    assert items["DOM example.com"]["links"] == []


def test_attrs_column_migrates_on_legacy_db(eid):
    with _connect() as conn:
        conn.execute("ALTER TABLE surface_items DROP COLUMN attrs")
    _ensure_db()
    upsert_surface_items(eid, [{"kind": "host", "name": "a.example.com", "ips": ["10.0.0.1"]}])
    assert _by_key(eid)["HOST a.example.com"]["attrs"] == {"ips": ["10.0.0.1"]}
