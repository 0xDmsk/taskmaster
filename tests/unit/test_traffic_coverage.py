"""Recorded traffic feeding the surface inventory, and unverified test claims."""

import os
import sys
from datetime import datetime, timezone

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from state.reporting import create_engagement
from state.state import create_execution, transition_execution
from state.surface import link_surface, list_surface, upsert_surface_items
from state.traffic import list_flows, record_flows


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("STATE_DB", str(tmp_path / "executions.db"))
    monkeypatch.setenv("TASKMASTER_TRAFFIC_DIR", str(tmp_path / "traffic"))


@pytest.fixture
def eid():
    return create_engagement("ExampleCo")["engagement_id"]


def _running(execution_id, executor, eid, phase="enumeration", target="https://app.example.com"):
    create_execution(execution_id, target, phase, {}, engagement_id=eid)
    transition_execution(execution_id, "CLAIMED", executor_id=executor)
    transition_execution(execution_id, "RUNNING", executor_id=executor)


def _flow(url, method="GET", status=200, executor="kali-1", **over):
    host = url.split("/")[2]
    flow = {
        "executor_id": executor,
        "ts": datetime.now(timezone.utc).timestamp(),
        "method": method,
        "url": url,
        "host": host,
        "status_code": status,
        "response_headers": [["Content-Type", "application/json"]],
    }
    flow.update(over)
    return flow


def _endpoints(eid):
    return {i["key"]: i for i in list_surface(eid) if i["kind"] == "endpoint"}


def test_traffic_maps_endpoints_by_phase(eid):
    _running("recon", "kali-1", eid, phase="reconnaissance")
    _running("enum", "kali-2", eid, target="app.example.com")  # one RUNNING per target
    stored = record_flows(
        [
            _flow("https://app.example.com/api/users/42?debug=1"),
            _flow("https://app.example.com/api/orders", method="POST", executor="kali-2"),
        ]
    )
    assert all(r["surface_item_id"] for r in stored)
    eps = _endpoints(eid)
    users = eps["GET app.example.com/api/users/{id}"]
    assert [(l["rel"], l["execution_id"]) for l in users["links"]] == [("discovered", "recon")]
    assert users["source"] == "traffic"
    assert users["requests"] == 1
    orders = eps["POST app.example.com/api/orders"]
    assert orders["status"] == "in_progress"  # tested by a RUNNING execution
    assert [l["verified"] for l in orders["links"]] == [True]
    # The asset tree fills in from traffic too.
    assert {i["key"] for i in list_surface(eid)} >= {"APP app.example.com", "DOM example.com"}
    assert list_flows(surface_item_id=users["item_id"])["total"] == 1


@pytest.mark.parametrize(
    "flow",
    [
        _flow("https://app.example.com/missing", status=404),
        _flow("https://app.example.com/boom", status=500),
        _flow("https://app.example.com/static/app.js"),
        _flow("https://app.example.com/logo", response_headers=[["Content-Type", "image/png"]]),
        _flow("https://www.google-analytics.com/collect"),  # out of scope
        _flow("https://app.example.com/x", capture="error", status=None),
        _flow("https://app.example.com/x", executor="unknown-agent"),  # unattributed
    ],
)
def test_flows_that_do_not_map(eid, flow):
    _running("enum", "kali-1", eid)
    (row,) = record_flows([flow])
    assert row["surface_item_id"] is None
    assert _endpoints(eid) == {}


def test_auth_walls_and_sibling_hosts_map(eid):
    _running("enum", "kali-1", eid)
    record_flows(
        [
            _flow("https://app.example.com/admin", status=403),
            _flow("https://api.example.com/v1/me", status=401),
        ]
    )
    assert set(_endpoints(eid)) == {"GET app.example.com/admin", "GET api.example.com/v1/me"}


def test_known_hosts_are_in_scope_for_vague_targets(eid):
    _running("enum", "kali-1", eid, target="the customer portal")
    upsert_surface_items(eid, [{"kind": "host", "name": "portal.customer.test"}])
    record_flows([_flow("https://portal.customer.test/login"), _flow("https://cdn.other.test/x")])
    assert set(_endpoints(eid)) == {"GET portal.customer.test/login"}


def test_unverified_test_claims(eid):
    claimed, hit = upsert_surface_items(
        eid, ["GET https://app.example.com/claimed", "GET https://app.example.com/hit"]
    )
    _running("enum", "kali-1", eid)
    link_surface([claimed["item_id"], hit["item_id"]], "tested", execution_id="enum")
    # Not recorded yet: nothing can be said either way.
    assert _endpoints(eid)["GET app.example.com/claimed"]["unverified_tests"] == []

    record_flows([_flow("https://app.example.com/hit")])
    eps = _endpoints(eid)
    assert eps["GET app.example.com/claimed"]["unverified_tests"] == ["enum"]
    assert eps["GET app.example.com/hit"]["unverified_tests"] == []
    assert eps["GET app.example.com/hit"]["links"][0]["requests"] == 1


def test_tools_and_suggestions(eid):
    from tools.list_surface_items import handle_list_surface_items
    from tools.suggest_next_action import handle_suggest_next_action
    from tools.traffic import handle_list_traffic

    (claimed,) = upsert_surface_items(eid, ["GET https://app.example.com/claimed"])
    _running("enum", "kali-1", eid)
    link_surface([claimed["item_id"]], "tested", execution_id="enum")
    record_flows(
        [
            _flow("https://app.example.com/hit"),
            {"executor_id": "kali-1", "capture": "tls_failed", "host": "pinned.example.com"},
        ]
    )

    rows = {r["ref"]: r for r in handle_list_surface_items({"engagement_id": eid})["items"]}
    assert rows["EP-1"]["unverified_tests"] == ["enum"]
    assert rows["EP-2"]["recorded_requests"] == 1

    assert handle_list_traffic({"engagement_id": eid, "surface_ref": "EP-2"})["total"] == 1
    assert "requires engagement_id" in handle_list_traffic({"surface_ref": "EP-2"})["error"]
    assert (
        "must be a ref"
        in handle_list_traffic({"engagement_id": eid, "surface_ref": "GET /new"})["error"]
    )
    assert (
        "Unknown surface ref"
        in handle_list_traffic({"engagement_id": eid, "surface_ref": "EP-99"})["error"]
    )

    suggestions = {
        s["category"]: s for s in handle_suggest_next_action({"engagement_id": eid})["suggestions"]
    }
    assert suggestions["surface_test_unverified"]["surface_refs"] == ["EP-1"]
    assert suggestions["surface_test_unverified"]["execution_ids"] == ["enum"]
    assert suggestions["traffic_capture_gaps"]["hosts"] == ["pinned.example.com"]


def test_matrix_shows_requests_and_unverified(eid):
    from dashboard import render
    from dashboard.api import get_engagement_surface, get_engagement_traffic
    from dashboard.graph import get_engagement_graph

    (claimed,) = upsert_surface_items(eid, ["GET https://app.example.com/claimed"])
    _running("enum", "kali-1", eid)
    link_surface([claimed["item_id"]], "tested", execution_id="enum")
    (flow,) = record_flows([_flow("https://app.example.com/hit")])

    surface = get_engagement_surface(eid)
    rows = {r["ref"]: r for g in surface["groups"] for r in g["rows"]}
    assert rows["EP-2"]["requests"] == 1
    assert rows["EP-1"]["unverified_tests"] == ["enum"]
    html = render(
        "engagement_surface.html",
        page="engagements",
        stats={},
        surface=surface,
        filters={"status": None, "q": None},
    )
    assert f"traffic?surface={flow['surface_item_id']}" in html
    assert "cov-unverified" in html

    nodes = {n.get("ref"): n for n in get_engagement_graph(eid, include_surface=True)["nodes"]}
    assert "unverified" in nodes["EP-1"]["flags"]
    assert nodes["EP-2"]["requests"] == 1

    filters = {k: None for k in ("host", "method", "status", "q", "capture", "execution")}
    traffic = get_engagement_traffic(eid, {**filters, "surface": flow["surface_item_id"]})
    assert traffic["total"] == 1
