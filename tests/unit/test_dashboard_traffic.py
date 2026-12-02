"""Dashboard: recorded-traffic page and flow API."""

import os
import sys
from datetime import datetime, timezone

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from dashboard import render
from dashboard.api import get_engagement_traffic
from dashboard.webapp import ROUTER
from state.reporting import create_engagement
from state.state import create_execution, transition_execution
from state.traffic import record_flows


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("STATE_DB", str(tmp_path / "executions.db"))
    monkeypatch.setenv("TASKMASTER_TRAFFIC_DIR", str(tmp_path / "traffic"))


@pytest.fixture
def eid():
    eid = create_engagement("ExampleCo")["engagement_id"]
    create_execution("e1", "app.example.com", "enumeration", {}, engagement_id=eid)
    transition_execution("e1", "CLAIMED", executor_id="kali-1")
    transition_execution("e1", "RUNNING", executor_id="kali-1")
    now = datetime.now(timezone.utc).timestamp()
    record_flows(
        [
            {
                "executor_id": "kali-1",
                "ts": now,
                "method": "GET",
                "status_code": 200,
                "url": "https://app.example.com/<script>x</script>",
                "host": "app.example.com",
            },
            {
                "executor_id": "kali-1",
                "ts": now,
                "capture": "tls_failed",
                "host": "pinned.example.com",
                "error": "certificate unknown",
            },
        ]
    )
    return eid


def _render(eid, **filters):
    base = {k: None for k in ("host", "method", "status", "q", "capture", "execution")}
    base.update(filters)
    traffic = get_engagement_traffic(eid, base)
    return traffic, render(
        "engagement_traffic.html", page="engagements", stats={}, traffic=traffic, filters=base
    )


def test_routes():
    assert ROUTER.match("GET", "/reporting/engagements/eng_1/traffic")[0] == (
        "page_engagement_traffic"
    )
    assert ROUTER.match("GET", "/api/traffic/flw_1")[0] == "api_traffic_flow"


def test_page_lists_flows_and_gaps(eid):
    traffic, html = _render(eid)
    assert traffic["total"] == 2
    assert "Capture gaps" in html and "pinned.example.com" in html
    assert "&lt;script&gt;" in html and "<script>x</script>" not in html  # autoescaped
    assert traffic["next_offset"] is None and traffic["prev_offset"] is None


def test_filters_and_unknown_engagement(eid):
    traffic, html = _render(eid, capture="recorded", status="200")
    assert traffic["total"] == 1
    traffic, html = _render(eid, status="abc")  # ignored, not a crash
    assert traffic["total"] == 2
    traffic, html = _render(eid, host="nowhere.example.com")
    assert "No flows match" in html
    assert get_engagement_traffic("eng_missing", {}) is None
