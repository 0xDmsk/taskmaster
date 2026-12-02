"""Recorded traffic: storage, redaction, attribution, and the MCP tools."""

import base64
import json
import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from state.reporting import create_engagement
from state.state import create_execution, transition_execution
from state.traffic import get_flow, list_flows, record_flows
from tools.traffic import handle_get_traffic_flow, handle_list_traffic, handle_record_traffic


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("STATE_DB", str(tmp_path / "executions.db"))
    monkeypatch.setenv("TASKMASTER_TRAFFIC_DIR", str(tmp_path / "traffic"))
    monkeypatch.delenv("TASKMASTER_TRAFFIC_REDACT", raising=False)
    monkeypatch.delenv("TASKMASTER_TRAFFIC_MAX_BODY", raising=False)


@pytest.fixture
def eid():
    return create_engagement("ExampleCo Web Assessment")["engagement_id"]


def _running(execution_id, executor, eid=None):
    create_execution(execution_id, "app.example.com", "enumeration", {}, engagement_id=eid)
    transition_execution(execution_id, "CLAIMED", executor_id=executor)
    transition_execution(execution_id, "RUNNING", executor_id=executor)


def _flow(**over):
    flow = {
        "capture": "recorded",
        "ts": datetime.now(timezone.utc).timestamp(),
        "executor_id": "kali-agent-1",
        "method": "POST",
        "scheme": "https",
        "host": "app.example.com",
        "port": 443,
        "path": "/api/login?next=/home",
        "url": "https://app.example.com/api/login?next=/home",
        "status_code": 200,
        "request_headers": [
            ["Host", "app.example.com"],
            ["Content-Type", "application/json"],
            ["Cookie", "sid=abcdef123456; theme=dark"],
            ["Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.secret"],
        ],
        "response_headers": [
            ["Content-Type", "application/json; charset=utf-8"],
            ["Set-Cookie", "sid=zzzz99998888; Path=/; HttpOnly"],
        ],
        "request_body": {"text": json.dumps({"username": "alice", "password": "hunter22"})},
        "response_body": {"text": json.dumps({"ok": True, "echo": "eyJhbGciOiJIUzI1NiJ9.secret"})},
        "request_size": 40,
        "response_size": 50,
    }
    flow.update(over)
    return flow


def test_flow_attributed_to_running_execution(eid):
    _running("e1", "kali-agent-1", eid)
    (row,) = record_flows([_flow()])
    assert row["execution_id"] == "e1"
    assert row["engagement_id"] == eid
    assert row["content_type"] == "application/json"

    # A different executor's traffic is not attributed to e1.
    (other,) = record_flows([_flow(executor_id="kali-agent-2")])
    assert other["execution_id"] is None and other["engagement_id"] is None


def test_late_flow_matches_by_time_window(eid):
    _running("e1", "kali-agent-1", eid)
    during = datetime.now(timezone.utc).timestamp()
    transition_execution("e1", "COMPLETED", executor_id="kali-agent-1", result="{}")
    _running("e2", "kali-agent-1", eid)
    # e2 is live, but e2 didn't exist yet when this flow happened.
    early = (datetime.now(timezone.utc) - timedelta(hours=1)).timestamp()
    (late,) = record_flows([_flow(ts=early)])
    assert late["execution_id"] is None
    (live,) = record_flows([_flow(ts=datetime.now(timezone.utc).timestamp())])
    assert live["execution_id"] == "e2"
    # A flow from e1's run that is delivered after e2 started still lands on e1.
    (straggler,) = record_flows([_flow(ts=during)])
    assert straggler["execution_id"] == "e1"


def test_redaction(eid):
    (row,) = record_flows([_flow(url="https://app.example.com/cb?code=abc&token=s3cr3tvalue")])
    flow = get_flow(row["flow_id"])
    headers = dict(flow["request_headers"])
    assert headers["Cookie"].startswith("sid=[REDACTED:")
    assert "theme=[REDACTED:" in headers["Cookie"]
    assert headers["Authorization"].startswith("Bearer [REDACTED:")
    assert "eyJ" not in json.dumps(flow["request_headers"])
    set_cookie = dict(flow["response_headers"])["Set-Cookie"]
    assert set_cookie.startswith("sid=[REDACTED:") and "Path=/" in set_cookie
    assert "s3cr3tvalue" not in flow["url"] and "code=abc" in flow["url"]

    body = json.loads(flow["request_body"]["text"])
    assert body["username"] == "alice"
    assert body["password"].startswith("[REDACTED:")
    # The bearer token echoed back in the response body is masked too.
    assert "eyJhbGciOiJIUzI1NiJ9.secret" not in flow["response_body"]["text"]
    assert flow["redacted"] is True


def test_equal_secrets_hash_equal():
    a, b = record_flows([_flow(), _flow()])
    ha = dict(get_flow(a["flow_id"])["request_headers"])["Authorization"]
    hb = dict(get_flow(b["flow_id"])["request_headers"])["Authorization"]
    assert ha == hb


def test_unchanged_bodies_keep_their_bytes():
    form = "q=hello+world&page=2"
    (row,) = record_flows(
        [
            _flow(
                request_headers=[["Content-Type", "application/x-www-form-urlencoded"]],
                request_body={"text": form},
                response_body={"text": '{"a":  1}'},
            )
        ]
    )
    flow = get_flow(row["flow_id"])
    assert flow["request_body"]["text"] == form
    assert flow["response_body"]["text"] == '{"a":  1}'


def test_redaction_can_be_disabled(monkeypatch):
    monkeypatch.setenv("TASKMASTER_TRAFFIC_REDACT", "0")
    (row,) = record_flows([_flow()])
    flow = get_flow(row["flow_id"])
    assert dict(flow["request_headers"])["Cookie"] == "sid=abcdef123456; theme=dark"
    assert flow["redacted"] is False


def test_body_caps_binary_and_skipped_types(monkeypatch):
    monkeypatch.setenv("TASKMASTER_TRAFFIC_MAX_BODY", "10")
    png = base64.b64encode(b"\x89PNG....").decode()
    big, image, binary = record_flows(
        [
            _flow(response_body={"text": "x" * 50}, response_headers=[]),
            _flow(response_headers=[["Content-Type", "image/png"]], response_body={"b64": png}),
            _flow(
                response_headers=[["Content-Type", "application/octet-stream"]],
                response_body={"b64": base64.b64encode(b"\xff\xfe\x00\x01").decode()},
            ),
        ]
    )
    assert big["response_truncated"] == 1
    assert get_flow(big["flow_id"])["response_body"]["text"] == "x" * 10
    assert get_flow(image["flow_id"])["response_body"] is None
    assert (
        get_flow(binary["flow_id"])["response_body"]["b64"]
        == base64.b64encode(b"\xff\xfe\x00\x01").decode()
    )


def test_capture_gaps_and_filters(eid):
    _running("e1", "kali-agent-1", eid)
    record_flows(
        [
            _flow(),
            _flow(method="GET", path="/health", url="https://app.example.com/health"),
            {
                "capture": "tls_failed",
                "executor_id": "kali-agent-1",
                "host": "pinned.example.com",
                "error": "client rejected certificate",
            },
            _flow(
                capture="error",
                host="down.example.com",
                status_code=None,
                url="https://down.example.com/",
                error="connection refused",
            ),
        ]
    )
    listing = list_flows(engagement_id=eid)
    assert listing["total"] == 4
    assert listing["capture_gaps"] == {
        "pinned.example.com": {"tls_failed": 1},
        "down.example.com": {"error": 1},
    }
    assert "request_headers" not in listing["flows"][0]
    assert list_flows(engagement_id=eid, method="get")["total"] == 1
    assert list_flows(url_contains="HEALTH")["total"] == 1
    assert list_flows(host="App.Example.com")["total"] == 2
    assert list_flows(capture="tls_failed")["flows"][0]["host"] == "pinned.example.com"


def test_tools(eid):
    _running("e1", "kali-agent-1", eid)
    result = handle_record_traffic({"flows": [_flow(), _flow(executor_id="nobody"), "junk"]})
    assert result == {"recorded": 2, "attributed": 1}
    assert handle_record_traffic({"flows": "x"}) == {"error": "flows must be a list"}
    assert "error" in handle_record_traffic({"flows": [{}] * 501})

    listing = handle_list_traffic({"engagement_id": eid})
    assert listing["total"] == 1
    assert handle_list_traffic({"engagement_id": "eng_missing"})["error"].startswith("Unknown")
    assert "error" in handle_list_traffic({"capture": "bogus"})

    flow_id = listing["flows"][0]["flow_id"]
    full = handle_get_traffic_flow({"flow_id": flow_id, "max_body_chars": 5})
    assert full["request_body"]["clipped"] is True and len(full["request_body"]["text"]) == 5
    bare = handle_get_traffic_flow({"flow_id": flow_id, "include_bodies": False})
    assert "request_body" not in bare
    assert handle_get_traffic_flow({"flow_id": "flw_x"})["error"].startswith("Unknown")


def test_surface_item_column_migrates(tmp_path, monkeypatch):
    """A traffic_flows table from before surface_item_id existed is upgraded in place."""
    import re
    import sqlite3

    from state import storage

    ddl = re.search(r"CREATE TABLE IF NOT EXISTS traffic_flows \(.*?\n\);", storage._SCHEMA, re.DOTALL)
    legacy = "\n".join(line for line in ddl.group(0).splitlines() if "surface_item" not in line)
    legacy = re.sub(r",\s*\)", "\n)", legacy)
    db = tmp_path / "legacy.db"
    conn = sqlite3.connect(db)
    conn.execute(legacy)
    conn.commit()
    conn.close()
    monkeypatch.setenv("STATE_DB", str(db))
    storage._ensure_db()
    (row,) = record_flows([_flow()])
    assert row["surface_item_id"] is None
