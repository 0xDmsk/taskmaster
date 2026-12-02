"""Finding reproduction steps and retests (replayed for real against a local server)."""

import json
import os
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from executors.kali_operator import _execute_python_sandbox
from state.reporting import create_engagement, create_finding, finding_to_report_dict, get_finding
from state.retest import build_script, parse_verdict
from state.state import create_execution, transition_execution
from state.traffic import record_flows
from tools.get_reporting_finding import handle_get_reporting_finding
from tools.retest import handle_retest_finding, handle_set_finding_reproduction


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("STATE_DB", str(tmp_path / "executions.db"))
    monkeypatch.setenv("TASKMASTER_TRAFFIC_DIR", str(tmp_path / "traffic"))
    monkeypatch.setenv("SESSION_DIR", str(tmp_path / "session"))
    import audit.audit_manager as am

    monkeypatch.setattr(am, "log_event", lambda *a, **k: None)
    monkeypatch.setattr(am, "update_report", lambda *a, **k: None)
    for var in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
        monkeypatch.delenv(var, raising=False)


class App:
    """A tiny target: /login needs the session cookie; /invoices/2 leaks tenant B (until fixed)."""

    vulnerable = True
    seen_cookies: list = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            App.seen_cookies.append(self.headers.get("Cookie"))
            if self.headers.get("Cookie") != "sid=live-session":
                self._send(401, "login required")
            elif self.path == "/me":
                self._send(200, '{"tenant": "A"}')
            elif self.path == "/invoices/2":
                if App.vulnerable:
                    self._send(200, '{"tenant": "B", "total": 99}')
                else:
                    self._send(403, "forbidden")
            else:
                self._send(404, "nope")

        def _send(self, status, body):
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body.encode())


@pytest.fixture
def app():
    server = HTTPServer(("127.0.0.1", 0), App.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    App.vulnerable, App.seen_cookies = True, []
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


@pytest.fixture
def finding(app):
    eid = create_engagement("ExampleCo")["engagement_id"]
    create_execution("rec", "127.0.0.1", "exploitation", {}, engagement_id=eid)
    transition_execution("rec", "CLAIMED", executor_id="kali-1")
    transition_execution("rec", "RUNNING", executor_id="kali-1")
    flow = {
        "executor_id": "kali-1",
        "ts": datetime.now(timezone.utc).timestamp(),
        "method": "GET",
        "url": f"{app}/invoices/2",
        "host": "127.0.0.1",
        "status_code": 200,
        "request_headers": [["Host", "127.0.0.1"], ["Cookie", "sid=live-session"]],
        "response_headers": [["Content-Type", "application/json"]],
    }
    (recorded,) = record_flows([flow])
    transition_execution("rec", "COMPLETED", executor_id="kali-1", result="{}")  # frees the target
    f = create_finding(engagement_id=eid, title="IDOR on invoices", severity="High")
    result = handle_set_finding_reproduction(
        {
            "finding_id": f["finding_id"],
            "entry_point": f"{app}/invoices/{{id}}",
            "prerequisites": "A tenant A session.",
            "steps": [
                {
                    "title": "Confirm the session is tenant A",
                    "method": "GET",
                    "url": f"{app}/me",
                    "headers": {"Cookie": "sid=[REDACTED:abcd1234]"},
                    "match": {"status": 200, "contains": '"A"'},
                },
                {
                    "title": "Read tenant B's invoice",
                    "flow_id": recorded["flow_id"],
                    "expected": "200 with tenant B's invoice",
                    "proves": "No ownership check on invoice ids",
                    "match": {"status": 200, "contains": '"tenant": "B"'},
                },
            ],
        }
    )
    assert result["status"] == "ok", result
    return f


def _replay(finding_id, session_headers=None):
    if session_headers is not None:
        os.makedirs(os.environ["SESSION_DIR"], exist_ok=True)
        with open(os.path.join(os.environ["SESSION_DIR"], "retest_headers.json"), "w") as fh:
            json.dump(session_headers, fh)
    steps = get_finding(finding_id)["reproduction"]["steps"]
    out = _execute_python_sandbox({"command": build_script(steps), "target": "127.0.0.1"})
    return parse_verdict({"status": "COMPLETED", "result": out["result"]})


def test_reproduction_is_stored_from_traffic(finding, app):
    repro = get_finding(finding["finding_id"])["reproduction"]
    first, proof = repro["steps"]
    assert (first["is_proof"], proof["is_proof"]) == (False, True)  # last step by default
    assert proof["url"] == f"{app}/invoices/2" and proof["method"] == "GET"
    assert proof["flow_id"]
    # Recorded credentials stay redacted; the Host header isn't copied.
    assert [h[0] for h in proof["request_headers"]] == ["Cookie"]
    assert proof["request_headers"][0][1].startswith("sid=[REDACTED:")
    poc = finding_to_report_dict(get_finding(finding["finding_id"]))["proof_of_concept"]
    assert "Read tenant B's invoice" in poc and "Proves: No ownership check" in poc


def test_replay_verdicts(finding):
    fid = finding["finding_id"]
    verdict, details = _replay(fid)
    assert verdict == "inconclusive"
    assert "missing credential for header Cookie" in details["steps"][0]["error"]

    verdict, details = _replay(fid, {"Cookie": "sid=live-session"})
    assert verdict == "reproduced", details
    assert App.seen_cookies[-1] == "sid=live-session"

    App.vulnerable = False
    verdict, details = _replay(fid)
    assert verdict == "fixed"
    assert details["steps"][1]["status"] == 403

    verdict, details = _replay(fid, {"Cookie": "sid=expired"})  # prerequisite fails
    assert verdict == "inconclusive"
    assert len(details["steps"]) == 1  # stopped after the broken prerequisite


def test_retest_tool_queues_and_resolves(finding):
    fid = finding["finding_id"]
    queued = handle_retest_finding({"finding_id": fid})
    assert queued["status"] == "QUEUED", queued
    assert queued["target"] == "127.0.0.1"
    (pending,) = handle_get_reporting_finding({"finding_id": fid})["retests"]
    assert pending["verdict"] == "pending" and pending["execution_status"] == "QUEUED"

    # The worker runs it like any python action.
    execution_id = queued["execution_id"]
    from state.storage import get_execution_by_id

    command = get_execution_by_id(execution_id)["request"]["command"]
    os.makedirs(os.environ["SESSION_DIR"], exist_ok=True)
    with open(os.path.join(os.environ["SESSION_DIR"], "retest_headers.json"), "w") as fh:
        json.dump({"cookie": "sid=live-session"}, fh)
    out = _execute_python_sandbox({"command": command, "target": "127.0.0.1"})
    for state in ("CLAIMED", "RUNNING"):
        transition_execution(execution_id, state, executor_id="kali-2")
    transition_execution(execution_id, "COMPLETED", executor_id="kali-2", result=out["result"])

    (done,) = handle_get_reporting_finding({"finding_id": fid})["retests"]
    assert done["verdict"] == "reproduced" and done["resolved_at"]
    assert done["details"]["steps"][1]["matched"] is True


def test_failed_retest_execution_is_inconclusive(finding):
    queued = handle_retest_finding({"finding_id": finding["finding_id"]})
    execution_id = queued["execution_id"]
    for state in ("CLAIMED", "RUNNING"):
        transition_execution(execution_id, state, executor_id="kali-2")
    transition_execution(execution_id, "FAILED", executor_id="kali-2", result="boom")
    (done,) = handle_get_reporting_finding({"finding_id": finding["finding_id"]})["retests"]
    assert done["verdict"] == "inconclusive"
    assert done["details"] == {"reason": "retest execution FAILED"}


def test_validation():
    eid = create_engagement("X")["engagement_id"]
    f = create_finding(engagement_id=eid, title="T", severity="Low")

    def err(**args):
        return handle_set_finding_reproduction({"finding_id": f["finding_id"], **args})["error"]

    assert "non-empty list" in err(steps=[])
    assert "unknown flow_id" in err(steps=[{"flow_id": "flw_nope"}])
    assert "absolute http(s) url" in err(steps=[{"method": "GET", "url": "/relative"}])
    assert "match.status" in err(
        steps=[{"method": "GET", "url": "http://a/", "match": {"status": "x"}}]
    )
    assert "unknown match keys" in err(
        steps=[{"method": "GET", "url": "http://a/", "match": {"x": 1}}]
    )
    assert "regex is invalid" in err(
        steps=[{"method": "GET", "url": "http://a/", "match": {"regex": "("}}]
    )
    assert handle_set_finding_reproduction({"finding_id": "fnd_x", "steps": [{}]})[
        "error"
    ].startswith("Unknown finding_id")
    assert handle_retest_finding({"finding_id": f["finding_id"]})["error"] == (
        "Finding has no reproduction steps"
    )
    handle_set_finding_reproduction(
        {"finding_id": f["finding_id"], "steps": [{"method": "GET", "url": "http://a/"}]}
    )
    assert handle_retest_finding({"finding_id": f["finding_id"]})["error"] == (
        "No proof step has a matcher"
    )


def test_suggestions(finding):
    from state.reporting import update_finding
    from tools.suggest_next_action import handle_suggest_next_action

    eid = finding["engagement_id"]
    bare = create_finding(engagement_id=eid, title="No repro", severity="Low", status="confirmed")
    update_finding(finding["finding_id"], status="confirmed")

    def categories():
        return {
            s["category"]: s
            for s in handle_suggest_next_action({"engagement_id": eid})["suggestions"]
        }

    assert categories()["finding_no_reproduction"]["finding_ids"] == [bare["finding_id"]]
    assert "finding_retest_fixed" not in categories()

    App.vulnerable = False
    queued = handle_retest_finding({"finding_id": finding["finding_id"]})
    from state.storage import get_execution_by_id

    command = get_execution_by_id(queued["execution_id"])["request"]["command"]
    os.makedirs(os.environ["SESSION_DIR"], exist_ok=True)
    with open(os.path.join(os.environ["SESSION_DIR"], "retest_headers.json"), "w") as fh:
        json.dump({"Cookie": "sid=live-session"}, fh)
    out = _execute_python_sandbox({"command": command, "target": "127.0.0.1"})
    for state in ("CLAIMED", "RUNNING"):
        transition_execution(queued["execution_id"], state, executor_id="kali-2")
    transition_execution(
        queued["execution_id"], "COMPLETED", executor_id="kali-2", result=out["result"]
    )
    assert "finding_retest_fixed" not in categories()  # suggestions don't resolve pending retests
    handle_get_reporting_finding({"finding_id": finding["finding_id"]})  # resolves it
    assert categories()["finding_retest_fixed"]["finding_ids"] == [finding["finding_id"]]


def test_finding_page_shows_reproduction_and_retests(finding):
    from dashboard import render
    from dashboard.api import get_report_finding_detail, get_report_finding_options

    handle_retest_finding({"finding_id": finding["finding_id"]})
    detail = get_report_finding_detail(finding["finding_id"])
    html = render(
        "report_finding_form.html",
        page="engagements",
        stats={},
        mode="edit",
        finding=detail,
        options=get_report_finding_options(),
        message=None,
        error=None,
    )
    assert "Read tenant B&#39;s invoice" in html or "Read tenant B's invoice" in html
    assert "Cookie: sid=[REDACTED:" in html
    assert ">pending<" in html
