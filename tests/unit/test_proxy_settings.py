"""Proxy page: settings/rules storage, rule matching (server and addon), traffic effects, UI."""

import importlib.util
import io
import json
import os
import sys
import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from state import proxy_settings as ps
from state.traffic import get_flow, list_flows, record_flows

ADDON = os.path.join(os.path.dirname(__file__), "../../executors/recorder/recorder_addon.py")


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("STATE_DB", str(tmp_path / "executions.db"))
    monkeypatch.setenv("TASKMASTER_TRAFFIC_DIR", str(tmp_path / "traffic"))
    for var in (
        "TASKMASTER_RECORDER_UPSTREAM",
        "TASKMASTER_TRAFFIC_MAX_BODY",
        "TASKMASTER_TRAFFIC_REDACT",
    ):
        monkeypatch.delenv(var, raising=False)


@pytest.fixture
def addon():
    spec = importlib.util.spec_from_file_location("recorder_addon", ADDON)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --- Storage and validation ------------------------------------------------------


def test_defaults_come_from_the_environment_until_saved(monkeypatch):
    monkeypatch.setenv("TASKMASTER_RECORDER_UPSTREAM", "http://burp:8080")
    monkeypatch.setenv("TASKMASTER_TRAFFIC_REDACT", "0")
    s = ps.load_settings()
    assert (s["upstream"], s["redact"], s["saved"]) == ("http://burp:8080", False, False)
    s = ps.update_settings(upstream="", redact=True, redact_names="X-Tenant-Key, ssn ssn")
    assert (s["upstream"], s["redact"], s["saved"]) == ("", True, True)
    assert s["redact_names"] == ["ssn", "x-tenant-key"]
    # Saved values win over the environment from now on.
    assert ps.load_settings()["upstream"] == ""
    assert oct(os.stat(ps.settings_path()).st_mode & 0o777) == "0o644"


@pytest.mark.parametrize(
    "kwargs, message",
    [
        ({"upstream": "burp:8080"}, "http://host:port"),
        ({"max_body": "lots"}, "number of bytes"),
        ({"max_body": -1}, "between 0"),
        ({"default_action": "drop"}, "allow or block"),
    ],
)
def test_settings_validation(kwargs, message):
    with pytest.raises(ValueError, match=message):
        ps.update_settings(**kwargs)


@pytest.mark.parametrize(
    "fields, message",
    [
        ({"action": "nuke", "host": "a"}, "Action must be"),
        ({"action": "block", "host": ""}, "Host pattern is required"),
        ({"action": "block", "host": "a.com/x"}, "Host pattern is required"),
        ({"action": "block", "host": "a", "path": "admin"}, "start with /"),
        ({"action": "passthrough", "host": "a", "path": "/x"}, "host pattern only"),
        ({"action": "set_header", "host": "a", "header": "Bad Header", "value": "v"}, "valid"),
        ({"action": "set_header", "host": "a", "header": "Host", "value": "v"}, "managed"),
        ({"action": "set_header", "host": "a", "header": "X-A", "value": "a\r\nB: c"}, "single"),
    ],
)
def test_rule_validation(fields, message):
    with pytest.raises(ValueError, match=message):
        ps.add_rule(fields)


def test_rule_lifecycle():
    r1 = ps.add_rule({"action": "block", "host": "*.Evil.com", "note": "out of scope"})
    r2 = ps.add_rule({"action": "ignore", "host": "telemetry.example.com"})
    assert (r1["id"], r1["host"], r2["id"]) == ("R-1", "*.evil.com", "R-2")
    ps.move_rule("R-2", "up")
    assert [r["id"] for r in ps.load_settings()["rules"]] == ["R-2", "R-1"]
    assert ps.toggle_rule("R-1")["enabled"] is False
    ps.delete_rule("R-2")
    assert ps.add_rule({"action": "allow", "host": "a"})["id"] == "R-3"  # ids never reused
    with pytest.raises(ValueError, match="Unknown rule"):
        ps.delete_rule("R-2")


# --- Matching: server and addon must agree -------------------------------------


RULES = {
    "default_action": "block",
    "rules": [
        {"id": "R-1", "action": "block", "host": "app.example.com", "path": "/admin*"},
        {"id": "R-2", "action": "allow", "host": "*.example.com"},
        {"id": "R-3", "action": "allow", "host": "api.other.com", "path": "/v2/*"},
        {"id": "R-4", "action": "passthrough", "host": "pinned.example.net"},
        {"id": "R-5", "action": "ignore", "host": "noise.example.net", "enabled": False},
        {"id": "R-6", "action": "allow", "host": "*.example.net"},
        {"id": "R-7", "action": "block", "host": "x.example.com", "method": "DELETE"},
    ],
}
CASES = [
    # (host, path, method) → decision
    (("app.example.com", "/admin/users?x=1", "GET"), ("block", "R-1")),
    (("app.example.com", "/home", "GET"), ("allow", "R-2")),
    (("app.example.com", None, None), ("allow", "R-2")),  # path rules don't decide CONNECT
    (("example.com", "/", "GET"), ("block", None)),  # *.x doesn't match the apex
    (("api.other.com", None, None), ("allow", "R-3")),  # path-scoped allow lets CONNECT in
    (("api.other.com", "/v2/users", "GET"), ("allow", "R-3")),
    (("api.other.com", "/v1/users", "GET"), ("block", None)),
    (("pinned.example.net", None, None), ("passthrough", "R-4")),
    (("pinned.example.net", "/", "GET"), ("allow", "R-6")),  # passthrough is connection-only
    (("noise.example.net", "/", "GET"), ("allow", "R-6")),  # disabled rule skipped
    (("x.example.com", "/", "DELETE"), ("allow", "R-2")),  # R-2 first
    (("APP.EXAMPLE.COM", "/admin", "GET"), ("block", "R-1")),
]


@pytest.mark.parametrize("args, expected", CASES)
def test_decisions(args, expected, addon):
    assert ps.decide(RULES, *args) == expected
    assert addon.decide(RULES, *args) == expected


def test_default_allow_without_rules(addon):
    assert ps.decide({"rules": []}, "anything", "/", "GET") == ("allow", None)
    assert addon.decide({}, "anything") == ("allow", None)


# --- The addon applying rules -----------------------------------------------------


class Headers(dict):
    """Case-insensitive enough for the addon's header rewrites."""

    def _key(self, name):
        return next((k for k in self if k.lower() == name.lower()), name)

    def __setitem__(self, name, value):
        super().__setitem__(self._key(name), value)

    def __delitem__(self, name):
        super().__delitem__(self._key(name))

    def __contains__(self, name):
        return any(k.lower() == name.lower() for k in self)

    def get(self, name, default=None):
        return super().get(self._key(name), default)

    def items(self, multi=False):
        return list(super().items())


def _flow(host, path="/", method="GET", headers=None):
    request = SimpleNamespace(
        method=method,
        host=host,
        pretty_host=host,
        path=path,
        scheme="https",
        port=443,
        pretty_url=f"https://{host}{path}",
        http_version="HTTP/1.1",
        timestamp_start=time.time(),
        headers=Headers(headers or {}),
        get_content=lambda strict=False: b"",
        raw_content=b"",
    )
    return SimpleNamespace(
        request=request,
        response=None,
        client_conn=SimpleNamespace(id="c1"),
        server_conn=None,
        metadata={"proxyauth": ("kali-1", "record")},
        error=None,
    )


@pytest.fixture
def recorder(addon, tmp_path, monkeypatch):
    path = tmp_path / "proxy_settings.json"
    rec = addon.Recorder()
    rec.settings = addon.Settings(str(path))
    monkeypatch.setattr(addon, "SETTINGS_CHECK_SECONDS", 0)
    blocked = SimpleNamespace(
        status_code=403,
        headers=Headers({"Content-Type": "text/plain"}),
        get_content=lambda strict=False: b"Blocked",
        raw_content=b"Blocked",
        timestamp_end=None,
    )
    monkeypatch.setattr(addon, "_blocked_response", lambda rule_id: blocked)
    put = []
    monkeypatch.setattr(rec, "_put", put.append)

    def write(settings):
        path.write_text(json.dumps(settings))
        os.utime(path, ns=(time.time_ns(), time.time_ns() + 1_000_000))

    rec.write, rec.sent = write, put
    return rec


def test_addon_blocks_ignores_and_rewrites(recorder):
    recorder.write(
        {
            "rules": [
                {"id": "R-1", "action": "block", "host": "evil.com"},
                {"id": "R-2", "action": "ignore", "host": "noise.com"},
                {
                    "id": "R-3",
                    "action": "set_header",
                    "host": "*",
                    "header": "X-Bug-Bounty",
                    "value": "me",
                },
                {"id": "R-4", "action": "remove_header", "host": "app.com", "header": "x-debug"},
            ]
        }
    )
    connect = _flow("evil.com", method="CONNECT")
    recorder.http_connect(connect)
    assert connect.response.status_code == 403
    (record,) = recorder.sent
    assert record["capture"] == "blocked" and record["error"] == "blocked by rule R-1"
    assert record["executor_id"] == "kali-1"

    noisy = _flow("noise.com")
    recorder.request(noisy)
    noisy.response = SimpleNamespace(status_code=200)
    recorder.response(noisy)
    assert len(recorder.sent) == 1  # ignored: proxied, not recorded

    app = _flow("app.com", headers={"X-Debug": "1", "Accept": "*/*"})
    recorder.request(app)
    assert dict(app.request.headers) == {"Accept": "*/*", "X-Bug-Bounty": "me"}
    assert app.response is None


def test_addon_reloads_settings_and_passes_through(recorder):
    hello = SimpleNamespace(
        client_hello=SimpleNamespace(sni="pinned.com"),
        context=SimpleNamespace(
            client=SimpleNamespace(id="c1"), server=SimpleNamespace(address=("pinned.com", 443))
        ),
        ignore_connection=False,
    )
    recorder.tls_clienthello(hello)
    assert hello.ignore_connection is False and recorder.sent == []

    recorder.users["c1"] = "kali-1"
    recorder.write({"rules": [{"id": "R-1", "action": "passthrough", "host": "pinned.com"}]})
    recorder.tls_clienthello(hello)
    assert hello.ignore_connection is True
    assert recorder.sent[0]["capture"] == "passthrough"
    assert recorder.sent[0]["executor_id"] == "kali-1"

    # A broken file keeps the last good settings.
    path = recorder.settings.path
    with open(path, "w") as fh:
        fh.write("{not json")
    os.utime(path, ns=(time.time_ns(), time.time_ns() + 2_000_000))
    assert recorder.settings.get()["rules"][0]["id"] == "R-1"


def test_addon_scope_allowlist(recorder):
    recorder.write(
        {"default_action": "block", "rules": [{"id": "R-1", "action": "allow", "host": "a.com"}]}
    )
    ok, out = _flow("a.com"), _flow("b.com")
    recorder.request(ok)
    recorder.request(out)
    assert ok.response is None and out.response.status_code == 403
    assert recorder.sent[0]["error"] == "blocked by default action"


# --- Storage side: redaction settings, body cap, gaps -----------------------------


def _wire(**extra):
    flow = {
        "executor_id": "nobody",
        "ts": time.time(),
        "method": "GET",
        "url": "https://app.example.com/a?tenant_key=abcdefgh&q=1",
        "host": "app.example.com",
        "status_code": 200,
        "request_headers": [["X-Tenant-Key", "secret-123"], ["Cookie", "sid=abcdefgh"]],
        "response_headers": [["Content-Type", "text/plain"]],
        "response_body": {"text": "0123456789"},
    }
    flow.update(extra)
    return flow


def test_extra_redaction_names_and_body_cap():
    ps.update_settings(redact_names="x-tenant-key tenant_key", max_body=4)
    (row,) = record_flows([_wire()])
    flow = get_flow(row["flow_id"])
    headers = dict(flow["request_headers"])
    assert headers["X-Tenant-Key"].startswith("[REDACTED:")
    assert "abcdefgh" not in flow["url"] and "q=1" in flow["url"]
    assert flow["response_body"]["text"] == "0123" and flow["response_truncated"]


def test_redaction_can_be_switched_off():
    ps.update_settings(redact=False)
    (row,) = record_flows([_wire()])
    flow = get_flow(row["flow_id"])
    assert dict(flow["request_headers"])["Cookie"] == "sid=abcdefgh"
    assert flow["redacted"] is False


def test_blocked_is_not_a_capture_gap():
    record_flows(
        [
            _wire(capture="blocked", status_code=403, host="evil.com", url="https://evil.com/"),
            {"capture": "passthrough", "host": "pinned.com", "ts": time.time()},
        ]
    )
    listing = list_flows()
    assert listing["capture_gaps"] == {"pinned.com": {"passthrough": 1}}
    assert list_flows(capture="blocked")["total"] == 1


# --- Recorder container options -----------------------------------------------------


def test_upstream_and_restart_needed_follow_saved_settings():
    from tools import recorder

    ps.update_settings(upstream="http://host.docker.internal:8080")
    cmd = recorder._run_command("host.docker.internal", "5000")
    assert cmd[cmd.index("--mode") + 1] == "upstream:http://host.docker.internal:8080"
    assert "RECORDER_SETTINGS=/home/mitmproxy/.mitmproxy/proxy_settings.json" in cmd

    info = {
        "State": {"Running": True, "Status": "running"},
        "Config": {"Image": "mitmproxy", "Cmd": ["mitmdump", "--listen-port", "8080"]},
        "NetworkSettings": {"Networks": {"bridge": {"IPAddress": "172.17.0.9"}}},
    }
    with patch.object(recorder, "_inspect", return_value=info):
        status = recorder.recorder_status()
    assert status["restart_needed"] is True and status["upstream"] == ""
    info["Config"]["Cmd"] += ["--mode", "upstream:http://host.docker.internal:8080"]
    with patch.object(recorder, "_inspect", return_value=info):
        assert recorder.recorder_status()["restart_needed"] is False


# --- Dashboard ------------------------------------------------------------------------


def _request(method, path, body=b"", headers=None):
    from dashboard.webapp import DashboardHandler

    handler = DashboardHandler.__new__(DashboardHandler)
    handler.path = path
    handler.headers = {
        "Host": "127.0.0.1:5001",
        "Content-Length": str(len(body)),
        **(headers or {}),
    }
    handler.rfile = io.BytesIO(body)
    handler.wfile = io.BytesIO()
    sent = {}
    handler.send_response = lambda code: sent.setdefault("status", code)
    handler.send_header = lambda k, v: sent.setdefault("headers", {}).__setitem__(k, v)
    handler.end_headers = lambda: None
    getattr(handler, f"do_{method}")()
    return sent["status"], sent.get("headers", {}), handler.wfile.getvalue().decode()


@pytest.fixture
def no_docker():
    from tools import recorder

    with (
        patch.object(recorder, "_inspect", return_value=None),
        patch.object(
            recorder, "recorder_logs", return_value="<script>alert(1)</script> GET https://a/"
        ),
    ):
        yield


def test_proxy_page_and_rule_forms(no_docker):
    from urllib.parse import urlencode

    status, _, html = _request("GET", "/proxy")
    assert status == 200 and "Recording Proxy" in html and "No rules" in html

    form = urlencode({"action": "block", "host": "*.evil.com", "note": "<i>oos</i>"}).encode()
    status, headers, _ = _request("POST", "/proxy/rules", form)
    assert status == 303 and "Added+R-1" in headers["Location"]
    status, headers, _ = _request("POST", "/proxy/rules", urlencode({"action": "x"}).encode())
    assert "error=" in headers["Location"]

    settings = urlencode(
        {"upstream": "", "default_action": "block", "max_body": "2048", "redact_names": "ssn"}
    ).encode()
    _request("POST", "/proxy/settings", settings)
    saved = ps.load_settings()
    assert (saved["default_action"], saved["max_body"], saved["redact"]) == ("block", 2048, False)

    _request("POST", "/proxy/rules/R-1/toggle")
    assert ps.load_settings()["rules"][0]["enabled"] is False

    _, _, html = _request("GET", "/proxy")
    assert "*.evil.com" in html and "&lt;i&gt;oos&lt;/i&gt;" in html and "Enable" in html

    # Cross-site posts can't change rules.
    status, _, _ = _request(
        "POST", "/proxy/rules/R-1/delete", headers={"Origin": "https://evil.example"}
    )
    assert status == 403 and ps.load_settings()["rules"]

    _request("POST", "/proxy/rules/R-1/delete")
    assert ps.load_settings()["rules"] == []


def test_proxy_logs_and_flows_partials(no_docker):
    status, _, body = _request("GET", "/proxy/logs")
    assert status == 200 and "<script>" not in body and "&lt;script&gt;" in body

    record_flows([_wire(capture="blocked", status_code=403, error="blocked by rule R-1")])
    _, _, html = _request("GET", "/proxy/flows?capture=blocked")
    assert "blocked by rule R-1" in html and "unattributed" in html
    _, _, html = _request("GET", "/proxy/flows?capture=recorded")
    assert "Nothing recorded yet" not in html and "No flows match" in html


def test_proxy_control(no_docker):
    from urllib.parse import urlencode

    from tools import recorder

    with (
        patch.object(recorder, "ensure_recorder") as ensure,
        patch.object(recorder, "stop_recorder") as stop,
    ):
        _, headers, _ = _request("POST", "/proxy/control", urlencode({"action": "start"}).encode())
        assert ensure.called and "Recorder+started" in headers["Location"]
        _request("POST", "/proxy/control", urlencode({"action": "stop"}).encode())
        assert stop.called
        ensure.reset_mock()
        _, headers, _ = _request("POST", "/proxy/control", b"action=start&action=start")
        assert ensure.called and "Recorder+started" in headers["Location"]
        ensure.side_effect = RuntimeError("docker: permission denied")
        _, headers, _ = _request("POST", "/proxy/control", urlencode({"action": "start"}).encode())
        assert "permission+denied" in headers["Location"]
    status, _, _ = _request("GET", "/proxy/ca.pem")
    assert status == 404
