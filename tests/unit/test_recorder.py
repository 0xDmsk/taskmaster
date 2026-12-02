"""Recording proxy lifecycle, spawn_agent wiring, and the mitmproxy addon."""

import base64
import importlib.util
import json
import os
import sys
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from tools import recorder
from tools.spawn_agent import handle_spawn_agent

ADDON = os.path.join(os.path.dirname(__file__), "../../executors/recorder/recorder_addon.py")


@pytest.fixture(autouse=True)
def recorder_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("TASKMASTER_RECORDER_DIR", str(tmp_path / "recorder"))
    monkeypatch.setenv("STATE_DB", str(tmp_path / "executions.db"))
    monkeypatch.delenv("TASKMASTER_RECORDER_UPSTREAM", raising=False)
    monkeypatch.delenv("TASKMASTER_RECORDER_IMAGE", raising=False)
    return tmp_path / "recorder"


def _inspect_json(running=True, ip="172.17.0.9"):
    return json.dumps(
        [
            {
                "State": {"Running": running},
                "Config": {"Image": recorder.DEFAULT_IMAGE},
                "NetworkSettings": {"Networks": {"bridge": {"IPAddress": ip}}},
            }
        ]
    )


class FakeDocker:
    """Records docker invocations; ``run`` makes the container 'exist' and writes the CA."""

    def __init__(self, ca_dir, running=False):
        self.calls = []
        self.running = running
        self.ca_dir = ca_dir

    def __call__(self, cmd, capture_output=True, text=True, check=True, **kwargs):
        self.calls.append(cmd)
        verb = cmd[1]
        if verb == "inspect":
            if not self.running:
                return Mock(returncode=1, stdout="", stderr="no such container")
            return Mock(returncode=0, stdout=_inspect_json(), stderr="")
        if verb == "run" and recorder.RECORDER_NAME in cmd:
            self.running = True
            os.makedirs(self.ca_dir, exist_ok=True)
            with open(os.path.join(self.ca_dir, recorder.CA_CERT), "w") as fh:
                fh.write("-----BEGIN CERTIFICATE-----\n")
            return Mock(returncode=0, stdout="recorder-id\n", stderr="")
        return Mock(returncode=0, stdout="agent-container-id\n", stderr="")


def test_ensure_recorder_starts_container_once(recorder_dir):
    docker = FakeDocker(str(recorder_dir))
    with patch("tools.recorder.subprocess.run", side_effect=docker):
        status = recorder.ensure_recorder("host.docker.internal", "5000")
        assert status["address"] == "172.17.0.9"
        assert status["ca_cert"].endswith(recorder.CA_CERT)
        run = next(c for c in docker.calls if c[1] == "run")
        assert "taskmaster.recorder=true" in run
        assert "taskmaster.managed=true" not in run  # cleanup_agents must not reap it
        assert not any(arg == "-p" for arg in run)  # never published to the host
        assert "proxyauth=any" in run and "/addon/recorder_addon.py" in run
        assert recorder.DEFAULT_IMAGE in run
        assert "--mode" not in run

        docker.calls.clear()
        recorder.ensure_recorder("host.docker.internal", "5000")
        assert not any(c[1] == "run" for c in docker.calls)


def test_upstream_chaining(recorder_dir, monkeypatch):
    monkeypatch.setenv("TASKMASTER_RECORDER_UPSTREAM", "http://host.docker.internal:8080")
    docker = FakeDocker(str(recorder_dir))
    with patch("tools.recorder.subprocess.run", side_effect=docker):
        recorder.ensure_recorder("host.docker.internal", "5000")
    run = next(c for c in docker.calls if c[1] == "run")
    assert run[run.index("--mode") + 1] == "upstream:http://host.docker.internal:8080"


def test_spawn_with_recording_routes_and_trusts(recorder_dir):
    docker = FakeDocker(str(recorder_dir))
    with (
        patch("tools.recorder.subprocess.run", side_effect=docker),
        patch("tools.spawn_agent.subprocess.run", side_effect=docker),
    ):
        result = handle_spawn_agent(
            {"agent_id": "kali-rec", "record_traffic": True, "taskmaster_host": "10.0.0.1"}
        )
    assert result["status"] == "success"
    assert result["recording"] == {"proxy": "172.17.0.9:8080", "executor_id": "kali-rec"}
    cmd = next(c for c in docker.calls if c[1] == "run" and "kali-rec" in c)
    proxy = "http://kali-rec:record@172.17.0.9:8080"
    for env in (
        f"HTTP_PROXY={proxy}",
        f"https_proxy={proxy}",
        f"BROWSER_PROXY={proxy}",
        "NO_PROXY=10.0.0.1,localhost,127.0.0.1",
        "TASKMASTER_RECORDING=1",
        "REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt",
    ):
        assert env in cmd
    assert f"{recorder.ca_cert_path()}:{recorder.AGENT_CA_PATH}:ro" in cmd
    assert cmd[-3:-1] == ["sh", "-c"]
    assert "update-ca-certificates" in cmd[-1] and cmd[-1].endswith("exec kali-operator")


def test_spawn_playwright_with_recording_wraps_image_entrypoint(recorder_dir):
    docker = FakeDocker(str(recorder_dir))
    with (
        patch("tools.recorder.subprocess.run", side_effect=docker),
        patch("tools.spawn_agent.subprocess.run", side_effect=docker),
        patch("tools.spawn_agent._allocate_host_port", return_value=6081),
    ):
        result = handle_spawn_agent(
            {"agent_type": "playwright", "agent_id": "pw-rec", "record_traffic": True}
        )
    assert result["status"] == "success"
    cmd = next(c for c in docker.calls if c[1] == "run" and "pw-rec" in c)
    assert cmd[-1].endswith("exec /usr/local/bin/playwright-entrypoint")


@pytest.mark.parametrize(
    "args,message",
    [
        ({"record_traffic": True, "proxy_url": "http://burp:8080"}, "mutually exclusive"),
        ({"record_traffic": True, "agent_type": "reporting"}, "reporting agents"),
    ],
)
def test_spawn_recording_rejections(args, message):
    with patch("tools.spawn_agent.subprocess.run") as run:
        result = handle_spawn_agent({"agent_id": "x", **args})
    assert result["status"] == "error" and message in result["message"]
    run.assert_not_called()


def test_spawn_reports_recorder_failure(recorder_dir):
    failing = Mock(side_effect=RuntimeError("Recording proxy did not come up"))
    with (
        patch("tools.spawn_agent.ensure_recorder", failing),
        patch("tools.spawn_agent.subprocess.run") as run,
    ):
        result = handle_spawn_agent({"agent_id": "x", "record_traffic": True})
    assert result == {"status": "error", "message": "Recording proxy did not come up"}
    run.assert_not_called()


def test_spawn_without_recording_is_unchanged():
    completed = Mock(returncode=0, stdout="cid\n", stderr="")
    with patch("tools.spawn_agent.subprocess.run", return_value=completed) as run:
        result = handle_spawn_agent({"agent_id": "plain"})
    assert result["recording"] is None
    cmd = run.call_args.args[0]
    assert cmd[-1] == "kali-operator"
    assert not any("TASKMASTER_RECORDING" in str(a) for a in cmd)


def test_spool_ingest(recorder_dir):
    from state.traffic import list_flows
    from tools.traffic import handle_recorder_status

    os.makedirs(recorder_dir, exist_ok=True)
    with open(os.path.join(recorder_dir, recorder.SPOOL), "w") as fh:
        fh.write(json.dumps({"executor_id": "a", "url": "https://x.example.com/", "ts": 1.0}))
        fh.write("\nnot json\n")
    with patch("tools.recorder.subprocess.run", return_value=Mock(returncode=1, stdout="")):
        assert handle_recorder_status({})["spooled_flows"] == 2
        status = handle_recorder_status({"ingest_spool": True})
    assert status["ingested_from_spool"] == 1 and status["spooled_flows"] == 0
    assert list_flows()["total"] == 1
    assert not os.path.exists(os.path.join(recorder_dir, recorder.SPOOL))


# --- The addon (loaded without mitmproxy: it only needs the stdlib at import) ---


@pytest.fixture
def addon_module():
    spec = importlib.util.spec_from_file_location("recorder_addon", ADDON)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeHeaders(dict):
    def items(self, multi=False):
        return list(super().items())

    def get(self, key, default=None):
        for k, v in super().items():
            if k.lower() == key.lower():
                return v
        return default


def _message(content, headers, **extra):
    return SimpleNamespace(
        headers=FakeHeaders(headers),
        get_content=lambda strict=False: content,
        raw_content=content,
        **extra,
    )


def test_addon_records_flow_with_attribution(addon_module):
    rec = addon_module.Recorder()
    auth = "Basic " + base64.b64encode(b"kali-agent-7:record").decode()
    client = SimpleNamespace(id="conn-1")
    request = _message(
        b'{"a": 1}',
        {"Content-Type": "application/json", "Proxy-Authorization": auth},
        method="POST",
        scheme="https",
        pretty_host="app.example.com",
        port=443,
        path="/api/x?y=1",
        pretty_url="https://app.example.com/api/x?y=1",
        http_version="HTTP/1.1",
        timestamp_start=100.0,
    )
    response = _message(
        b"\x89PNG", {"Content-Type": "image/png"}, status_code=200, timestamp_end=100.25
    )
    flow = SimpleNamespace(
        request=request,
        response=response,
        client_conn=client,
        metadata={},
        server_conn=SimpleNamespace(peername=("203.0.113.7", 443)),
        error=None,
    )
    rec.http_connect(flow)
    assert rec.users["conn-1"] == "kali-agent-7"

    record = rec._record(flow, "recorded")
    assert record["executor_id"] == "kali-agent-7"
    assert record["duration_ms"] == 250
    assert record["request_body"] == {"text": '{"a": 1}'}
    assert record["response_body"] is None and record["response_size"] == 4  # image skipped
    assert ["Proxy-Authorization", auth] not in record["request_headers"]
    assert record["server_ip"] == "203.0.113.7"

    # mitmproxy's own proxyauth metadata wins when present.
    flow.metadata["proxyauth"] = ("pw-agent-1", "record")
    assert rec._record(flow, "recorded")["executor_id"] == "pw-agent-1"


def test_addon_skips_proxy_auth_challenges(addon_module):
    rec = addon_module.Recorder()
    request = _message(
        b"",
        {},
        method="GET",
        scheme="http",
        pretty_host="a",
        port=80,
        path="/",
        pretty_url="http://a/",
        http_version="HTTP/1.1",
        timestamp_start=1.0,
    )
    challenge = SimpleNamespace(
        request=request,
        response=_message(b"", {}, status_code=407, timestamp_end=1.0),
        client_conn=SimpleNamespace(id="c"),
        metadata={},
        server_conn=None,
        error=None,
    )
    rec.response(challenge)
    assert rec.queue.empty()
    challenge.metadata["proxyauth"] = ("kali-1", "record")  # an upstream 407 is real traffic
    rec.response(challenge)
    assert rec.queue.get_nowait()["status_code"] == 407


def test_addon_records_tls_failures(addon_module):
    rec = addon_module.Recorder()
    rec.users["conn-2"] = "kali-agent-7"
    data = SimpleNamespace(
        context=SimpleNamespace(client=SimpleNamespace(id="conn-2")),
        conn=SimpleNamespace(sni="pinned.example.com", error="certificate unknown"),
    )
    rec.tls_failed_client(data)
    record = rec.queue.get_nowait()
    assert record["capture"] == "tls_failed"
    assert record["host"] == "pinned.example.com"
    assert record["executor_id"] == "kali-agent-7"


def test_addon_spools_when_taskmaster_unreachable(addon_module, tmp_path, monkeypatch):
    monkeypatch.setattr(addon_module, "SPOOL", str(tmp_path / "spool.jsonl"))
    monkeypatch.setattr(addon_module.time, "sleep", lambda s: None)
    rec = addon_module.Recorder()
    with patch.object(addon_module.urllib.request, "urlopen", side_effect=OSError("down")):
        rec._deliver([{"url": "https://a.example.com/"}])
    lines = (tmp_path / "spool.jsonl").read_text().splitlines()
    assert json.loads(lines[0])["url"] == "https://a.example.com/"


# --- Start races and docker errors (the dashboard's Start button clicked repeatedly) ---


def test_concurrent_starts_run_one_container(recorder_dir):
    import subprocess
    import threading

    docker = FakeDocker(str(recorder_dir))
    image_present = threading.Event()
    attempts = []

    def slow_docker(cmd, **kwargs):
        if cmd[1:3] == ["image", "inspect"] and not image_present.is_set():
            return Mock(returncode=1, stdout="", stderr="No such image")
        if cmd[1] == "pull":
            image_present.wait(0.3)  # a slow first pull
            image_present.set()
            return Mock(returncode=0, stdout="", stderr="")
        if cmd[1] == "run":
            attempts.append(cmd)
        if cmd[1] == "run" and docker.running:
            raise subprocess.CalledProcessError(125, cmd, stderr="name is already in use")
        return docker(cmd, **kwargs)

    results, errors = [], []

    def start():
        try:
            results.append(recorder.ensure_recorder("host.docker.internal", "5000"))
        except RuntimeError as exc:
            errors.append(exc)

    with patch("tools.recorder.subprocess.run", side_effect=slow_docker):
        threads = [threading.Thread(target=start) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
    assert errors == [] and len(results) == 4
    # Serialized: the others find it running instead of trying their own `docker run`.
    assert len(attempts) == 1


def test_name_conflict_waits_for_the_other_start(recorder_dir):
    import subprocess

    docker = FakeDocker(str(recorder_dir))

    def conflicting(cmd, **kwargs):
        if cmd[1] == "run":
            docker(cmd, **kwargs)  # another process won the race
            raise subprocess.CalledProcessError(
                125,
                cmd,
                stderr='Conflict. The container name "/taskmaster-recorder" is already in use',
            )
        return docker(cmd, **kwargs)

    with patch("tools.recorder.subprocess.run", side_effect=conflicting):
        assert recorder.ensure_recorder("host.docker.internal", "5000")["running"]


def test_docker_errors_drop_pull_progress(recorder_dir):
    import subprocess

    stderr = (
        "Unable to find image 'mitmproxy/mitmproxy:11.0.2' locally\n11.0.2: Pulling from x\n"
        "bb3f: Pulling fs layer\nbb3f: Pull complete\nDigest: sha256:92ab\n"
        "Status: Downloaded newer image\ndocker: Error response from daemon: port is busy.\n"
    )

    def failing(cmd, **kwargs):
        if cmd[1] == "run":
            raise subprocess.CalledProcessError(125, cmd, stderr=stderr)
        return FakeDocker(str(recorder_dir))(cmd, **kwargs)

    with (
        patch("tools.recorder.subprocess.run", side_effect=failing),
        pytest.raises(RuntimeError) as exc,
    ):
        recorder.ensure_recorder("host.docker.internal", "5000")
    assert str(exc.value) == (
        "Failed to start the recording proxy: docker: Error response from daemon: port is busy."
    )
