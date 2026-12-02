"""The recording proxy: one shared mitmproxy container that records agent traffic.

``spawn_agent(record_traffic=True)`` calls :func:`ensure_recorder`, which starts
the container if it isn't running (stock ``mitmproxy/mitmproxy`` image plus the
mounted ``executors/recorder/recorder_addon.py`` — nothing to build) and returns
how agents reach it. The proxy port is never published to the host: agents use
the container's bridge-network address, and its CA private key stays in
``<runtime>/recorder/`` which only the recorder mounts. Agents get just the CA
certificate.

``TASKMASTER_RECORDER_UPSTREAM`` chains the recorder into another proxy (Burp),
so recording and manual interception can run together.
"""

from __future__ import annotations

import json
import os
import subprocess
import time

import config

RECORDER_NAME = "taskmaster-recorder"
RECORDER_PORT = 8080
DEFAULT_IMAGE = "mitmproxy/mitmproxy:11.0.2"
CA_CERT = "mitmproxy-ca-cert.pem"
SPOOL = "spool.jsonl"
# Where the CA lands inside agents: update-ca-certificates picks up *.crt here.
AGENT_CA_PATH = "/usr/local/share/ca-certificates/taskmaster-recorder.crt"


def recorder_dir() -> str:
    return os.environ.get("TASKMASTER_RECORDER_DIR") or os.path.join(config.RUNTIME_DIR, "recorder")


def ca_cert_path() -> str:
    return os.path.join(recorder_dir(), CA_CERT)


def _docker(*args, check=True):
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=check)


def _inspect():
    result = _docker("inspect", RECORDER_NAME, check=False)
    if result.returncode != 0:
        return None
    try:
        return json.loads(result.stdout)[0]
    except (json.JSONDecodeError, IndexError):
        return None


def _address(info) -> str:
    networks = (info.get("NetworkSettings") or {}).get("Networks") or {}
    for name in ("bridge", *networks):
        ip = (networks.get(name) or {}).get("IPAddress")
        if ip:
            return ip
    return ""


def recorder_status() -> dict:
    info = _inspect()
    running = bool(info and (info.get("State") or {}).get("Running"))
    spool = os.path.join(recorder_dir(), SPOOL)
    spooled = 0
    if os.path.exists(spool):
        with open(spool, encoding="utf-8", errors="replace") as fh:
            spooled = sum(1 for line in fh if line.strip())
    return {
        "running": running,
        "address": _address(info) if running else "",
        "port": RECORDER_PORT,
        "image": (info.get("Config") or {}).get("Image") if info else None,
        "ca_cert": ca_cert_path() if os.path.exists(ca_cert_path()) else None,
        "spooled_flows": spooled,
    }


def _run_command(taskmaster_host: str, taskmaster_port: str) -> list[str]:
    addon_dir = os.path.join(config.PROJECT_DIR, "executors", "recorder")
    image = os.environ.get("TASKMASTER_RECORDER_IMAGE") or DEFAULT_IMAGE
    cmd = [
        "run",
        "-d",
        "--name",
        RECORDER_NAME,
        # Deliberately not taskmaster.managed: cleanup_agents must not reap it.
        "--label",
        "taskmaster.recorder=true",
        "--restart",
        "unless-stopped",
        "-v",
        f"{recorder_dir()}:/home/mitmproxy/.mitmproxy",
        "-v",
        f"{addon_dir}:/addon:ro",
        "-e",
        f"TASKMASTER_HOST={taskmaster_host}",
        "-e",
        f"TASKMASTER_PORT={taskmaster_port}",
        "-e",
        f"RECORDER_SPOOL=/home/mitmproxy/.mitmproxy/{SPOOL}",
        image,
        "mitmdump",
        "--listen-port",
        str(RECORDER_PORT),
        "--set",
        "proxyauth=any",
        # Targets often have self-signed certs; the agent, not the proxy, decides
        # whether to care. Don't block clients by source address either.
        "--set",
        "ssl_insecure=true",
        "--set",
        "block_global=false",
        "-s",
        "/addon/recorder_addon.py",
    ]
    upstream = os.environ.get("TASKMASTER_RECORDER_UPSTREAM")
    if upstream:
        cmd += ["--mode", f"upstream:{upstream}"]
    return cmd


def ensure_recorder(taskmaster_host: str, taskmaster_port: str, wait_seconds: float = 20) -> dict:
    """Start the recorder if needed; return its status (raises RuntimeError on failure)."""
    status = recorder_status()
    if status["running"] and status["address"] and status["ca_cert"]:
        return status
    os.makedirs(recorder_dir(), exist_ok=True)
    if not status["running"]:
        _docker("rm", "-f", RECORDER_NAME, check=False)
        try:
            _docker(*_run_command(taskmaster_host, taskmaster_port))
        except subprocess.CalledProcessError as exc:
            raise RuntimeError(f"Failed to start the recording proxy: {exc.stderr.strip()}")
    # mitmproxy writes its CA on first start; agents need it before they connect.
    deadline = time.time() + wait_seconds
    while time.time() < deadline:
        status = recorder_status()
        if status["running"] and status["address"] and status["ca_cert"]:
            return status
        time.sleep(0.5)
    logs = _docker("logs", "--tail", "20", RECORDER_NAME, check=False).stdout
    raise RuntimeError(f"Recording proxy did not come up within {wait_seconds:.0f}s: {logs}")


def agent_proxy_url(status: dict, executor_id: str) -> str:
    """Proxy URL whose username attributes the agent's traffic to it."""
    # The password is not a secret: the proxy is only reachable on the Docker
    # bridge, and the username is all the recorder uses.
    return f"http://{executor_id}:record@{status['address']}:{status['port']}"


def agent_docker_args(status: dict, executor_id: str, no_proxy: str) -> list[str]:
    """``docker run`` arguments that route an agent through the recorder and trust its CA."""
    proxy = agent_proxy_url(status, executor_id)
    bundle = "/etc/ssl/certs/ca-certificates.crt"
    args = ["-v", f"{status['ca_cert']}:{AGENT_CA_PATH}:ro"]
    for name, value in (
        ("http_proxy", proxy),
        ("https_proxy", proxy),
        ("HTTP_PROXY", proxy),
        ("HTTPS_PROXY", proxy),
        ("BROWSER_PROXY", proxy),
        ("no_proxy", no_proxy),
        ("NO_PROXY", no_proxy),
        # Python requests/httpx use certifi, Node its own store: point both at
        # the system bundle that update-ca-certificates rebuilds at startup.
        ("REQUESTS_CA_BUNDLE", bundle),
        ("SSL_CERT_FILE", bundle),
        ("CURL_CA_BUNDLE", bundle),
        ("NODE_EXTRA_CA_CERTS", AGENT_CA_PATH),
        ("TASKMASTER_RECORDING", "1"),
    ):
        args += ["-e", f"{name}={value}"]
    return args


def wrap_command(image_cmd: list[str]) -> list[str]:
    """Run update-ca-certificates before the container's own command."""
    inner = " ".join(image_cmd) if image_cmd else ""
    return [
        "sh",
        "-c",
        (
            "update-ca-certificates >/dev/null 2>&1 || "
            "echo '[!] update-ca-certificates failed; recorder CA not trusted' >&2; "
            f"exec {inner}"
        ),
    ]


def read_spool() -> list[dict]:
    path = os.path.join(recorder_dir(), SPOOL)
    if not os.path.exists(path):
        return []
    flows = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                flow = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(flow, dict):
                flows.append(flow)
    return flows


def clear_spool() -> None:
    path = os.path.join(recorder_dir(), SPOOL)
    if os.path.exists(path):
        os.replace(path, path + f".ingested-{int(time.time())}")
