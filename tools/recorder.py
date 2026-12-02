"""The recording proxy: one shared mitmproxy container that records agent traffic.

``spawn_agent(record_traffic=True)`` calls :func:`ensure_recorder`, which starts
the container if it isn't running (stock ``mitmproxy/mitmproxy`` image plus the
mounted ``executors/recorder/recorder_addon.py`` — nothing to build) and returns
how agents reach it. The proxy port is never published to the host: agents use
the container's bridge-network address, and its CA private key stays in
``<runtime>/recorder/`` which only the recorder mounts. Agents get just the CA
certificate.

The upstream proxy (Burp), rules and redaction are set on the dashboard's Proxy
page (state/proxy_settings.py); ``TASKMASTER_RECORDER_UPSTREAM`` is the default
upstream until one is saved there. Rules are re-read live by the addon; only an
upstream change needs :func:`restart_recorder`.
"""

from __future__ import annotations

import json
import os
import subprocess
import threading
import time

import config
from state.proxy_settings import FILENAME, load_settings

RECORDER_NAME = "taskmaster-recorder"
RECORDER_PORT = 8080
DEFAULT_IMAGE = "mitmproxy/mitmproxy:11.0.2"
CA_CERT = "mitmproxy-ca-cert.pem"
SPOOL = "spool.jsonl"
PULL_TIMEOUT = 600
# One start/stop at a time per process: the dashboard's Start button and
# spawn_agent(record_traffic) can race (a slow first start is an image pull),
# and a second `docker run` would collide with the first on the container name.
_LIFECYCLE_LOCK = threading.Lock()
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
    from state.proxy_settings import load_settings

    settings = load_settings()
    running_upstream = _running_upstream(info) if info else None
    return {
        "running": running,
        "state": (
            ("running" if running else ((info.get("State") or {}).get("Status") or "created"))
            if info
            else "absent"
        ),
        "started_at": (info.get("State") or {}).get("StartedAt") if running else None,
        "address": _address(info) if running else "",
        "port": RECORDER_PORT,
        "image": (info.get("Config") or {}).get("Image") if info else None,
        "ca_cert": ca_cert_path() if os.path.exists(ca_cert_path()) else None,
        "spooled_flows": spooled,
        "upstream": running_upstream if running else None,
        # The running container was started with a different upstream than saved.
        "restart_needed": bool(running and running_upstream != (settings["upstream"] or "")),
        "rules": sum(1 for r in settings["rules"] if r.get("enabled", True)),
        "default_action": settings["default_action"],
    }


def _running_upstream(info) -> str:
    args = (info.get("Config") or {}).get("Cmd") or []
    for i, arg in enumerate(args[:-1]):
        if arg == "--mode" and args[i + 1].startswith("upstream:"):
            return args[i + 1][len("upstream:") :]
    return ""


def _run_command(taskmaster_host: str, taskmaster_port: str) -> list[str]:
    addon_dir = os.path.join(config.PROJECT_DIR, "executors", "recorder")
    image = _image()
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
        "-e",
        f"RECORDER_SETTINGS=/home/mitmproxy/.mitmproxy/{FILENAME}",
        # Without a TTY Python block-buffers stdout, so `docker logs` would lag.
        "-e",
        "PYTHONUNBUFFERED=1",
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
    upstream = load_settings()["upstream"]
    if upstream:
        cmd += ["--mode", f"upstream:{upstream}"]
    return cmd


def _docker_error(stderr: str) -> str:
    """The meaningful part of docker's stderr (drops image-pull progress lines)."""
    noise = (
        "Pulling",
        "Already exists",
        "Pull complete",
        "Download complete",
        "Waiting",
        "Verifying",
        "Extracting",
        "Digest:",
        "Status:",
        "Unable to find image",
    )
    lines = [
        line.strip()
        for line in (stderr or "").splitlines()
        if line.strip() and not any(marker in line for marker in noise)
    ]
    return " ".join(lines[-3:]) or (stderr or "").strip()[-500:]


def _image() -> str:
    return os.environ.get("TASKMASTER_RECORDER_IMAGE") or DEFAULT_IMAGE


def _ensure_image() -> None:
    """Pull the image up front so the container start isn't racing a download."""
    image = _image()
    if _docker("image", "inspect", image, check=False).returncode == 0:
        return
    try:
        subprocess.run(
            ["docker", "pull", image],
            capture_output=True,
            text=True,
            check=True,
            timeout=PULL_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"Pulling {image} took over {PULL_TIMEOUT}s; try `docker pull {image}`")
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"Could not pull {image}: {_docker_error(exc.stderr)}")


def ensure_recorder(taskmaster_host: str, taskmaster_port: str, wait_seconds: float = 20) -> dict:
    """Start the recorder if needed; return its status (raises RuntimeError on failure)."""
    with _LIFECYCLE_LOCK:
        return _ensure_locked(taskmaster_host, taskmaster_port, wait_seconds)


def _ensure_locked(taskmaster_host: str, taskmaster_port: str, wait_seconds: float) -> dict:
    status = recorder_status()
    if status["running"] and status["address"] and status["ca_cert"]:
        return status
    os.makedirs(recorder_dir(), exist_ok=True)
    # Only clear a container that is dead in the water; one that is starting or
    # restarting (perhaps launched by another Taskmaster process) is waited for.
    if status["state"] in ("exited", "dead", "created"):
        _docker("rm", "-f", RECORDER_NAME, check=False)
    if status["state"] in ("absent", "exited", "dead", "created"):
        _ensure_image()
        try:
            _docker(*_run_command(taskmaster_host, taskmaster_port))
        except subprocess.CalledProcessError as exc:
            if "is already in use" not in (exc.stderr or ""):
                raise RuntimeError(
                    f"Failed to start the recording proxy: {_docker_error(exc.stderr)}"
                )
            # Someone else just created it: fall through and wait for it.
    # mitmproxy writes its CA on first start; agents need it before they connect.
    deadline = time.time() + wait_seconds
    while time.time() < deadline:
        status = recorder_status()
        if status["running"] and status["address"] and status["ca_cert"]:
            return status
        time.sleep(0.5)
    raise RuntimeError(
        f"Recording proxy did not come up within {wait_seconds:.0f}s: {recorder_logs(20)}"
    )


def stop_recorder() -> bool:
    """Remove the recorder container; agents routed through it lose their proxy."""
    with _LIFECYCLE_LOCK:
        return _docker("rm", "-f", RECORDER_NAME, check=False).returncode == 0


def restart_recorder(taskmaster_host: str, taskmaster_port: str) -> dict:
    """Recreate the container (applies a new upstream); the CA in recorder_dir is kept."""
    with _LIFECYCLE_LOCK:
        _docker("rm", "-f", RECORDER_NAME, check=False)
        return _ensure_locked(taskmaster_host, taskmaster_port, 20)


def recorder_logs(tail: int = 200) -> str:
    """The container's recent output (mitmdump prints one line per flow, plus addon warnings)."""
    tail = max(1, min(int(tail), 5000))
    try:
        result = subprocess.run(
            ["docker", "logs", "--timestamps", "--tail", str(tail), RECORDER_NAME],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"(could not read recorder logs: {exc})"
    if result.returncode != 0:
        return result.stderr.strip() or "(recorder is not running)"
    # docker logs replays the container's stdout and stderr on its own two streams.
    lines = (result.stdout + result.stderr).splitlines()
    return "\n".join(sorted(lines)[-tail:])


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
