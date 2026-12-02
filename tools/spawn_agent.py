import subprocess
import os
import socket
import uuid

import config
from targeting import normalize_taskmaster_host
from tools.recorder import agent_docker_args, ensure_recorder, wrap_command

# Commands baked into images as CMD, for when spawn_agent must wrap them.
_IMAGE_DEFAULT_CMD = {"playwright": "/usr/local/bin/playwright-entrypoint"}


def _bool_arg(value, default=False):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _allocate_host_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def _dotenv():
    """The project's .env as a dict (no interpolation)."""
    env_path = os.path.join(config.PROJECT_DIR, ".env")
    env_vars = {}
    if os.path.exists(env_path):
        with open(env_path, "r") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    if "=" in line:
                        key, value = line.split("=", 1)
                        env_vars[key.strip()] = value.strip()
    return env_vars


def taskmaster_endpoint(arguments=None, env_vars=None):
    """(host, port) containers use to reach Taskmaster: arguments, then .env, then env."""
    arguments = arguments or {}
    env_vars = _dotenv() if env_vars is None else env_vars
    host = normalize_taskmaster_host(
        arguments.get("taskmaster_host")
        or env_vars.get("TASKMASTER_HOST")
        or os.environ.get("TASKMASTER_HOST")
        or "host.docker.internal"
    )
    port = (
        arguments.get("taskmaster_port")
        or env_vars.get("TASKMASTER_PORT")
        or os.environ.get("TASKMASTER_PORT")
        or "5000"
    )
    return host, port


def handle_spawn_agent(arguments):
    env_vars = _dotenv()

    target = arguments.get("target")
    mission = arguments.get("mission")
    agent_type = arguments.get(
        "agent_type", "kali"
    )  # "kali" | "playwright" | "reporting" | "mobile"
    agent_id = arguments.get("agent_id", f"{agent_type}-agent-{uuid.uuid4().hex[:6]}")
    interactive_browser = _bool_arg(
        arguments.get("interactive_browser"), default=(agent_type == "playwright")
    )
    # Browser engine selection for the playwright agent. patchright is the
    # default because it beats most lightweight bot defenses out of the box;
    # camoufox is the escalation when patchright still gets fingerprinted.
    browser_engine = (arguments.get("browser_engine") or "patchright").lower()
    if browser_engine not in {"playwright", "patchright", "camoufox"}:
        return {
            "status": "error",
            "message": (
                f"Invalid browser_engine {browser_engine!r}; expected "
                "'playwright', 'patchright', or 'camoufox'."
            ),
        }

    taskmaster_host, taskmaster_port = taskmaster_endpoint(arguments, env_vars)
    # Proxy is opt-in per-call only. We deliberately do NOT fall back to the
    # MCP server's HTTP_PROXY or .env — Docker containers route to external
    # networks directly, so the only reason to set a proxy here is when the
    # caller explicitly wants traffic to flow through Burp (or similar).
    proxy_url = arguments.get("proxy_url") or ""
    # Recording proxy (tools/recorder.py): opt-in per spawn. It replaces
    # proxy_url — chain into Burp with the Proxy page's upstream setting instead.
    record_traffic = _bool_arg(arguments.get("record_traffic"))
    if record_traffic and proxy_url:
        return {
            "status": "error",
            "message": (
                "record_traffic and proxy_url are mutually exclusive; set an upstream "
                "proxy on the dashboard's Proxy page to chain the recorder into Burp."
            ),
        }
    if record_traffic and agent_type == "reporting":
        return {
            "status": "error",
            "message": "record_traffic does not apply to reporting agents (no target traffic).",
        }
    interactive_hold_ms = (
        arguments.get("interactive_hold_ms")
        or env_vars.get("PLAYWRIGHT_INTERACTIVE_HOLD_MS")
        or os.environ.get("PLAYWRIGHT_INTERACTIVE_HOLD_MS")
        or "120000"
    )
    if agent_type == "playwright":
        image_name = "playwright-operator"
        operator_cmd = None
    elif agent_type == "reporting":
        image_name = "report-operator"
        operator_cmd = None
    elif agent_type == "mobile":
        image_name = "mobile-operator"
        operator_cmd = "mobile-operator"
    else:
        image_name = "kali-smart-operator"
        operator_cmd = "kali-operator"

    # Paths derived from config
    loot_dir = os.path.abspath(config.LOOT_DIR)
    reports_dir = os.path.abspath(config.REPORTS_DIR)
    skills_dir = os.path.abspath(os.path.join(config.PROJECT_DIR, "skills"))
    templates_dir = os.path.abspath(os.path.join(config.PROJECT_DIR, "templates"))
    seclists_path = env_vars.get("SECLISTS_PATH") or os.environ.get("SECLISTS_PATH")

    # Session material directory to mount read-only at /session. A caller can
    # override the default (<WORK_DIR>/runtime/session) with an absolute host
    # path — needed when the server's WORK_DIR differs from where the caller
    # runs (e.g. one shared server, many engagement folders). The path is
    # resolved on the server host; it is NOT auto-created when supplied, so a
    # typo surfaces as an error instead of a silently-empty root-owned mount.
    session_arg = arguments.get("session_dir")
    if session_arg:
        session_dir = os.path.expanduser(session_arg)
        if not os.path.isabs(session_dir):
            return {
                "status": "error",
                "message": (
                    f"session_dir must be an absolute host path (got {session_arg!r}); "
                    "the server's working directory differs from the caller's."
                ),
            }
        if not os.path.isdir(session_dir):
            return {
                "status": "error",
                "message": (
                    f"session_dir does not exist or is not a directory: {session_dir}. "
                    "Create it and place the session files there before spawning."
                ),
            }
    else:
        session_dir = os.path.abspath(config.SESSION_DIR)
        os.makedirs(session_dir, exist_ok=True)

    # Ensure host-side directories exist before binding — Docker would
    # otherwise create them as root-owned, breaking later host access.
    os.makedirs(loot_dir, exist_ok=True)
    if agent_type == "reporting":
        os.makedirs(reports_dir, exist_ok=True)

    cmd = [
        "docker",
        "run",
        "-d",
        "--name",
        agent_id,
        "--label",
        "taskmaster.managed=true",
        "--label",
        f"taskmaster.agent_type={agent_type}",
        "--label",
        f"taskmaster.executor_id={agent_id}",
        "-v",
        f"{loot_dir}:/loot",  # Mount host runtime/loot to container /loot
        "-v",
        f"{skills_dir}:/work/skills",  # Mount host skills to /work/skills
        # User-supplied session material (cookie/storage_state exports, tokens)
        # mounted read-only. Keeps secrets out of the spawn payload and audit
        # log; skills read them from /session (SESSION_DIR).
        "-v",
        f"{session_dir}:/session:ro",
    ]

    # Shadow the reporting container's baked-in /app/templates with the host
    # copy so template edits land without a rebuild. Skip when the host dir
    # is missing so we don't blank out the bundled fallback.
    if agent_type == "reporting" and os.path.isdir(templates_dir):
        cmd.extend(["-v", f"{templates_dir}:/app/templates"])

    # Reporting agents also get a dedicated /reports mount so the rendered
    # docx lands in <WORK_DIR>/runtime/reports/ alongside the engagement's
    # Findings.md, not buried under loot/. Loot stays for tool artifacts
    # captured during recon.
    if agent_type == "reporting":
        cmd.extend(["-v", f"{reports_dir}:/reports"])

    if seclists_path:
        cmd.extend(["-v", f"{os.path.abspath(seclists_path)}:/usr/share/seclists"])

    novnc_url = None

    cmd.extend(
        [
            "-e",
            f"TASKMASTER_HOST={taskmaster_host}",
            "-e",
            f"TASKMASTER_PORT={taskmaster_port}",
            "-e",
            f"EXECUTOR_ID={agent_id}",
            "-e",
            "SESSION_DIR=/session",
        ]
    )

    recorder = None
    if record_traffic:
        try:
            recorder = ensure_recorder(taskmaster_host, taskmaster_port)
        except RuntimeError as exc:
            return {"status": "error", "message": str(exc)}
        cmd.extend(agent_docker_args(recorder, agent_id, f"{taskmaster_host},localhost,127.0.0.1"))
    elif proxy_url:
        cmd.extend(
            [
                "-e",
                f"http_proxy={proxy_url}",
                "-e",
                f"https_proxy={proxy_url}",
                "-e",
                f"HTTP_PROXY={proxy_url}",
                "-e",
                f"HTTPS_PROXY={proxy_url}",
                "-e",
                f"no_proxy={taskmaster_host},localhost,127.0.0.1",
                "-e",
                f"NO_PROXY={taskmaster_host},localhost,127.0.0.1",
            ]
        )

    if seclists_path:
        cmd.extend(["-e", "SECLISTS_PATH=/usr/share/seclists"])

    if agent_type == "playwright":
        cmd.extend(["-e", f"BROWSER_ENGINE={browser_engine}"])
        if interactive_browser:
            novnc_port = int(arguments.get("novnc_port") or _allocate_host_port())
            novnc_url = f"http://127.0.0.1:{novnc_port}/vnc.html"
            cmd.extend(
                [
                    "-p",
                    f"127.0.0.1:{novnc_port}:6080",
                    "-e",
                    "PLAYWRIGHT_HEADLESS=false",
                    "-e",
                    "PLAYWRIGHT_DEVTOOLS=true",
                    "-e",
                    "PLAYWRIGHT_INTERACTIVE=1",
                    "-e",
                    f"PLAYWRIGHT_INTERACTIVE_HOLD_MS={interactive_hold_ms}",
                    "-e",
                    f"PLAYWRIGHT_SESSION_URL={novnc_url}",
                ]
            )
        else:
            cmd.extend(
                [
                    "-e",
                    "PLAYWRIGHT_HEADLESS=true",
                    "-e",
                    "PLAYWRIGHT_DEVTOOLS=false",
                    "-e",
                    "PLAYWRIGHT_INTERACTIVE=0",
                ]
            )

    if target:
        cmd.extend(["-e", f"TARGET_SCOPE={target}"])

    if mission:
        cmd.extend(["-e", f"AGENT_MISSION={mission}"])

    cmd.append(image_name)
    container_cmd = [operator_cmd] if operator_cmd else []
    if recorder:
        # Trust the recorder CA before the operator starts; the playwright image
        # has no operator_cmd, so name its default entrypoint explicitly.
        container_cmd = wrap_command(container_cmd or [_IMAGE_DEFAULT_CMD[agent_type]])
    cmd.extend(container_cmd)

    try:
        # Run container command
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
        container_id = result.stdout.strip()

        return {
            "status": "success",
            "agent_id": agent_id,
            "container_id": container_id,
            "target": target,
            "interactive_browser": interactive_browser,
            "browser_engine": browser_engine if agent_type == "playwright" else None,
            "novnc_url": novnc_url,
            "recording": (
                {"proxy": f"{recorder['address']}:{recorder['port']}", "executor_id": agent_id}
                if recorder
                else None
            ),
        }
    except subprocess.CalledProcessError as e:
        return {"status": "error", "message": f"Failed to spawn agent: {e.stderr}"}
    except Exception as e:
        return {"status": "error", "message": str(e)}


if __name__ == "__main__":
    # Example usage
    import sys
    import json

    if len(sys.argv) > 1:
        args = json.loads(sys.argv[1])
        print(json.dumps(handle_spawn_agent(args)))
