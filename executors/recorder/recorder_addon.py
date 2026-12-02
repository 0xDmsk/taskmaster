"""Taskmaster recording addon for mitmproxy (``mitmdump -s recorder_addon.py``).

Every flow the proxy completes (or fails) is posted to Taskmaster's
``record_traffic`` tool in small batches from a background thread, so a slow or
unreachable server never stalls proxied traffic. Each flow carries the proxy
username, which ``spawn_agent`` sets to the agent's EXECUTOR_ID; Taskmaster uses
it to attribute the flow to the execution that agent was running.

Run with ``--set proxyauth=any`` so clients that only authenticate after a 407
challenge (Chromium) still send credentials.

Capture gaps are reported, not hidden: a client that rejects the interception
certificate (pinning, untrusted CA) produces a ``tls_failed`` record, and a flow
that dies upstream an ``error`` record. Nothing is ever silently tunnelled.

Rules and settings come from ``proxy_settings.json`` (edited on the dashboard's
Proxy page, see state/proxy_settings.py, whose matching logic this file mirrors).
The file is re-read when it changes, so rules apply without a restart: block /
ignore / passthrough / allow decisions (first match wins, else the default
action) and request header rewrites. Blocked requests and passthrough
connections are recorded too (``capture = blocked / passthrough``).

Environment: TASKMASTER_HOST, TASKMASTER_PORT, RECORDER_MAX_BODY (bytes kept per
body when the settings don't say, default 1 MiB), RECORDER_SPOOL (JSONL file for
batches Taskmaster refused or never received), RECORDER_SETTINGS (the settings
file).
"""

import base64
import binascii
import fnmatch
import json
import logging
import os
import queue
import threading
import time
import urllib.request

logger = logging.getLogger("taskmaster.recorder")

TASKMASTER_URL = "http://{}:{}/mcp".format(
    os.environ.get("TASKMASTER_HOST", "host.docker.internal"),
    os.environ.get("TASKMASTER_PORT", "5000"),
)
MAX_BODY = int(os.environ.get("RECORDER_MAX_BODY", 1_048_576))
SPOOL = os.environ.get("RECORDER_SPOOL", "/home/mitmproxy/.mitmproxy/spool.jsonl")
SETTINGS = os.environ.get("RECORDER_SETTINGS", "/home/mitmproxy/.mitmproxy/proxy_settings.json")
SETTINGS_CHECK_SECONDS = 1.0
DECISIONS = ("allow", "block", "ignore", "passthrough")
BATCH_SIZE = 50
FLUSH_SECONDS = 1.0
SKIP_BODY_TYPES = ("image/", "font/", "video/", "audio/")


class Settings:
    """proxy_settings.json, re-read when its mtime changes (checked at most once a second)."""

    def __init__(self, path=SETTINGS):
        self.path = path
        self.data = {}
        self.mtime = None
        self.checked = 0.0

    def get(self):
        now = time.monotonic()
        if now - self.checked < SETTINGS_CHECK_SECONDS:
            return self.data
        self.checked = now
        try:
            mtime = os.stat(self.path).st_mtime_ns
        except OSError:
            self.data, self.mtime = {}, None
            return self.data
        if mtime != self.mtime:
            try:
                with open(self.path, encoding="utf-8") as fh:
                    data = json.load(fh)
                self.data = data if isinstance(data, dict) else {}
                logger.info("proxy settings loaded: %d rules", len(self.data.get("rules") or []))
            except (OSError, ValueError) as exc:  # keep the last good settings
                logger.warning("could not read %s: %s", self.path, exc)
            self.mtime = mtime
        return self.data


def rule_matches(rule, host, path=None, method=None):
    """Mirror of state/proxy_settings.rule_matches."""
    if not rule.get("enabled", True):
        return False
    if not fnmatch.fnmatchcase((host or "").lower(), rule.get("host") or ""):
        return False
    if path is None:
        return not rule.get("path") and not rule.get("method")
    if rule.get("method") and rule["method"] != (method or "").upper():
        return False
    pattern = rule.get("path")
    return not pattern or fnmatch.fnmatchcase(path.split("?", 1)[0], pattern)


def decide(settings, host, path=None, method=None):
    """Mirror of state/proxy_settings.decide: (decision, rule id or None)."""
    for rule in settings.get("rules") or []:
        action = rule.get("action")
        if action not in DECISIONS:
            continue
        if path is None and action == "allow" and (rule.get("path") or rule.get("method")):
            if rule_matches({**rule, "path": "", "method": ""}, host, None):
                return "allow", rule.get("id")
            continue
        if rule_matches(rule, host, path, method):
            if path is not None and action == "passthrough":
                continue
            return action, rule.get("id")
    return settings.get("default_action") or "allow", None


def rewrite_headers(settings, request):
    """Apply every matching set_header / remove_header rule; returns the rule ids used."""
    used = []
    for rule in settings.get("rules") or []:
        if rule.get("action") not in ("set_header", "remove_header"):
            continue
        if not rule_matches(rule, request.pretty_host, request.path, request.method):
            continue
        if rule["action"] == "set_header":
            request.headers[rule["header"]] = rule.get("value") or ""
        elif rule["header"] in request.headers:
            del request.headers[rule["header"]]
        used.append(rule.get("id"))
    return used


def _blocked_response(rule_id):
    from mitmproxy import http  # only inside mitmproxy; the module imports without it

    reason = f"rule {rule_id}" if rule_id else "the default action (scope allowlist)"
    return http.Response.make(
        403,
        f"Blocked by the Taskmaster recording proxy: {reason}.\n".encode(),
        {"Content-Type": "text/plain", "X-Taskmaster-Proxy": "blocked"},
    )


def _body(message, content_type, max_body=MAX_BODY):
    """(wire body, original size, truncated) for a request or response."""
    if message is None:
        return None, 0, False
    try:
        content = message.get_content(strict=False)
    except Exception:  # an undecodable encoding: keep the raw bytes
        content = message.raw_content
    if not content:
        return None, 0, False
    size = len(content)
    if content_type.lower().startswith(SKIP_BODY_TYPES):
        return None, size, False
    data = content[:max_body]
    try:
        body = {"text": data.decode("utf-8")}
    except UnicodeDecodeError:
        body = {"b64": base64.b64encode(data).decode("ascii")}
    return body, size, size > max_body


def _proxy_user_from_header(value):
    """``Basic base64(user:pass)`` → user, or ""."""
    scheme, _, encoded = (value or "").partition(" ")
    if scheme.lower() != "basic" or not encoded:
        return ""
    try:
        decoded = base64.b64decode(encoded.strip()).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return ""
    return decoded.partition(":")[0]


class Recorder:
    def __init__(self):
        self.queue = queue.Queue(maxsize=20000)
        self.users = {}  # client connection id → proxy username
        self.dropped = 0
        self.settings = Settings()
        threading.Thread(target=self._flush_loop, name="recorder-flush", daemon=True).start()

    # --- attribution -----------------------------------------------------------

    def _remember(self, flow):
        auth = flow.metadata.get("proxyauth")
        user = auth[0] if auth else ""
        if not user:
            user = _proxy_user_from_header(flow.request.headers.get("Proxy-Authorization"))
        if user:
            self.users[flow.client_conn.id] = user
        return user

    def _user(self, flow):
        auth = flow.metadata.get("proxyauth")
        if auth and auth[0]:
            return auth[0]
        return self.users.get(flow.client_conn.id) or self._remember(flow)

    # --- mitmproxy hooks -------------------------------------------------------

    def http_connect(self, flow):
        self._remember(flow)
        if flow.response is not None:  # e.g. the proxy's own 407
            return
        decision, rule_id = decide(self.settings.get(), flow.request.host)
        if decision == "block":
            self._block(flow, rule_id)

    def requestheaders(self, flow):
        self._remember(flow)

    def request(self, flow):
        if flow.request.method == "CONNECT" or flow.response is not None:
            return
        settings = self.settings.get()
        decision, rule_id = decide(
            settings, flow.request.pretty_host, flow.request.path, flow.request.method
        )
        if decision == "block":
            self._block(flow, rule_id)
            return
        if decision == "ignore":
            flow.metadata["taskmaster_skip"] = True
        rewrite_headers(settings, flow.request)

    def tls_clienthello(self, data):
        context = data.context
        host = data.client_hello.sni or (context.server.address or ("",))[0]
        decision, rule_id = decide(self.settings.get(), host)
        if decision != "passthrough":
            return
        data.ignore_connection = True
        self._put(
            {
                "capture": "passthrough",
                "ts": time.time(),
                "executor_id": self.users.get(context.client.id, ""),
                "host": host,
                "scheme": "https",
                "error": f"TLS not intercepted (passthrough rule {rule_id})",
            }
        )

    def response(self, flow):
        if flow.metadata.get("taskmaster_skip"):
            return
        if flow.response.status_code == 407 and not self._user(flow):
            return  # the proxy's own auth challenge, answered on the client's retry
        self._put(self._record(flow, "recorded"))

    def error(self, flow):
        if flow.metadata.get("taskmaster_skip"):
            return
        self._put(self._record(flow, "error"))

    def _block(self, flow, rule_id):
        flow.response = _blocked_response(rule_id)
        flow.metadata["taskmaster_skip"] = True  # recorded here, not again in response()
        record = self._record(flow, "blocked")
        record["error"] = f"blocked by {'rule ' + rule_id if rule_id else 'default action'}"
        self._put(record)

    def tls_failed_client(self, data):
        client = data.context.client
        if decide(self.settings.get(), data.conn.sni or "")[0] in ("ignore", "block"):
            return
        self._put(
            {
                "capture": "tls_failed",
                "ts": time.time(),
                "executor_id": self.users.get(client.id, ""),
                "host": data.conn.sni or "",
                "scheme": "https",
                "error": str(data.conn.error or "client rejected the interception certificate"),
            }
        )

    def client_disconnected(self, client):
        self.users.pop(client.id, None)

    # --- records ---------------------------------------------------------------

    def _record(self, flow, capture):
        request, response = flow.request, flow.response
        req_type = request.headers.get("content-type", "")
        resp_type = response.headers.get("content-type", "") if response else ""
        try:
            max_body = int(self.settings.get().get("max_body", MAX_BODY))
        except (TypeError, ValueError):
            max_body = MAX_BODY
        req_body, req_size, req_trunc = _body(request, req_type, max_body)
        resp_body, resp_size, resp_trunc = _body(response, resp_type, max_body)
        end = (response.timestamp_end if response else None) or time.time()
        server = flow.server_conn.peername if flow.server_conn else None
        return {
            "capture": capture,
            "ts": request.timestamp_start,
            "duration_ms": int((end - request.timestamp_start) * 1000),
            "executor_id": self._user(flow),
            "method": request.method,
            "scheme": request.scheme,
            "host": request.pretty_host,
            "port": request.port,
            "path": request.path,
            "url": request.pretty_url,
            "http_version": request.http_version,
            "server_ip": server[0] if server else None,
            "status_code": response.status_code if response else None,
            "request_headers": [
                [k, v]
                for k, v in request.headers.items(multi=True)
                if k.lower() != "proxy-authorization"
            ],
            "response_headers": list(response.headers.items(multi=True)) if response else [],
            "request_body": req_body,
            "response_body": resp_body,
            "request_size": req_size,
            "response_size": resp_size,
            "request_truncated": req_trunc,
            "response_truncated": resp_trunc,
            "error": flow.error.msg if flow.error else None,
        }

    def _put(self, record):
        try:
            self.queue.put_nowait(record)
        except queue.Full:
            self.dropped += 1
            if self.dropped % 100 == 1:
                logger.warning("recorder queue full; %d flows dropped so far", self.dropped)

    # --- delivery --------------------------------------------------------------

    def _flush_loop(self):
        while True:
            batch = [self.queue.get()]
            deadline = time.time() + FLUSH_SECONDS
            while len(batch) < BATCH_SIZE:
                remaining = deadline - time.time()
                if remaining <= 0:
                    break
                try:
                    batch.append(self.queue.get(timeout=remaining))
                except queue.Empty:
                    break
            self._deliver(batch)

    def _deliver(self, batch):
        payload = json.dumps(
            {"type": "tool_call", "tool": "record_traffic", "arguments": {"flows": batch}}
        ).encode()
        for attempt in range(3):
            try:
                req = urllib.request.Request(
                    TASKMASTER_URL, data=payload, headers={"Content-Type": "application/json"}
                )
                with urllib.request.urlopen(req, timeout=30) as resp:
                    result = json.loads(resp.read().decode()).get("result") or {}
                if "error" not in result:
                    return
                logger.warning("record_traffic rejected a batch: %s", result["error"])
                break
            except Exception as exc:  # network trouble: back off and retry
                logger.warning("record_traffic delivery failed (%s), attempt %d", exc, attempt + 1)
                time.sleep(2**attempt)
        self._spool(batch)

    def _spool(self, batch):
        try:
            with open(SPOOL, "a", encoding="utf-8") as fh:
                for record in batch:
                    fh.write(json.dumps(record) + "\n")
            logger.warning("spooled %d undelivered flows to %s", len(batch), SPOOL)
        except OSError as exc:
            logger.error("could not spool %d flows: %s", len(batch), exc)


addons = [Recorder()]
