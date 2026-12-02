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

Environment: TASKMASTER_HOST, TASKMASTER_PORT, RECORDER_MAX_BODY (bytes kept per
body, default 1 MiB), RECORDER_SPOOL (JSONL file for batches Taskmaster refused
or never received).
"""

import base64
import binascii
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
BATCH_SIZE = 50
FLUSH_SECONDS = 1.0
SKIP_BODY_TYPES = ("image/", "font/", "video/", "audio/")


def _body(message, content_type):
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
    data = content[:MAX_BODY]
    try:
        body = {"text": data.decode("utf-8")}
    except UnicodeDecodeError:
        body = {"b64": base64.b64encode(data).decode("ascii")}
    return body, size, size > MAX_BODY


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

    def requestheaders(self, flow):
        self._remember(flow)

    def response(self, flow):
        if flow.response.status_code == 407 and not self._user(flow):
            return  # the proxy's own auth challenge, answered on the client's retry
        self._put(self._record(flow, "recorded"))

    def error(self, flow):
        self._put(self._record(flow, "error"))

    def tls_failed_client(self, data):
        client = data.context.client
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
        req_body, req_size, req_trunc = _body(request, req_type)
        resp_body, resp_size, resp_trunc = _body(response, resp_type)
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
