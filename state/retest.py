"""Structured reproduction for report findings, and retests that replay it.

A finding's **reproduction** is an entry point, prerequisites, and ordered steps.
Each step is a real HTTP request — taken from a recorded traffic flow
(``flow_id``) or written out — plus what it should show (``expected``, and an
optional machine-checkable ``match``) and what it proves. Steps marked
``is_proof`` (default: the last step) demonstrate the vulnerability; the rest
are prerequisites (log in, fetch a CSRF token, create the object).

A **retest** queues an ordinary Kali python execution running a generated,
stdlib-only replay script. The script replays every step in order and prints
one ``TASKMASTER_RETEST_RESULT {json}`` line. Credentials were redacted from
recorded traffic, so a header whose value contains ``[REDACTED:`` is replaced by
the same-named header in ``/session/retest_headers.json`` (session material, as
usual); if there is none, the step can't run and the retest is inconclusive.

Verdict, resolved lazily when the finding is next read (so a worker crash or a
reaper failure resolves too):

- ``reproduced`` — every prerequisite worked and every proof step matched;
- ``fixed`` — prerequisites worked, the proof requests completed, and at least
  one proof matcher no longer matches;
- ``inconclusive`` — a prerequisite failed, a request errored, a credential was
  missing, a proof step has no matcher, or the execution failed.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any

from state.reporting import _clean_text, _new_id, _now, get_finding
from state.storage import _connect, get_execution_by_id
from state.traffic import get_flow

VERDICTS = ("reproduced", "fixed", "inconclusive")
RESULT_MARKER = "TASKMASTER_RETEST_RESULT "
MAX_STEPS = 20
# Hop-by-hop / transport headers that a replay must not copy.
_DROP_HEADERS = {
    "host",
    "content-length",
    "connection",
    "proxy-connection",
    "keep-alive",
    "transfer-encoding",
    "accept-encoding",
    "te",
    "upgrade",
}
_TERMINAL = {"COMPLETED", "FAILED", "CANCELLED"}


# --- Reproduction ---------------------------------------------------------------


def _match(raw: Any) -> dict | None:
    if raw in (None, {}, ""):
        return None
    if not isinstance(raw, dict):
        raise ValueError("match must be an object")
    allowed = {"status", "contains", "not_contains", "regex"}
    unknown = set(raw) - allowed
    if unknown:
        raise ValueError(f"unknown match keys: {', '.join(sorted(unknown))}")
    match = {}
    if "status" in raw:
        statuses = raw["status"] if isinstance(raw["status"], list) else [raw["status"]]
        try:
            match["status"] = [int(s) for s in statuses]
        except (TypeError, ValueError):
            raise ValueError("match.status must be an integer or a list of integers") from None
    for key in ("contains", "not_contains", "regex"):
        if raw.get(key):
            match[key] = str(raw[key])
    if "regex" in match:
        try:
            re.compile(match["regex"])
        except re.error as exc:
            raise ValueError(f"match.regex is invalid: {exc}") from None
    return match or None


def _body_text(body: dict | None) -> str:
    if not body:
        return ""
    if body.get("text") is not None:
        return body["text"]
    return ""  # binary request bodies can't be replayed from a description


def _step(raw: dict, index: int) -> dict:
    if not isinstance(raw, dict):
        raise ValueError(f"step {index}: must be an object")
    step = {
        "step_no": index,
        "title": _clean_text(raw.get("title")).strip() or f"Step {index}",
        "flow_id": raw.get("flow_id") or None,
        "method": (raw.get("method") or "").upper(),
        "url": raw.get("url") or "",
        "request_headers": raw.get("headers") or [],
        "request_body": raw.get("body") or "",
        "expected": _clean_text(raw.get("expected")).strip(),
        "proves": _clean_text(raw.get("proves")).strip(),
        "match": _match(raw.get("match")),
        "is_proof": raw.get("is_proof"),
    }
    if step["flow_id"]:
        flow = get_flow(step["flow_id"], max_body_chars=200_000)
        if not flow:
            raise ValueError(f"step {index}: unknown flow_id {step['flow_id']}")
        step["method"] = step["method"] or flow["method"]
        step["url"] = step["url"] or flow["url"]
        step["request_headers"] = raw.get("headers") or flow["request_headers"]
        step["request_body"] = raw.get("body") or _body_text(flow.get("request_body"))
    if isinstance(step["request_headers"], dict):
        step["request_headers"] = [[k, v] for k, v in step["request_headers"].items()]
    step["request_headers"] = [
        [str(k), str(v)] for k, v in step["request_headers"] if str(k).lower() not in _DROP_HEADERS
    ]
    if not step["method"] or not re.match(r"^https?://", step["url"]):
        raise ValueError(f"step {index}: needs a flow_id, or a method and an absolute http(s) url")
    return step


def set_reproduction(
    finding_id: str,
    *,
    entry_point: str = "",
    prerequisites: str = "",
    steps: list,
    updated_by: str = "system",
) -> dict:
    """Replace a finding's reproduction (steps are validated before anything is written)."""
    finding = get_finding(finding_id)
    if not finding:
        raise ValueError(f"Unknown finding_id: {finding_id}")
    if not isinstance(steps, list) or not steps:
        raise ValueError("steps must be a non-empty list")
    if len(steps) > MAX_STEPS:
        raise ValueError(f"at most {MAX_STEPS} steps")
    built = [_step(raw, i) for i, raw in enumerate(steps, start=1)]
    if not any(s["is_proof"] for s in built):
        built[-1]["is_proof"] = True
    now = _now()
    with _connect() as conn:
        conn.execute("DELETE FROM finding_repro_steps WHERE finding_id = ?", (finding_id,))
        for step in built:
            conn.execute(
                "INSERT INTO finding_repro_steps (step_id, finding_id, step_no, title, flow_id, "
                "method, url, request_headers, request_body, expected, proves, match, is_proof, "
                "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    _new_id("rps"),
                    finding_id,
                    step["step_no"],
                    step["title"],
                    step["flow_id"],
                    step["method"],
                    step["url"],
                    json.dumps(step["request_headers"]),
                    step["request_body"],
                    step["expected"],
                    step["proves"],
                    json.dumps(step["match"]) if step["match"] else None,
                    int(bool(step["is_proof"])),
                    now,
                ),
            )
        conn.execute(
            "UPDATE findings SET repro_entry_point = ?, repro_prerequisites = ?, "
            "updated_at = ?, updated_by = ? WHERE finding_id = ?",
            (
                _clean_text(entry_point).strip(),
                _clean_text(prerequisites).strip(),
                now,
                updated_by,
                finding_id,
            ),
        )
    return get_reproduction(finding_id)


def get_reproduction(finding_id: str) -> dict | None:
    finding = get_finding(finding_id)
    return finding["reproduction"] if finding else None


# --- Retest ---------------------------------------------------------------------

# The replay script runs in the Kali python sandbox; stdlib only. __STEPS__ is
# replaced with base64 JSON so no step content is ever interpolated as code.
_SCRIPT = r"""
import base64, json, os, re, ssl, urllib.error, urllib.request

STEPS = json.loads(base64.b64decode("__STEPS__").decode("utf-8"))
SESSION_FILE = os.path.join(os.environ.get("SESSION_DIR", "/session"), "retest_headers.json")
try:
    with open(SESSION_FILE) as fh:
        SESSION = {k.lower(): str(v) for k, v in json.load(fh).items()}
except (OSError, ValueError, AttributeError):
    SESSION = {}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_ctx = ssl.create_default_context()
_ctx.check_hostname = False
_ctx.verify_mode = ssl.CERT_NONE
_opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=_ctx))


def run(step):
    out = {"step_no": step["step_no"], "is_proof": step["is_proof"], "has_matcher": bool(step["match"])}
    headers = {}
    for name, value in step["request_headers"]:
        if "[REDACTED:" in value:
            if name.lower() not in SESSION:
                out["error"] = "missing credential for header %s (add it to retest_headers.json)" % name
                return out
            value = SESSION[name.lower()]
        headers[name] = value
    body = step["request_body"] or None
    if body and "[REDACTED:" in body:
        out["error"] = "request body contains a redacted secret"
        return out
    req = urllib.request.Request(step["url"], data=body.encode() if body else None,
                                 headers=headers, method=step["method"])
    try:
        resp = _opener.open(req, timeout=20)
        status, text = resp.status, resp.read(1_000_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        status, text = exc.code, exc.read(1_000_000).decode("utf-8", "replace")
    except Exception as exc:
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
        return out
    out["status"] = status
    match = step["match"] or {}
    reasons = []
    if match.get("status") and status not in match["status"]:
        reasons.append("status %s not in %s" % (status, match["status"]))
    if match.get("contains") and match["contains"] not in text:
        reasons.append("body lacks %r" % match["contains"])
    if match.get("not_contains") and match["not_contains"] in text:
        reasons.append("body contains %r" % match["not_contains"])
    if match.get("regex") and not re.search(match["regex"], text):
        reasons.append("body doesn't match /%s/" % match["regex"])
    out["matched"] = not reasons
    if reasons:
        out["reasons"] = reasons
    return out


results = []
for step in STEPS:
    result = run(step)
    results.append(result)
    print("step %s: %s" % (step["step_no"], json.dumps(result)))
    if "error" in result or (not step["is_proof"] and not result["matched"]):
        break  # a broken prerequisite makes later steps meaningless

prereqs = [r for r in results if not r["is_proof"]]
proofs = [r for r in results if r["is_proof"]]
expected_proofs = sum(1 for s in STEPS if s["is_proof"])
if any("error" in r for r in results) or any(not r["matched"] for r in prereqs):
    verdict = "inconclusive"
elif len(proofs) < expected_proofs or any(not r["has_matcher"] for r in proofs):
    verdict = "inconclusive"
elif all(r["matched"] for r in proofs):
    verdict = "reproduced"
else:
    verdict = "fixed"
print("TASKMASTER_RETEST_RESULT " + json.dumps({"verdict": verdict, "steps": results}))
"""


def build_script(steps: list[dict]) -> str:
    payload = [
        {
            "step_no": s["step_no"],
            "method": s["method"],
            "url": s["url"],
            "request_headers": s["request_headers"],
            "request_body": s["request_body"],
            "match": s["match"],
            "is_proof": s["is_proof"],
        }
        for s in steps
    ]
    encoded = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
    return _SCRIPT.replace("__STEPS__", encoded)


def record_retest(finding_id: str, execution_id: str) -> dict:
    retest = {
        "retest_id": _new_id("rtt"),
        "finding_id": finding_id,
        "execution_id": execution_id,
        "verdict": "pending",
        "details": None,
        "created_at": _now(),
        "resolved_at": None,
    }
    with _connect() as conn:
        conn.execute(
            f"INSERT INTO finding_retests ({', '.join(retest)}) "
            f"VALUES ({', '.join('?' for _ in retest)})",
            list(retest.values()),
        )
    return retest


def parse_verdict(execution: dict) -> tuple[str, dict]:
    """(verdict, details) for a terminal retest execution."""
    if execution.get("status") != "COMPLETED":
        return "inconclusive", {"reason": f"retest execution {execution.get('status')}"}
    raw = execution.get("result") or ""
    try:
        envelope = json.loads(raw) if isinstance(raw, str) else raw
    except json.JSONDecodeError:
        envelope = {}
    findings = envelope.get("findings") if isinstance(envelope, dict) else None
    stdout = findings.get("stdout", "") if isinstance(findings, dict) else str(raw)
    for line in reversed(str(stdout).splitlines()):
        if line.startswith(RESULT_MARKER):
            try:
                result = json.loads(line[len(RESULT_MARKER) :])
            except json.JSONDecodeError:
                break
            if result.get("verdict") in VERDICTS:
                return result["verdict"], {"steps": result.get("steps", [])}
            break
    return "inconclusive", {"reason": "no retest result in the execution output"}


def list_retests(finding_id: str) -> list[dict]:
    """Retests for a finding, newest first; pending ones whose execution ended are resolved."""
    with _connect() as conn:
        rows = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM finding_retests WHERE finding_id = ? ORDER BY created_at DESC",
                (finding_id,),
            ).fetchall()
        ]
    for retest in rows:
        if retest["verdict"] == "pending":
            execution = get_execution_by_id(retest["execution_id"])
            if not execution:
                verdict, details = "inconclusive", {"reason": "retest execution is gone"}
            elif execution.get("status") in _TERMINAL:
                verdict, details = parse_verdict(execution)
            else:
                retest["execution_status"] = execution.get("status")
                continue
            retest.update(verdict=verdict, details=json.dumps(details), resolved_at=_now())
            with _connect() as conn:
                conn.execute(
                    "UPDATE finding_retests SET verdict = ?, details = ?, resolved_at = ? "
                    "WHERE retest_id = ? AND verdict = 'pending'",
                    (verdict, retest["details"], retest["resolved_at"], retest["retest_id"]),
                )
        retest["details"] = json.loads(retest["details"]) if retest["details"] else None
    return rows


def latest_verdicts(engagement_id: str) -> dict[str, dict]:
    """Newest resolved retest per finding of an engagement (read-only: pending stay pending)."""
    with _connect() as conn:
        rows = conn.execute(
            "SELECT r.finding_id, r.verdict, r.resolved_at, r.execution_id FROM finding_retests r "
            "JOIN findings f ON f.finding_id = r.finding_id "
            "WHERE f.engagement_id = ? AND r.verdict != 'pending' ORDER BY r.created_at",
            (engagement_id,),
        ).fetchall()
    return {row["finding_id"]: dict(row) for row in rows}
