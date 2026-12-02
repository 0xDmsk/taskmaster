"""MCP handlers: set_finding_reproduction, retest_finding (see state/retest.py)."""

from urllib.parse import urlsplit

from state.reporting import get_finding
from state.retest import build_script, record_retest, set_reproduction
from state.state import get_target_state

_ROLE_FOR_PHASE = {
    "reconnaissance": "recon",
    "enumeration": "enumeration",
    "exploitation": "exploitation",
    "post_exploitation": "post_exploitation",
    "reporting": "reporting",
}


def handle_set_finding_reproduction(args):
    finding_id = args.get("finding_id")
    if not finding_id:
        return {"error": "finding_id is required"}
    try:
        repro = set_reproduction(
            finding_id,
            entry_point=args.get("entry_point", ""),
            prerequisites=args.get("prerequisites", ""),
            steps=args.get("steps"),
            updated_by=args.get("updated_by", "llm"),
        )
    except ValueError as exc:
        return {"error": str(exc)}
    return {"status": "ok", "finding_id": finding_id, "reproduction": repro}


def handle_retest_finding(args):
    """Queue a replay of the finding's reproduction; spawn a Kali agent to run it."""
    from tools.request_security_action import handle_request

    finding_id = args.get("finding_id")
    if not finding_id:
        return {"error": "finding_id is required"}
    finding = get_finding(finding_id)
    if not finding:
        return {"error": f"Unknown finding_id: {finding_id}"}
    steps = finding["reproduction"]["steps"]
    if not steps:
        return {
            "error": "Finding has no reproduction steps",
            "details": "Record them with set_finding_reproduction (ideally from traffic flows).",
        }
    if not any(s["match"] for s in steps if s["is_proof"]):
        return {
            "error": "No proof step has a matcher",
            "details": "A retest needs a match (status / contains / regex) on a proof step "
            "to tell reproduced from fixed.",
        }

    # One RUNNING execution per target, and the phase must be legal for it: reuse
    # the target's current phase (self-transitions are always allowed).
    target = args.get("target") or urlsplit(steps[0]["url"]).hostname
    phase = get_target_state(target)["last_phase"] or "reconnaissance"
    payload = {
        "agent_role": _ROLE_FOR_PHASE.get(phase, "exploitation"),
        "phase": phase,
        "target": target,
        "action_type": "python",
        "command": build_script(steps),
        "justification": (
            f"Retest of report finding {finding_id} ({finding['title'][:80]}): replay its "
            "recorded reproduction steps and check each proof matcher."
        ),
        "expected_output": "A TASKMASTER_RETEST_RESULT line with reproduced / fixed / inconclusive.",
    }
    if finding.get("engagement_id"):
        payload["engagement_id"] = finding["engagement_id"]
    queued = handle_request(payload)
    if "error" in queued:
        return queued
    retest = record_retest(finding_id, queued["execution_id"])
    return {
        "status": "QUEUED",
        "retest_id": retest["retest_id"],
        "execution_id": queued["execution_id"],
        "target": target,
        "message": (
            "Retest queued. Spawn a kali agent (record_traffic recommended, and session_dir "
            "with retest_headers.json if steps carry redacted credentials), wait_for_completion, "
            "then read the verdict with get_reporting_finding (retests)."
        ),
    }
