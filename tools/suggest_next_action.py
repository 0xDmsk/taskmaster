"""suggest_next_action — the copilot's planning brain as a tool.

Given the current state (optionally scoped to an engagement), inspect executions,
report findings, and threat models and return a prioritized list of concrete,
actionable gaps: work that failed, executions that need an interpretation,
observations not yet triaged into findings, findings that aren't report-ready,
phase-coverage gaps, threat-model status, and surface-coverage gaps (endpoints
mapped but never tested). This saves the orchestrating LLM
from reconstructing engagement state by hand every session.

Read-only: it never mutates state — it only recommends the next move.
"""

import json

from state.storage import load_executions
from state.reporting import (
    finding_to_report_dict,
    get_engagement,
    list_assets,
    list_findings,
    list_threat_models,
)
from state.exploration import frontier as exploration_frontier
from state.retest import latest_verdicts
from state.exploration import get_graph as get_exploration_graph
from state.surface import list_surface
from state.traffic import list_flows
from tools.request_reporting_docx import _REQUIRED_REPORT_FIELDS

PHASES = ["reconnaissance", "enumeration", "exploitation", "post_exploitation", "reporting"]
# Non-scan phases we don't auto-suggest as "the next scan"; reporting is driven
# by the findings workflow, not by queuing more recon-style executions.
_SCAN_PHASES = ["reconnaissance", "enumeration", "exploitation", "post_exploitation"]
CLOSED_STATUSES = {"reported", "accepted_risk", "false_positive"}
TRIAGE_STATUSES = {"draft", "needs_review"}

_PRIORITY_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}


def _parse_result(raw):
    """Parse an execution result envelope that may be a JSON string or dict."""
    if not raw:
        return {}
    if isinstance(raw, dict):
        return raw
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _has_observations(result):
    """True when a completed envelope carries observations or artifacts worth triaging."""
    findings = result.get("findings")
    artifacts = result.get("artifacts")
    has_findings = bool(findings) and not (isinstance(findings, dict) and not findings)
    return has_findings or bool(artifacts)


def _suggest(suggestions, priority, category, message, **extra):
    entry = {"priority": priority, "category": category, "message": message}
    entry.update(extra)
    suggestions.append(entry)


def _suggest_asset_gaps(suggestions, surface):
    """Asset-tree gaps: hosts never port-scanned, apps never crawled, services never tested."""
    has_children = {i.get("app_id") for i in surface} | {i.get("parent_id") for i in surface}
    # A default-port app sits under its host, not under the 80/443 service, so
    # that service is already covered by the app.
    web_hosts = {i["host"] for i in surface if i["kind"] == "app"}

    def is_default_web(item):
        hostport = item["host"].rsplit("/", 1)[0]
        name, _, port = hostport.rpartition(":")
        return port in ("80", "443") and name in web_hosts

    def bare(kind):
        return [
            i
            for i in surface
            if i["kind"] == kind
            and i["item_id"] not in has_children
            and i["status"] == "discovered"
            and not (kind == "service" and is_default_web(i))
        ]

    gaps = (
        (
            "host",
            "surface_host_unscanned",
            "low",
            (
                "host(s) have no services or apps mapped under them — port-scan / probe them "
                "(network.NmapScan, web.HttpxDetect) so the asset tree fills in"
            ),
        ),
        (
            "app",
            "surface_app_unmapped",
            "medium",
            (
                "app(s) have no endpoints mapped — crawl or fuzz them (web.FfufFuzz, a "
                "playwright crawl, the JS bundle) before testing"
            ),
        ),
        (
            "service",
            "surface_service_untested",
            "medium",
            "non-web service(s) have nothing tested against them",
        ),
    )
    for kind, code, priority, text in gaps:
        items = bare(kind)
        if items:
            preview = ", ".join(f"{i['ref']} {i['host']}" for i in items[:5])
            _suggest(
                suggestions,
                priority,
                code,
                f"{len(items)} {text}: {preview}.",
                surface_refs=[i["ref"] for i in items[:20]],
            )


def _suggest_retests(suggestions, engagement_id, findings):
    """Findings that can't be retested yet, and retests that say a finding is fixed."""
    live = [f for f in findings if f.get("status") in ("confirmed", "reported")]
    no_repro = [f for f in live if not (f.get("reproduction") or {}).get("steps")]
    if no_repro:
        _suggest(
            suggestions,
            "low",
            "finding_no_reproduction",
            f"{len(no_repro)} confirmed/reported finding(s) have no structured reproduction — "
            "record it with set_finding_reproduction (steps from list_traffic flow_ids, with a "
            "match on the proof step) so it can be retested and lands in the report.",
            finding_ids=[f["finding_id"] for f in no_repro[:20]],
        )
    verdicts = latest_verdicts(engagement_id)
    fixed = [f for f in live if verdicts.get(f["finding_id"], {}).get("verdict") == "fixed"]
    if fixed:
        _suggest(
            suggestions,
            "medium",
            "finding_retest_fixed",
            f"The latest retest of {len(fixed)} finding(s) no longer reproduces: "
            + ", ".join(f["title"] for f in fixed[:5])
            + ". Confirm the fix and record it in the finding (and the report).",
            finding_ids=[f["finding_id"] for f in fixed[:20]],
        )


def _suggest_exploration(suggestions, engagement_id):
    """Planner prompts from the exploration graph (state/exploration.py)."""
    graph = get_exploration_graph(engagement_id)
    if not graph["nodes"]:
        return
    by_ref = {n["ref"]: n for n in graph["nodes"]}
    todo = exploration_frontier(graph)

    def titles(refs):
        return ", ".join(f"{r} {by_ref[r]['title']}" for r in refs[:5])

    if todo["open_hints"]:
        _suggest(
            suggestions,
            "high",
            "exploration_hints_open",
            f"{len(todo['open_hints'])} operator hint(s) waiting: {titles(todo['open_hints'])}. "
            "Act on them (new intents, re-prioritise) and mark them acknowledged or dismissed.",
            exploration_refs=todo["open_hints"],
        )
    urgent = [r for r in todo["unpursued_intents"] if (by_ref[r]["priority"] or 0) >= 8]
    if urgent:
        _suggest(
            suggestions,
            "high",
            "exploration_intent_urgent",
            f"High-priority intent(s) with no work queued: {titles(urgent)}. Queue them with "
            "intent_refs.",
            exploration_refs=urgent,
        )
    rest = [r for r in todo["unpursued_intents"] if r not in urgent]
    if rest:
        _suggest(
            suggestions,
            "medium",
            "exploration_intent_unpursued",
            f"{len(rest)} open intent(s) have no execution pursuing them: {titles(rest)}. "
            "Queue work with intent_refs, or drop the ones no longer worth it.",
            exploration_refs=rest[:20],
        )
    if todo["finished_intents"]:
        _suggest(
            suggestions,
            "medium",
            "exploration_intent_finished",
            f"All work for intent(s) {titles(todo['finished_intents'])} has finished. Record "
            "what was learned as facts (answers / observed_in) and close each intent as done "
            "or dead_end.",
            exploration_refs=todo["finished_intents"],
        )
    if todo["stalled_goals"]:
        _suggest(
            suggestions,
            "medium",
            "exploration_goal_stalled",
            f"Goal(s) with no live intent serving them: {titles(todo['stalled_goals'])}. Add "
            "intents (go deep on 2-3 routes rather than wide), or mark the goal disproven / "
            "abandoned.",
            exploration_refs=todo["stalled_goals"],
        )
    if todo["dead_ends_to_recheck"]:
        _suggest(
            suggestions,
            "low",
            "exploration_dead_end_recheck",
            f"Dead end(s) never re-checked: {titles(todo['dead_ends_to_recheck'])}. A "
            "negative is worth one re-check with a different technique; then set "
            "rechecked=true.",
            exploration_refs=todo["dead_ends_to_recheck"],
        )
    if todo["inferred_facts_backing_claims"]:
        _suggest(
            suggestions,
            "low",
            "exploration_inferred_facts",
            f"Inferred fact(s) back a goal or finding: "
            f"{titles(todo['inferred_facts_backing_claims'])}. Confirm each with a "
            "reproducible trigger and set provenance=observed, or the claim stays unproven.",
            exploration_refs=todo["inferred_facts_backing_claims"],
        )


def handle_suggest_next_action(args):
    engagement_id = args.get("engagement_id")
    if engagement_id and not get_engagement(engagement_id):
        return {
            "error": "Unknown engagement_id",
            "details": f"No engagement '{engagement_id}' exists.",
        }

    execs = load_executions()
    if engagement_id:
        execs = [e for e in execs if e.get("engagement_id") == engagement_id]

    findings = list_findings(engagement_id=engagement_id or None, include_evidence=False)

    counts = {
        "executions": len(execs),
        "queued": sum(1 for e in execs if e.get("status") == "QUEUED"),
        "running": sum(1 for e in execs if e.get("status") == "RUNNING"),
        "completed": sum(1 for e in execs if e.get("status") == "COMPLETED"),
        "failed": sum(1 for e in execs if e.get("status") == "FAILED"),
        "cancelled": sum(1 for e in execs if e.get("status") == "CANCELLED"),
        "findings": len(findings),
        "open_findings": sum(1 for f in findings if f.get("status") not in CLOSED_STATUSES),
    }

    suggestions = []

    # --- Failed work ------------------------------------------------------
    failed = [e for e in execs if e.get("status") == "FAILED"]
    if failed:
        _suggest(
            suggestions,
            "high",
            "failed_executions",
            f"{len(failed)} execution(s) FAILED — review the errors and decide whether to "
            "retry (re-queue) or accept and move on.",
            execution_ids=[e["execution_id"] for e in failed[:20]],
        )

    # --- Completed but not finalized with an interpretation ---------------
    missing_interp = [
        e
        for e in execs
        if e.get("status") == "COMPLETED" and not (e.get("interpretation") or "").strip()
    ]
    if missing_interp:
        _suggest(
            suggestions,
            "high",
            "missing_interpretation",
            f"{len(missing_interp)} completed execution(s) have no interpretation — call "
            "mark_execution_complete with an 'interpretation' so the analysis (not just raw "
            "stdout) is captured.",
            execution_ids=[e["execution_id"] for e in missing_interp[:20]],
        )

    # --- Ready work waiting for a worker ---------------------------------
    by_id = {e["execution_id"]: e for e in execs}

    def _deps_done(e):
        return all(
            by_id.get(dep, {}).get("status") == "COMPLETED" for dep in (e.get("depends_on") or [])
        )

    ready = [e for e in execs if e.get("status") == "QUEUED" and _deps_done(e)]
    blocked = [e for e in execs if e.get("status") == "QUEUED" and not _deps_done(e)]
    if ready:
        _suggest(
            suggestions,
            "high" if counts["running"] == 0 else "medium",
            "ready_queue",
            f"{len(ready)} queued execution(s) are ready to run — spawn a compatible agent "
            "(or verify a live worker), then monitor with wait_for_completion.",
            execution_ids=[e["execution_id"] for e in ready[:20]],
        )
    if blocked:
        _suggest(
            suggestions,
            "info",
            "blocked_queue",
            f"{len(blocked)} queued execution(s) are waiting on unfinished prerequisites; "
            "they'll unblock automatically as their dependencies complete.",
        )

    cancelled = [e for e in execs if e.get("status") == "CANCELLED"]
    if cancelled:
        _suggest(
            suggestions,
            "info",
            "cancelled_chain",
            f"{len(cancelled)} execution(s) were cancelled because a prerequisite failed — "
            "re-queue the chain if that work is still needed.",
        )

    # --- Observations not yet promoted to report findings -----------------
    linked_execution_ids = {
        f.get("source_execution_id") for f in findings if f.get("source_execution_id")
    }
    unpromoted = [
        e
        for e in execs
        if e.get("status") == "COMPLETED"
        and e["execution_id"] not in linked_execution_ids
        and _has_observations(_parse_result(e.get("result")))
    ]
    if unpromoted:
        _suggest(
            suggestions,
            "medium",
            "unpromoted_observations",
            f"{len(unpromoted)} completed execution(s) produced observations that aren't linked "
            "to any report finding — triage the notable ones into findings with "
            "create_reporting_finding (set source_execution_id).",
            execution_ids=[e["execution_id"] for e in unpromoted[:20]],
        )

    # --- Report findings not yet report-ready -----------------------------
    not_ready = []
    for finding in findings:
        report = finding_to_report_dict(finding)
        missing = [field for field in _REQUIRED_REPORT_FIELDS if not report.get(field)]
        if missing:
            not_ready.append({"finding_id": finding.get("finding_id"), "missing": missing})
    if not_ready:
        _suggest(
            suggestions,
            "medium",
            "findings_not_report_ready",
            f"{len(not_ready)} finding(s) are missing required fields and would return "
            "not_ready from request_reporting_docx — fill them via update_reporting_finding.",
            findings=not_ready[:20],
        )

    # --- Reproduction and retests -----------------------------------------
    if engagement_id:
        _suggest_retests(suggestions, engagement_id, findings)

    # --- Findings still in triage ----------------------------------------
    in_triage = [f for f in findings if f.get("status") in TRIAGE_STATUSES]
    if in_triage:
        _suggest(
            suggestions,
            "low",
            "findings_in_triage",
            f"{len(in_triage)} finding(s) are still in draft/needs_review — progress their "
            "status once validated.",
            finding_ids=[f.get("finding_id") for f in in_triage[:20]],
        )

    # --- Observations captured but no findings at all ---------------------
    completed_with_obs = any(
        e.get("status") == "COMPLETED" and _has_observations(_parse_result(e.get("result")))
        for e in execs
    )
    if completed_with_obs and not findings:
        _suggest(
            suggestions,
            "medium",
            "no_findings_yet",
            "Completed executions have captured observations, but no report findings exist yet — "
            "start curating findings for the deliverable.",
        )

    # --- Phase-coverage gaps ---------------------------------------------
    completed_phases_by_target = {}
    attempted_phases_by_target = {}
    for e in execs:
        target = e.get("target")
        phase = e.get("security_phase")
        if not target or phase not in PHASES:
            continue
        attempted_phases_by_target.setdefault(target, set()).add(phase)
        if e.get("status") == "COMPLETED":
            completed_phases_by_target.setdefault(target, set()).add(phase)

    phase_gaps = []
    for target, done in completed_phases_by_target.items():
        attempted = attempted_phases_by_target.get(target, set())
        # Highest scan phase completed for this target.
        highest = max((i for i, p in enumerate(_SCAN_PHASES) if p in done), default=-1)
        if highest < 0:
            continue
        next_index = highest + 1
        if next_index < len(_SCAN_PHASES):
            next_phase = _SCAN_PHASES[next_index]
            if next_phase not in attempted:
                phase_gaps.append({"target": target, "next_phase": next_phase})
    if phase_gaps:
        preview = ", ".join(f"{g['target']} → {g['next_phase']}" for g in phase_gaps[:6])
        _suggest(
            suggestions,
            "medium",
            "phase_gap",
            f"{len(phase_gaps)} target(s) completed a phase with no work queued in the next "
            f"phase: {preview}.",
            gaps=phase_gaps[:20],
        )

    # --- Threat model status (engagement-scoped only) ---------------------
    if engagement_id:
        models = list_threat_models(engagement_id=engagement_id)
        assets = list_assets(engagement_id)
        if not models and (findings or assets):
            _suggest(
                suggestions,
                "low",
                "no_threat_model",
                "No threat model exists for this engagement yet — assemble_threat_model_context "
                "then create_threat_model to synthesize one from the evidence.",
            )
        for model in models:
            if model.get("status") != "final":
                open_qs = (model.get("counts") or {}).get("open_question", 0)
                tail = f" ({open_qs} open question(s) to resolve)" if open_qs else ""
                _suggest(
                    suggestions,
                    "low",
                    "threat_model_unfinished",
                    f"Threat model '{model.get('title', model.get('threat_model_id'))}' is "
                    f"'{model.get('status')}'{tail} — run the validation pass and promote it to "
                    "final.",
                    threat_model_id=model.get("threat_model_id"),
                )

    # --- Surface coverage (engagement-scoped only) -------------------------
    if engagement_id:
        surface = list_surface(engagement_id)
        endpoints = [i for i in surface if i["kind"] == "endpoint"]
        untested = [i for i in endpoints if i["status"] == "discovered"]
        if untested:
            preview = ", ".join(f"{i['ref']} {i['key']}" for i in untested[:5])
            _suggest(
                suggestions,
                "medium",
                "surface_untested",
                f"{len(untested)} of {len(endpoints)} mapped endpoint(s) have no test against "
                f"them yet: {preview}. Queue work with surface_refs so coverage is tracked.",
                surface_refs=[i["ref"] for i in untested[:20]],
            )
        empty = [i for i in surface if i["kind"] == "functionality" and not i["endpoint_count"]]
        if empty:
            _suggest(
                suggestions,
                "low",
                "surface_functionality_unmapped",
                f"{len(empty)} functionality item(s) have no endpoints mapped under them: "
                + ", ".join(f"{i['ref']} {i['name']}" for i in empty[:5])
                + ".",
                surface_refs=[i["ref"] for i in empty[:20]],
            )
        _suggest_asset_gaps(suggestions, surface)
        unverified = [i for i in surface if i.get("unverified_tests")]
        if unverified:
            preview = ", ".join(f"{i['ref']} {i['key']}" for i in unverified[:5])
            _suggest(
                suggestions,
                "medium",
                "surface_test_unverified",
                f"{len(unverified)} endpoint(s) were claimed as tested (surface_refs) by "
                f"recorded executions that never sent a request to them: {preview}. Re-test "
                "them, or drop the claim — coverage should match the traffic.",
                surface_refs=[i["ref"] for i in unverified[:20]],
                execution_ids=sorted({e for i in unverified for e in i["unverified_tests"]})[:20],
            )
        gaps = list_flows(engagement_id=engagement_id, capture="tls_failed", limit=1)[
            "capture_gaps"
        ]
        if gaps:
            hosts = sorted(gaps)
            _suggest(
                suggestions,
                "medium",
                "traffic_capture_gaps",
                f"The recording proxy could not intercept TLS to {len(hosts)} host(s): "
                f"{', '.join(hosts[:5])}. A client there rejected the interception "
                "certificate (pinning or its own CA store), so its traffic is missing from "
                "the record — don't treat absent traffic as absent activity.",
                hosts=hosts[:20],
            )
        if surface:
            linked = {l["execution_id"] for i in surface for l in i["links"] if l["execution_id"]}
            untagged = [
                e
                for e in execs
                if e.get("security_phase") in ("enumeration", "exploitation")
                and e.get("execution_id") not in linked
            ]
            if untagged:
                _suggest(
                    suggestions,
                    "info",
                    "surface_untagged_work",
                    f"{len(untagged)} enumeration/exploitation execution(s) aren't linked to any "
                    "surface item — pass surface_refs when queuing so the coverage matrix "
                    "reflects them.",
                    execution_ids=[e["execution_id"] for e in untagged][:20],
                )

    # --- Exploration graph (engagement-scoped only) -------------------------
    if engagement_id:
        _suggest_exploration(suggestions, engagement_id)

    suggestions.sort(key=lambda s: _PRIORITY_RANK.get(s["priority"], 9))

    headline = (
        suggestions[0]["message"]
        if suggestions
        else (
            "No outstanding actions detected for this scope — the queue is clear, completed work is "
            "interpreted, and findings look report-ready."
        )
    )

    return {
        "engagement_id": engagement_id,
        "headline": headline,
        "summary": counts,
        "suggestions": suggestions,
    }
