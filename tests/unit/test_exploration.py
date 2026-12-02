"""Exploration graph: nodes, typed links, anchors, intent_refs, and planner suggestions."""

import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from state.exploration import add_node, frontier, get_graph, update_node
from state.reporting import create_engagement, create_finding
from state.state import create_execution, transition_execution
from state.surface import list_surface, upsert_surface_items
from tools.exploration import (
    handle_add_exploration_node,
    handle_get_exploration_graph,
    handle_update_exploration_node,
)
from tools.suggest_next_action import handle_suggest_next_action


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("STATE_DB", str(tmp_path / "executions.db"))
    import audit.audit_manager as am

    monkeypatch.setattr(am, "log_event", lambda *a, **k: None)
    monkeypatch.setattr(am, "update_report", lambda *a, **k: None)


@pytest.fixture
def eid():
    return create_engagement("ExampleCo")["engagement_id"]


def _nodes(eid):
    return {n["ref"]: n for n in get_graph(eid)["nodes"]}


def test_refs_defaults_and_validation(eid):
    goal = add_node(eid, "goal", "Read another tenant's invoices")
    intent = add_node(
        eid, "intent", "IDOR on invoice download", links=[{"rel": "serves", "ref": "G-1"}]
    )
    fact = add_node(eid, "fact", "Invoice ids are sequential")
    hint = add_node(eid, "hint", "Try the legacy /v1 API")
    assert [n["ref"] for n in (goal, intent, fact, hint)] == ["G-1", "I-1", "F-1", "H-1"]
    assert (goal["status"], intent["status"], fact["status"], hint["status"]) == (
        "open",
        "open",
        "active",
        "open",
    )
    assert intent["priority"] == 5 and goal["priority"] is None
    assert fact["provenance"] == "inferred"  # conservative default

    for kind, kwargs, message in [
        ("bogus", {}, "kind must be"),
        ("goal", {"status": "done"}, "goal status"),
        ("intent", {"priority": 11}, "priority must be"),
        ("fact", {"provenance": "rumour"}, "provenance must be"),
        ("intent", {"links": [{"rel": "about", "ref": "EP-1"}]}, "can't have a 'about'"),
        ("intent", {"links": [{"rel": "serves", "ref": "I-1"}]}, "must point at a goal"),
        ("intent", {"links": [{"rel": "serves", "ref": "G-9"}]}, "Unknown exploration ref"),
        ("intent", {"links": [{"rel": "targets", "ref": "EP-9"}]}, "Unknown surface ref"),
        ("intent", {"links": [{"rel": "pursued_by", "ref": "nope"}]}, "Unknown execution_id"),
        ("fact", {"links": [{"rel": "supports", "finding_id": "fnd_x"}]}, "Unknown finding"),
    ]:
        with pytest.raises(ValueError, match=message):
            add_node(eid, kind, "x", **kwargs)
    with pytest.raises(ValueError, match="title is required"):
        add_node(eid, "goal", "  ")
    with pytest.raises(ValueError, match="Unknown engagement_id"):
        add_node("eng_missing", "goal", "x")
    # A rejected link rolls back the node it was attached to.
    assert set(_nodes(eid)) == {"G-1", "I-1", "F-1", "H-1"}


def test_links_resolve_and_incoming(eid):
    upsert_surface_items(eid, ["GET https://app.example.com/invoices/1"])
    finding = create_finding(engagement_id=eid, title="IDOR", severity="High")
    add_node(eid, "goal", "Cross-tenant read")
    add_node(
        eid,
        "intent",
        "IDOR",
        links=[
            {"rel": "serves", "ref": "G-1"},
            {"rel": "targets", "ref": "EP-1"},
            {"rel": "targets", "ref": "POST /invoices/export"},  # endpoint string: created
        ],
    )
    add_node(
        eid,
        "fact",
        "Other tenant's invoice returned",
        provenance="observed",
        links=[
            {"rel": "answers", "ref": "I-1"},
            {"rel": "about", "ref": "EP-1"},
            {"rel": "supports", "finding_id": finding["finding_id"]},
            {"rel": "supports", "ref": "G-1"},
        ],
    )
    nodes = _nodes(eid)
    intent_links = {(l["rel"], l.get("ref")) for l in nodes["I-1"]["links"]}
    assert ("serves", "G-1") in intent_links and ("targets", "EP-1") in intent_links
    assert ("targets", "EP-2") in intent_links
    assert {"rel": "answers", "ref": "F-1"} in nodes["I-1"]["incoming"]
    assert {"rel": "serves", "ref": "I-1"} in nodes["G-1"]["incoming"]

    # Anchors show up on the surface items.
    surface = {i["ref"]: i for i in list_surface(eid)}
    assert surface["EP-1"]["exploration"] == {"intents": {"open": 1}, "facts": 1}
    assert surface["EP-2"]["exploration"] == {"intents": {"open": 1}, "facts": 0}
    assert surface["APP-1"]["exploration"] == {"intents": {}, "facts": 0}


def test_update_and_remove_links(eid):
    add_node(eid, "goal", "G")
    add_node(eid, "intent", "I", links=[{"rel": "serves", "ref": "G-1"}])
    node = update_node(
        eid,
        "i-1",
        status="dead_end",
        priority=9,
        rechecked=True,
        remove_links=[{"rel": "serves", "ref": "G-1"}],
    )
    assert (node["status"], node["priority"], node["rechecked"]) == ("dead_end", 9, 1)
    assert _nodes(eid)["I-1"]["links"] == []
    with pytest.raises(ValueError, match="only facts have provenance"):
        update_node(eid, "I-1", provenance="observed")
    with pytest.raises(ValueError, match="only intents have a priority"):
        update_node(eid, "G-1", priority=3)
    with pytest.raises(ValueError, match="Unknown exploration ref"):
        update_node(eid, "I-9", status="done")
    with pytest.raises(ValueError, match="link to itself"):
        update_node(eid, "I-1", add_links=[{"rel": "follows", "ref": "I-1"}])


def test_intent_refs_on_queue(eid):
    from tools.request_security_action import handle_request

    add_node(eid, "intent", "Probe the admin API")
    payload = {
        "agent_role": "recon",
        "phase": "reconnaissance",
        "target": "https://app.example.com",
        "action_type": "python",
        "command": "print(1)",
        "engagement_id": eid,
        "justification": "Probe the admin API surface for the exploration intent.",
        "expected_output": "Responses.",
    }
    bad = handle_request({**payload, "intent_refs": ["I-7"]})
    assert bad["error"] == "Invalid intent_refs"
    unscoped = {k: v for k, v in payload.items() if k != "engagement_id"}
    assert "requires engagement_id" in handle_request({**unscoped, "intent_refs": ["I-1"]})["error"]

    queued = handle_request({**payload, "intent_refs": ["I-1"]})
    assert queued["intent_refs"] == ["I-1"]
    intent = _nodes(eid)["I-1"]
    assert intent["status"] == "in_progress"
    assert intent["links"][0]["rel"] == "pursued_by"
    assert intent["links"][0]["id"] == queued["execution_id"]
    assert intent["links"][0]["status"] == "QUEUED"


def test_frontier(eid):
    add_node(eid, "goal", "Stalled goal")
    add_node(eid, "goal", "Served goal")
    add_node(eid, "intent", "Low", priority=2, links=[{"rel": "serves", "ref": "G-2"}])
    add_node(eid, "intent", "Urgent", priority=9)
    add_node(eid, "intent", "Negative", status="dead_end")
    add_node(eid, "intent", "Worked")
    create_execution("x1", "app.example.com", "enumeration", {}, engagement_id=eid)
    update_node(eid, "I-4", add_links=[{"rel": "pursued_by", "execution_id": "x1"}])
    add_node(eid, "hint", "Look at /v1")
    add_node(eid, "fact", "Version 2.3 (CVE-2024-1)", links=[{"rel": "supports", "ref": "G-2"}])
    add_node(eid, "fact", "Seen", provenance="observed", links=[{"rel": "supports", "ref": "G-2"}])

    todo = frontier(get_graph(eid))
    assert todo["open_goals"] == ["G-1", "G-2"]
    assert todo["stalled_goals"] == ["G-1"]
    assert todo["unpursued_intents"] == ["I-2", "I-1"]  # by priority
    assert todo["finished_intents"] == []
    assert todo["dead_ends_to_recheck"] == ["I-3"]
    assert todo["open_hints"] == ["H-1"]
    assert todo["inferred_facts_backing_claims"] == ["F-1"]

    for state in ("CLAIMED", "RUNNING", "COMPLETED"):
        transition_execution("x1", state, executor_id="w", result="{}")
    assert frontier(get_graph(eid))["finished_intents"] == ["I-4"]

    categories = {
        s["category"]: s for s in handle_suggest_next_action({"engagement_id": eid})["suggestions"]
    }
    assert categories["exploration_hints_open"]["priority"] == "high"
    assert categories["exploration_intent_urgent"]["exploration_refs"] == ["I-2"]
    assert categories["exploration_intent_unpursued"]["exploration_refs"] == ["I-1"]
    assert categories["exploration_intent_finished"]["exploration_refs"] == ["I-4"]
    assert categories["exploration_goal_stalled"]["exploration_refs"] == ["G-1"]
    assert categories["exploration_dead_end_recheck"]["exploration_refs"] == ["I-3"]
    assert categories["exploration_inferred_facts"]["exploration_refs"] == ["F-1"]


def test_tools(eid):
    added = handle_add_exploration_node(
        {"engagement_id": eid, "kind": "goal", "title": "Prove RCE"}
    )
    assert added["ref"] == "G-1"
    assert "error" in handle_add_exploration_node({"engagement_id": eid, "kind": "x", "title": "t"})
    assert handle_add_exploration_node({"kind": "goal"})["error"] == "engagement_id is required"
    handle_add_exploration_node(
        {
            "engagement_id": eid,
            "kind": "intent",
            "title": "Upload a webshell",
            "links": [{"rel": "serves", "ref": "G-1"}],
        }
    )
    updated = handle_update_exploration_node(
        {"engagement_id": eid, "ref": "G-1", "status": "abandoned"}
    )
    assert updated["node"]["status"] == "abandoned"

    graph = handle_get_exploration_graph({"engagement_id": eid})
    assert graph["counts"] == {"goal": {"abandoned": 1}, "intent": {"open": 1}}
    intent = next(n for n in graph["nodes"] if n["ref"] == "I-1")
    assert intent["links"] == [{"rel": "serves", "ref": "G-1"}]
    open_only = handle_get_exploration_graph({"engagement_id": eid, "include_closed": False})
    assert [n["ref"] for n in open_only["nodes"]] == ["I-1"]
    assert handle_get_exploration_graph({"engagement_id": "eng_x"})["error"].startswith("Unknown")
