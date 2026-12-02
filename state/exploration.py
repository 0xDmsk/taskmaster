"""Per-engagement exploration graph: goals, intents, facts and hints.

The surface inventory (state/surface.py) is the *asset* side of the engagement:
what exists. This is the *exploration* side: what the assessment is trying to
prove and what it has learned. The orchestrating LLM is the planner; it writes
here and reads it back (``get_exploration_graph``, ``suggest_next_action``).

- **goal** (``G-n``): something to prove ("read another tenant's invoices").
  Recon is never a goal in itself. ``open`` → ``proven`` / ``disproven`` /
  ``abandoned``.
- **intent** (``I-n``): a direction to explore in service of a goal, with a
  1–10 priority (8–10 = operator-urgent). ``open`` → ``in_progress`` (set when an
  execution is queued with ``intent_refs``) → ``done`` / ``dead_end`` /
  ``dropped``. A dead end may be re-checked once (``rechecked``).
- **fact** (``F-n``): something learned, with provenance: ``observed`` (seen in
  an execution's output or traffic) or ``inferred`` (a CVE/version match, a
  guess from naming). Only observed facts with a reproducible trigger should
  back a report finding. ``active`` / ``retracted``.
- **hint** (``H-n``): operator input. ``open`` until the planner acknowledges
  or dismisses it.

Links are typed (``_RELS``). The ``targets`` (intent → surface item) and
``about`` (fact → surface item) links are the **anchors** between the two
graphs: they give each asset and endpoint an exploration status (intents
aimed at it, facts learned about it) that the coverage views show.
"""

from __future__ import annotations

import re
from typing import Any

from state.reporting import _clean_text, _new_id, _now
from state.storage import _connect
from state.surface import _REF_RE as _SURFACE_REF_RE
from state.surface import _store_item

KINDS = ("goal", "intent", "fact", "hint")
PREFIX = {"goal": "G", "intent": "I", "fact": "F", "hint": "H"}
STATUSES = {
    "goal": ("open", "proven", "disproven", "abandoned"),
    "intent": ("open", "in_progress", "done", "dead_end", "dropped"),
    "fact": ("active", "retracted"),
    "hint": ("open", "acknowledged", "dismissed"),
}
PROVENANCE = ("observed", "inferred")
OPEN_INTENT = ("open", "in_progress")
_NODE_REF_RE = re.compile(r"^(G|I|F|H)-\d+$", re.IGNORECASE)

# (source kind, rel) → the target types it may point at.
_RELS: dict[tuple[str, str], tuple[str, ...]] = {
    ("intent", "serves"): ("goal",),
    ("intent", "follows"): ("intent",),
    ("intent", "targets"): ("surface",),
    ("intent", "pursued_by"): ("execution",),
    ("fact", "answers"): ("intent",),
    ("fact", "about"): ("surface",),
    ("fact", "observed_in"): ("execution",),
    ("fact", "supports"): ("goal", "finding"),
    ("goal", "proven_by"): ("fact", "finding"),
    ("hint", "suggests"): ("goal", "intent", "surface"),
}
ANCHOR_RELS = ("targets", "about")


def rels_for(kind: str) -> list[str]:
    return sorted(rel for (src, rel) in _RELS if src == kind)


# --- Reading helpers -------------------------------------------------------------


def _node_by_ref(conn, engagement_id: str, ref: str) -> dict | None:
    row = conn.execute(
        "SELECT * FROM exploration_nodes WHERE engagement_id = ? AND UPPER(ref) = UPPER(?)",
        (engagement_id, ref.strip()),
    ).fetchone()
    return dict(row) if row else None


def _next_ref(conn, engagement_id: str, kind: str) -> str:
    row = conn.execute(
        "SELECT MAX(CAST(SUBSTR(ref, INSTR(ref, '-') + 1) AS INTEGER)) FROM exploration_nodes "
        "WHERE engagement_id = ? AND kind = ?",
        (engagement_id, kind),
    ).fetchone()
    return f"{PREFIX[kind]}-{(row[0] or 0) + 1}"


def _engagement_exists(conn, engagement_id: str) -> bool:
    return bool(
        conn.execute(
            "SELECT 1 FROM engagements WHERE engagement_id = ?", (engagement_id,)
        ).fetchone()
    )


# --- Validation ------------------------------------------------------------------


def _priority(value: Any, kind: str) -> int | None:
    if kind != "intent":
        return None
    if value is None or value == "":
        return 5
    try:
        priority = int(value)
    except (TypeError, ValueError):
        raise ValueError("priority must be an integer from 1 to 10") from None
    if not 1 <= priority <= 10:
        raise ValueError("priority must be an integer from 1 to 10")
    return priority


def _status(value: Any, kind: str) -> str:
    status = (value or STATUSES[kind][0]).strip().lower()
    if status not in STATUSES[kind]:
        raise ValueError(f"{kind} status must be one of: {', '.join(STATUSES[kind])}")
    return status


def _provenance(value: Any, kind: str) -> str | None:
    if kind != "fact":
        return None
    provenance = (value or "inferred").strip().lower()
    if provenance not in PROVENANCE:
        raise ValueError(f"provenance must be one of: {', '.join(PROVENANCE)}")
    return provenance


def _resolve_target(conn, engagement_id: str, kind: str, rel: str, link: dict) -> tuple[str, str]:
    """A link spec → (target_type, target_id); raises ValueError when it doesn't resolve."""
    allowed = _RELS.get((kind, rel))
    if not allowed:
        raise ValueError(
            f"a {kind} can't have a '{rel}' link (allowed: {', '.join(rels_for(kind))})"
        )
    ref = str(link.get("ref") or "").strip()
    if link.get("execution_id") or (allowed == ("execution",) and ref):
        execution_id = link.get("execution_id") or ref
        if "execution" not in allowed:
            raise ValueError(f"'{rel}' doesn't point at an execution")
        found = conn.execute(
            "SELECT 1 FROM executions WHERE execution_id = ?", (execution_id,)
        ).fetchone()
        if not found:
            raise ValueError(f"Unknown execution_id: {execution_id}")
        return "execution", execution_id
    if link.get("finding_id") or (ref.startswith("fnd_") and "finding" in allowed):
        finding_id = link.get("finding_id") or ref
        if "finding" not in allowed:
            raise ValueError(f"'{rel}' doesn't point at a finding")
        found = conn.execute(
            "SELECT 1 FROM findings WHERE finding_id = ? AND engagement_id = ?",
            (finding_id, engagement_id),
        ).fetchone()
        if not found:
            raise ValueError(f"Unknown finding for this engagement: {finding_id}")
        return "finding", finding_id
    if not ref:
        raise ValueError(f"'{rel}' link needs a ref")
    node_kinds = [k for k in allowed if k in KINDS]
    if node_kinds and _NODE_REF_RE.match(ref):
        node = _node_by_ref(conn, engagement_id, ref)
        if not node:
            raise ValueError(f"Unknown exploration ref: {ref}")
        if node["kind"] not in node_kinds:
            raise ValueError(f"'{rel}' must point at a {' or '.join(node_kinds)}, not {ref}")
        return "node", node["node_id"]
    if "surface" in allowed:
        if _SURFACE_REF_RE.match(ref):
            row = conn.execute(
                "SELECT item_id FROM surface_items WHERE engagement_id = ? AND UPPER(ref) = "
                "UPPER(?)",
                (engagement_id, ref),
            ).fetchone()
            if not row:
                raise ValueError(f"Unknown surface ref: {ref}")
            return "surface", row["item_id"]
        # An endpoint string ("GET /api/x") anchors to a new or existing endpoint.
        item = _store_item(conn, engagement_id, ref, "", "llm", "exploration")
        return "surface", item["item_id"]
    raise ValueError(f"'{rel}' must point at a {' or '.join(allowed)}; got {ref!r}")


def _add_links(conn, engagement_id: str, node: dict, links: list) -> None:
    for link in links or []:
        if not isinstance(link, dict) or not link.get("rel"):
            raise ValueError("each link needs a rel and a ref")
        rel = str(link["rel"]).strip().lower()
        target_type, target_id = _resolve_target(conn, engagement_id, node["kind"], rel, link)
        if target_type == "node" and target_id == node["node_id"]:
            raise ValueError("a node can't link to itself")
        conn.execute(
            "INSERT OR IGNORE INTO exploration_links "
            "(link_id, node_id, rel, target_type, target_id, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (_new_id("exl"), node["node_id"], rel, target_type, target_id, _now()),
        )
        if rel == "pursued_by" and node["status"] == "open":
            conn.execute(
                "UPDATE exploration_nodes SET status = 'in_progress', updated_at = ? "
                "WHERE node_id = ?",
                (_now(), node["node_id"]),
            )
            node["status"] = "in_progress"


# --- Writes ----------------------------------------------------------------------


def add_node(
    engagement_id: str,
    kind: str,
    title: str,
    *,
    detail: str = "",
    status: str | None = None,
    provenance: str | None = None,
    priority: Any = None,
    links: list | None = None,
    created_by: str = "system",
) -> dict:
    kind = (kind or "").strip().lower()
    if kind not in KINDS:
        raise ValueError(f"kind must be one of: {', '.join(KINDS)}")
    title = _clean_text(title).strip()
    if not title:
        raise ValueError("title is required")
    now = _now()
    with _connect() as conn:
        if not _engagement_exists(conn, engagement_id):
            raise ValueError(f"Unknown engagement_id: {engagement_id}")
        node = {
            "node_id": _new_id("exn"),
            "engagement_id": engagement_id,
            "ref": _next_ref(conn, engagement_id, kind),
            "kind": kind,
            "title": title,
            "detail": _clean_text(detail).strip(),
            "status": _status(status, kind),
            "provenance": _provenance(provenance, kind),
            "priority": _priority(priority, kind),
            "rechecked": 0,
            "created_by": created_by,
            "created_at": now,
            "updated_at": now,
            "updated_by": created_by,
        }
        conn.execute(
            f"INSERT INTO exploration_nodes ({', '.join(node)}) "
            f"VALUES ({', '.join('?' for _ in node)})",
            list(node.values()),
        )
        _add_links(conn, engagement_id, node, links or [])
    return node


def update_node(
    engagement_id: str,
    ref: str,
    *,
    title: str | None = None,
    detail: str | None = None,
    status: str | None = None,
    provenance: str | None = None,
    priority: Any = None,
    rechecked: bool | None = None,
    add_links: list | None = None,
    remove_links: list | None = None,
    updated_by: str = "system",
) -> dict:
    with _connect() as conn:
        node = _node_by_ref(conn, engagement_id, ref)
        if not node:
            raise ValueError(f"Unknown exploration ref: {ref}")
        kind = node["kind"]
        updates: dict[str, Any] = {}
        if title is not None:
            if not _clean_text(title).strip():
                raise ValueError("title can't be empty")
            updates["title"] = _clean_text(title).strip()
        if detail is not None:
            updates["detail"] = _clean_text(detail).strip()
        if status is not None:
            updates["status"] = _status(status, kind)
        if provenance is not None:
            if kind != "fact":
                raise ValueError("only facts have provenance")
            updates["provenance"] = _provenance(provenance, kind)
        if priority is not None:
            if kind != "intent":
                raise ValueError("only intents have a priority")
            updates["priority"] = _priority(priority, kind)
        if rechecked is not None:
            if kind != "intent":
                raise ValueError("only intents are re-checked")
            updates["rechecked"] = int(bool(rechecked))
        if updates:
            updates.update(updated_at=_now(), updated_by=updated_by)
            conn.execute(
                f"UPDATE exploration_nodes SET {', '.join(f'{k} = ?' for k in updates)} "
                "WHERE node_id = ?",
                [*updates.values(), node["node_id"]],
            )
            node.update(updates)
        for link in remove_links or []:
            if not isinstance(link, dict) or not link.get("rel"):
                raise ValueError("each link needs a rel and a ref")
            rel = str(link["rel"]).strip().lower()
            target_type, target_id = _resolve_target(conn, engagement_id, kind, rel, link)
            conn.execute(
                "DELETE FROM exploration_links WHERE node_id = ? AND rel = ? "
                "AND target_type = ? AND target_id = ?",
                (node["node_id"], rel, target_type, target_id),
            )
        _add_links(conn, engagement_id, node, add_links or [])
    return node


def link_execution_to_intents(engagement_id: str, refs: list[str], execution_id: str) -> list[str]:
    """``intent_refs`` on a queue call: pursued_by links (moves open intents to in_progress)."""
    out = []
    for ref in refs:
        node = update_node(
            engagement_id,
            ref,
            add_links=[{"rel": "pursued_by", "execution_id": execution_id}],
            updated_by="request_security_action",
        )
        out.append(node["ref"])
    return out


def validate_intent_refs(engagement_id: str, refs: list[str]) -> None:
    """Fail before queuing if any ref isn't a live intent of this engagement."""
    with _connect() as conn:
        for ref in refs:
            node = _node_by_ref(conn, engagement_id, str(ref))
            if not node or node["kind"] != "intent":
                raise ValueError(f"Unknown intent ref: {ref}")


# --- Reads -----------------------------------------------------------------------


def get_graph(engagement_id: str) -> dict:
    """Every node with its outgoing links resolved to refs/ids, plus incoming refs."""
    with _connect() as conn:
        nodes = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM exploration_nodes WHERE engagement_id = ? "
                "ORDER BY kind, CAST(SUBSTR(ref, INSTR(ref, '-') + 1) AS INTEGER)",
                (engagement_id,),
            ).fetchall()
        ]
        links = [
            dict(r)
            for r in conn.execute(
                "SELECT l.*, n.kind AS source_kind FROM exploration_links l "
                "JOIN exploration_nodes n ON n.node_id = l.node_id "
                "WHERE n.engagement_id = ? ORDER BY l.created_at",
                (engagement_id,),
            ).fetchall()
        ]
        surface = {
            r["item_id"]: dict(r)
            for r in conn.execute(
                "SELECT item_id, ref, kind, key FROM surface_items WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchall()
        }
        executions = {
            r["execution_id"]: dict(r)
            for r in conn.execute(
                "SELECT execution_id, status, security_phase FROM executions "
                "WHERE execution_id IN (SELECT target_id FROM exploration_links l "
                "JOIN exploration_nodes n ON n.node_id = l.node_id "
                "WHERE n.engagement_id = ? AND l.target_type = 'execution')",
                (engagement_id,),
            ).fetchall()
        }
    by_id = {n["node_id"]: n for n in nodes}
    for node in nodes:
        node["links"] = []
        node["incoming"] = []
    for link in links:
        src = by_id[link["node_id"]]
        entry = {"rel": link["rel"], "type": link["target_type"], "id": link["target_id"]}
        if link["target_type"] == "node" and link["target_id"] in by_id:
            target = by_id[link["target_id"]]
            entry["ref"] = target["ref"]
            target["incoming"].append({"rel": link["rel"], "ref": src["ref"]})
        elif link["target_type"] == "surface" and link["target_id"] in surface:
            entry["ref"] = surface[link["target_id"]]["ref"]
            entry["key"] = surface[link["target_id"]]["key"]
        elif link["target_type"] == "execution":
            entry["status"] = (executions.get(link["target_id"]) or {}).get("status")
        src["links"].append(entry)
    return {"nodes": nodes, "surface": surface}


def frontier(graph: dict) -> dict:
    """What the planner should look at next, derived from the graph."""
    nodes = graph["nodes"]
    intents = [n for n in nodes if n["kind"] == "intent"]
    live_intent_goals = {
        l["ref"]
        for n in intents
        if n["status"] in OPEN_INTENT
        for l in n["links"]
        if l["rel"] == "serves" and l.get("ref")
    }

    def pursued(intent):
        return [l for l in intent["links"] if l["rel"] == "pursued_by"]

    terminal = {"COMPLETED", "FAILED", "CANCELLED"}
    return {
        "open_goals": [n["ref"] for n in nodes if n["kind"] == "goal" and n["status"] == "open"],
        "stalled_goals": [
            n["ref"]
            for n in nodes
            if n["kind"] == "goal" and n["status"] == "open" and n["ref"] not in live_intent_goals
        ],
        "unpursued_intents": [
            n["ref"]
            for n in sorted(intents, key=lambda i: -(i["priority"] or 0))
            if n["status"] == "open" and not pursued(n)
        ],
        "finished_intents": [
            n["ref"]
            for n in intents
            if n["status"] == "in_progress"
            and pursued(n)
            and all(l.get("status") in terminal for l in pursued(n))
        ],
        "dead_ends_to_recheck": [
            n["ref"] for n in intents if n["status"] == "dead_end" and not n["rechecked"]
        ],
        "open_hints": [n["ref"] for n in nodes if n["kind"] == "hint" and n["status"] == "open"],
        "inferred_facts_backing_claims": [
            n["ref"]
            for n in nodes
            if n["kind"] == "fact"
            and n["status"] == "active"
            and n["provenance"] == "inferred"
            and (
                any(l["rel"] == "supports" for l in n["links"])
                or any(i["rel"] == "proven_by" for i in n["incoming"])
            )
        ],
    }
