"""MCP handlers for the exploration graph (state/exploration.py)."""

from state.exploration import KINDS, add_node, frontier, get_graph, update_node
from state.reporting import get_engagement


def _compact_node(node):
    out = {
        "ref": node["ref"],
        "kind": node["kind"],
        "title": node["title"],
        "status": node["status"],
    }
    for key in ("detail", "provenance", "priority"):
        if node.get(key):
            out[key] = node[key]
    if node["kind"] == "intent" and node.get("rechecked"):
        out["rechecked"] = True
    links = []
    for link in node.get("links", []):
        entry = {"rel": link["rel"]}
        if link.get("ref"):
            entry["ref"] = link["ref"]
        else:
            entry[f"{link['type']}_id"] = link["id"]
        if link.get("status"):
            entry["status"] = link["status"]
        links.append(entry)
    if links:
        out["links"] = links
    if node.get("incoming"):
        out["incoming"] = node["incoming"]
    return out


def handle_add_exploration_node(args):
    engagement_id = args.get("engagement_id")
    if not engagement_id:
        return {"error": "engagement_id is required"}
    try:
        node = add_node(
            engagement_id,
            args.get("kind", ""),
            args.get("title", ""),
            detail=args.get("detail", ""),
            status=args.get("status"),
            provenance=args.get("provenance"),
            priority=args.get("priority"),
            links=args.get("links") or [],
            created_by=args.get("created_by", "llm"),
        )
    except ValueError as exc:
        return {"error": str(exc)}
    return {"status": "ok", "ref": node["ref"], "node_id": node["node_id"], "node": node}


def handle_update_exploration_node(args):
    engagement_id, ref = args.get("engagement_id"), args.get("ref")
    if not engagement_id or not ref:
        return {"error": "engagement_id and ref are required"}
    try:
        node = update_node(
            engagement_id,
            ref,
            title=args.get("title"),
            detail=args.get("detail"),
            status=args.get("status"),
            provenance=args.get("provenance"),
            priority=args.get("priority"),
            rechecked=args.get("rechecked"),
            add_links=args.get("add_links") or [],
            remove_links=args.get("remove_links") or [],
            updated_by=args.get("updated_by", "llm"),
        )
    except ValueError as exc:
        return {"error": str(exc)}
    return {"status": "ok", "ref": node["ref"], "node": node}


def handle_get_exploration_graph(args):
    engagement_id = args.get("engagement_id")
    if not engagement_id:
        return {"error": "engagement_id is required"}
    if not get_engagement(engagement_id):
        return {"error": f"Unknown engagement_id: {engagement_id}"}
    graph = get_graph(engagement_id)
    kind = args.get("kind")
    if kind and kind not in KINDS:
        return {"error": f"kind must be one of: {', '.join(KINDS)}"}
    include_closed = args.get("include_closed", True) is not False
    closed = {"proven", "disproven", "abandoned", "done", "dropped", "retracted", "dismissed"}
    nodes = [
        _compact_node(n)
        for n in graph["nodes"]
        if (not kind or n["kind"] == kind) and (include_closed or n["status"] not in closed)
    ]
    counts = {}
    for node in graph["nodes"]:
        bucket = counts.setdefault(node["kind"], {})
        bucket[node["status"]] = bucket.get(node["status"], 0) + 1
    return {
        "engagement_id": engagement_id,
        "counts": counts,
        "frontier": frontier(graph),
        "nodes": nodes,
    }
