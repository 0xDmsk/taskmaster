"""MCP handlers for recorded traffic: record_traffic, list_traffic, get_traffic_flow,
recorder_status. See state/traffic.py and tools/recorder.py."""

from state.reporting import get_engagement
from state.surface import _REF_RE, resolve_surface_refs
from state.traffic import CAPTURES, MAX_BATCH, get_flow, list_flows, record_flows
from tools import recorder


def handle_record_traffic(args):
    flows = args.get("flows")
    if not isinstance(flows, list):
        return {"error": "flows must be a list"}
    try:
        stored = record_flows(flows)
    except ValueError as exc:
        return {"error": str(exc)}
    return {
        "recorded": len(stored),
        "attributed": sum(1 for f in stored if f["execution_id"]),
    }


def handle_list_traffic(args):
    engagement_id = args.get("engagement_id")
    if engagement_id and not get_engagement(engagement_id):
        return {"error": f"Unknown engagement_id: {engagement_id}"}
    capture = args.get("capture")
    if capture and capture not in CAPTURES:
        return {"error": f"capture must be one of: {', '.join(sorted(CAPTURES))}"}
    surface_item_id = None
    if args.get("surface_ref"):
        if not engagement_id:
            return {"error": "surface_ref requires engagement_id"}
        if not _REF_RE.match(str(args["surface_ref"]).strip()):
            # A read must not create items: only existing refs, not endpoint strings.
            return {"error": "surface_ref must be a ref such as EP-3 or APP-1"}
        try:
            (item,) = resolve_surface_refs(engagement_id, [args["surface_ref"]])
        except ValueError as exc:
            return {"error": str(exc)}
        surface_item_id = item["item_id"]
    try:
        return list_flows(
            engagement_id=engagement_id,
            execution_id=args.get("execution_id"),
            host=args.get("host"),
            url_contains=args.get("url_contains"),
            method=args.get("method"),
            status_code=args.get("status_code"),
            capture=capture,
            surface_item_id=surface_item_id,
            limit=args.get("limit", 50),
            offset=args.get("offset", 0),
        )
    except (TypeError, ValueError) as exc:
        return {"error": str(exc)}


def handle_get_traffic_flow(args):
    flow_id = args.get("flow_id")
    if not flow_id:
        return {"error": "flow_id is required"}
    try:
        max_chars = int(args.get("max_body_chars", 20000))
    except (TypeError, ValueError):
        return {"error": "max_body_chars must be an integer"}
    flow = get_flow(
        flow_id,
        include_bodies=args.get("include_bodies", True) is not False,
        max_body_chars=max(0, max_chars),
    )
    return flow if flow else {"error": f"Unknown flow_id: {flow_id}"}


def handle_recorder_status(args):
    status = recorder.recorder_status()
    if args.get("ingest_spool"):
        flows = recorder.read_spool()
        stored = 0
        for start in range(0, len(flows), MAX_BATCH):
            stored += len(record_flows(flows[start : start + MAX_BATCH]))
        recorder.clear_spool()
        status["ingested_from_spool"] = stored
        status["spooled_flows"] = 0
    return status
