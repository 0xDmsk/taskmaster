from state.reporting import finding_to_report_dict, get_finding
from state.retest import list_retests


def handle_get_reporting_finding(args):
    finding_id = args.get("finding_id")
    if not finding_id:
        return {"error": "finding_id is required"}

    finding = get_finding(finding_id)
    if not finding:
        return {"error": "Finding not found"}

    return {
        "finding": finding,
        "report_shape": finding_to_report_dict(finding),
        # Newest first; pending retests whose execution ended are resolved here.
        "retests": list_retests(finding_id),
    }
