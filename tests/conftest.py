"""Keep every test away from the operator's real runtime files."""

import pytest


@pytest.fixture(autouse=True)
def _isolated_runtime_files(tmp_path_factory, monkeypatch):
    """Audit log, session report and recorder dir (proxy settings) go to a temp dir.

    Without this, tests that drive the execution lifecycle append fake events to
    runtime/audit/audit_log.jsonl and session_report.md, and the operator's saved
    proxy rules / redaction settings would change what traffic tests see.
    """
    base = tmp_path_factory.mktemp("runtime")
    import audit.audit_manager as am

    monkeypatch.setattr(am, "AUDIT_DIR", str(base / "audit"))
    monkeypatch.setattr(am, "LOG_FILE", str(base / "audit" / "audit_log.jsonl"))
    monkeypatch.setattr(am, "REPORT_FILE", str(base / "audit" / "session_report.md"))
    monkeypatch.setenv("TASKMASTER_RECORDER_DIR", str(base / "recorder"))
