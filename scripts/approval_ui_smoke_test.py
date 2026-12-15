"""Manual Windows desktop smoke test for the trusted approval UI.

This test creates only a temporary SQLite approval record. It does not touch workspace
files, start processes, or perform any operation other than showing the approval dialog.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

from devbridge.approval_service import ApprovalContext, ApprovalService
from devbridge.approvals import ApprovalStore
from devbridge.windows_approval_ipc import ApprovalPresentation


def main() -> int:
    if sys.platform != "win32":
        print("This smoke test requires Windows 10/11.")
        return 2

    with tempfile.TemporaryDirectory(prefix="devbridge-approval-smoke-") as directory:
        store = ApprovalStore(Path(directory) / "approval-smoke.sqlite3")
        service = ApprovalService(store)
        result = service.request(
            context=ApprovalContext(
                client_id="manual-smoke-test",
                session_id="local-desktop-session",
                workspace="demo-workspace",
            ),
            operation="manual_approval_ui_smoke_test",
            arguments={"test_only": True, "no_files_changed": True},
            resource_fingerprint="no-resource-is-accessed",
            presentation=ApprovalPresentation(
                target="No filesystem target",
                effect="No operation; UI-only smoke test.",
                preview="No diff. No files will be read, created, modified, moved, or deleted.",
                impact="This test only opens the local approval dialog and exercises the named-pipe decision path. No process or filesystem action will be executed.",
            ),
        )
        print(f"Approval UI smoke test finished: {result.state.value}")
        return 0 if result.state.value in {"approved", "rejected", "expired"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
