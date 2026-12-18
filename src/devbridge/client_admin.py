"""Local operator CLI for provisioning remote clients and managing their grants.

Credentials are accepted only by the authenticated, loopback-only HTTP gateway.
This CLI remains separate from MCP tools and never exposes credential secrets remotely.
"""
from __future__ import annotations

import argparse
import secrets
import sys
import time
from collections.abc import Sequence

from devbridge.approvals import ApprovalStore, ApprovalStoreError
from devbridge.authorization import WorkspaceOperation
from devbridge.client_lifecycle import ClientLifecycleOutcome, ClientLifecycleService
from devbridge.client_registry import (
    ClientRegistryConflict,
    ClientRegistryStore,
    ClientRegistryStoreError,
)
from devbridge.credentials import IssuedCredential, issue_credential
from devbridge.windows_private_state import (
    WindowsPrivateStateDirectory,
    WindowsPrivateStateDirectoryError,
)


SECONDS_PER_DAY = 24 * 60 * 60
DEFAULT_CREDENTIAL_LIFETIME_DAYS = 90
MAX_CREDENTIAL_LIFETIME_DAYS = 3650


def _open_store() -> ClientRegistryStore:
    if sys.platform != "win32":
        raise RuntimeError("Client administration is available only on the Windows local runtime.")
    state = WindowsPrivateStateDirectory.open_default()
    return ClientRegistryStore.from_private_state_directory(state)


def _open_approval_store() -> ApprovalStore:
    if sys.platform != "win32":
        raise RuntimeError("Client administration is available only on the Windows local runtime.")
    state = WindowsPrivateStateDirectory.open_default()
    return ApprovalStore.from_private_state_directory(
        state,
        invalidate_stale_on_open=False,
    )


def _add_lifetime_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--expires-in-days",
        type=int,
        default=DEFAULT_CREDENTIAL_LIFETIME_DAYS,
        choices=range(1, MAX_CREDENTIAL_LIFETIME_DAYS + 1),
        help="Credential lifetime in days (default: 90).",
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="devbridge-admin",
        description="Local-only administration of DevBridge remote-client records.",
    )
    resources = parser.add_subparsers(dest="resource", required=True)
    client = resources.add_parser("client", help="Manage a remote-client registry record.")
    actions = client.add_subparsers(dest="action", required=True)

    create = actions.add_parser("create", help="Create a client and issue its first credential.")
    create.add_argument("--label", default="", help="Optional operator-owned display label.")
    _add_lifetime_argument(create)

    rotate = actions.add_parser("rotate", help="Revoke the current credential and issue a new one.")
    rotate.add_argument("client_id")
    _add_lifetime_argument(rotate)

    revoke = actions.add_parser("revoke", help="Revoke one credential by its non-secret ID.")
    revoke.add_argument("credential_id")

    disable = actions.add_parser("disable", help="Disable a client and revoke its credentials.")
    disable.add_argument("client_id")

    grant = actions.add_parser(
        "grant",
        help="Add or replace one client's workspace operation grant.",
    )
    grant.add_argument("client_id")
    grant.add_argument("--workspace", required=True)
    grant.add_argument(
        "--operations",
        nargs="+",
        required=True,
        choices=[operation.value for operation in WorkspaceOperation],
        help="Complete operation set for this workspace.",
    )
    return parser


def _print_issued_credential(client_id: str, credential: IssuedCredential) -> None:
    print(f"Client ID: {client_id}")
    print(f"Credential ID: {credential.credential_id}")
    print(f"Bearer credential (shown once): {credential.bearer_token}")
    print("Copy this credential now. It cannot be recovered from DevBridge.")
    print("The authenticated HTTP gateway accepts this credential only while it is running.")


def _run_command(
    args: argparse.Namespace,
    store: ClientRegistryStore,
    approvals: ApprovalStore | None = None,
) -> None:
    if args.action == "create":
        client_id = "client_" + secrets.token_urlsafe(18)
        credential = issue_credential()
        expires_at = time.time() + args.expires_in_days * SECONDS_PER_DAY
        store.provision_client(
            client_id=client_id,
            display_label=args.label,
            credential_id=credential.credential_id,
            secret_digest=credential.secret_digest,
            expires_at=expires_at,
        )
        _print_issued_credential(client_id, credential)
        return

    if args.action == "grant":
        existing = {
            item.workspace: list(item.operations)
            for item in store.get_workspace_grants(args.client_id)
        }
        existing[args.workspace] = list(args.operations)
        version = store.set_workspace_grants(args.client_id, existing)
        print(f"Workspace grant updated: {args.workspace}")
        print(f"Policy version: {version}")
        return

    if args.action in {"rotate", "revoke", "disable"}:
        if approvals is None:
            raise RuntimeError("Approval storage is required for client revocation operations.")
        lifecycle = ClientLifecycleService(store, approvals)
        if args.action == "rotate":
            credential = issue_credential()
            expires_at = time.time() + args.expires_in_days * SECONDS_PER_DAY
            _credential, outcome = lifecycle.rotate_credential(
                client_id=args.client_id,
                credential_id=credential.credential_id,
                secret_digest=credential.secret_digest,
                expires_at=expires_at,
            )
            _print_issued_credential(args.client_id, credential)
            _print_lifecycle_outcome(outcome)
            return

        if args.action == "revoke":
            outcome = lifecycle.revoke_credential(args.credential_id)
            print(f"Credential revoked: {args.credential_id}")
            _print_lifecycle_outcome(outcome)
            return

        outcome = lifecycle.disable_client(args.client_id)
        print(f"Client disabled: {args.client_id}")
        _print_lifecycle_outcome(outcome)
        return

    raise RuntimeError("Unsupported client administration command.")


def _print_lifecycle_outcome(outcome: ClientLifecycleOutcome) -> None:
    print(f"Sessions invalidated in this process: {outcome.sessions_invalidated}")
    if outcome.approval_cleanup_complete:
        print(f"Pending/approved requests invalidated: {outcome.approvals_invalidated}")
    else:
        print(
            "WARNING: approval-store cleanup failed. The credential is already revoked; "
            "registry-backed requests and commits remain denied."
        )


def main(argv: Sequence[str] | None = None) -> None:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        with _open_store() as store:
            if args.action in {"create", "grant"}:
                _run_command(args, store)
            else:
                with _open_approval_store() as approvals:
                    _run_command(args, store, approvals)
    except (
        ApprovalStoreError,
        ClientRegistryConflict,
        ClientRegistryStoreError,
        OSError,
        RuntimeError,
        ValueError,
        WindowsPrivateStateDirectoryError,
    ) as exc:
        parser.exit(2, f"devbridge-admin: operation failed ({type(exc).__name__}).\n")


if __name__ == "__main__":
    main()
