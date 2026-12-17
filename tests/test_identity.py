from dataclasses import replace

import pytest

from devbridge.errors import DomainError
from devbridge.identity import (
    IdentityAssurance,
    LocalIdentityProvider,
    LOCAL_STDIO_PRINCIPAL,
    TransportKind,
)


def test_provider_creates_server_owned_local_stdio_context() -> None:
    provider = LocalIdentityProvider()
    context = provider.context

    assert context.principal_id == LOCAL_STDIO_PRINCIPAL
    assert context.transport is TransportKind.STDIO
    assert context.identity_assurance is IdentityAssurance.LOCAL_PROCESS_BOUNDARY
    assert context.session_id
    assert context.server_instance_id
    provider.require_active(context)


def test_each_provider_gets_a_distinct_session_and_instance() -> None:
    first = LocalIdentityProvider().context
    second = LocalIdentityProvider().context

    assert first.session_id != second.session_id
    assert first.server_instance_id != second.server_instance_id


def test_copied_or_forged_context_is_not_accepted() -> None:
    provider = LocalIdentityProvider()
    forged = replace(provider.context)

    with pytest.raises(DomainError):
        provider.require_active(forged)


def test_context_is_rejected_after_session_close() -> None:
    provider = LocalIdentityProvider()
    context = provider.context
    provider.close()

    with pytest.raises(DomainError):
        provider.require_active(context)



def test_run_if_active_returns_the_commit_action_result() -> None:
    provider = LocalIdentityProvider()

    assert provider.run_if_active(provider.context, lambda: "committed") == "committed"


def test_run_if_active_rejects_a_closed_local_identity() -> None:
    provider = LocalIdentityProvider()
    context = provider.context
    provider.close()
    called = False

    def action() -> None:
        nonlocal called
        called = True

    with pytest.raises(DomainError):
        provider.run_if_active(context, action)
    assert called is False
