from dataclasses import asdict

import pytest

from devbridge.credentials import issue_credential, parse_bearer_credential


def test_issued_credential_has_256_bit_url_safe_secret_and_hidden_repr() -> None:
    issued = issue_credential()

    assert issued.credential_id.startswith("cred_")
    assert len(issued.credential_id.removeprefix("cred_")) == 16
    assert len(issued.bearer_token.split(".")[2]) == 43
    assert issued.secret_digest not in repr(issued)
    assert issued.bearer_token not in repr(issued)


def test_bearer_parser_returns_only_id_and_digest() -> None:
    issued = issue_credential()
    parsed = parse_bearer_credential(issued.bearer_token)

    assert parsed.credential_id == issued.credential_id
    assert parsed.secret_digest == issued.secret_digest
    assert issued.bearer_token not in repr(parsed)
    assert "bearer_token" not in asdict(parsed)


@pytest.mark.parametrize(
    "token",
    [
        "",
        "db1",
        "db1.cred_short.secret",
        "db1.cred_abcdefghijklmnop.short",
        "db2.cred_abcdefghijklmnop.A" * 43,
        "db1.cred_abcdefghijklmnop." + "A" * 44,
        "db1.cred_abcdefghijklmnop." + "A" * 43 + ".extra",
        "db1.cred_abcdefghijklmnop." + "é" * 43,
    ],
)
def test_malformed_bearer_tokens_are_rejected(token: str) -> None:
    with pytest.raises(ValueError, match="malformed"):
        parse_bearer_credential(token)


def test_issued_credentials_are_unique() -> None:
    first = issue_credential()
    second = issue_credential()

    assert first.credential_id != second.credential_id
    assert first.bearer_token != second.bearer_token
    assert first.secret_digest != second.secret_digest
