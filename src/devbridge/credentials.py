"""One-time, high-entropy bearer credential material for remote clients."""
from __future__ import annotations

import hashlib
import re
import secrets
from dataclasses import dataclass, field


_TOKEN_PREFIX = "db1"
_CREDENTIAL_ID_PATTERN = re.compile(r"cred_[A-Za-z0-9_-]{16}\Z")
_SECRET_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}\Z")


@dataclass(frozen=True, slots=True)
class IssuedCredential:
    """Credential material; bearer_token is intentionally omitted from repr."""

    credential_id: str
    bearer_token: str = field(repr=False)
    secret_digest: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class ParsedCredential:
    """Non-secret lookup identifier and digest derived from a presented bearer token."""

    credential_id: str
    secret_digest: str = field(repr=False)


def issue_credential() -> IssuedCredential:
    """Create a 256-bit random secret and return its one-time bearer representation."""
    credential_id = "cred_" + secrets.token_urlsafe(12)
    secret = secrets.token_urlsafe(32)
    token = f"{_TOKEN_PREFIX}.{credential_id}.{secret}"
    digest = hashlib.sha256(secret.encode("ascii")).hexdigest()
    return IssuedCredential(credential_id, token, digest)


def parse_bearer_credential(token: str) -> ParsedCredential:
    """Parse a bearer token without returning or persisting its plaintext secret."""
    if not isinstance(token, str) or len(token) > 256:
        raise ValueError("Bearer credential is malformed.")
    parts = token.split(".")
    if (
        len(parts) != 3
        or parts[0] != _TOKEN_PREFIX
        or not _CREDENTIAL_ID_PATTERN.fullmatch(parts[1])
        or not _SECRET_PATTERN.fullmatch(parts[2])
    ):
        raise ValueError("Bearer credential is malformed.")
    digest = hashlib.sha256(parts[2].encode("ascii")).hexdigest()
    return ParsedCredential(parts[1], digest)
