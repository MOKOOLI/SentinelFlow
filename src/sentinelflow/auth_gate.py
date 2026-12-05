"""Fail-closed helpers for Streamlit's native OIDC identity claims.

Streamlit/Authlib performs the OIDC authorization-code flow and token validation.
This module applies an additional application-level claim sanity check. It does
not infer tenant membership or authorize access to tenant-owned records.
"""
from __future__ import annotations

from dataclasses import dataclass
from math import isfinite
from typing import Any, Mapping
import time


_REQUIRED_AUTH_KEYS = (
    "redirect_uri",
    "cookie_secret",
    "client_id",
    "client_secret",
    "server_metadata_url",
)


@dataclass(frozen=True, slots=True)
class VerifiedIdentity:
    subject: str
    issuer: str
    audience: tuple[str, ...]
    email: str | None
    display_name: str | None
    expires_at: int


def oidc_configured(secrets: Mapping[str, Any]) -> bool:
    """Return true only when the default Streamlit OIDC provider is complete."""
    try:
        auth = secrets.get("auth")
        return isinstance(auth, Mapping) and all(
            isinstance(auth.get(key), str) and bool(auth.get(key).strip())
            for key in _REQUIRED_AUTH_KEYS
        )
    except Exception:
        return False


def validate_identity_claims(
    claims: Mapping[str, Any], *, now: float | None = None
) -> VerifiedIdentity:
    """Validate the minimum identity claims needed by the application.

    Signature, issuer, audience and nonce validation belong to Streamlit's
    configured OIDC implementation. This function checks claim presence,
    expiry/future-issued timestamps, and verified-email consistency.
    """
    if not isinstance(claims, Mapping):
        raise ValueError("Identity claims are unavailable.")

    subject = claims.get("sub")
    issuer = claims.get("iss")
    audience = claims.get("aud")
    issued_at = claims.get("iat")
    expires_at = claims.get("exp")

    if not isinstance(subject, str) or not subject.strip() or len(subject) > 512:
        raise ValueError("Identity subject is missing or invalid.")
    if not isinstance(issuer, str) or not issuer.startswith("https://"):
        raise ValueError("Identity issuer is missing or invalid.")

    if isinstance(audience, str):
        audiences = (audience,) if audience.strip() else ()
    elif isinstance(audience, (list, tuple)):
        audiences = tuple(
            item.strip() for item in audience
            if isinstance(item, str) and item.strip()
        )
    else:
        audiences = ()
    if not audiences:
        raise ValueError("Identity audience is missing or invalid.")

    def valid_timestamp(value: Any) -> bool:
        return (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and isfinite(value)
        )

    if not valid_timestamp(issued_at) or not valid_timestamp(expires_at):
        raise ValueError("Identity timestamps are missing or invalid.")
    current_time = time.time() if now is None else now
    if expires_at <= current_time:
        raise ValueError("Identity session has expired.")
    if issued_at > current_time + 300 or expires_at <= issued_at:
        raise ValueError("Identity timestamps are inconsistent.")

    email = claims.get("email")
    if email is not None:
        if not isinstance(email, str) or len(email) > 320:
            raise ValueError("Identity email is invalid.")
        if claims.get("email_verified") is False:
            raise ValueError("Identity email has not been verified.")
        email = email.strip() or None

    display_name = claims.get("name")
    if not isinstance(display_name, str) or len(display_name) > 200:
        display_name = None
    else:
        display_name = display_name.strip() or None

    return VerifiedIdentity(
        subject=subject.strip(),
        issuer=issuer,
        audience=audiences,
        email=email,
        display_name=display_name,
        expires_at=int(expires_at),
    )
