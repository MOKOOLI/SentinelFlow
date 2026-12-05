from sentinelflow.auth_gate import oidc_configured, validate_identity_claims


AUTH = {
    "redirect_uri": "https://sentinelflow.example/oauth2callback",
    "cookie_secret": "not-a-real-secret",
    "client_id": "client-id",
    "client_secret": "not-a-real-secret",
    "server_metadata_url": "https://accounts.google.com/.well-known/openid-configuration",
}
CLAIMS = {
    "sub": "provider-user-123",
    "iss": "https://accounts.google.com",
    "aud": "client-id.apps.googleusercontent.com",
    "iat": 1_800_000_000,
    "exp": 1_800_003_600,
    "email": "operator@example.com",
    "email_verified": True,
    "name": "Support Operator",
}


def test_oidc_config_requires_all_default_provider_settings():
    assert oidc_configured({"auth": AUTH})
    assert not oidc_configured({})
    assert not oidc_configured({"auth": {**AUTH, "client_secret": ""}})
    assert not oidc_configured({"auth": "invalid"})


def test_valid_claims_return_minimized_identity():
    identity = validate_identity_claims(CLAIMS, now=1_800_000_100)
    assert identity.subject == "provider-user-123"
    assert identity.issuer == "https://accounts.google.com"
    assert identity.audience == ("client-id.apps.googleusercontent.com",)
    assert identity.email == "operator@example.com"
    assert identity.display_name == "Support Operator"
    assert identity.expires_at == 1_800_003_600


def test_audience_list_is_supported():
    identity = validate_identity_claims(
        {**CLAIMS, "aud": ["client-id.apps.googleusercontent.com", "other"]},
        now=1_800_000_100,
    )
    assert len(identity.audience) == 2


def test_expired_identity_is_rejected():
    import pytest
    with pytest.raises(ValueError, match="expired"):
        validate_identity_claims(CLAIMS, now=1_800_003_600)


def test_future_issued_identity_is_rejected():
    import pytest
    with pytest.raises(ValueError, match="inconsistent"):
        validate_identity_claims({**CLAIMS, "iat": 1_800_001_000}, now=1_800_000_100)


def test_unverified_email_is_rejected():
    import pytest
    with pytest.raises(ValueError, match="not been verified"):
        validate_identity_claims({**CLAIMS, "email_verified": False}, now=1_800_000_100)


def test_missing_subject_issuer_audience_or_timestamps_fail_closed():
    import pytest
    for key in ("sub", "iss", "aud", "iat", "exp"):
        claims = dict(CLAIMS)
        claims.pop(key)
        with pytest.raises(ValueError):
            validate_identity_claims(claims, now=1_800_000_100)


def test_identity_does_not_accept_boolean_timestamps():
    import pytest
    with pytest.raises(ValueError, match="timestamps"):
        validate_identity_claims({**CLAIMS, "exp": True}, now=1_800_000_100)
