# OIDC login gate

SentinelFlow can use Streamlit's native OpenID Connect (OIDC) authentication. The app supports the default unnamed provider configuration and keeps the demo available when no OIDC configuration exists.

## Configure Google Identity (or another OIDC provider)

1. Create an OIDC web application with your identity provider.
2. Add the exact redirect URI `https://sentinelflow-enterprise-pilot.onrender.com/oauth2callback` to the provider's authorized redirect URIs.
3. Add a local `.streamlit/secrets.toml` using the example file in this directory, or use your deployment's secure secret-file mechanism.
4. Set a unique high-entropy `cookie_secret`; do not reuse the database password, webhook secret, or provider client secret.
5. Set the provider-issued client ID and client secret. Never commit `secrets.toml`.
6. Restart/redeploy the service and test login and logout.

Google's discovery URL is `https://accounts.google.com/.well-known/openid-configuration`. Other providers must supply their own HTTPS discovery URL and compatible OIDC client credentials.

## Application behavior

- When the complete `[auth]` configuration exists, unauthenticated visitors see a sign-in gate and cannot reach the workspace until they authenticate.
- After login, the app checks that subject, HTTPS issuer, audience, issued-at and expiry claims are present and coherent. An explicitly unverified email is rejected.
- The application displays only the user's name/email and never renders tokens or raw claims.
- Logout uses Streamlit's native logout flow.
- When no OIDC configuration exists, the app remains in clearly labelled synthetic demo mode for portfolio review.

## Important authorization boundary

OIDC authenticates identity; it does not grant organization access. This PR does not yet provision users, select a tenant, load database memberships, or invoke `load_tenant_context` for protected queries. The current workspace continues to use synthetic/demo ticket data. Do not treat successful login as tenant authorization or enable real customer data until the next integration step wires verified `st.user.sub` to the Neon membership lookup in the same transaction as every tenant-owned query.

Streamlit's identity cookie is not a substitute for application-level authorization. The app relies on Streamlit's OIDC implementation for signature, issuer, audience and nonce validation; the helper adds expiry and claim-consistency checks. Review provider configuration and deployment secrets before production use.

## Local setup

Copy `.streamlit/secrets.toml.example` to `.streamlit/secrets.toml`, replace every placeholder, and set the local redirect URI to `http://localhost:8501/oauth2callback`. The real secrets file is ignored by Git.
