"""Phase 0 configuration. In Phase 1, IDP_SECRET validation is replaced by
JWKS validation against a production identity provider, and BROKER mints via
OAuth token exchange (RFC 8693)."""
# Shared HS256 secrets, 32 bytes or more (RFC 7518 section 3.2).
IDP_SECRET = "phase0-mock-idp-signing-secret-not-for-production"   # stands in for a production IdP
BROKER_SECRET = "phase0-broker-signing-secret-not-for-production"  # broker's own signing key
IDP_ISSUER = "mock-idp"
BROKER_ISSUER = "cadena-broker"
ERP_AUDIENCE = "erp-api"
BROKER_URL = "http://127.0.0.1:8001"
ERP_URL = "http://127.0.0.1:8002"
AUDIT_LOG = "audit/audit.jsonl"

# Sign-in at the identity provider for a held request
# (draft-cadena-oauth-task-basis-01, section 4.2.1).
BROKER_CLIENT_ID = "cadena-broker"   # the broker's client id at the IdP
# The arrangement the broker relies on for the fourth condition of 4.2.1:
# asked to prompt, the IdP always authenticates the person with an action
# by the person and never from an existing session. True of the mock IdP.
IDP_PROMPTS_WHEN_ASKED = True
SIGN_IN_SECONDS = 120   # a sign-in request, and the approval it opens, last this long
CLOCK_SKEW_SECONDS = 5  # allowed difference between the broker's and the IdP's clocks

# Issuers whose task_basis the ERP relies on (section 6). Accepting an
# issuer's tokens is a separate decision.
TASK_BASIS_TRUSTED_ISSUERS = {BROKER_ISSUER}
