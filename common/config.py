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
