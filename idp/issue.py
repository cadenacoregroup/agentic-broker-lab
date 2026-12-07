"""Mock IdP: mints identity tokens for users and agents.
Phase 1 replaces this file entirely with a production identity provider:
OIDC sign-in for users, registered-client tokens for agents; nothing
downstream should need to change."""
import time, jwt, sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from common.config import IDP_SECRET, IDP_ISSUER

def mint(subject: str, subject_type: str, ttl: int = 3600) -> str:
    now = int(time.time())
    return jwt.encode(
        {"iss": IDP_ISSUER, "sub": subject, "typ": subject_type,
         "iat": now, "exp": now + ttl},
        IDP_SECRET, algorithm="HS256")

def user_token(upn: str) -> str: return mint(upn, "user")
def agent_token(agent_id: str) -> str: return mint(agent_id, "agent")

def login(upn: str, nonce: str, auth_time: int = None) -> str:
    """The result of a person signing in for one request: carries the time of
    authentication and the request it was made for (nonce). The broker counts
    it as a human interaction only for that request and only if the sign-in
    happened after the request started (draft-cadena-oauth-task-basis-00,
    section 4.2.1). In Phase 0 any process that can import this module can
    produce one; Phase 1 moves sign-in to a production identity provider."""
    now = int(time.time())
    return jwt.encode(
        {"iss": IDP_ISSUER, "sub": upn, "typ": "user",
         "auth_time": now if auth_time is None else auth_time, "nonce": nonce,
         "iat": now, "exp": now + 300},
        IDP_SECRET, algorithm="HS256")

if __name__ == "__main__":
    print("maria :", user_token("maria@cadenacore.dev"))
    print("agent :", agent_token("invoice-agent-01"))
