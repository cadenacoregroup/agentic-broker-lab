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

def authenticate(upn: str, client_id: str, state: str, nonce: str,
                 prompt: str) -> str:
    """The mock IdP answering an authentication request that a client sent
    the person to: it prompts the person and returns an ID token addressed
    to that client, carrying the client's nonce and the time of
    authentication. It answers only requests that ask it to prompt, so a
    result always shows a fresh authentication. The broker relies on this
    (draft-cadena-oauth-task-basis-01, section 4.2.1). The state belongs to
    the client and comes back with the result; the IdP does not sign it.
    In Phase 0 the caller stands for the person, and any process that can
    import this module can answer; Phase 1 moves sign-in to a production
    identity provider."""
    if prompt != "login":
        raise ValueError("the mock IdP only answers requests that ask it to prompt")
    now = int(time.time())
    return jwt.encode(
        {"iss": IDP_ISSUER, "aud": client_id, "sub": upn, "typ": "id",
         "nonce": nonce, "auth_time": now, "iat": now, "exp": now + 120},
        IDP_SECRET, algorithm="HS256")

if __name__ == "__main__":
    print("maria :", user_token("maria@cadenacore.dev"))
    print("agent :", agent_token("invoice-agent-01"))
