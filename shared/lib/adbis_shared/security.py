from __future__ import annotations

from fastapi import HTTPException, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from jwt import PyJWKClient

from shared.lib.adbis_shared.settings import get_settings


bearer = HTTPBearer(auto_error=True)


class OIDCVerifier:
    def __init__(self):
        settings = get_settings()
        self.issuer = f"{settings.keycloak_base_url}/realms/{settings.keycloak_realm}"
        self.audience = settings.oidc_audience
        self.jwks = PyJWKClient(f"{self.issuer}/protocol/openid-connect/certs")

    def decode(self, token: str) -> dict:
        key = self.jwks.get_signing_key_from_jwt(token)
        return jwt.decode(
            token,
            key.key,
            algorithms=["RS256"],
            audience=self.audience,
            issuer=self.issuer,
            options={"verify_aud": False},
        )


verifier = OIDCVerifier()


def require_roles(*roles: str):
    def _verify(credentials: HTTPAuthorizationCredentials = Security(bearer)) -> dict:
        try:
            claims = verifier.decode(credentials.credentials)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=401, detail="invalid token") from exc

        token_roles = set(claims.get("realm_access", {}).get("roles", []))
        if roles and not token_roles.intersection(set(roles)):
            raise HTTPException(status_code=403, detail="insufficient role")
        return claims

    return _verify
