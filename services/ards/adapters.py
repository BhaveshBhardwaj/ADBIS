from __future__ import annotations

import asyncio
from dataclasses import dataclass

import httpx
from kubernetes import client, config
from kubernetes.client import ApiException

from shared.lib.adbis_shared.circuit_breaker import CircuitBreaker
from shared.lib.adbis_shared.settings import Settings


@dataclass
class ActionResult:
    status: str
    detail: str


class KeycloakAdminAdapter:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.breaker = CircuitBreaker(threshold=3, reset_after_seconds=20)

    async def _admin_token(self) -> str:
        token_url = (
            f"{self.settings.keycloak_base_url}/realms/master/protocol/openid-connect/token"
        )
        data = {
            "grant_type": "password",
            "client_id": self.settings.keycloak_admin_client_id,
            "username": self.settings.keycloak_admin_username,
            "password": self.settings.keycloak_admin_password,
        }
        async with httpx.AsyncClient(timeout=10) as client_http:
            response = await client_http.post(token_url, data=data)
            response.raise_for_status()
            return response.json()["access_token"]

    async def _find_user_id(self, token: str, username: str) -> str:
        url = f"{self.settings.keycloak_base_url}/admin/realms/{self.settings.keycloak_realm}/users"
        async with httpx.AsyncClient(timeout=10) as client_http:
            response = await client_http.get(
                url,
                params={"username": username},
                headers={"Authorization": f"Bearer {token}"},
            )
            response.raise_for_status()
            users = response.json()
            if not users:
                raise RuntimeError(f"user not found: {username}")
            return users[0]["id"]

    async def kill_sessions_and_revoke_tokens(self, username: str) -> ActionResult:
        async def _call() -> ActionResult:
            token = await self._admin_token()
            user_id = await self._find_user_id(token, username)
            logout_url = (
                f"{self.settings.keycloak_base_url}/admin/realms/{self.settings.keycloak_realm}"
                f"/users/{user_id}/logout"
            )
            async with httpx.AsyncClient(timeout=10) as client_http:
                response = await client_http.post(
                    logout_url,
                    headers={"Authorization": f"Bearer {token}"},
                )
                response.raise_for_status()
            return ActionResult(status="executed", detail="sessions terminated and tokens revoked")

        return await self.breaker.run(_call)

    async def lock_account(self, username: str) -> ActionResult:
        async def _call() -> ActionResult:
            token = await self._admin_token()
            user_id = await self._find_user_id(token, username)
            user_url = (
                f"{self.settings.keycloak_base_url}/admin/realms/{self.settings.keycloak_realm}"
                f"/users/{user_id}"
            )
            async with httpx.AsyncClient(timeout=10) as client_http:
                response = await client_http.put(
                    user_url,
                    headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                    json={"enabled": False},
                )
                response.raise_for_status()
            return ActionResult(status="executed", detail="account locked")

        return await self.breaker.run(_call)

    async def require_two_factor_setup(self, username: str) -> ActionResult:
        async def _call() -> ActionResult:
            token = await self._admin_token()
            user_id = await self._find_user_id(token, username)
            user_url = (
                f"{self.settings.keycloak_base_url}/admin/realms/{self.settings.keycloak_realm}"
                f"/users/{user_id}"
            )

            async with httpx.AsyncClient(timeout=10) as client_http:
                read_response = await client_http.get(
                    user_url,
                    headers={"Authorization": f"Bearer {token}"},
                )
                read_response.raise_for_status()
                user_payload = read_response.json()

                required_actions = set(user_payload.get("requiredActions") or [])
                required_actions.add("CONFIGURE_TOTP")
                user_payload["requiredActions"] = sorted(required_actions)

                update_response = await client_http.put(
                    user_url,
                    headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                    json=user_payload,
                )
                update_response.raise_for_status()

            return ActionResult(status="executed", detail="step-up 2FA required")

        return await self.breaker.run(_call)


class KubernetesIsolationAdapter:
    def __init__(self, settings: Settings):
        self.settings = settings

    async def isolate(self, namespace: str, app_label: str) -> ActionResult:
        if not self.settings.enable_kube_isolation:
            return ActionResult(status="deferred", detail="kube isolation disabled by config")

        def _apply() -> ActionResult:
            try:
                config.load_incluster_config()
            except Exception:  # noqa: BLE001
                config.load_kube_config()

            networking = client.NetworkingV1Api()
            body = client.V1NetworkPolicy(
                metadata=client.V1ObjectMeta(name=f"adbis-isolate-{app_label}"),
                spec=client.V1NetworkPolicySpec(
                    pod_selector=client.V1LabelSelector(match_labels={"app": app_label}),
                    policy_types=["Egress"],
                    egress=[],
                ),
            )
            try:
                networking.create_namespaced_network_policy(namespace=namespace, body=body)
                return ActionResult(status="executed", detail="network policy applied")
            except ApiException as exc:
                if exc.status == 409:
                    return ActionResult(status="executed", detail="network policy already exists")
                raise

        return await asyncio.to_thread(_apply)
