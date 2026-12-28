"""HTTP client for communicating with the existing LocalIoTCloud server (PC 1)."""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import inspect
import json as json_lib
from typing import Any, Awaitable, Callable

import httpx


HttpClientFactory = Callable[[bool | str, float], httpx.AsyncClient]
TokenBundle = tuple[str | None, str | None, datetime | None]
TokenLoader = Callable[[], Awaitable[TokenBundle] | TokenBundle]
OnTokensRefreshed = Callable[["CloudTokens"], Awaitable[None] | None]
OnRefreshRejected = Callable[[str], Awaitable[None] | None]


def default_http_client_factory(verify: bool | str, timeout: float) -> httpx.AsyncClient:
    """Create a configured httpx.AsyncClient with TLS verification settings."""
    return httpx.AsyncClient(verify=verify, timeout=timeout)


def _normalize_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def extract_token_expiry(
    access_token: str | None,
    expires_in: int | float | None = None,
) -> datetime | None:
    """Extract UTC expiration timestamp from a JWT `exp` claim or `expires_in` seconds."""
    if access_token:
        parts = access_token.split(".")
        if len(parts) == 3:
            try:
                padded = parts[1] + "=" * (-len(parts[1]) % 4)
                claims = json_lib.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
                exp = claims.get("exp") if isinstance(claims, dict) else None
                if isinstance(exp, (int, float)) and exp > 0:
                    return datetime.fromtimestamp(float(exp), tz=timezone.utc)
            except (ValueError, TypeError, json_lib.JSONDecodeError):
                pass
    if isinstance(expires_in, (int, float)) and expires_in > 0:
        return datetime.now(timezone.utc) + timedelta(seconds=float(expires_in))
    return None


def is_token_expired(expires_at: datetime | None, leeway_seconds: int = 30) -> bool:
    """Return True if an access token with a known expiry is expired or within leeway."""
    normalized = _normalize_utc(expires_at)
    if normalized is None:
        return False
    return datetime.now(timezone.utc) + timedelta(seconds=max(0, leeway_seconds)) >= normalized


class CloudClientError(Exception):
    """Base error raised by LocalIoTCloudClient."""


class CloudClientConnectionError(CloudClientError):
    """Raised when the LocalIoTCloud server cannot be reached or times out."""


class CloudClientAuthError(CloudClientError):
    """Raised when authentication or token refresh fails (HTTP 401/403)."""


class CloudClientRefreshRejectedError(CloudClientAuthError):
    """Raised when PC1 rejects a refresh token (HTTP 401/403) and re-login is required."""


class CloudClientResponseError(CloudClientError):
    """Raised when the cloud server returns an unexpected HTTP error or payload."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(slots=True)
class CloudTokens:
    """Access and refresh tokens returned by LocalIoTCloud auth endpoints."""

    access_token: str
    refresh_token: str | None = None
    token_type: str = "bearer"
    expires_in: int | None = None
    expires_at: datetime | None = None


class LocalIoTCloudClient:
    """Async REST client for LocalIoTCloud authentication, refresh, and read-only discovery."""

    def __init__(
        self,
        base_url: str,
        api_prefix: str = "/api/v1",
        verify_tls: bool | str = True,
        timeout_seconds: float = 10.0,
        auth_mode: str = "bearer",
        access_token: str | None = None,
        refresh_token: str | None = None,
        http_client_factory: HttpClientFactory | None = None,
        *,
        access_token_expires_at: datetime | None = None,
        refresh_lock: asyncio.Lock | None = None,
        token_loader: TokenLoader | None = None,
        on_tokens_refreshed: OnTokensRefreshed | None = None,
        on_refresh_rejected: OnRefreshRejected | None = None,
        refresh_leeway_seconds: int = 30,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        cleaned_prefix = "/" + api_prefix.strip("/")
        self.api_prefix = "" if cleaned_prefix == "/" else cleaned_prefix
        self.verify_tls = verify_tls
        self.timeout_seconds = timeout_seconds
        self.auth_mode = auth_mode
        self.access_token = access_token
        self.refresh_token = refresh_token
        self.access_token_expires_at = (
            _normalize_utc(access_token_expires_at)
            if access_token_expires_at is not None
            else extract_token_expiry(access_token)
        )
        self._http_client_factory = http_client_factory or default_http_client_factory
        self._client: httpx.AsyncClient | None = None
        self._refresh_lock = refresh_lock or asyncio.Lock()
        self._token_loader = token_loader
        self._on_tokens_refreshed = on_tokens_refreshed
        self._on_refresh_rejected = on_refresh_rejected
        self._refresh_leeway_seconds = refresh_leeway_seconds

    @staticmethod
    async def _maybe_await(result: Any) -> Any:
        if inspect.isawaitable(result):
            return await result
        return result

    async def __aenter__(self) -> "LocalIoTCloudClient":
        self._client = self._http_client_factory(self.verify_tls, self.timeout_seconds)
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close the underlying httpx.AsyncClient if owned by this instance."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def _get_client(self) -> tuple[httpx.AsyncClient, bool]:
        if self._client is not None:
            return self._client, False
        return self._http_client_factory(self.verify_tls, self.timeout_seconds), True

    def _build_api_url(self, path: str) -> str:
        normalized = "/" + path.lstrip("/")
        return f"{self.base_url}{self.api_prefix}{normalized}"

    def _auth_headers(self) -> dict[str, str]:
        if not self.access_token:
            return {}
        if self.auth_mode == "api_key":
            return {"X-API-Key": self.access_token}
        return {"Authorization": f"Bearer {self.access_token}"}

    async def _execute_request(
        self,
        client: httpx.AsyncClient,
        method: str,
        url: str,
        *,
        json: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        try:
            return await client.request(
                method,
                url,
                json=json,
                params=params,
                headers=headers or {},
            )
        except (httpx.ConnectError, httpx.TimeoutException) as exc:
            raise CloudClientConnectionError(f"Cloud server unreachable: {exc}") from exc
        except httpx.HTTPError as exc:
            raise CloudClientResponseError(f"HTTP client error: {exc}") from exc

    async def _send(
        self,
        method: str,
        url: str,
        *,
        json: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        include_auth: bool = True,
        retry_on_401: bool = True,
    ) -> httpx.Response:
        client, owns_client = self._get_client()
        try:
            if (
                include_auth
                and retry_on_401
                and self.auth_mode != "api_key"
                and (
                    (not self.access_token and self.refresh_token)
                    or (
                        self.access_token
                        and self.refresh_token
                        and is_token_expired(
                            self.access_token_expires_at,
                            leeway_seconds=self._refresh_leeway_seconds,
                        )
                    )
                )
            ):
                await self._refresh_with_coordination(
                    failed_access_token=self.access_token,
                    force_refresh=False,
                )

            used_access_token = self.access_token
            headers = self._auth_headers() if include_auth else {}
            response = await self._execute_request(
                client,
                method,
                url,
                json=json,
                params=params,
                headers=headers,
            )

            if (
                response.status_code == 401
                and include_auth
                and retry_on_401
                and self.auth_mode != "api_key"
                and (self.refresh_token or self._token_loader is not None)
            ):
                if self.refresh_token is None and self._token_loader is not None:
                    _, latest_refresh, _ = await self._maybe_await(self._token_loader())
                    if not latest_refresh:
                        return response
                await self._refresh_with_coordination(
                    failed_access_token=used_access_token,
                    force_refresh=True,
                )
                headers = self._auth_headers()
                response = await self._execute_request(
                    client,
                    method,
                    url,
                    json=json,
                    params=params,
                    headers=headers,
                )

            return response
        finally:
            if owns_client:
                await client.aclose()

    async def probe_health(self) -> httpx.Response:
        """Probe `/health` (falling back to `/healthz` on 404) on the cloud server."""
        resp = await self._send("GET", f"{self.base_url}/health", retry_on_401=False)
        if resp.status_code == 404:
            resp = await self._send("GET", f"{self.base_url}/healthz", retry_on_401=False)
        return resp

    async def login(
        self,
        email: str,
        password: str,
        login_path: str = "/auth/login",
    ) -> CloudTokens:
        """Authenticate against LocalIoTCloud using email and password JSON payload."""
        url = self._build_api_url(login_path)
        response = await self._send(
            "POST",
            url,
            json={"email": email, "password": password},
            include_auth=False,
            retry_on_401=False,
        )
        if response.status_code in (401, 403):
            raise CloudClientAuthError(
                f"Authentication rejected with HTTP {response.status_code}"
            )
        if response.status_code >= 400:
            raise CloudClientResponseError(
                f"Authentication failed with HTTP {response.status_code}",
                status_code=response.status_code,
            )

        body = response.json() if response.content else {}
        access_token = body.get("access_token") or body.get("token")
        if not access_token:
            raise CloudClientResponseError("Cloud login response did not include an access token")

        refresh_token = body.get("refresh_token")
        token_type = body.get("token_type") or "bearer"
        raw_expires_in = body.get("expires_in")
        expires_in = int(raw_expires_in) if isinstance(raw_expires_in, (int, float)) else None
        expires_at = extract_token_expiry(access_token, expires_in=expires_in)

        self.access_token = access_token
        self.refresh_token = refresh_token
        self.access_token_expires_at = expires_at
        return CloudTokens(
            access_token=access_token,
            refresh_token=refresh_token,
            token_type=token_type,
            expires_in=expires_in,
            expires_at=expires_at,
        )

    async def _refresh_with_coordination(
        self,
        *,
        refresh_token: str | None = None,
        refresh_path: str = "/auth/refresh",
        failed_access_token: str | None = None,
        force_refresh: bool = True,
    ) -> CloudTokens:
        async with self._refresh_lock:
            had_refresh_before = bool(refresh_token or self.refresh_token)
            if refresh_token is None and self._token_loader is not None:
                latest_access, latest_refresh, latest_exp = await self._maybe_await(
                    self._token_loader()
                )
                normalized_exp = _normalize_utc(latest_exp) or extract_token_expiry(latest_access)
                if (
                    latest_access
                    and not is_token_expired(
                        normalized_exp,
                        leeway_seconds=self._refresh_leeway_seconds,
                    )
                    and (not force_refresh or latest_access != failed_access_token)
                ):
                    self.access_token = latest_access
                    self.refresh_token = latest_refresh
                    self.access_token_expires_at = normalized_exp
                    return CloudTokens(
                        access_token=latest_access,
                        refresh_token=latest_refresh,
                        expires_at=normalized_exp,
                    )
                self.access_token = latest_access
                self.refresh_token = latest_refresh
                self.access_token_expires_at = normalized_exp
            elif (
                refresh_token is None
                and self.access_token
                and not is_token_expired(
                    self.access_token_expires_at,
                    leeway_seconds=self._refresh_leeway_seconds,
                )
                and (not force_refresh or self.access_token != failed_access_token)
            ):
                return CloudTokens(
                    access_token=self.access_token,
                    refresh_token=self.refresh_token,
                    expires_at=self.access_token_expires_at,
                )

            token_to_use = refresh_token or self.refresh_token
            if not token_to_use:
                if had_refresh_before:
                    raise CloudClientRefreshRejectedError(
                        "Token refresh rejected; reauthentication required"
                    )
                raise CloudClientAuthError("No refresh token available")

            url = self._build_api_url(refresh_path)
            response = await self._send(
                "POST",
                url,
                json={"refresh_token": token_to_use},
                include_auth=False,
                retry_on_401=False,
            )
            if response.status_code in (401, 403):
                reason = f"Token refresh rejected with HTTP {response.status_code}"
                self.access_token = None
                self.refresh_token = None
                self.access_token_expires_at = None
                if self._on_refresh_rejected is not None:
                    await self._maybe_await(self._on_refresh_rejected(reason))
                raise CloudClientRefreshRejectedError(reason)
            if response.status_code >= 400:
                raise CloudClientResponseError(
                    f"Token refresh failed with HTTP {response.status_code}",
                    status_code=response.status_code,
                )

            body = response.json() if response.content else {}
            access_token = body.get("access_token") or body.get("token")
            if not access_token:
                raise CloudClientResponseError("Refresh response did not include an access token")

            new_refresh = body.get("refresh_token") or token_to_use
            token_type = body.get("token_type") or "bearer"
            raw_expires_in = body.get("expires_in")
            expires_in = int(raw_expires_in) if isinstance(raw_expires_in, (int, float)) else None
            expires_at = extract_token_expiry(access_token, expires_in=expires_in)

            self.access_token = access_token
            self.refresh_token = new_refresh
            self.access_token_expires_at = expires_at
            tokens = CloudTokens(
                access_token=access_token,
                refresh_token=new_refresh,
                token_type=token_type,
                expires_in=expires_in,
                expires_at=expires_at,
            )
            if self._on_tokens_refreshed is not None:
                await self._maybe_await(self._on_tokens_refreshed(tokens))
            return tokens

    async def refresh(
        self,
        refresh_token: str | None = None,
        refresh_path: str = "/auth/refresh",
    ) -> CloudTokens:
        """Exchange a refresh token for a fresh access token (single-flight coordinated)."""
        return await self._refresh_with_coordination(
            refresh_token=refresh_token,
            refresh_path=refresh_path,
            failed_access_token=self.access_token,
            force_refresh=True,
        )

    async def get_current_user(self) -> dict[str, Any]:
        """Fetch current authenticated user profile (`GET /api/v1/auth/me`)."""
        response = await self._send("GET", self._build_api_url("/auth/me"))
        if response.status_code in (401, 403):
            raise CloudClientAuthError(f"Authorization failed (HTTP {response.status_code})")
        if response.status_code >= 400:
            raise CloudClientResponseError(
                f"Failed to fetch current user (HTTP {response.status_code})",
                status_code=response.status_code,
            )
        data = response.json() if response.content else {}
        return data if isinstance(data, dict) else {"user": data}

    async def logout(self, logout_path: str = "/auth/logout") -> bool:
        """Invalidate session on the cloud server if supported and clear local tokens."""
        url = self._build_api_url(logout_path)
        payload = {"refresh_token": self.refresh_token} if self.refresh_token else None
        ok = False
        try:
            response = await self._send(
                "POST",
                url,
                json=payload,
                include_auth=True,
                retry_on_401=False,
            )
            ok = response.status_code < 400
        except CloudClientError:
            ok = False
        finally:
            self.access_token = None
            self.refresh_token = None
            self.access_token_expires_at = None
        return ok

    async def get_paginated(
        self,
        path: str,
        page_size: int = 50,
        max_pages: int = 100,
    ) -> list[dict[str, Any]]:
        """Collect all resource items across paginated LocalIoTCloud list responses."""
        url = self._build_api_url(path)
        collected: list[dict[str, Any]] = []

        for page in range(1, max_pages + 1):
            response = await self._send(
                "GET",
                url,
                params={"page": page, "page_size": page_size},
            )
            if response.status_code in (401, 403):
                raise CloudClientAuthError(f"Authorization failed (HTTP {response.status_code})")
            if response.status_code >= 400:
                raise CloudClientResponseError(
                    f"Endpoint returned HTTP {response.status_code}",
                    status_code=response.status_code,
                )

            payload = response.json() if response.content else []
            if isinstance(payload, list):
                collected.extend(entry for entry in payload if isinstance(entry, dict))
                break

            if not isinstance(payload, dict):
                break

            batch = payload.get("items")
            if batch is None:
                batch = payload.get("data")
            if batch is None:
                batch = payload.get("results")
            if not isinstance(batch, list) or not batch:
                break

            collected.extend(entry for entry in batch if isinstance(entry, dict))

            total_pages = payload.get("pages") or payload.get("total_pages")
            total_items = payload.get("total")
            has_next = payload.get("has_next")
            next_link = payload.get("next")

            if total_pages is not None and page >= int(total_pages):
                break
            if total_items is not None and len(collected) >= int(total_items):
                break
            if has_next is False:
                break
            if has_next is None and next_link is None and total_pages is None and total_items is None:
                if len(batch) < page_size:
                    break

        return collected

    async def list_organizations(self) -> list[dict[str, Any]]:
        """List accessible organizations (`GET /api/v1/organizations/`)."""
        return await self.get_paginated("/organizations/")

    async def list_tenants(self, organization_id: str | None = None) -> list[dict[str, Any]]:
        """List accessible tenants under an organization (or top-level fallback)."""
        path = (
            f"/organizations/{organization_id}/tenants/"
            if organization_id
            else "/tenants/"
        )
        return await self.get_paginated(path)

    async def list_projects(self, tenant_id: str | None = None) -> list[dict[str, Any]]:
        """List accessible projects under a tenant (or top-level fallback)."""
        path = f"/tenants/{tenant_id}/projects/" if tenant_id else "/projects/"
        return await self.get_paginated(path)

    async def list_gateways(self, project_id: str) -> list[dict[str, Any]]:
        """List gateways under a cloud project (`GET /api/v1/projects/{id}/gateways/`)."""
        return await self.get_paginated(f"/projects/{project_id}/gateways/")

    async def list_devices(self, gateway_id: str) -> list[dict[str, Any]]:
        """List devices under a cloud gateway (`GET /api/v1/gateways/{id}/devices/`)."""
        return await self.get_paginated(f"/gateways/{gateway_id}/devices/")

    async def list_all_devices(self) -> list[dict[str, Any]]:
        """List all accessible cloud devices (`GET /api/v1/devices/`)."""
        return await self.get_paginated("/devices/")

    async def list_sensors(self, device_id: str) -> list[dict[str, Any]]:
        """List sensors under a cloud device (`GET /api/v1/devices/{id}/sensors/`)."""
        return await self.get_paginated(f"/devices/{device_id}/sensors/")

    async def _request_json(
        self,
        method: str,
        path: str,
        *,
        json: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ) -> Any:
        response = await self._send(
            method,
            self._build_api_url(path),
            json=json,
            params=params,
        )
        if response.status_code in (401, 403):
            raise CloudClientAuthError(f"Authorization failed (HTTP {response.status_code})")
        if response.status_code >= 400:
            raise CloudClientResponseError(
                f"Endpoint {path} returned HTTP {response.status_code}",
                status_code=response.status_code,
            )
        return response.json() if response.content else {}

    async def get_device(self, device_id: str) -> dict[str, Any]:
        """Fetch cloud device details (`GET /api/v1/devices/{id}`)."""
        data = await self._request_json("GET", f"/devices/{device_id}")
        return data if isinstance(data, dict) else {}

    async def get_device_capabilities(self, device_id: str) -> dict[str, Any]:
        """Fetch registered command capabilities for a device."""
        data = await self._request_json("GET", f"/devices/{device_id}/capabilities")
        return data if isinstance(data, dict) else {}

    async def update_device_capabilities(
        self,
        device_id: str,
        capabilities: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Replace registered command capabilities for a device on PC1."""
        data = await self._request_json(
            "PUT",
            f"/devices/{device_id}/capabilities",
            json={"capabilities": capabilities},
        )
        return data if isinstance(data, dict) else {}

    async def get_device_telemetry_history(
        self,
        device_id: str,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Fetch historical telemetry points for a cloud device."""
        data = await self._request_json(
            "GET",
            f"/devices/{device_id}/telemetry/history",
            params={"limit": limit},
        )
        return data if isinstance(data, dict) else {}

    async def list_device_commands(
        self,
        device_id: str,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Fetch cloud command history for a device (`GET /api/v1/commands/device/{id}`)."""
        data = await self._request_json(
            "GET",
            f"/commands/device/{device_id}",
            params={"limit": limit},
        )
        return data if isinstance(data, list) else []

    async def issue_device_command(
        self,
        device_id: str,
        command_type: str,
        payload: dict[str, Any] | None = None,
        expires_in_seconds: int | None = None,
    ) -> dict[str, Any]:
        """Issue a cloud-to-device command (`POST /api/v1/commands/{id}`)."""
        body: dict[str, Any] = {"command_type": command_type}
        if payload is not None:
            body["payload"] = payload
        if expires_in_seconds is not None:
            body["expires_in_seconds"] = expires_in_seconds
        data = await self._request_json("POST", f"/commands/{device_id}", json=body)
        return data if isinstance(data, dict) else {}
