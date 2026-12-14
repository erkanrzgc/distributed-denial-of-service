from __future__ import annotations

import ssl
from pathlib import Path
from typing import Any, Optional

import aiohttp

from core.targets import ObserverConfig


class ObserverError(RuntimeError):
    pass


class ObserverClient:
    """mTLS client for the target-side observer API."""

    def __init__(self, config: ObserverConfig) -> None:
        self.config = config
        self._ssl = self._ssl_context()

    def _ssl_context(self) -> ssl.SSLContext | bool:
        if self.config.url.startswith("http://"):
            return False
        if not self.config.mtls:
            return ssl.create_default_context()
        for path in (self.config.ca_cert, self.config.client_cert, self.config.client_key):
            if not path or not Path(path).is_file():
                raise ObserverError(f"observer certificate is missing: {path or '<unset>'}")
        assert self.config.ca_cert and self.config.client_cert and self.config.client_key
        context = ssl.create_default_context(cafile=self.config.ca_cert)
        context.load_cert_chain(self.config.client_cert, self.config.client_key)
        context.check_hostname = True
        return context

    async def _request(
        self, method: str, path: str, payload: Optional[dict[str, Any]] = None
    ) -> dict[str, Any]:
        timeout = aiohttp.ClientTimeout(total=self.config.timeout)
        connector = aiohttp.TCPConnector(ssl=self._ssl, limit=4)
        try:
            async with aiohttp.ClientSession(timeout=timeout, connector=connector) as session:
                async with session.request(
                    method, f"{self.config.url}{path}", json=payload
                ) as response:
                    if response.status >= 400:
                        raise ObserverError(f"observer returned HTTP {response.status}")
                    if response.content_type == "application/json":
                        return await response.json()
                    return {"ok": True}
        except (aiohttp.ClientError, TimeoutError, ssl.SSLError) as exc:
            raise ObserverError(f"observer connection failed: {exc}") from exc

    async def health(self) -> dict[str, Any]:
        return await self._request("GET", "/v1/health")

    async def start_run(self, run_id: str, metadata: dict[str, Any]) -> dict[str, Any]:
        return await self._request("POST", f"/v1/runs/{run_id}/start", metadata)

    async def metrics(self, run_id: str) -> dict[str, Any]:
        return await self._request("GET", f"/v1/runs/{run_id}/metrics")

    async def stop_run(self, run_id: str) -> dict[str, Any]:
        return await self._request("POST", f"/v1/runs/{run_id}/stop", {})
