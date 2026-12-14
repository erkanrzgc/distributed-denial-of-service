import pytest
from aiohttp import web

from core.targets import ObserverConfig
from observer.client import ObserverClient, ObserverError
from tests.test_platform import _start_app


async def _serve(handler):
    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", handler)
    return await _start_app(app)


@pytest.mark.asyncio
async def test_observer_client_surfaces_http_errors():
    async def handler(request):
        return web.Response(status=503, text="unavailable")

    server, url = await _serve(handler)
    client = ObserverClient(ObserverConfig(url=url, mtls=False))
    try:
        with pytest.raises(ObserverError, match="HTTP 503"):
            await client.health()
    finally:
        await server.cleanup()


@pytest.mark.asyncio
async def test_observer_client_accepts_plain_text_responses():
    async def handler(request):
        return web.Response(text="ok", content_type="text/plain")

    server, url = await _serve(handler)
    client = ObserverClient(ObserverConfig(url=url, mtls=False))
    try:
        assert await client.start_run("run-plain", {"scenario": "http"}) == {"ok": True}
    finally:
        await server.cleanup()
    assert client._ssl is False


@pytest.mark.asyncio
async def test_observer_client_connection_failure_is_wrapped():
    client = ObserverClient(ObserverConfig(url="http://127.0.0.1:1", mtls=False, timeout=0.5))
    with pytest.raises(ObserverError, match="connection failed"):
        await client.metrics("missing")


def test_observer_client_requires_certificate_files_for_mtls():
    config = ObserverConfig(
        url="https://127.0.0.1:4443",
        mtls=True,
        ca_cert="/nonexistent/ca.pem",
        client_cert="/nonexistent/client.pem",
        client_key="/nonexistent/client.key",
    )
    with pytest.raises(ObserverError, match="certificate is missing"):
        ObserverClient(config)


def test_observer_client_builds_tls_context_without_mtls():
    client = ObserverClient(ObserverConfig(url="https://127.0.0.1:4443", mtls=False))
    assert client._ssl is not False
    assert getattr(client._ssl, "check_hostname", False) is True
