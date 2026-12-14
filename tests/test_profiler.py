import pytest
from aiohttp import web

from tests.test_platform import _start_app
from utils.ip_utils import parse_target as _parse_target
from utils.target_profiler import TargetProfile, _generate_suggestions, scan_target


async def _serve(handler):
    app = web.Application()
    app.router.add_route("*", "/{path:.*}", handler)
    return await _start_app(app)


@pytest.mark.asyncio
async def test_scan_target_detects_tech_waf_and_suggestions():
    async def handler(request):
        return web.Response(
            text="ok",
            headers=[
                ("Server", "nginx"),
                ("X-Powered-By", "Express"),
                ("cf-ray", "abc"),
                ("X-Akamai-Transformed", "1"),
                ("Set-Cookie", "laravel_session=x; Path=/"),
                ("Set-Cookie", "cf_clearance=y; Path=/"),
            ],
        )

    server, url = await _serve(handler)
    try:
        profile = await scan_target(url, scan_ports=False, timeout=5)
    finally:
        await server.cleanup()
    assert profile.status_code == 200
    assert "nginx" in profile.tech_stack
    assert "Cloudflare" in profile.tech_stack
    assert "Cloudflare WAF" in profile.waf
    assert profile.server == "nginx"
    assert profile.suggested_attacks
    data = profile.to_dict()
    assert data["status"] == 200


@pytest.mark.asyncio
async def test_scan_target_rate_limited_and_unreachable():
    async def handler(request):
        return web.Response(status=429, text="slow down")

    server, url = await _serve(handler)
    try:
        profile = await scan_target(url, scan_ports=False, timeout=5)
    finally:
        await server.cleanup()
    assert profile.rate_limited

    profile = await scan_target("http://127.0.0.1:1", scan_ports=False, timeout=2)
    assert profile.status_code == 0
    assert profile.errors


def test_suggestions_cover_branches():
    profile = TargetProfile()
    profile.port = 80
    profile.status_code = 200
    _generate_suggestions(profile)
    names = {item["attack"] for item in profile.suggested_attacks}
    assert "http_flood" in names
    assert any(item["priority"] == "high" for item in profile.suggested_attacks)

    profile = TargetProfile()
    profile.status_code = 200
    profile.is_https = True
    profile.open_ports = [443]
    profile.tech_stack = ["nginx"]
    profile.waf = ["Cloudflare WAF"]
    profile.server = "cloudflare"
    profile.port = 443
    _generate_suggestions(profile)
    assert any(item["reason"].startswith("WAF") for item in profile.suggested_attacks)
    assert any("Cloudflare" in item["reason"] for item in profile.suggested_attacks)


def test_parse_target_forms():
    assert _parse_target("https://host:443/x") == ("host", 443, True)
    assert _parse_target("http://host") == ("host", 80, True)
    assert _parse_target("host:8080") == ("host", 8080, False)
