from typing import Any, cast

import pytest
from dashboard.model import (
    DashboardError,
    ProbeResult,
    RateTracker,
    build_dashboard_target,
    normalize_url,
    probe_health,
    probe_target,
    sparkline,
)


@pytest.fixture
def private_dns(monkeypatch):
    monkeypatch.setattr("dashboard.model.resolve_addresses", lambda host: ["127.0.0.1"])
    monkeypatch.setattr("core.targets._resolve", lambda host: ["127.0.0.1"])


@pytest.fixture
def public_dns(monkeypatch):
    monkeypatch.setattr("dashboard.model.resolve_addresses", lambda host: ["93.184.216.34"])
    monkeypatch.setattr("core.targets._resolve", lambda host: ["93.184.216.34"])


def test_normalize_url_adds_local_and_public_schemes(monkeypatch):
    monkeypatch.setattr("dashboard.model.resolve_addresses", lambda host: ["127.0.0.1"])
    assert normalize_url("127.0.0.1:8080/x") == "http://127.0.0.1:8080/x"
    monkeypatch.setattr("dashboard.model.resolve_addresses", lambda host: ["93.184.216.34"])
    assert normalize_url("example.com") == "https://example.com"
    assert normalize_url("https://example.com/a?b=1") == "https://example.com/a?b=1"


def test_normalize_url_rejects_empty_and_unusable():
    with pytest.raises(DashboardError):
        normalize_url("   ")
    with pytest.raises(DashboardError):
        normalize_url("ftp://example.com")
    with pytest.raises(DashboardError):
        normalize_url("http://0.0.0.0/")


def test_private_target_is_allowed_without_opt_in(private_dns):
    built = build_dashboard_target("http://127.0.0.1:8000/", allow_public=False, rate=50, concurrent=10, duration=5)
    assert built.is_public is False
    assert built.rate == 50
    assert built.concurrent == 10
    assert built.limits.max_rps == 50
    assert built.max_requests == 0
    assert built.warnings == []


def test_public_target_requires_explicit_opt_in(public_dns):
    with pytest.raises(DashboardError) as error:
        build_dashboard_target("https://example.com/", allow_public=False, rate=10, concurrent=2, duration=5)
    assert "--allow-public" in str(error.value)


def test_public_target_gets_capped_and_warned(public_dns):
    built = build_dashboard_target(
        "https://example.com/",
        allow_public=True,
        rate=5_000,
        concurrent=1_000,
        duration=600,
    )
    assert built.is_public is True
    assert built.rate == 500
    assert built.concurrent == 200
    assert built.duration == 120
    assert built.max_requests == 50_000
    assert built.limits.max_rps == 500
    assert built.limits.max_packets == 50_000
    assert any("panel sınırı" in warning for warning in built.warnings)
    assert any("istek tavanı" in warning for warning in built.warnings)
    assert any("IP" in warning for warning in built.warnings)


def test_build_target_rejects_bad_numbers(private_dns):
    with pytest.raises(DashboardError):
        build_dashboard_target("http://127.0.0.1/", allow_public=False, rate=0, concurrent=1, duration=5)
    with pytest.raises(DashboardError):
        build_dashboard_target("http://127.0.0.1/", allow_public=False, rate=1, concurrent=1, duration=0)


def test_rate_tracker_samples_cumulative_counters():
    tracker = RateTracker(interval=1.0, history=3)
    assert tracker.sample(0, 0, 0.0, now=0.0).rps == 0.0
    sample = tracker.sample(100, 2, 12.0, now=1.0)
    assert sample.rps == 100.0
    assert sample.delta_attempts == 100
    assert sample.error_rate == 2.0
    assert tracker.sample(150, 3, 14.0, now=1.5).rps == 100.0
    slower = tracker.sample(250, 3, 20.0, now=4.0)
    assert slower.rps == pytest.approx(50.0)
    assert tracker.rps == [100.0, pytest.approx(50.0)]
    tracker.reset()
    assert tracker.rps == []
    assert tracker.latest.rps == 0.0


def test_sparkline_handles_empty_flat_and_rising_series():
    assert sparkline([]) == ""
    assert sparkline([5, 5, 5]) == "▁▁▁"
    assert sparkline([0, 7]) == "▁█"
    assert sparkline([0, 1, 2, 3], width=2) == "▁█"
    assert sparkline([0, 1, 2, 3]) == "▁▃▅█"


def test_probe_health_labels():
    def probe(status):
        return ProbeResult(at=0.0, status=status, latency_ms=10.0, error=None)

    assert probe_health([]) == "bekleniyor"
    assert probe_health([probe(200), probe(204), probe(301)]) == "UP"
    assert probe_health([probe(503), probe(200), probe(200)]) == "DEGRADED"
    assert probe_health([probe(None), probe(None), probe(None)]) == "DOWN"
    slow = ProbeResult(at=0.0, status=200, latency_ms=1_500.0, error=None)
    assert probe_health([slow]) == "SLOW"


@pytest.mark.asyncio
async def test_probe_target_reports_status_and_failures():
    from aiohttp import web

    async def busy(request):
        return web.Response(status=503, text="busy")

    app = web.Application()
    app.router.add_get("/", busy)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    server = cast(Any, site._server)
    assert server is not None and server.sockets
    port = server.sockets[0].getsockname()[1]
    try:
        result = await probe_target(f"http://127.0.0.1:{port}/")
        assert result.status == 503
        assert result.reachable is True
        assert result.healthy is False
        assert result.verdict == "ERROR 503"
        assert result.error is None
    finally:
        await runner.cleanup()

    down = await probe_target("http://127.0.0.1:1/", timeout=0.5)
    assert down.status is None
    assert down.reachable is False
    assert down.verdict == "DOWN"
    assert down.error


@pytest.mark.asyncio
async def test_dashboard_screen_runs_against_local_target():
    from aiohttp import web
    from textual.widgets import Input

    from ui.app import DDoSToolkitApp
    from ui.screens.dashboard import DashboardScreen

    async def handler(request):
        return web.Response(text="ok")

    server_app = web.Application()
    server_app.router.add_get("/", handler)
    runner = web.AppRunner(server_app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    server = cast(Any, site._server)
    assert server is not None and server.sockets
    port = server.sockets[0].getsockname()[1]

    app = DDoSToolkitApp(dashboard={"workers": 1})
    try:
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.2)
            screen = app.screen
            assert isinstance(screen, DashboardScreen)
            screen.query_one("#url", Input).value = f"http://127.0.0.1:{port}/"
            screen.query_one("#rate", Input).value = "20"
            screen.query_one("#concurrent", Input).value = "4"
            screen.query_one("#duration", Input).value = "1.5s"
            screen.action_start()
            await pilot.pause(0.6)
            assert screen._session is not None
            assert screen._run_active is True
            await pilot.pause(3.0)
            assert screen._run_active is False
            assert screen._result is not None
            assert screen._result["status"] == "passed"
            assert screen._result["metrics"]["requests_attempted"] > 0
            assert screen._probe_result is not None
            assert screen._probe_result.status == 200
            assert any("bitti" in line for line in screen._log_lines)
            sender = str(screen.query_one("#sender-body").content)
            assert "RPS" in sender and "p95" in sender
    finally:
        await runner.cleanup()


@pytest.mark.asyncio
async def test_dashboard_screen_requires_public_authorization(monkeypatch):
    from dashboard.model import DashboardTarget

    from core.targets import TargetLimits
    from ui.app import DDoSToolkitApp
    from ui.screens.dashboard import DashboardScreen

    fake = DashboardTarget(
        registry=None,  # type: ignore[arg-type]
        target_id="fake",
        endpoint="https://example.com/",
        is_public=True,
        warnings=[],
        limits=TargetLimits(),
        rate=10,
        concurrent=2,
        duration=5,
    )
    from ui.screens import dashboard as dashboard_screen

    monkeypatch.setattr(dashboard_screen, "build_dashboard_target", lambda *args, **kwargs: fake)
    app = DDoSToolkitApp(dashboard={"workers": 1})
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause(0.2)
        screen = app.screen
        assert isinstance(screen, DashboardScreen)
        screen.action_start()
        await pilot.pause(0.5)
        assert screen._run_active is False
        assert screen._runner_task is None
        assert any("yetkiliyim" in line for line in screen._log_lines)


def test_dashboard_cli_wires_config(monkeypatch):
    import ddos
    from click.testing import CliRunner

    captured: dict[str, Any] = {}
    monkeypatch.setattr("ui.app.run_dashboard", lambda **kwargs: captured.update(kwargs))
    result = CliRunner().invoke(
        ddos.cli,
        [
            "dashboard",
            "--target",
            "http://127.0.0.1:8000",
            "--rate",
            "42",
            "--duration",
            "45s",
            "--workers",
            "3",
        ],
    )
    assert result.exit_code == 0, result.output
    assert captured == {
        "target": "http://127.0.0.1:8000",
        "rate": 42,
        "concurrent": 20,
        "duration": 45.0,
        "workers": 3,
        "allow_public": False,
    }


@pytest.mark.asyncio
async def test_main_menu_opens_dashboard():
    from ui.app import DDoSToolkitApp
    from ui.screens.dashboard import DashboardScreen
    from ui.screens.main_menu import MainMenuScreen

    app = DDoSToolkitApp()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause(0.2)
        await pilot.press("l")
        await pilot.pause(0.3)
        assert isinstance(app.screen, DashboardScreen)
        await pilot.press("escape")
        await pilot.pause(0.3)
        assert isinstance(app.screen, MainMenuScreen)


@pytest.mark.asyncio
async def test_standalone_dashboard_escape_exits_app():
    from ui.app import DDoSToolkitApp
    from ui.screens.dashboard import DashboardScreen

    app = DDoSToolkitApp(dashboard={"standalone": True})
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause(0.2)
        assert isinstance(app.screen, DashboardScreen)
        await pilot.press("escape")
        await pilot.pause(0.3)
        assert app._exit is True
