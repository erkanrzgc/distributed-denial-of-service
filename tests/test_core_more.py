import asyncio

import pytest

from core.config import ToolkitConfig
from core.engine import BaseModule, ModuleRegistry
from core.events import EventBus, EventType
from core.rate_controller import GlobalRateController
from core.session import Session, SessionStatus
from core.targets import TargetLimits, TargetRegistry, _is_ip, make_ephemeral_lab_target
from utils.network import bandwidth_test, check_port, get_interfaces, resolve_host


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def test_rate_controller_ramp_and_samples():
    clock = FakeClock()
    controller = GlobalRateController(100, ramp_start=10, ramp_duration=1, clock=clock)
    assert controller.current_rate() == 10
    clock.now = 0.5
    assert 10 < controller.current_rate() < 100
    clock.now = 2
    assert controller.current_rate() == 100
    with pytest.raises(ValueError):
        GlobalRateController(0)


def test_module_registry_get_and_discovery():
    registry = ModuleRegistry()

    class Module(BaseModule):
        name = "x"

        async def run(self, **kwargs):
            pass

    registry.register_attack(Module)
    assert registry.get_module("x", "attack") is Module
    assert registry.get_module("x", "defense") is None
    assert registry.get_module("missing") is None


def test_module_start_failure_sets_failed():
    class Broken(BaseModule):
        name = "broken"

        async def run(self, **kwargs):
            raise RuntimeError("boom")

    session = Session(module="broken")
    asyncio.run(Broken(session, EventBus()).start())
    assert session.status == SessionStatus.FAILED
    assert session.error_message is not None and "boom" in session.error_message


def test_session_pause_resume_stop():
    session = Session(module="x")
    session.start()
    session.pause()
    assert session.status == SessionStatus.PAUSED and session.is_paused
    session.resume()
    assert session.status == SessionStatus.RUNNING
    session.stop()
    assert session.is_stopped and session.duration >= 0
    assert session.to_dict()["status"] == "completed"


def test_config_validation_on_assignment():
    config = ToolkitConfig()
    config.attack.default_rate = 5
    assert config.get("attack.default_rate") == 5
    with pytest.raises(ValueError):
        config.attack.default_rate = 0
    assert config.get("missing.path", "fallback") == "fallback"


def test_target_registry_duplicates_and_unknown():
    first = make_ephemeral_lab_target("same", "127.0.0.1", TargetLimits())
    from core.targets import TargetValidationError

    with pytest.raises(TargetValidationError):
        TargetRegistry([first, first])
    registry = TargetRegistry([first])
    with pytest.raises(TargetValidationError):
        registry.get("nope")


def test_ephemeral_public_requires_flag():
    with pytest.raises(Exception, match="allow-public"):
        make_ephemeral_lab_target("x", "8.8.8.8", TargetLimits())
    target = make_ephemeral_lab_target("x", "8.8.8.8", TargetLimits(), allow_public=True)
    assert target.allowed_cidrs == ["8.8.8.8/32"]
    assert _is_ip("8.8.8.8") and not _is_ip("example.com")


def test_network_helpers():
    assert get_interfaces()
    host, port = resolve_host("127.0.0.1", 80)
    assert host == "127.0.0.1" and port == 80


@pytest.mark.asyncio
async def test_check_port_and_bandwidth():
    async def sink(reader, writer):
        while await reader.read(65536):
            pass
        writer.close()

    server = await asyncio.start_server(sink, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        assert await check_port("127.0.0.1", port)
        assert await bandwidth_test("127.0.0.1", 0.2) >= 0
    finally:
        server.close()
        await server.wait_closed()
    assert not await check_port("127.0.0.1", port)


def test_event_bus_async_publish_loop():
    bus = EventBus()
    seen = []

    async def main():
        await bus.start()
        bus.subscribe(EventType.SHUTDOWN, lambda **data: seen.append(data["x"]))
        await bus.publish(EventType.SHUTDOWN, x=1)
        await asyncio.sleep(0.2)
        await bus.stop()

    asyncio.run(main())
    assert seen == [1]
