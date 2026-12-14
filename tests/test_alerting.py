import asyncio
from email.mime.text import MIMEText

import aiohttp
import pytest
from aiohttp import web

import detection.alert as alert_module
from core.session import Session
from detection.alert import AlertSystem
from tests.test_platform import _start_app


def _module() -> AlertSystem:
    return AlertSystem(Session(module="alert"), None)


async def _serve(handler):
    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", handler)
    return await _start_app(app)


def test_alert_events_and_recent_alerts_are_bounded():
    module = _module()
    module._on_alert_event(event="detect_alert", value=1)
    assert module.get_stats()["queue_size"] == 1

    async def drain():
        await module._process_queue()

    asyncio.run(drain())
    assert module.get_stats()["queue_size"] == 0
    assert module.get_stats()["alerts_sent"] == 1

    async def flood():
        for index in range(120):
            module.send_alert(f"title-{index}", "message", metadata={"index": index})
        await module._process_queue()

    asyncio.run(flood())
    recent = module.get_recent_alerts(limit=200)
    assert len(recent) == 100
    assert recent[-1]["title"] == "title-119"
    stats = module.get_stats()
    assert stats["alerts_sent"] == 121
    assert stats["webhooks_sent"] == 0
    assert stats["errors"] == 0


@pytest.mark.asyncio
async def test_webhook_retries_then_succeeds():
    calls = []

    async def handler(request):
        calls.append(await request.json())
        if len(calls) == 1:
            return web.Response(status=500)
        return web.Response(text="ok")

    server, url = await _serve(handler)
    module = _module()
    module._webhook_url = url
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=5)) as http:
            module._http = http
            await module._dispatch_alert({"title": "CPU spike", "message": "threshold crossed", "severity": "critical"})
    finally:
        await server.cleanup()
    assert len(calls) == 2
    assert calls[0]["severity"] == "critical"
    assert module.get_stats()["webhooks_sent"] == 1
    assert module.get_stats()["errors"] == 0


@pytest.mark.asyncio
async def test_webhook_failures_are_counted():
    module = _module()
    module._webhook_url = "http://127.0.0.1:1"
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=0.5)) as http:
        module._http = http
        await module._dispatch_alert({"event": "detect_anomaly", "data": {"pps": 10}})
    stats = module.get_stats()
    assert stats["alerts_sent"] == 1
    assert stats["errors"] == 1
    assert stats["webhooks_sent"] == 0


@pytest.mark.asyncio
async def test_slack_payload_uses_severity_color():
    received = []

    async def handler(request):
        received.append(await request.json())
        return web.Response(text="ok")

    server, url = await _serve(handler)
    module = _module()
    module._slack_webhook = url
    try:
        await module._dispatch_alert({"title": "Flood", "message": "SYN flood", "severity": "info"})
    finally:
        await server.cleanup()
    assert received[0]["attachments"][0]["color"] == "#36a64f"
    assert received[0]["attachments"][0]["title"] == "Flood"
    assert module.get_stats()["slack_sent"] == 1


@pytest.mark.asyncio
async def test_email_dispatch_uses_smtp_sender(monkeypatch):
    module = _module()
    sent: list[MIMEText] = []

    def fake_send(msg: MIMEText) -> None:
        sent.append(msg)
        module._stats["emails_sent"] += 1

    monkeypatch.setattr(module, "_smtp_send", fake_send)
    module._email_to = "ops@example.test"
    module._email_from = "tool@example.test"
    module._smtp_host = "smtp.example.test"
    await module._dispatch_alert({"title": "Alert", "message": "body"})
    assert len(sent) == 1
    assert sent[0]["To"] == "ops@example.test"
    assert sent[0]["Subject"] == "[DDoS Toolkit] Alert"
    assert module.get_stats()["emails_sent"] == 1


@pytest.mark.asyncio
async def test_email_errors_are_logged_not_raised(monkeypatch):
    module = _module()

    def broken(_msg: MIMEText) -> None:
        raise RuntimeError("smtp down")

    monkeypatch.setattr(module, "_smtp_send", broken)
    module._email_to = "ops@example.test"
    module._email_from = "tool@example.test"
    module._smtp_host = "smtp.example.test"
    await module._dispatch_alert({"title": "Alert", "message": "body"})
    assert module.get_stats()["alerts_sent"] == 1


def test_smtp_send_uses_starttls_and_login(monkeypatch):
    calls: dict[str, object] = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            calls["host"] = host
            calls["port"] = port
            calls["timeout"] = timeout

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def starttls(self):
            calls["starttls"] = True

        def login(self, user, password):
            calls["login"] = (user, password)

        def send_message(self, msg):
            calls["message"] = msg

    monkeypatch.setattr(alert_module.smtplib, "SMTP", FakeSMTP)
    module = _module()
    module._smtp_host = "smtp.example.test"
    module._smtp_port = 2525
    module._smtp_user = "user"
    module._smtp_pass = "secret"
    module._smtp_send(MIMEText("body"))
    assert calls["host"] == "smtp.example.test"
    assert calls["port"] == 2525
    assert calls["starttls"] is True
    assert calls["login"] == ("user", "secret")
    assert module.get_stats()["emails_sent"] == 1


def test_alert_system_start_and_stop_dispatches_event():
    async def scenario():
        module = _module()
        task = asyncio.create_task(module.start())
        try:
            await asyncio.sleep(0.05)
            module.send_alert("queued", "message")
            await asyncio.sleep(0.4)
        finally:
            module.session.stop()
            await asyncio.wait_for(task, timeout=5)
        return module

    module = asyncio.run(scenario())
    assert module.get_stats()["alerts_sent"] >= 1
    assert module._http is None or module._http.closed
