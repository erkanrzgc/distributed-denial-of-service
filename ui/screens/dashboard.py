"""Friendly live dashboard: enter a URL, watch sender and target in real time."""

from __future__ import annotations

import asyncio
import time
from collections import deque
from typing import Any

from dashboard.model import (
    DEFAULT_DURATION,
    DashboardError,
    DashboardTarget,
    ProbeResult,
    RateTracker,
    build_dashboard_target,
    probe_health,
    probe_target,
    sparkline,
)
from rich.markup import escape
from textual.app import ComposeResult
from textual.containers import Container, Horizontal, Vertical
from textual.screen import Screen
from textual.timer import Timer
from textual.widgets import Button, Footer, Header, Input, Label, RichLog, Static, Switch

from utils.duration import parse_duration

STATUS_COLORS = {
    "UP": "green",
    "SLOW": "yellow",
    "DEGRADED": "red",
    "DOWN": "bold red",
    "bekleniyor": "dim",
}


def _num(value: int | float) -> str:
    return f"{int(value):,}".replace(",", ".")


class DashboardScreen(Screen):
    """One screen, one URL, live sender + target view."""

    CSS = """
    DashboardScreen {
        background: $surface;
    }
    #dash {
        width: 100%;
        height: 100%;
        padding: 0 1;
    }
    #form {
        height: auto;
        border: round $accent;
        padding: 0 1;
        margin: 0 0 1 0;
    }
    .form-row {
        height: 3;
        margin: 0;
    }
    .form-label {
        width: 11;
        content-align: right middle;
        padding: 0 1;
    }
    #url {
        width: 1fr;
    }
    .num {
        width: 9;
    }
    #hint {
        height: 1;
        color: $text-muted;
        padding: 0 1;
    }
    #controls {
        height: 3;
        margin: 0 0 1 0;
    }
    #panels {
        height: 1fr;
    }
    #sender-panel {
        width: 1fr;
        border: round #2ea043;
        padding: 0 1;
        margin: 0 1 0 0;
    }
    #target-panel {
        width: 1fr;
        border: round #1f6feb;
        padding: 0 1;
    }
    #log-panel {
        height: 12;
        border: round $border;
        padding: 0 1;
        margin: 1 0 0 0;
    }
    .act-btn {
        width: 18;
        margin: 0 1 0 0;
    }
    """

    BINDINGS = [
        ("f5", "start", "Başlat"),
        ("f6", "stop", "Durdur"),
        ("f7", "demo", "Lab demo"),
        ("escape", "back", "Geri"),
    ]

    def __init__(
        self,
        target: str = "",
        rate: int = 50,
        concurrent: int = 20,
        duration: float = DEFAULT_DURATION,
        workers: int = 2,
        allow_public: bool = False,
        standalone: bool = False,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self._prefill = target
        self._default_rate = rate
        self._default_concurrent = concurrent
        self._default_duration = duration
        self._workers = workers
        self._allow_public = allow_public
        self._standalone = standalone
        self._session: Any = None
        self._runner_task: asyncio.Task[Any] | None = None
        self._probe_task: asyncio.Task[Any] | None = None
        self._tick_timer: Timer | None = None
        self._tracker = RateTracker()
        self._probe_result: ProbeResult | None = None
        self._probe_history: deque[ProbeResult] = deque(maxlen=60)
        self._log_lines: list[str] = []
        self._run_active = False
        self._result: dict[str, Any] | None = None
        self._demo_runner: Any = None
        self._last_summary = 0.0
        self._verify_tls = True
        self._public = False

    # ---------------------------------------------------------------- layout

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Container(id="dash"):
            with Container(id="form"):
                with Horizontal(classes="form-row"):
                    yield Label("URL", classes="form-label")
                    yield Input(
                        value=self._prefill,
                        placeholder="https://example.com veya http://127.0.0.1:8000",
                        id="url",
                    )
                with Horizontal(classes="form-row"):
                    yield Label("RPS", classes="form-label")
                    yield Input(value=str(self._default_rate), id="rate", classes="num")
                    yield Label("eşzamanlı", classes="form-label")
                    yield Input(value=str(self._default_concurrent), id="concurrent", classes="num")
                    yield Label("süre", classes="form-label")
                    yield Input(value=f"{self._default_duration:g}s", id="duration", classes="num")
                with Horizontal(classes="form-row"):
                    yield Label("TLS", classes="form-label")
                    yield Switch(value=False, id="insecure")
                    yield Label("doğrulamayı atla (self-signed)", classes="form-label")
                    yield Switch(value=False, id="authorized")
                    yield Label("yetkiliyim (genel hedef)", classes="form-label")
                yield Static(
                    "Lab/özel adresler doğrudan çalışır. Genel hedef için "
                    "`ddos dashboard --allow-public` ve yukarıdaki yetki anahtarı gerekir.",
                    id="hint",
                )
            with Horizontal(id="controls"):
                yield Button("Başlat (F5)", id="btn_start", variant="success", classes="act-btn")
                yield Button("Durdur (F6)", id="btn_stop", variant="error", classes="act-btn", disabled=True)
                yield Button("Lab demo (F7)", id="btn_demo", variant="primary", classes="act-btn")
                yield Button("Geri (Esc)", id="btn_back", variant="default", classes="act-btn")
            with Horizontal(id="panels"):
                with Vertical(id="sender-panel"):
                    yield Static("GÖNDERİM\n\nhenüz başlamadı", id="sender-body")
                with Vertical(id="target-panel"):
                    yield Static("HEDEF\n\nhenüz kontrol yok", id="target-body")
            yield RichLog(id="log-panel", markup=True, highlight=False, wrap=True, max_lines=400)
        yield Footer()

    def on_mount(self) -> None:
        self._tick_timer = self.set_interval(0.25, self._tick)
        self._render_sender()
        self._render_target()
        if self._prefill:
            self.query_one("#btn_start", Button).focus()
        else:
            self.query_one("#url", Input).focus()

    def on_unmount(self) -> None:
        self._stop()
        if self._tick_timer is not None:
            self._tick_timer.stop()
            self._tick_timer = None

    # --------------------------------------------------------------- controls

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button = event.button.id
        if button == "btn_start":
            self.action_start()
        elif button == "btn_stop":
            self.action_stop()
        elif button == "btn_demo":
            self.action_demo()
        elif button == "btn_back":
            self.action_back()

    def action_start(self) -> None:
        if self._run_active:
            return
        asyncio.create_task(self._start_async())

    def action_stop(self) -> None:
        self._stop()

    def action_demo(self) -> None:
        if self._run_active:
            return
        asyncio.create_task(self._start_demo())

    def action_back(self) -> None:
        asyncio.create_task(self._close())

    async def _close(self) -> None:
        await self._shutdown()
        if self._standalone:
            self.app.exit()
        else:
            self.app.pop_screen()

    # ------------------------------------------------------------------- runs

    async def _start_async(self) -> None:
        if self._run_active:
            return
        try:
            rate = int(self.query_one("#rate", Input).value or "0")
            concurrent = int(self.query_one("#concurrent", Input).value or "0")
            duration = parse_duration(self.query_one("#duration", Input).value or "")
            self._verify_tls = not self.query_one("#insecure", Switch).value
            built = await asyncio.to_thread(
                build_dashboard_target,
                self.query_one("#url", Input).value,
                allow_public=self._allow_public,
                rate=rate,
                concurrent=concurrent,
                duration=duration,
            )
        except (DashboardError, ValueError) as exc:
            self._log(str(exc), "red")
            return
        if built.is_public and not self.query_one("#authorized", Switch).value:
            self._log("genel hedef: 'yetkiliyim' anahtarını açmadan başlatılmaz", "red")
            return

        self._public = built.is_public
        self._reset_run()
        self._run_active = True
        self._set_controls(running=True)
        self._log(f"başladı: {built.endpoint} ({'genel hedef' if built.is_public else 'lab/özel'})", "bold green")
        for warning in built.warnings:
            self._log(warning, "yellow")
        self._log(
            f"plan: {built.rate} RPS, {built.concurrent} eşzamanlı, {built.duration:g}s, "
            f"{self._workers} worker, TLS {'kapalı' if not self._verify_tls else 'açık'}",
            "dim",
        )
        self._runner_task = asyncio.create_task(self._run(built))
        self._probe_task = asyncio.create_task(self._probe_loop(built.endpoint, self._verify_tls))

    async def _run(self, built: DashboardTarget) -> None:
        from core.scenarios import ScenarioRunner

        params = {
            "rate": built.rate,
            "concurrent": built.concurrent,
            "duration": built.duration,
            "workers": self._workers,
            "method": "GET",
            "path": "/",
            "cache_bust": True,
            "verify_tls": self._verify_tls,
            "request_timeout": 10.0,
        }
        if built.max_requests:
            params["max_requests"] = built.max_requests
        try:
            result = await ScenarioRunner(built.registry).run(
                "http",
                built.target_id,
                "lab",
                params,
                on_session=self._bind_session,
            )
            self._result = result
            status = str(result.get("status", "?"))
            reason = result.get("abort_reason")
            color = "bold green" if status == "passed" else "bold red"
            self._log(f"bitti: {status}" + (f" — {reason}" if reason else ""), color)
            metrics = result.get("metrics") or {}
            if metrics:
                latency = metrics.get("latency_ms") or {}
                self._log(
                    f"özet: {_num(metrics.get('requests_attempted', 0))} istek, "
                    f"{metrics.get('achieved_rps', 0):.1f} RPS, "
                    f"hata %{metrics.get('error_rate_percent', 0):.2f}, "
                    f"p95 {latency.get('p95', 0):.0f}ms",
                    "bold",
                )
        except asyncio.CancelledError:
            self._log("koşu iptal edildi", "yellow")
            raise
        except Exception as exc:  # noqa: BLE001 - surfaced in the log panel
            self._log(f"hata: {type(exc).__name__}: {exc}", "red")
        finally:
            self._run_active = False
            self._set_controls(running=False)
            self._stop_probe()
            self._render_sender()
            self._render_target()

    def _bind_session(self, session: Any) -> None:
        self._session = session

    def _stop(self) -> None:
        active = self._run_active or (self._runner_task is not None and not self._runner_task.done())
        session = self._session
        if session is not None and getattr(session, "status", None) is not None:
            try:
                session.stop()
            except Exception:
                pass
        if self._runner_task is not None and not self._runner_task.done():
            self._runner_task.cancel()
        self._stop_probe()
        if active:
            self._log("durduruldu", "yellow")

    def _stop_probe(self) -> None:
        if self._probe_task is not None and not self._probe_task.done():
            self._probe_task.cancel()
        self._probe_task = None

    async def _shutdown(self) -> None:
        self._stop()
        for task in (self._runner_task,):
            if task is not None and not task.done():
                try:
                    await asyncio.wait_for(task, timeout=3)
                except (TimeoutError, asyncio.CancelledError):
                    pass
        if self._demo_runner is not None:
            try:
                await self._demo_runner.cleanup()
            except Exception:
                pass
            self._demo_runner = None

    async def _start_demo(self) -> None:
        if self._run_active:
            return
        try:
            if self._demo_runner is None:
                from aiohttp import web

                async def handler(request: web.Request) -> web.Response:
                    await asyncio.sleep(0.002)
                    return web.Response(text="ok")

                app = web.Application()
                app.router.add_get("/", handler)
                runner = web.AppRunner(app)
                await runner.setup()
                site = web.TCPSite(runner, "127.0.0.1", 0)
                await site.start()
                server = site._server
                assert server is not None and server.sockets
                port = server.sockets[0].getsockname()[1]
                self._demo_runner = runner
                self.query_one("#url", Input).value = f"http://127.0.0.1:{port}/"
                self.query_one("#rate", Input).value = "200"
                self.query_one("#duration", Input).value = "20s"
                self._log(f"lab demo sunucusu hazır: 127.0.0.1:{port}", "cyan")
            await self._start_async()
        except Exception as exc:  # noqa: BLE001 - surfaced in the log panel
            self._log(f"demo başlatılamadı: {type(exc).__name__}: {exc}", "red")

    # --------------------------------------------------------------- probing

    async def _probe_loop(self, url: str, verify_tls: bool) -> None:
        while True:
            result = await probe_target(url, verify_tls=verify_tls)
            previous = self._probe_result
            self._probe_result = result
            self._probe_history.append(result)
            if previous is not None:
                if previous.reachable and not result.reachable:
                    self._log(f"HEDEF YANIT VERMİYOR: {result.error or 'timeout'}", "bold red")
                elif not previous.reachable and result.reachable:
                    self._log(f"hedef yeniden yanıt veriyor: {result.verdict}", "bold green")
                elif previous.status != result.status and result.status is not None:
                    self._log(f"hedef durum kodu {previous.status} → {result.status}", "yellow")
            self._render_target()
            await asyncio.sleep(1.0)

    # ---------------------------------------------------------------- render

    def _tick(self) -> None:
        self._render_sender()
        self._render_target()
        session = self._session
        if session is None or not self._run_active:
            return
        stats = session.stats
        attempts = max(stats.requests_attempted, stats.packets_sent)
        now = time.monotonic()
        if attempts > 0 and now - self._last_summary >= 5.0:
            self._last_summary = now
            elapsed = session.duration
            errors = stats.errors
            rate = attempts / elapsed if elapsed > 0 else 0.0
            histogram = getattr(session, "_latency_hist", None)
            p95 = histogram.pct(95) if histogram and histogram.count else 0.0
            self._log(
                f"{elapsed:.0f}s: {_num(attempts)} istek, {rate:.0f} RPS, "
                f"hata {errors} (%{(errors / attempts * 100) if attempts else 0:.1f}), p95 {p95:.0f}ms",
                "dim",
            )

    def _render_sender(self) -> None:
        try:
            panel = self.query_one("#sender-body", Static)
        except Exception:
            return
        session = self._session
        if session is None:
            panel.update("[bold]GÖNDERİM[/]\n\nhenüz başlamadı")
            return
        stats = session.stats
        elapsed = session.duration
        attempts = max(stats.requests_attempted, stats.packets_sent)
        errors = stats.errors
        histogram = getattr(session, "_latency_hist", None)
        p50 = histogram.pct(50) if histogram and histogram.count else 0.0
        p95 = histogram.pct(95) if histogram and histogram.count else 0.0
        p99 = histogram.pct(99) if histogram and histogram.count else 0.0
        sample = self._tracker.sample(attempts, errors, p95)
        avg_rps = attempts / elapsed if elapsed > 0 else 0.0
        total = getattr(session, "config", {}).get("duration") or 0.0
        progress = f"{elapsed:.1f}s / {float(total):g}s" if total else f"{elapsed:.1f}s"

        buckets = {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, "diğer": 0}
        codes: dict[int, int] = dict(getattr(stats, "status_codes", {}) or {})
        for code, count in codes.items():
            key = f"{code // 100}xx"
            buckets[key if key in buckets else "diğer"] += count
        code_line = "  ".join(
            f"[{color}]{name} {_num(count)}[/]"
            for name, count, color in (
                ("2xx", buckets["2xx"], "green"),
                ("3xx", buckets["3xx"], "cyan"),
                ("4xx", buckets["4xx"], "yellow"),
                ("5xx", buckets["5xx"], "red"),
            )
            if count
        )
        exact = "  ".join(f"{code}={_num(count)}" for code, count in sorted(codes.items()))
        error_types = dict(getattr(stats, "error_types", {}) or {})
        errors_line = "  ".join(f"{name}={_num(count)}" for name, count in sorted(error_types.items())) or "yok"
        state = str(getattr(session.status, "value", session.status))
        state_color = "green" if state == "running" else "yellow" if state in {"paused", "completed"} else "red"

        lines = [
            "[bold]GÖNDERİM[/]",
            f"durum: [{state_color}]{state}[/]   süre: {progress}",
            f"istek: [bold]{_num(attempts)}[/]   RPS: [bold]{sample.rps:.1f}[/]   ort: {avg_rps:.1f}",
            f"başarılı: {_num(stats.passed_count)}   hata: [red]{_num(errors)}[/] "
            f"(%{(errors / attempts * 100) if attempts else 0:.2f})",
            f"p50: {p50:.0f}ms   p95: [bold]{p95:.0f}ms[/]   p99: {p99:.0f}ms",
            f"kodlar: {code_line or '—'}",
        ]
        if exact:
            lines.append(f"[dim]{exact}[/]")
        lines.append(f"hatalar: {errors_line}")
        lines.append("")
        lines.append(f"[dim]RPS[/] {sparkline(self._tracker.rps, 44) or '—'}")
        lines.append(f"[dim]p95[/] {sparkline(self._tracker.p95, 44) or '—'}")
        if self._result is not None:
            lines.append("")
            lines.append(f"sonuç: [bold]{self._result.get('status', '?')}[/]")
            reason = self._result.get("abort_reason")
            if reason:
                lines.append(f"[red]{reason}[/]")
        panel.update("\n".join(lines))

    def _render_target(self) -> None:
        try:
            panel = self.query_one("#target-body", Static)
        except Exception:
            return
        probe = self._probe_result
        if probe is None:
            panel.update("[bold]HEDEF (bağımsız kontrol)[/]\n\nhenüz kontrol yok")
            return
        health = probe_health(self._probe_history)
        color = STATUS_COLORS.get(health, "white")
        age = max(0.0, time.monotonic() - probe.at)
        lines = [
            "[bold]HEDEF (bağımsız kontrol)[/]",
            f"durum: [{color}]{probe.verdict}[/]   sağlık: [{color}]{health}[/]",
            f"yanıt: {probe.latency_ms:.0f} ms   son: {age:.1f}s önce",
        ]
        if probe.error:
            lines.append(f"[red]hata: {probe.error}[/]")
        recent = list(self._probe_history)[-18:]
        codes = []
        for item in recent:
            if item.status is None:
                codes.append("[red]DOWN[/]")
            elif item.status >= 500:
                codes.append(f"[red]{item.status}[/]")
            elif item.status >= 400:
                codes.append(f"[yellow]{item.status}[/]")
            elif item.status >= 300:
                codes.append(f"[cyan]{item.status}[/]")
            else:
                codes.append(f"[green]{item.status}[/]")
        lines.append("son kontroller: " + (" ".join(codes) if codes else "—"))
        latencies = [item.latency_ms for item in self._probe_history if item.reachable]
        lines.append(f"[dim]gecikme[/] {sparkline(latencies, 44) or '—'}")
        lines.append("")
        if self._public:
            lines.append("[yellow]genel hedef: panel sınırları uygulanıyor[/]")
        else:
            lines.append("[dim]lab/özel hedef[/]")
        panel.update("\n".join(lines))

    # ------------------------------------------------------------------- log

    def _log(self, message: str, style: str = "") -> None:
        stamp = time.strftime("%H:%M:%S")
        safe = escape(message)
        self._log_lines.append(f"[dim]{stamp}[/] [{style}]{safe}[/]" if style else f"[dim]{stamp}[/] {safe}")
        self._log_lines = self._log_lines[-200:]
        try:
            self.query_one("#log-panel", RichLog).write(self._log_lines[-1])
        except Exception:
            pass

    def _reset_run(self) -> None:
        self._session = None
        self._result = None
        self._tracker.reset()
        self._probe_result = None
        self._probe_history.clear()
        self._last_summary = 0.0

    def _set_controls(self, *, running: bool) -> None:
        for widget_id in ("#url", "#rate", "#concurrent", "#duration", "#insecure", "#authorized"):
            try:
                self.query_one(widget_id).disabled = running
            except Exception:
                pass
        try:
            self.query_one("#btn_start", Button).disabled = running
            self.query_one("#btn_demo", Button).disabled = running
            self.query_one("#btn_stop", Button).disabled = not running
        except Exception:
            pass
