import ipaddress
import json
from pathlib import Path

from utils import reporter as reporter_module
from utils.histogram import Histogram
from utils.ip_utils import geo_lookup, is_private_ip, parse_target, random_ip, random_ip_range
from utils.log_writer import append_log, create_log, write_session_summary
from utils.reporter import Reporter
from utils.validators import format_error, validate_target


def test_validate_target_ip_and_url():
    assert validate_target("127.0.0.1") == (True, "127.0.0.1", None)
    valid, host, error = validate_target("https://example.com/path")
    assert valid and host == "example.com" and error is None


def test_validate_target_empty_and_invalid():
    assert validate_target("")[0] is False
    assert validate_target("ftp://example.com")[0] is False
    assert validate_target("no-dot")[0] is False
    assert validate_target("http://")[0] is False


def test_format_error():
    assert "✗" in format_error("host", "boom")


def test_ip_helpers():
    assert ipaddress.ip_address(random_ip())
    assert is_private_ip("10.1.2.3")
    assert not is_private_ip("not-an-ip")
    assert random_ip_range("10.0.0.0", 24).startswith("10.0.0.")
    assert parse_target("https://host.test:8443/x") == ("host.test", 8443, True)
    assert parse_target("host.test:8080") == ("host.test", 8080, False)
    assert parse_target("host.test") == ("host.test", None, False)


def test_histogram_percentiles_and_reset():
    histogram = Histogram(max_samples=5)
    assert histogram.pct(95) == 0.0
    for value in range(1, 101):
        histogram.add(float(value))
    stats = histogram.stats()
    assert histogram.count == 100
    assert stats["p50"] <= stats["p95"] <= stats["p99"]
    assert stats["min"] >= 1
    histogram.reset()
    assert histogram.count == 0 and histogram.stats()["p95"] == 0.0


def test_log_writer(tmp_path, monkeypatch):
    monkeypatch.setattr("utils.log_writer.LOG_DIR", tmp_path)
    path = create_log("https://user.example:8443/x", "attack", "http")
    append_log(path, "hello")
    write_session_summary(path, {"status": "passed", "duration": 1, "packets_sent": 2, "errors": 0})
    content = path.read_text()
    assert "hello" in content and "passed" in content


def test_reporter_exports(tmp_path, monkeypatch):
    monkeypatch.setattr(reporter_module, "REPORT_DIR", tmp_path)
    instance = Reporter()
    data = {"run_id": "r1", "scenario": "http", "status": "passed", "metrics": {"p95": 1, "duration": 2}}
    instance.print_result({"session_id": "s", "status": "running"})
    instance.print_defense_status({})
    as_json = Path(instance.export_json(data, "out.json"))
    as_html = Path(instance.export_html(data, "out.html"))
    as_csv = Path(instance.export_csv(data, "out.csv"))
    assert json.loads(as_json.read_text())["exported_at"]
    assert "DDoS Toolkit Report" in as_html.read_text()
    assert "metric,value" in as_csv.read_text()


def test_logger_setup_modes():
    from core.logger import LogLevel, setup_logger

    setup_logger(level=LogLevel.WARNING)
    setup_logger(level=LogLevel.INFO, format_type="json")
    setup_logger(level=LogLevel.DEBUG, log_file=None)


def test_random_ip_skips_reserved_ranges(monkeypatch):
    import random as random_module

    values = [10, 0, 0, 1, 1, 2, 3, 4]
    monkeypatch.setattr(random_module, "randint", lambda low, high: values.pop(0))
    assert random_ip() == "1.2.3.4"


def test_random_ip_range_falls_back_for_bad_or_empty_ranges(monkeypatch):
    import random as random_module

    monkeypatch.setattr(random_module, "randint", lambda low, high: 1)
    assert random_ip_range("not-an-ip") == "1.1.1.1"


def test_geo_lookup_success_and_failure(monkeypatch):
    import urllib.request

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return json.dumps(
                {"country": "US", "regionName": "California", "city": "LA", "isp": "ISP", "org": "Org", "as": "AS1"}
            ).encode()

    monkeypatch.setattr(urllib.request, "urlopen", lambda request, timeout=3: FakeResponse())
    profile = geo_lookup("8.8.8.8")
    assert profile is not None
    assert profile["country"] == "US"
    assert profile["asn"] == "AS1"

    def broken(*args, **kwargs):
        raise OSError("offline")

    monkeypatch.setattr(urllib.request, "urlopen", broken)
    assert geo_lookup("8.8.8.8") is None


def test_parse_target_edge_cases():
    assert parse_target("https://host.test") == ("host.test", 443, True)
    assert parse_target("http://host.test/x") == ("host.test", 80, True)
    assert parse_target("host.test:notaport") == ("host.test:notaport", None, False)


def test_logger_file_handler(tmp_path):
    import logging

    import structlog

    from core.logger import LogLevel, get_logger, setup_logger

    root = logging.getLogger()
    before = list(root.handlers)
    log_file = tmp_path / "toolkit.log"
    try:
        setup_logger(level=LogLevel.INFO, log_file=str(log_file))
        assert get_logger("named") is not None
        assert get_logger() is not None
        assert any(isinstance(h, logging.FileHandler) and h.baseFilename == str(log_file) for h in root.handlers)
    finally:
        for handler in list(root.handlers):
            if handler not in before:
                root.removeHandler(handler)
                handler.close()
        structlog.reset_defaults()
