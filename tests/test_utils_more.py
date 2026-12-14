import ipaddress
import json
from pathlib import Path

from utils import reporter as reporter_module
from utils.histogram import Histogram
from utils.ip_utils import is_private_ip, parse_target, random_ip, random_ip_range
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
