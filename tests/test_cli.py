import json
import time

import ddos
from click.testing import CliRunner

from core.report_store import ReportStore


def test_version():
    result = CliRunner().invoke(ddos.cli, ["--version"])
    assert result.exit_code == 0
    assert "1.2.1" in result.output


def test_selftest_runs():
    result = CliRunner().invoke(ddos.cli, ["selftest"])
    assert result.exit_code in (0, 1)
    assert "python" in result.output


def test_doctor_strict():
    result = CliRunner().invoke(ddos.cli, ["doctor", "--strict"])
    assert "sqlite" in result.output


def test_config_get_and_set(tmp_path, monkeypatch):
    monkeypatch.setattr("core.config.CONFIG_DIR", tmp_path)
    monkeypatch.setattr("core.config.CONFIG_FILE", tmp_path / "config.yaml")
    result = CliRunner().invoke(ddos.cli, ["config", "--set", "attack.default_rate=321"])
    assert result.exit_code == 0
    result = CliRunner().invoke(ddos.cli, ["config", "--get", "attack.default_rate"])
    assert "321" in result.output
    assert "attack" in (tmp_path / "config.yaml").read_text()


def test_config_invalid_value():
    result = CliRunner().invoke(ddos.cli, ["config", "--set", "attack.default_rate=not-a-number"])
    assert "Error" in result.output


def test_interfaces():
    result = CliRunner().invoke(ddos.cli, ["interfaces"])
    assert result.exit_code == 0


def test_dry_run_udp():
    result = CliRunner().invoke(ddos.cli, ["attack", "udp-flood", "-t", "127.0.0.1", "--dry-run"])
    assert result.exit_code == 0
    assert "dry run" in result.output
    assert "raw:" in result.output


def test_report_show_and_export(tmp_path, monkeypatch):
    db = tmp_path / "runs.db"
    monkeypatch.setattr("core.report_store.DEFAULT_DB_PATH", db)
    store = ReportStore(db)
    store.save_run(
        {
            "run_id": "cli1",
            "target_id": "t",
            "profile": "lab",
            "scenario": "http",
            "status": "passed",
            "created_at": time.time(),
            "metrics": {"p95": 1},
        }
    )
    result = CliRunner().invoke(ddos.cli, ["report", "show", "cli1"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["run_id"] == "cli1"
    output = tmp_path / "out.json"
    result = CliRunner().invoke(ddos.cli, ["report", "export", "cli1", "--format", "json", "--output", str(output)])
    assert result.exit_code == 0
    assert output.exists()


def test_demo_runs():
    result = CliRunner().invoke(ddos.cli, ["demo", "-d", "2s", "-r", "200", "-c", "20"])
    assert result.exit_code == 0, result.output
    assert "demo:" in result.output
