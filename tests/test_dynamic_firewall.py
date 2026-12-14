import asyncio
import subprocess

import pytest

from core.session import Session
from defense.dynamic_firewall import DynamicFirewall


class Result:
    def __init__(self, returncode: int = 0, stdout: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = ""


def _firewall() -> DynamicFirewall:
    return DynamicFirewall(Session(), None)


def test_non_root_block_and_unblock_are_tracked():
    firewall = _firewall()
    firewall._is_root = False
    assert firewall.block_ip("203.0.113.5", "test") is True
    assert firewall.block_ip("203.0.113.5") is False
    stats = firewall.get_stats()
    assert stats["blocked_count"] == 1
    assert stats["total_blocked"] == 1
    assert firewall.unblock_ip("203.0.113.5") is True
    assert firewall.unblock_ip("203.0.113.5") is False


def test_iptables_setup_block_and_cleanup(monkeypatch):
    firewall = _firewall()
    firewall._is_root = True
    firewall._firewall_type = "iptables"
    commands: list[list[str]] = []

    def fake_run(command, *, check=True):
        commands.append(command)
        return Result(returncode=0)

    monkeypatch.setattr(firewall, "_run_command", fake_run)
    firewall._setup_toolkit_rules()
    assert ["iptables", "-N", "DDOS_TOOLKIT"] in commands
    assert firewall._installed is True

    firewall._port = 0
    assert firewall.block_ip("198.51.100.7")
    assert ["iptables", "-A", "DDOS_TOOLKIT", "-s", "198.51.100.7", "-j", "DROP"] in commands

    firewall._port = 8080
    assert firewall.block_ip("198.51.100.8")
    assert any("--dport" in command and "8080" in command for command in commands)
    assert firewall.unblock_ip("198.51.100.8")
    assert any(command[1] == "-D" and "--dport" in command for command in commands)

    commands.clear()
    firewall._cleanup_toolkit_rules()
    assert commands == [
        ["iptables", "-F", "DDOS_TOOLKIT"],
        ["iptables", "-D", "INPUT", "-j", "DDOS_TOOLKIT"],
        ["iptables", "-X", "DDOS_TOOLKIT"],
    ]
    assert firewall._installed is False


def test_iptables_setup_skips_hook_when_present(monkeypatch):
    firewall = _firewall()
    firewall._is_root = True
    firewall._firewall_type = "iptables"
    commands: list[list[str]] = []

    def fake_run(command, *, check=True):
        commands.append(command)
        return Result(returncode=0 if "-C" in command else 0)

    monkeypatch.setattr(firewall, "_run_command", fake_run)
    firewall._setup_toolkit_rules()
    assert not any(command[1] == "-I" for command in commands)


def test_nftables_setup_block_and_cleanup(monkeypatch):
    firewall = _firewall()
    firewall._is_root = True
    firewall._firewall_type = "nftables"
    commands: list[list[str]] = []

    def fake_run(command, *, check=True):
        commands.append(command)
        return Result(returncode=0)

    monkeypatch.setattr(firewall, "_run_command", fake_run)
    firewall._setup_toolkit_rules()
    assert any(command[:3] == ["nft", "add", "table"] for command in commands)
    assert firewall.block_ip("198.51.100.9")
    assert any("blocked_v4" in command and "198.51.100.9" in command for command in commands)
    assert firewall.unblock_ip("198.51.100.9")

    commands.clear()
    firewall._cleanup_toolkit_rules()
    assert commands == [["nft", "delete", "table", "inet", "ddos_toolkit"]]


def test_firewall_failures_are_reported_not_raised(monkeypatch):
    firewall = _firewall()
    firewall._is_root = True
    firewall._firewall_type = "iptables"

    def broken(command, *, check=True):
        raise subprocess.SubprocessError("boom")

    monkeypatch.setattr(firewall, "_run_command", broken)
    firewall._setup_toolkit_rules()
    assert firewall._installed is False
    assert firewall.block_ip("198.51.100.10") is False

    firewall._blocked_ips.add("198.51.100.10")
    assert firewall.unblock_ip("198.51.100.10") is False


@pytest.mark.asyncio
async def test_blocked_ip_is_released_after_duration():
    firewall = _firewall()
    firewall._is_root = False
    firewall._block_duration = 0.01
    firewall._loop = asyncio.get_running_loop()
    assert firewall.block_ip("203.0.113.9")
    await asyncio.sleep(0.1)
    assert "203.0.113.9" not in firewall._blocked_ips
    assert firewall._unblock_tasks == {}


@pytest.mark.asyncio
async def test_run_loop_sets_up_and_cleans_up(monkeypatch):
    firewall = _firewall()
    firewall._is_root = True
    calls: list[str] = []

    async def noop() -> None:
        return None

    monkeypatch.setattr(firewall, "_monitor_connections", noop)
    monkeypatch.setattr(firewall, "_setup_toolkit_rules", lambda: calls.append("setup"))
    monkeypatch.setattr(firewall, "_cleanup_toolkit_rules", lambda: calls.append("cleanup"))
    task = asyncio.create_task(firewall.run(threshold_connections=2, block_duration=0))
    await asyncio.sleep(0.05)
    firewall.session.stop()
    await asyncio.wait_for(task, timeout=3)
    assert calls == ["setup", "cleanup"]


def test_connection_counts_parses_ipv6_and_skips_junk(monkeypatch):
    firewall = _firewall()
    output = """State Recv-Q Send-Q Local Address:Port Peer Address:Port
ESTAB 0 0 172.30.0.10:80 [2001:db8::5]:5555
short line
ESTAB 0 0 172.30.0.10:80 0.0.0.0:1234
ESTAB 0 0 172.30.0.10:80 198.51.100.9:4444
"""
    monkeypatch.setattr(
        "defense.dynamic_firewall.subprocess.run",
        lambda *args, **kwargs: Result(returncode=0, stdout=output),
    )
    counts = firewall._connection_counts()
    assert counts == {"2001:db8::5": 1, "198.51.100.9": 1}


def test_connection_counts_disables_ss_on_failure(monkeypatch):
    firewall = _firewall()

    def broken(*args, **kwargs):
        raise OSError("ss missing")

    monkeypatch.setattr("defense.dynamic_firewall.subprocess.run", broken)
    assert firewall._connection_counts() == {}
    assert firewall._ss_available is False
    assert firewall._connection_counts() == {}


def test_check_firewall_detects_nftables(monkeypatch):
    monkeypatch.setattr("defense.dynamic_firewall.os.geteuid", lambda: 0)
    monkeypatch.setattr(
        "defense.dynamic_firewall.subprocess.run",
        lambda command, **kwargs: Result(returncode=0 if command[1] == "nft" else 1),
    )
    firewall = DynamicFirewall(Session(), None)
    assert firewall._is_root is True
    assert firewall._firewall_type == "nftables"


def test_check_firewall_disables_root_without_tools(monkeypatch):
    monkeypatch.setattr("defense.dynamic_firewall.os.geteuid", lambda: 0)
    monkeypatch.setattr("defense.dynamic_firewall.subprocess.run", lambda command, **kwargs: Result(returncode=1))
    firewall = DynamicFirewall(Session(), None)
    assert firewall._is_root is False


def test_check_firewall_handles_probe_errors(monkeypatch):
    monkeypatch.setattr("defense.dynamic_firewall.os.geteuid", lambda: 0)

    def broken(*args, **kwargs):
        raise OSError("cannot probe")

    monkeypatch.setattr("defense.dynamic_firewall.subprocess.run", broken)
    firewall = DynamicFirewall(Session(), None)
    assert firewall._is_root is False


@pytest.mark.asyncio
async def test_unblock_cancels_scheduled_expiry():
    firewall = _firewall()
    firewall._is_root = False
    firewall._block_duration = 10
    firewall._loop = asyncio.get_running_loop()
    assert firewall.block_ip("203.0.113.12")
    await asyncio.sleep(0)
    assert "203.0.113.12" in firewall._unblock_tasks
    first = firewall._unblock_tasks["203.0.113.12"]
    firewall._schedule_unblock("203.0.113.12")
    assert firewall._unblock_tasks["203.0.113.12"] is first
    assert firewall.unblock_ip("203.0.113.12")
    await asyncio.sleep(0)
    assert "203.0.113.12" not in firewall._unblock_tasks
