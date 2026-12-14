import asyncio
import os
import subprocess
from typing import Any

import structlog

from defense.base import BaseDefender

logger = structlog.get_logger(__name__)


class DynamicFirewall(BaseDefender):
    name = "dynamic_firewall"
    description = "Dynamic IP blacklisting via iptables/nftables integration"

    def __init__(self, *args: Any, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self._blocked_ips: set[str] = set()
        self._firewall_type = "iptables"
        self._blocked_count = 0
        self._threshold_connections = 100
        self._threshold_rate = 50
        self._block_duration: float = 0.0
        self._port = 0
        self._chain = "DDOS_TOOLKIT"
        self._nft_table = "ddos_toolkit"
        self._unblock_tasks: dict[str, asyncio.Task] = {}
        self._loop: asyncio.AbstractEventLoop | None = None
        self._ss_available = True
        self._installed = False
        self._is_root = os.geteuid() == 0
        self._check_firewall()

    def _check_firewall(self) -> None:
        if not self._is_root:
            logger.warning("firewall_no_root", message="Dynamic firewall requires root privileges for iptables")
            return
        try:
            result = subprocess.run(["which", "iptables"], capture_output=True, text=True)
            if result.returncode != 0:
                result = subprocess.run(["which", "nft"], capture_output=True, text=True)
                if result.returncode == 0:
                    self._firewall_type = "nftables"
                    logger.info("firewall_nftables_detected")
                else:
                    logger.warning("firewall_not_found")
                    self._is_root = False
                    return
            logger.info("firewall_ready", type=self._firewall_type)
        except Exception as e:
            logger.error("firewall_check_failed", error=str(e))
            self._is_root = False

    async def run(
        self,
        threshold_connections: int = 100,
        threshold_rate: int = 50,
        block_duration: int = 300,
        port: int = 0,
        **kwargs: Any,
    ) -> None:
        self._threshold_connections = threshold_connections
        self._threshold_rate = threshold_rate
        self._block_duration = block_duration
        self._port = port
        self._loop = asyncio.get_running_loop()
        logger.info("dynamic_firewall_started", threshold=threshold_connections)

        try:
            if self._is_root:
                self._setup_toolkit_rules()
            while not self.session.is_stopped:
                await self.session._pause_event.wait()
                await self._monitor_connections()
                self.session.update_stats(
                    blocked_count=len(self._blocked_ips),
                    passed_count=self._blocked_count,
                )
                await asyncio.sleep(1.0)
        finally:
            await self._unblock_all()
            self._cleanup_toolkit_rules()

    def _run_command(self, command: list[str], *, check: bool = True) -> subprocess.CompletedProcess:
        return subprocess.run(command, check=check, timeout=5, capture_output=True, text=True)

    def _setup_toolkit_rules(self) -> None:
        try:
            if self._firewall_type == "iptables":
                self._run_command(["iptables", "-N", self._chain], check=False)
                present = self._run_command(["iptables", "-C", "INPUT", "-j", self._chain], check=False)
                if present.returncode != 0:
                    self._run_command(["iptables", "-I", "INPUT", "1", "-j", self._chain])
            else:
                self._run_command(["nft", "add", "table", "inet", self._nft_table], check=False)
                self._run_command(
                    ["nft", "add", "set", "inet", self._nft_table, "blocked_v4", "{", "type", "ipv4_addr", ";", "}"],
                    check=False,
                )
                self._run_command(
                    [
                        "nft",
                        "add",
                        "chain",
                        "inet",
                        self._nft_table,
                        "input",
                        "{",
                        "type",
                        "filter",
                        "hook",
                        "input",
                        "priority",
                        "-10",
                        ";",
                        "policy",
                        "accept",
                        ";",
                        "}",
                    ],
                    check=False,
                )
                self._run_command(
                    ["nft", "add", "rule", "inet", self._nft_table, "input", "ip", "saddr", "@blocked_v4", "drop"],
                    check=False,
                )
            self._installed = True
        except Exception as exc:
            logger.error("firewall_setup_failed", error=str(exc))
            self._installed = False

    def _cleanup_toolkit_rules(self) -> None:
        for task in self._unblock_tasks.values():
            task.cancel()
        self._unblock_tasks.clear()
        if not self._is_root or not self._installed:
            return
        try:
            if self._firewall_type == "iptables":
                self._run_command(["iptables", "-F", self._chain], check=False)
                self._run_command(["iptables", "-D", "INPUT", "-j", self._chain], check=False)
                self._run_command(["iptables", "-X", self._chain], check=False)
            else:
                self._run_command(["nft", "delete", "table", "inet", self._nft_table], check=False)
        finally:
            self._installed = False

    def block_ip(self, ip: str, reason: str = "ddos") -> bool:
        if ip in self._blocked_ips:
            return False
        if not self._is_root:
            logger.info("would_block_ip", ip=ip, reason=reason)
            self._blocked_ips.add(ip)
            self._blocked_count += 1
            self._schedule_expiry(ip)
            return True

        try:
            if self._firewall_type == "iptables":
                cmd = ["iptables", "-A", self._chain, "-s", ip, "-j", "DROP"]
                if self._port:
                    cmd = [
                        "iptables",
                        "-A",
                        self._chain,
                        "-s",
                        ip,
                        "-p",
                        "tcp",
                        "--dport",
                        str(self._port),
                        "-j",
                        "DROP",
                    ]
            else:
                cmd = ["nft", "add", "element", "inet", self._nft_table, "blocked_v4", "{", ip, "}"]

            self._run_command(cmd)
            self._blocked_ips.add(ip)
            self._blocked_count += 1
            logger.info("ip_blocked", ip=ip, reason=reason)
            self._schedule_expiry(ip)
            return True
        except Exception as e:
            logger.error("block_failed", ip=ip, error=str(e))
            return False

    def unblock_ip(self, ip: str) -> bool:
        if ip not in self._blocked_ips:
            return False
        if not self._is_root:
            self._blocked_ips.discard(ip)
            self._cancel_unblock_task(ip)
            return True

        try:
            if self._firewall_type == "iptables":
                cmd = ["iptables", "-D", self._chain, "-s", ip, "-j", "DROP"]
                if self._port:
                    cmd = [
                        "iptables",
                        "-D",
                        self._chain,
                        "-s",
                        ip,
                        "-p",
                        "tcp",
                        "--dport",
                        str(self._port),
                        "-j",
                        "DROP",
                    ]
            else:
                cmd = ["nft", "delete", "element", "inet", self._nft_table, "blocked_v4", "{", ip, "}"]

            self._run_command(cmd)
            self._blocked_ips.discard(ip)
            self._cancel_unblock_task(ip)
            logger.info("ip_unblocked", ip=ip)
            return True
        except Exception as e:
            logger.error("unblock_failed", ip=ip, error=str(e))
            return False

    def _schedule_expiry(self, ip: str) -> None:
        if self._block_duration > 0 and self._loop is not None:
            self._loop.call_soon_threadsafe(self._schedule_unblock, ip)

    def _cancel_unblock_task(self, ip: str) -> None:
        task = self._unblock_tasks.pop(ip, None)
        if task is None:
            return
        loop = self._loop
        if loop is not None and loop.is_running():
            # unblock_ip may run through asyncio.to_thread; Task.cancel is not
            # thread-safe, so hop back to the owning loop.
            try:
                loop.call_soon_threadsafe(task.cancel)
                return
            except RuntimeError:
                pass
        task.cancel()

    def _schedule_unblock(self, ip: str) -> None:
        if ip in self._unblock_tasks:
            return
        self._unblock_tasks[ip] = asyncio.create_task(self._unblock_later(ip))

    async def _unblock_later(self, ip: str) -> None:
        try:
            await asyncio.sleep(self._block_duration)
            self._unblock_tasks.pop(ip, None)
            await asyncio.to_thread(self.unblock_ip, ip)
        finally:
            self._unblock_tasks.pop(ip, None)

    def _connection_counts(self) -> dict[str, int]:
        if not self._ss_available:
            return {}
        try:
            result = subprocess.run(["ss", "-tan", "state", "established"], capture_output=True, text=True, timeout=3)
        except (OSError, subprocess.SubprocessError):
            self._ss_available = False
            logger.warning("ss_unavailable", message="ss not found; dynamic firewall only tracks blocks")
            return {}
        counts: dict[str, int] = {}
        for line in result.stdout.splitlines()[1:]:
            columns = line.split()
            if len(columns) < 5:
                continue
            peer = columns[4]
            address = peer.rsplit(":", 1)[0].strip("[]")
            if address and address not in {"0.0.0.0", "*"}:
                counts[address] = counts.get(address, 0) + 1
        return counts

    async def _monitor_connections(self) -> None:
        counts = await asyncio.to_thread(self._connection_counts)
        if not counts:
            return
        total = sum(counts.values())
        if total > self._threshold_connections:
            logger.warning("high_connection_count", count=total)
        hot = sorted(
            ((ip, count) for ip, count in counts.items() if count >= self._threshold_connections),
            key=lambda item: item[1],
            reverse=True,
        )
        for ip, count in hot[:100]:
            if ip not in self._blocked_ips:
                logger.warning("connection_threshold_hit", ip=ip, count=count)
                await asyncio.to_thread(self.block_ip, ip, f"connections={count}")

    async def _unblock_all(self) -> None:
        for ip in list(self._blocked_ips):
            await asyncio.to_thread(self.unblock_ip, ip)
        self._blocked_ips.clear()

    def get_stats(self) -> dict[str, Any]:
        return {
            "blocked_count": len(self._blocked_ips),
            "total_blocked": self._blocked_count,
            "firewall_type": self._firewall_type,
            "is_root": self._is_root,
        }
