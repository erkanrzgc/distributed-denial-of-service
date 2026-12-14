from __future__ import annotations

import argparse
import asyncio
from typing import Any

from aiohttp import web

COUNTERS = {"tcp_accepts": 0, "udp_datagrams": 0, "tcp_in_segs": 0, "udp_in_datagrams": 0}


class UDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, reflect: bool = False) -> None:
        self.reflect = reflect
        self.count = 0

    def datagram_received(self, data: bytes, address: Any) -> None:
        self.count += 1
        COUNTERS["udp_datagrams"] += 1
        if self.reflect:
            self.transport.sendto((b"LAB-RESPONSE-" * 32)[:512], address)

    def connection_made(self, transport: Any) -> None:
        self.transport = transport


async def tcp_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    COUNTERS["tcp_accepts"] += 1
    try:
        await asyncio.wait_for(reader.read(4096), timeout=30)
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
        await writer.drain()
    except (TimeoutError, ConnectionError):
        pass
    finally:
        writer.close()
        await writer.wait_closed()


def snmp_counters() -> None:
    try:
        with open("/proc/net/snmp", encoding="utf-8") as handle:
            lines = [line.split() for line in handle if ":" in line]
        for header, values in zip(lines[0::2], lines[1::2], strict=False):
            section = header[0].rstrip(":").lower()
            data = dict(zip([h.rstrip(":") for h in header[1:]], values[1:], strict=False))
            if section == "tcp":
                COUNTERS["tcp_in_segs"] = int(data.get("InSegs", 0))
            elif section == "udp":
                COUNTERS["udp_in_datagrams"] = int(data.get("InDatagrams", 0))
    except (OSError, ValueError, IndexError):
        pass


async def stats_handler(request: web.Request) -> web.Response:
    snmp_counters()
    return web.json_response(COUNTERS)


async def serve_stats(port: int) -> web.AppRunner:
    app = web.Application()
    app.router.add_get("/stats", stats_handler)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "0.0.0.0", port).start()
    return runner


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["tcp", "udp", "reflector"])
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--stats-port", type=int, default=0)
    args = parser.parse_args()
    loop = asyncio.get_running_loop()
    stats_runner = await serve_stats(args.stats_port) if args.stats_port else None
    if args.mode == "tcp":
        server = await asyncio.start_server(tcp_client, "0.0.0.0", args.port)
        async with server:
            await server.serve_forever()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: UDPProtocol(reflect=args.mode == "reflector"),
        local_addr=("0.0.0.0", args.port),
    )
    try:
        await asyncio.Future()
    finally:
        transport.close()
        if stats_runner:
            await stats_runner.cleanup()


if __name__ == "__main__":
    asyncio.run(main())
