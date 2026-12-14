from __future__ import annotations

import argparse
import asyncio


class UDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, reflect: bool = False) -> None:
        self.reflect = reflect
        self.count = 0

    def datagram_received(self, data: bytes, address) -> None:
        self.count += 1
        if self.reflect:
            self.transport.sendto((b"LAB-RESPONSE-" * 32)[:512], address)

    def connection_made(self, transport) -> None:
        self.transport = transport


async def tcp_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        await asyncio.wait_for(reader.read(4096), timeout=30)
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
        await writer.drain()
    except (asyncio.TimeoutError, ConnectionError):
        pass
    finally:
        writer.close()
        await writer.wait_closed()


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["tcp", "udp", "reflector"])
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()
    loop = asyncio.get_running_loop()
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


if __name__ == "__main__":
    asyncio.run(main())
