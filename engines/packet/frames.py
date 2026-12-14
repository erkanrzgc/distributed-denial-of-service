"""Frame construction for the raw packet engine.

Frames are IPv4 only and contain the complete L3/L4 header so they can be
handed to a raw ``IPPROTO_RAW`` socket with ``IP_HDRINCL``. Checksums are
computed while the pool is built, never in the send loop.
"""

from __future__ import annotations

import random
import socket
import struct

RANDOM = random.Random()
ZERO_PAYLOAD = bytes(1400)


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for index in range(0, len(data), 2):
        total += (data[index] << 8) | data[index + 1]
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _pseudo_header(src: bytes, dst: bytes, protocol: int, length: int) -> bytes:
    return src + dst + struct.pack("!BBH", 0, protocol, length)


def _ip_header(src: bytes, dst: bytes, protocol: int, total_len: int, ident: int, ttl: int = 64) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        ident & 0xFFFF,
        0,
        ttl,
        protocol,
        0,
        src,
        dst,
    )
    value = checksum(header)
    return header[:10] + struct.pack("!H", value) + header[12:]


def ip_packet(
    dst: bytes, protocol: int, segment: bytes, *, src: bytes | None = None, ident: int | None = None
) -> bytes:
    source = src or socket.inet_aton("0.0.0.0")
    header = _ip_header(
        source, dst, protocol, 20 + len(segment), ident if ident is not None else RANDOM.randrange(65536)
    )
    return header + segment


def udp_segment(src_port: int, dst_port: int, payload: bytes, src: bytes, dst: bytes) -> bytes:
    length = 8 + len(payload)
    header = struct.pack("!HHHH", src_port, dst_port, length, 0)
    value = checksum(_pseudo_header(src, dst, socket.IPPROTO_UDP, length) + header + payload)
    return header[:6] + struct.pack("!H", value or 0xFFFF) + payload


def tcp_syn_segment(src_port: int, dst_port: int, seq: int, src: bytes, dst: bytes) -> bytes:
    header = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq & 0xFFFFFFFF,
        0,
        0x50,
        0x02,
        64240,
        0,
        0,
    )
    value = checksum(_pseudo_header(src, dst, socket.IPPROTO_TCP, len(header)) + header)
    return header[:16] + struct.pack("!H", value) + header[18:]


def tcp_control_segment(src_port: int, dst_port: int, seq: int, ack: int, flags: int, src: bytes, dst: bytes) -> bytes:
    header = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        0x50,
        flags,
        64240,
        0,
        0,
    )
    value = checksum(_pseudo_header(src, dst, socket.IPPROTO_TCP, len(header)) + header)
    return header[:16] + struct.pack("!H", value) + header[18:]


def ack_segment(src_port: int, dst_port: int, seq: int, ack: int, src: bytes, dst: bytes) -> bytes:
    return tcp_control_segment(src_port, dst_port, seq, ack, 0x10, src, dst)


def rst_segment(src_port: int, dst_port: int, seq: int, src: bytes, dst: bytes) -> bytes:
    return tcp_control_segment(src_port, dst_port, seq, 0, 0x04, src, dst)


def icmp_echo(payload: bytes, ident: int, seq: int) -> bytes:
    header = struct.pack("!BBHHH", 8, 0, 0, ident & 0xFFFF, seq & 0xFFFF)
    value = checksum(header + payload)
    return struct.pack("!BBHHH", 8, 0, value, ident & 0xFFFF, seq & 0xFFFF) + payload


def random_public_ip(rng: random.Random) -> str:
    while True:
        first = rng.randint(1, 223)
        if first in (10, 127, 169):
            continue
        candidate = f"{first}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        if not candidate.startswith(("172.16.", "172.17.", "172.18.", "172.19.", "192.168.")):
            return candidate


def payload_for(service: str, rng: random.Random, size: int = 64, qname: str = "") -> bytes:
    if service == "dns":
        suffix = qname.strip(".") or "ddos.test"
        qname = f"{rng.randrange(1 << 32):08x}.{suffix}"
        encoded = b"".join(bytes([len(part)]) + part.encode() for part in qname.split(".")) + b"\x00"
        return struct.pack("!HHHHHH", rng.randrange(65536), 0x0100, 1, 0, 0, 0) + encoded + struct.pack("!HH", 1, 1)
    if service == "ntp":
        packet = bytearray(48)
        packet[0] = 0x1B  # leap 0, version 3, mode 3 (client)
        return bytes(packet)
    if service == "ssdp":
        return (
            b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\n'
            b"MX: 1\r\nST: ssdp:all\r\n\r\n"
        )
    if service == "memcached":
        return b"stats\r\n"
    if service == "chargen":
        return b"\x00"
    return bytes(ZERO_PAYLOAD[: max(0, size)])
